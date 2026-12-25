// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Linux cgroup memory pressure monitoring.
//!
//! Enforces:
//! - Bounded memory inspection via cgroup v2 (`memory.current`, `memory.max`),
//!   cgroup v1 fallback (`memory.usage_in_bytes`, `memory.limit_in_bytes`),
//!   and `/proc/meminfo`.

use std::fs;
use std::path::{Path, PathBuf};

/// Discrete memory pressure categories derived from cgroup limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemoryPressureLevel {
    /// Memory consumption is within safe operational thresholds (< 75% of limit).
    Normal,
    /// Memory consumption is approaching the ceiling (>= 75% of limit).
    High,
    /// Memory consumption is critical (>= 90% of limit), immediate shedding required.
    Critical,
}

/// Snapshot of current memory utilization and configured ceiling in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryUsage {
    /// Currently allocated / resident memory in bytes.
    pub current_bytes: u64,
    /// Configured upper ceiling in bytes, or `None` if unlimited ("max").
    pub limit_bytes: Option<u64>,
}

impl MemoryUsage {
    /// Evaluates the pressure level against 75% (High) and 90% (Critical) thresholds.
    #[must_use]
    pub fn pressure_level(&self) -> MemoryPressureLevel {
        if let Some(limit) = self.limit_bytes
            && limit > 0
        {
            let pct = (u128::from(self.current_bytes) * 100) / u128::from(limit);
            if pct >= 90 {
                return MemoryPressureLevel::Critical;
            }
            if pct >= 75 {
                return MemoryPressureLevel::High;
            }
        }
        MemoryPressureLevel::Normal
    }
}

/// Relative cgroup v2 and v1 memory hierarchy paths parsed from `/proc/self/cgroup`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CgroupPaths {
    v2: Option<PathBuf>,
    v1_memory: Option<PathBuf>,
}

/// Reads the relative cgroup paths for this process from `/proc/self/cgroup`.
#[must_use]
fn read_process_cgroup_paths() -> CgroupPaths {
    fs::read_to_string("/proc/self/cgroup")
        .ok()
        .map_or_else(CgroupPaths::default, |c| parse_cgroup_proc_content(&c))
}

/// Parses separate cgroup v2 (`0::`) and cgroup v1 `memory` controller paths from `/proc/self/cgroup`.
fn parse_cgroup_proc_content(content: &str) -> CgroupPaths {
    let mut paths = CgroupPaths::default();
    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() == 3 && !parts[2].is_empty() {
            let trimmed = parts[2].trim_start_matches('/');
            // cgroup v2 format is "0::<path>"
            if parts[0] == "0" && paths.v2.is_none() {
                paths.v2 = Some(PathBuf::from(trimmed));
            }
            // cgroup v1 format with "memory" controller
            if parts[1].split(',').any(|c| c == "memory") && paths.v1_memory.is_none() {
                paths.v1_memory = Some(PathBuf::from(trimmed));
            }
        }
    }
    paths
}

fn select_higher_pressure(candidate: (u64, u64), best: Option<(u64, u64)>) -> (u64, u64) {
    match best {
        None => candidate,
        Some(prev) => {
            if u128::from(candidate.0) * u128::from(prev.1)
                > u128::from(prev.0) * u128::from(candidate.1)
            {
                candidate
            } else {
                prev
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupLimit {
    Bytes(u64),
    Unlimited,
}

/// Parses a byte count from a cgroup metric file (handles `"max"` / `"infinity"` and raw numbers).
fn parse_cgroup_bytes(raw: &str) -> Option<CgroupLimit> {
    let s = raw.trim();
    if s == "max" || s == "infinity" {
        return Some(CgroupLimit::Unlimited);
    }
    s.parse::<u64>().ok().map(CgroupLimit::Bytes)
}

/// Reads memory usage and limits from Linux cgroup filesystem.
#[must_use]
pub fn read_cgroup_memory_usage() -> Option<MemoryUsage> {
    let paths = read_process_cgroup_paths();
    read_cgroup_memory_usage_from(
        Path::new("/sys/fs/cgroup"),
        paths.v2.as_deref(),
        paths.v1_memory.as_deref(),
        Path::new("/proc/meminfo"),
    )
}

/// Parses `inactive_file` bytes from a cgroup v2 `memory.stat` content string.
fn parse_cgroup_inactive_file_bytes(stat_content: &str) -> u64 {
    for line in stat_content.lines() {
        if let Some(rest) = line.strip_prefix("inactive_file ")
            && let Ok(val) = rest.trim().parse::<u64>()
        {
            return val;
        }
    }
    0
}

/// Parses reclaimable inactive page-cache bytes from a cgroup v1 `memory.stat` content string.
///
/// Prefers hierarchical `total_inactive_file` (matching `memory.usage_in_bytes` which accounts
/// hierarchically on Linux), falling back to `inactive_file` if absent.
fn parse_cgroup_v1_inactive_file_bytes(stat_content: &str) -> u64 {
    let mut local_inactive = 0u64;
    for line in stat_content.lines() {
        if let Some(rest) = line.strip_prefix("total_inactive_file ")
            && let Ok(val) = rest.trim().parse::<u64>()
        {
            return val;
        }
        if let Some(rest) = line.strip_prefix("inactive_file ")
            && let Ok(val) = rest.trim().parse::<u64>()
        {
            local_inactive = val;
        }
    }
    local_inactive
}

/// Threshold above which cgroup v1 `memory.limit_in_bytes` is treated as unlimited
/// (matching Linux's `PAGE_COUNTER_MAX` sentinel across 4 KiB–64 KiB page sizes).
const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 60;

/// Internal helper allowing path overrides for testing cgroup hierarchies.
pub(crate) fn read_cgroup_memory_usage_from(
    base: &Path,
    v2_rel_path: Option<&Path>,
    v1_rel_path: Option<&Path>,
    meminfo_path: &Path,
) -> Option<MemoryUsage> {
    // 1. Try cgroup v2 under base: walk from leaf up to base, evaluating each bounded slice
    // using that slice's own `memory.current` (adjusted for reclaimable `inactive_file`) paired
    // with its `memory.max`, and selecting the slice with the highest utilization ratio.
    if base.exists() {
        let start_dir = match v2_rel_path {
            Some(rel) => base.join(rel),
            None => base.to_path_buf(),
        };
        let mut current_dir = start_dir;
        let mut leaf_current: Option<u64> = None;
        let mut best_bounded: Option<(u64, u64)> = None;

        while current_dir.starts_with(base) {
            let dir_current = fs::read_to_string(current_dir.join("memory.current"))
                .ok()
                .and_then(|s| parse_cgroup_bytes(&s))
                .and_then(|lim| match lim {
                    CgroupLimit::Bytes(raw_cur) => {
                        let inactive_file = fs::read_to_string(current_dir.join("memory.stat"))
                            .ok()
                            .map_or(0, |s| parse_cgroup_inactive_file_bytes(&s));
                        Some(raw_cur.saturating_sub(inactive_file))
                    }
                    CgroupLimit::Unlimited => None,
                });
            if leaf_current.is_none() {
                leaf_current = dir_current;
            }

            if let Ok(max_str) = fs::read_to_string(current_dir.join("memory.max"))
                && let Some(CgroupLimit::Bytes(limit)) = parse_cgroup_bytes(&max_str)
                && limit > 0
                && let Some(cur) = dir_current.or(leaf_current)
            {
                best_bounded = Some(select_higher_pressure((cur, limit), best_bounded));
            }

            if current_dir == base {
                break;
            }
            if let Some(parent) = current_dir.parent() {
                current_dir = parent.to_path_buf();
            } else {
                break;
            }
        }

        if let Some((current_bytes, limit)) = best_bounded {
            return Some(MemoryUsage {
                current_bytes,
                limit_bytes: Some(limit),
            });
        }
        if let Some(current_bytes) = leaf_current {
            // All ancestor cgroup v2 slices report `memory.max = max` (unlimited);
            // fall back to `/proc/meminfo` so host memory pressure is still detected.
            if let Some(meminfo_usage) = read_proc_meminfo_from(meminfo_path) {
                return Some(meminfo_usage);
            }
            return Some(MemoryUsage {
                current_bytes,
                limit_bytes: None,
            });
        }
    }

    // 2. Try cgroup v1 under base/memory using the v1 memory controller path,
    // ignoring Linux's PAGE_COUNTER_MAX sentinel >= 2^60 which means unlimited.
    let v1_base = base.join("memory");
    if v1_base.exists() {
        let start_dir = match v1_rel_path {
            Some(rel) => v1_base.join(rel),
            None => v1_base.clone(),
        };
        let mut current_dir = start_dir;
        let mut leaf_current: Option<u64> = None;
        let mut best_bounded: Option<(u64, u64)> = None;

        while current_dir.starts_with(&v1_base) {
            let dir_current = fs::read_to_string(current_dir.join("memory.usage_in_bytes"))
                .ok()
                .and_then(|s| parse_cgroup_bytes(&s))
                .and_then(|lim| match lim {
                    CgroupLimit::Bytes(raw_cur) => {
                        let inactive_file = fs::read_to_string(current_dir.join("memory.stat"))
                            .ok()
                            .map_or(0, |s| parse_cgroup_v1_inactive_file_bytes(&s));
                        Some(raw_cur.saturating_sub(inactive_file))
                    }
                    CgroupLimit::Unlimited => None,
                });
            if leaf_current.is_none() {
                leaf_current = dir_current;
            }

            if let Ok(lim_str) = fs::read_to_string(current_dir.join("memory.limit_in_bytes"))
                && let Some(CgroupLimit::Bytes(limit)) = parse_cgroup_bytes(&lim_str)
                && limit > 0
                && limit < CGROUP_V1_UNLIMITED_THRESHOLD
                && let Some(cur) = dir_current.or(leaf_current)
            {
                best_bounded = Some(select_higher_pressure((cur, limit), best_bounded));
            }

            if current_dir == v1_base {
                break;
            }
            if let Some(parent) = current_dir.parent() {
                current_dir = parent.to_path_buf();
            } else {
                break;
            }
        }

        if let Some((current_bytes, limit)) = best_bounded {
            return Some(MemoryUsage {
                current_bytes,
                limit_bytes: Some(limit),
            });
        }
        if let Some(current_bytes) = leaf_current {
            if let Some(meminfo_usage) = read_proc_meminfo_from(meminfo_path) {
                return Some(meminfo_usage);
            }
            return Some(MemoryUsage {
                current_bytes,
                limit_bytes: None,
            });
        }
    }

    // 3. Fallback to /proc/meminfo
    read_proc_meminfo_from(meminfo_path)
}

/// Internal helper for reading memory from arbitrary meminfo formatted files.
pub(crate) fn read_proc_meminfo_from(path: &Path) -> Option<MemoryUsage> {
    let content = fs::read_to_string(path).ok()?;
    let mut total_kb = None;
    let mut avail_kb = None;

    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            total_kb = parse_meminfo_kb(line);
        } else if line.starts_with("MemAvailable:") {
            avail_kb = parse_meminfo_kb(line);
        }
    }

    if let (Some(total), Some(avail)) = (total_kb, avail_kb) {
        let total_bytes = total.saturating_mul(1024);
        let avail_bytes = avail.saturating_mul(1024);
        let current_bytes = total_bytes.saturating_sub(avail_bytes);
        Some(MemoryUsage {
            current_bytes,
            limit_bytes: Some(total_bytes),
        })
    } else {
        None
    }
}

/// Extracts the numeric KB value from a `/proc/meminfo` line.
fn parse_meminfo_kb(line: &str) -> Option<u64> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 2 {
        parts[1].parse::<u64>().ok()
    } else {
        None
    }
}

/// Evaluates current system/cgroup memory pressure.
#[must_use]
pub fn evaluate_memory_pressure() -> MemoryPressureLevel {
    read_cgroup_memory_usage().map_or(MemoryPressureLevel::Normal, |usage| usage.pressure_level())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_usage_pressure_levels() {
        let normal = MemoryUsage {
            current_bytes: 500 * 1024 * 1024,
            limit_bytes: Some(1024 * 1024 * 1024), // 48.8%
        };
        assert_eq!(normal.pressure_level(), MemoryPressureLevel::Normal);

        let high = MemoryUsage {
            current_bytes: 800 * 1024 * 1024,
            limit_bytes: Some(1024 * 1024 * 1024), // 78.1%
        };
        assert_eq!(high.pressure_level(), MemoryPressureLevel::High);

        let critical = MemoryUsage {
            current_bytes: 950 * 1024 * 1024,
            limit_bytes: Some(1024 * 1024 * 1024), // 92.7%
        };
        assert_eq!(critical.pressure_level(), MemoryPressureLevel::Critical);

        let unlimited = MemoryUsage {
            current_bytes: 500 * 1024 * 1024,
            limit_bytes: None,
        };
        assert_eq!(unlimited.pressure_level(), MemoryPressureLevel::Normal);
    }

    #[test]
    fn test_parse_cgroup_proc_content() {
        let v2 = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/test.service\n";
        assert_eq!(
            parse_cgroup_proc_content(v2),
            CgroupPaths {
                v2: Some(PathBuf::from(
                    "user.slice/user-1000.slice/user@1000.service/app.slice/test.service"
                )),
                v1_memory: None,
            }
        );

        let v1 = "2:memory:/docker/1234567890abcdef\n1:cpu:/docker/1234567890abcdef\n";
        assert_eq!(
            parse_cgroup_proc_content(v1),
            CgroupPaths {
                v2: None,
                v1_memory: Some(PathBuf::from("docker/1234567890abcdef")),
            }
        );

        // Hybrid v1+v2 host reports distinct paths for unified v2 and v1 memory controller.
        let hybrid = "0::/unified/leaf\n2:memory:/v1_mem/container\n";
        assert_eq!(
            parse_cgroup_proc_content(hybrid),
            CgroupPaths {
                v2: Some(PathBuf::from("unified/leaf")),
                v1_memory: Some(PathBuf::from("v1_mem/container")),
            }
        );
    }

    #[test]
    fn test_parse_cgroup_bytes() {
        assert_eq!(
            parse_cgroup_bytes("1048576\n"),
            Some(CgroupLimit::Bytes(1_048_576))
        );
        assert_eq!(parse_cgroup_bytes("max\n"), Some(CgroupLimit::Unlimited));
        assert_eq!(parse_cgroup_bytes("infinity"), Some(CgroupLimit::Unlimited));
        assert_eq!(parse_cgroup_bytes("invalid"), None);
    }

    #[test]
    fn test_read_cgroup_memory_usage_on_host() {
        let usage = read_cgroup_memory_usage();
        #[cfg(target_os = "linux")]
        {
            assert!(
                usage.is_some(),
                "read_cgroup_memory_usage should read cgroup or meminfo on Linux"
            );
            let u = usage.unwrap();
            assert!(u.current_bytes > 0);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(usage.is_none());
            assert_eq!(evaluate_memory_pressure(), MemoryPressureLevel::Normal);
        }
    }

    #[test]
    fn test_parse_meminfo_kb() {
        assert_eq!(
            parse_meminfo_kb("MemTotal:       32850944 kB"),
            Some(32_850_944)
        );
        assert_eq!(
            parse_meminfo_kb("MemAvailable:   21568764 kB"),
            Some(21_568_764)
        );
        assert_eq!(parse_meminfo_kb(""), None);
        assert_eq!(parse_meminfo_kb("MemTotal:"), None);
        assert_eq!(parse_meminfo_kb("MemTotal: invalid kB"), None);
    }

    #[test]
    fn test_memory_usage_zero_limit() {
        let usage_zero_limit = MemoryUsage {
            current_bytes: 50,
            limit_bytes: Some(0),
        };
        assert_eq!(
            usage_zero_limit.pressure_level(),
            MemoryPressureLevel::Normal
        );
    }

    #[test]
    fn test_parse_cgroup_proc_content_edge_cases() {
        assert_eq!(parse_cgroup_proc_content(""), CgroupPaths::default());
        assert_eq!(
            parse_cgroup_proc_content("invalid line"),
            CgroupPaths::default()
        );
        assert_eq!(parse_cgroup_proc_content("0::\n"), CgroupPaths::default());
        assert_eq!(
            parse_cgroup_proc_content("1:cpu:/not-memory\n"),
            CgroupPaths::default()
        );
        assert_eq!(
            parse_cgroup_proc_content("2:memory:\n"),
            CgroupPaths::default()
        );

        let multi = "1:cpu:/cpu\n0::/system.slice/tigrs.service\n";
        assert_eq!(
            parse_cgroup_proc_content(multi),
            CgroupPaths {
                v2: Some(PathBuf::from("system.slice/tigrs.service")),
                v1_memory: None,
            }
        );
    }

    #[test]
    fn test_read_process_cgroup_path() {
        let _ = read_process_cgroup_paths();
    }

    #[test]
    fn test_read_proc_meminfo_from_mock() {
        let tmp = std::env::temp_dir().join(format!("tigrs_test_meminfo_{}", std::process::id()));
        let _ = fs::remove_file(&tmp);

        // Missing file
        assert!(read_proc_meminfo_from(&tmp).is_none());

        // Incomplete content (missing MemAvailable)
        fs::write(&tmp, "MemTotal:       1000 kB\n").unwrap();
        assert!(read_proc_meminfo_from(&tmp).is_none());

        // Complete content
        fs::write(
            &tmp,
            "MemTotal:       2000 kB\nMemFree:        500 kB\nMemAvailable:   1500 kB\n",
        )
        .unwrap();
        let u = read_proc_meminfo_from(&tmp).unwrap();
        assert_eq!(u.limit_bytes, Some(2000 * 1024));
        assert_eq!(u.current_bytes, (2000 - 1500) * 1024);

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_read_cgroup_memory_usage_from_cgroup_v2() {
        let tmp = std::env::temp_dir().join(format!("tigrs_cg_v2_{}", std::process::id()));
        let sub = tmp.join("user.slice").join("app.slice");
        fs::create_dir_all(&sub).unwrap();

        // Put memory.current and memory.max in sub
        fs::write(sub.join("memory.current"), "52428800\n").unwrap();
        fs::write(sub.join("memory.max"), "104857600\n").unwrap();

        let meminfo = tmp.join("meminfo");
        fs::write(&meminfo, "MemTotal: 1000 kB\nMemAvailable: 500 kB\n").unwrap();

        let u = read_cgroup_memory_usage_from(
            &tmp,
            Some(Path::new("user.slice/app.slice")),
            None,
            &meminfo,
        )
        .unwrap();
        assert_eq!(u.current_bytes, 52_428_800);
        assert_eq!(u.limit_bytes, Some(104_857_600));

        // Test with max = "max": falls back to /proc/meminfo when available,
        // or returns limit_bytes = None when meminfo is absent.
        fs::write(sub.join("memory.max"), "max\n").unwrap();
        let u_meminfo = read_cgroup_memory_usage_from(
            &tmp,
            Some(Path::new("user.slice/app.slice")),
            None,
            &meminfo,
        )
        .unwrap();
        assert_eq!(u_meminfo.limit_bytes, Some(1000 * 1024));

        let missing_meminfo = tmp.join("missing_meminfo");
        let u_unlimited = read_cgroup_memory_usage_from(
            &tmp,
            Some(Path::new("user.slice/app.slice")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(u_unlimited.current_bytes, 52_428_800);
        assert_eq!(u_unlimited.limit_bytes, None);

        // Test directory traversal: remove files from sub, put in parent
        let _ = fs::remove_file(sub.join("memory.current"));
        let _ = fs::remove_file(sub.join("memory.max"));
        fs::write(tmp.join("user.slice").join("memory.current"), "123456\n").unwrap();
        fs::write(tmp.join("user.slice").join("memory.max"), "789012\n").unwrap();

        let u_parent = read_cgroup_memory_usage_from(
            &tmp,
            Some(Path::new("user.slice/app.slice")),
            None,
            &meminfo,
        )
        .unwrap();
        assert_eq!(u_parent.current_bytes, 123_456);
        assert_eq!(u_parent.limit_bytes, Some(789_012));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_read_cgroup_memory_usage_from_cgroup_v1() {
        let tmp = std::env::temp_dir().join(format!("tigrs_cg_v1_{}", std::process::id()));
        let mem_dir = tmp.join("memory");
        fs::create_dir_all(&mem_dir).unwrap();

        fs::write(mem_dir.join("memory.usage_in_bytes"), "2048000\n").unwrap();
        fs::write(mem_dir.join("memory.limit_in_bytes"), "4096000\n").unwrap();

        let meminfo = tmp.join("meminfo");
        fs::write(&meminfo, "MemTotal: 1000 kB\nMemAvailable: 500 kB\n").unwrap();

        let u = read_cgroup_memory_usage_from(&tmp, None, None, &meminfo).unwrap();
        assert_eq!(u.current_bytes, 2_048_000);
        assert_eq!(u.limit_bytes, Some(4_096_000));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_evaluate_memory_pressure_on_host() {
        let level = evaluate_memory_pressure();
        assert!(matches!(
            level,
            MemoryPressureLevel::Normal | MemoryPressureLevel::High | MemoryPressureLevel::Critical
        ));
    }

    #[test]
    fn test_cgroup_v2_max_falls_back_to_meminfo() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let sub = tmp.join("user.slice").join("app.slice");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("memory.current"), "52428800\n").unwrap();
        fs::write(sub.join("memory.max"), "max\n").unwrap();

        let meminfo = tmp.join("meminfo");
        // 90% host RAM used -> Critical
        fs::write(&meminfo, "MemTotal: 1000 kB\nMemAvailable: 100 kB\n").unwrap();

        let u = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("user.slice/app.slice")),
            None,
            &meminfo,
        )
        .unwrap();
        assert_eq!(u.limit_bytes, Some(1000 * 1024));
        assert_eq!(u.pressure_level(), MemoryPressureLevel::Critical);
    }

    #[test]
    fn test_cgroup_v1_uses_rel_path_and_treats_page_counter_max_as_unlimited() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let root_mem = tmp.join("memory");
        let leaf_mem = root_mem.join("docker").join("abc");
        fs::create_dir_all(&leaf_mem).unwrap();

        // Root cgroup has unlimited PAGE_COUNTER_MAX sentinel; leaf cgroup has a real 1000-byte limit.
        fs::write(root_mem.join("memory.usage_in_bytes"), "100\n").unwrap();
        fs::write(
            root_mem.join("memory.limit_in_bytes"),
            "9223372036854771712\n",
        )
        .unwrap();
        fs::write(leaf_mem.join("memory.usage_in_bytes"), "900\n").unwrap();
        fs::write(leaf_mem.join("memory.limit_in_bytes"), "1000\n").unwrap();

        let meminfo = tmp.join("meminfo");
        fs::write(&meminfo, "MemTotal: 2000 kB\nMemAvailable: 200 kB\n").unwrap();

        let u = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("unrelated/v2")),
            Some(Path::new("docker/abc")),
            &meminfo,
        )
        .expect("read cgroup v1 leaf");
        assert_eq!(u.current_bytes, 900);
        assert_eq!(u.limit_bytes, Some(1000));

        // If leaf also has PAGE_COUNTER_MAX (unlimited), must fall back to /proc/meminfo.
        fs::write(
            leaf_mem.join("memory.limit_in_bytes"),
            "9223372036854771712\n",
        )
        .unwrap();
        let u_unlim = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("unrelated/v2")),
            Some(Path::new("docker/abc")),
            &meminfo,
        )
        .expect("fallback to meminfo");
        assert_eq!(u_unlim.limit_bytes, Some(2000 * 1024));
        assert_eq!(u_unlim.pressure_level(), MemoryPressureLevel::Critical);
    }

    #[test]
    fn test_cgroup_v2_reports_ancestor_slice_pressure_when_leaf_is_unlimited() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let ancestor = tmp.join("user-1000.slice");
        let leaf = ancestor.join("session-1.scope");
        fs::create_dir_all(&leaf).unwrap();

        // Leaf uses only 100 MiB and has memory.max = max, while ancestor slice is at 7.9 / 8 GiB.
        fs::write(leaf.join("memory.current"), "104857600\n").unwrap();
        fs::write(leaf.join("memory.max"), "max\n").unwrap();
        fs::write(ancestor.join("memory.current"), "8482560409\n").unwrap();
        fs::write(ancestor.join("memory.max"), "8589934592\n").unwrap();

        let meminfo = tmp.join("meminfo");
        fs::write(
            &meminfo,
            "MemTotal: 65536000 kB\nMemAvailable: 60000000 kB\n",
        )
        .unwrap();

        let u = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("user-1000.slice/session-1.scope")),
            None,
            &meminfo,
        )
        .expect("must detect ancestor cgroup v2 pressure");
        assert_eq!(u.current_bytes, 8_482_560_409);
        assert_eq!(u.limit_bytes, Some(8_589_934_592));
        assert_eq!(u.pressure_level(), MemoryPressureLevel::Critical);
    }

    #[test]
    fn test_cgroup_v2_inactive_file_adjustment_and_saturation() {
        assert_eq!(
            parse_cgroup_inactive_file_bytes("anon 100\ninactive_file 4096\nactive_file 2048\n"),
            4096
        );
        assert_eq!(
            parse_cgroup_inactive_file_bytes("inactive_file not_a_number\n"),
            0
        );
        assert_eq!(parse_cgroup_inactive_file_bytes("anon 500\n"), 0);

        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let leaf = tmp.join("app.slice");
        fs::create_dir_all(&leaf).unwrap();

        // Raw memory.current is 950/1000 (95%), but 500 bytes are reclaimable inactive_file -> 45% Normal!
        fs::write(leaf.join("memory.current"), "950\n").unwrap();
        fs::write(leaf.join("memory.max"), "1000\n").unwrap();
        fs::write(leaf.join("memory.stat"), "anon 450\ninactive_file 500\n").unwrap();

        let missing_meminfo = tmp.join("no_meminfo");
        let usage = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("app.slice")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(usage.current_bytes, 450);
        assert_eq!(usage.limit_bytes, Some(1000));
        assert_eq!(usage.pressure_level(), MemoryPressureLevel::Normal);

        // inactive_file exceeding memory.current must saturate to 0 (never underflow).
        fs::write(leaf.join("memory.stat"), "inactive_file 5000\n").unwrap();
        let sat = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("app.slice")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(sat.current_bytes, 0);
        assert_eq!(sat.limit_bytes, Some(1000));
        assert_eq!(sat.pressure_level(), MemoryPressureLevel::Normal);
    }

    #[test]
    fn test_cgroup_pressure_thresholds_and_select_higher_pressure() {
        // Exact integer percentage boundaries: 74% Normal, 75% High, 89% High, 90% Critical, >100% Critical
        assert_eq!(
            (MemoryUsage {
                current_bytes: 74,
                limit_bytes: Some(100),
            })
            .pressure_level(),
            MemoryPressureLevel::Normal
        );
        assert_eq!(
            (MemoryUsage {
                current_bytes: 75,
                limit_bytes: Some(100),
            })
            .pressure_level(),
            MemoryPressureLevel::High
        );
        assert_eq!(
            (MemoryUsage {
                current_bytes: 89,
                limit_bytes: Some(100),
            })
            .pressure_level(),
            MemoryPressureLevel::High
        );
        assert_eq!(
            (MemoryUsage {
                current_bytes: 90,
                limit_bytes: Some(100),
            })
            .pressure_level(),
            MemoryPressureLevel::Critical
        );
        assert_eq!(
            (MemoryUsage {
                current_bytes: u64::MAX,
                limit_bytes: Some(u64::MAX),
            })
            .pressure_level(),
            MemoryPressureLevel::Critical
        );

        // Cross-multiplication selects the higher ratio without u64 overflow
        assert_eq!(select_higher_pressure((3, 4), None), (3, 4));
        assert_eq!(select_higher_pressure((9, 10), Some((1, 2))), (9, 10));
        assert_eq!(select_higher_pressure((1, 2), Some((9, 10))), (9, 10));
        assert_eq!(
            select_higher_pressure((u64::MAX - 1, u64::MAX), Some((u64::MAX / 2, u64::MAX))),
            (u64::MAX - 1, u64::MAX)
        );

        // Multi-level cgroup v2 hierarchy: leaf higher ratio vs ancestor higher ratio
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let ancestor = tmp.join("user.slice");
        let leaf = ancestor.join("leaf.scope");
        fs::create_dir_all(&leaf).unwrap();
        let missing_meminfo = tmp.join("no_meminfo");

        // Leaf at 92% (920/1000), ancestor at 50% (5000/10000) -> picks leaf
        fs::write(leaf.join("memory.current"), "920\n").unwrap();
        fs::write(leaf.join("memory.max"), "1000\n").unwrap();
        fs::write(ancestor.join("memory.current"), "5000\n").unwrap();
        fs::write(ancestor.join("memory.max"), "10000\n").unwrap();
        let picked_leaf = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("user.slice/leaf.scope")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(picked_leaf.current_bytes, 920);
        assert_eq!(picked_leaf.limit_bytes, Some(1000));

        // Flip: leaf at 50% (500/1000), ancestor at 92% (9200/10000) -> picks ancestor
        fs::write(leaf.join("memory.current"), "500\n").unwrap();
        fs::write(ancestor.join("memory.current"), "9200\n").unwrap();
        let picked_ancestor = read_cgroup_memory_usage_from(
            tmp,
            Some(Path::new("user.slice/leaf.scope")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(picked_ancestor.current_bytes, 9200);
        assert_eq!(picked_ancestor.limit_bytes, Some(10000));
    }

    #[test]
    fn test_cgroup_v1_ancestor_fallback_and_meminfo_saturation() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();

        // 1. Multi-controller v1 line & duplicate entries (first match wins)
        let proc_content =
            "3:cpu,memory,blkio:/first/mem\n4:memory:/second/mem\n0::/first/v2\n0::/second/v2\n";
        assert_eq!(
            parse_cgroup_proc_content(proc_content),
            CgroupPaths {
                v2: Some(PathBuf::from("first/v2")),
                v1_memory: Some(PathBuf::from("first/mem")),
            }
        );

        // 2. Non-existent base directory falls directly through to /proc/meminfo;
        //    MemAvailable > MemTotal saturates current_bytes to 0.
        let meminfo = tmp.join("meminfo");
        fs::write(&meminfo, "MemTotal: 1000 kB\nMemAvailable: 1500 kB\n").unwrap();
        let sat = read_cgroup_memory_usage_from(&tmp.join("does_not_exist"), None, None, &meminfo)
            .unwrap();
        assert_eq!(sat.current_bytes, 0);
        assert_eq!(sat.limit_bytes, Some(1000 * 1024));

        // Missing MemTotal returns None
        let partial_meminfo = tmp.join("partial_meminfo");
        fs::write(&partial_meminfo, "MemAvailable: 500 kB\n").unwrap();
        assert!(read_proc_meminfo_from(&partial_meminfo).is_none());

        // 3. Cgroup v1 unlimited sentinel with missing meminfo returns limit_bytes: None
        let v1_leaf = tmp.join("memory/group/leaf");
        fs::create_dir_all(&v1_leaf).unwrap();
        fs::write(v1_leaf.join("memory.usage_in_bytes"), "4096\n").unwrap();
        fs::write(
            v1_leaf.join("memory.limit_in_bytes"),
            format!("{CGROUP_V1_UNLIMITED_THRESHOLD}\n"),
        )
        .unwrap();
        let missing_meminfo = tmp.join("missing_meminfo");
        let v1_unlim = read_cgroup_memory_usage_from(
            tmp,
            None,
            Some(Path::new("group/leaf")),
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(v1_unlim.current_bytes, 4096);
        assert_eq!(v1_unlim.limit_bytes, None);

        // 4. Cgroup v1 ancestor with real limit overrides unlimited leaf
        let v1_parent = tmp.join("memory/group");
        fs::write(v1_parent.join("memory.usage_in_bytes"), "8000\n").unwrap();
        fs::write(v1_parent.join("memory.limit_in_bytes"), "10000\n").unwrap();
        let v1_bounded = read_cgroup_memory_usage_from(
            tmp,
            None,
            Some(Path::new("group/leaf")),
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(v1_bounded.current_bytes, 8000);
        assert_eq!(v1_bounded.limit_bytes, Some(10000));
        assert_eq!(v1_bounded.pressure_level(), MemoryPressureLevel::High);

        // 5. v2_rel_path = None reads directly from base, handles "max" in memory.current,
        //    and falls back to leaf_current when ancestor has memory.max without memory.current.
        let v2_dir = tempfile::tempdir().unwrap();
        let v2_base = v2_dir.path();
        fs::write(v2_base.join("memory.current"), "max\n").unwrap();
        fs::write(v2_base.join("memory.max"), "1000\n").unwrap();
        assert!(read_cgroup_memory_usage_from(v2_base, None, None, &missing_meminfo).is_none());

        let v2_leaf = v2_base.join("child.scope");
        fs::create_dir(&v2_leaf).unwrap();
        fs::write(v2_leaf.join("memory.current"), "800\n").unwrap();
        fs::write(v2_leaf.join("memory.max"), "max\n").unwrap();
        let inherited = read_cgroup_memory_usage_from(
            v2_base,
            Some(Path::new("child.scope")),
            None,
            &missing_meminfo,
        )
        .unwrap();
        assert_eq!(inherited.current_bytes, 800);
        assert_eq!(inherited.limit_bytes, Some(1000));

        // v1 with "max" in memory.usage_in_bytes returns None when meminfo is missing
        let v1_only = tempfile::tempdir().unwrap();
        let v1_mem = v1_only.path().join("memory");
        fs::create_dir(&v1_mem).unwrap();
        fs::write(v1_mem.join("memory.usage_in_bytes"), "max\n").unwrap();
        fs::write(v1_mem.join("memory.limit_in_bytes"), "1000\n").unwrap();
        assert!(
            read_cgroup_memory_usage_from(v1_only.path(), None, None, &missing_meminfo).is_none()
        );

        // Cgroup v1 subtracts reclaimable `total_inactive_file` (falling back to `inactive_file`)
        let v1_cache_dir = tempfile::tempdir().unwrap();
        let v1_cache_mem = v1_cache_dir.path().join("memory");
        fs::create_dir(&v1_cache_mem).unwrap();
        fs::write(v1_cache_mem.join("memory.usage_in_bytes"), "950000\n").unwrap();
        fs::write(v1_cache_mem.join("memory.limit_in_bytes"), "1000000\n").unwrap();
        fs::write(
            v1_cache_mem.join("memory.stat"),
            "inactive_file 100000\ntotal_inactive_file 800000\n",
        )
        .unwrap();
        let v1_adj =
            read_cgroup_memory_usage_from(v1_cache_dir.path(), None, None, &missing_meminfo)
                .unwrap();
        assert_eq!(v1_adj.current_bytes, 150_000);
        assert_eq!(v1_adj.pressure_level(), MemoryPressureLevel::Normal);

        // Fallback to `inactive_file` when `total_inactive_file` is absent
        fs::write(v1_cache_mem.join("memory.stat"), "inactive_file 700000\n").unwrap();
        let v1_fallback =
            read_cgroup_memory_usage_from(v1_cache_dir.path(), None, None, &missing_meminfo)
                .unwrap();
        assert_eq!(v1_fallback.current_bytes, 250_000);
        assert_eq!(v1_fallback.pressure_level(), MemoryPressureLevel::Normal);
    }
}
