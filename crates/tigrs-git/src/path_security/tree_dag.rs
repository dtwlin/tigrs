// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Bounded tag/commit peeling, SHA-1/SHA-256 tree-DAG bomb guards, and blame CLI history validation.

use super::command::{
    clear_inherited_git_config_env, ensure_git_config_count_supported, resolve_safe_git_binary,
    safe_git_command_metadata_only, sanitize_path_env,
};
use super::git_discovery::{
    discover_git_metadata_dirs_with_watched, verify_config_includes_nonblocking,
};
use super::index_guard::{
    resolve_common_dir_candidates_for_index, verify_git_index_and_shared_indexes_nonblocking,
};
use super::io_helpers::{
    ConfigReadOutcome, ProbeChildGuard, ProbeWatchdogGuard, SHA1_EMPTY_TREE_HEX,
    SHA256_EMPTY_TREE_HEX, encode_hex_lower, expand_with_precomposed_paths, kill_pid_and_pgrp,
    read_raw_bytes_checked, verify_regular_git_metadata_file,
};
use super::refs_and_objects::{
    obj_dirs_have_promisor_pack, resolve_head_commit_oid_nonblocking,
    verify_head_symref_chain_nonblocking, verify_loose_object_hex_nonblocking,
    verify_loose_object_in_repo_nonblocking, verify_loose_object_nonblocking,
    verify_objects_and_alternates_nonblocking, verify_refs_and_reftable_files_nonblocking,
};
use std::path::{Path, PathBuf};
use tigrs_core::error::{Result, TigError};

pub(super) struct Sha256TreeFrame {
    pub(super) oid: String,
    pub(super) children: Vec<(String, Vec<u8>)>,
    pub(super) gitlinks: Vec<Vec<u8>>,
    pub(super) child_idx: usize,
    pub(super) total_nodes: u64,
    pub(super) total_path_bytes: u64,
    pub(super) max_depth: usize,
}

/// Iterative, memoized tree-DAG validator for SHA-256 repositories (where `gix-hash` only
/// supports SHA-1) using isolated `git --git-dir=... -c core.bare=true -c core.multiPackIndex=false`
/// `cat-file --batch-check` + `cat-file --batch` processes with `GIT_INDEX_FILE=/dev/null`
/// (never reading `.git/index`, never touching the worktree, and never calling `ensure_full_index()`).
pub(super) fn verify_sha256_trees_dag_bounded_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    obj_dirs: &[PathBuf],
    root_hexes: &[&str],
    require_roots_present: bool,
) -> Result<()> {
    verify_sha256_trees_dag_bounded_inner(
        git_dir,
        common_dir,
        obj_dirs,
        root_hexes,
        require_roots_present,
        None,
        &tigrs_core::cancel::CancellationToken::none(),
    )
}

pub(super) fn verify_sha256_trees_dag_bounded_nonblocking_with_cancel(
    git_dir: &Path,
    common_dir: &Path,
    obj_dirs: &[PathBuf],
    root_hexes: &[&str],
    require_roots_present: bool,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    verify_sha256_trees_dag_bounded_inner(
        git_dir,
        common_dir,
        obj_dirs,
        root_hexes,
        require_roots_present,
        None,
        cancel,
    )
}

pub(super) type Sha256GitlinkMap = std::collections::HashMap<String, Vec<Vec<u8>>>;

/// Validates a batch of SHA-256 tree roots in a single persistent `cat-file --batch-check` +
/// `cat-file --batch` pass AND records relative paths of all `160000` gitlink entries beneath
/// each root OID (keyed by lowercase hex OID) up to `max_gitlinks`.
pub(super) fn verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
    git_dir: &Path,
    common_dir: &Path,
    obj_dirs: &[PathBuf],
    root_hexes: &[&str],
    require_roots_present: bool,
    max_gitlinks: usize,
) -> Result<Sha256GitlinkMap> {
    let mut gitlinks_by_tree = Sha256GitlinkMap::new();
    verify_sha256_trees_dag_bounded_inner(
        git_dir,
        common_dir,
        obj_dirs,
        root_hexes,
        require_roots_present,
        Some((&mut gitlinks_by_tree, max_gitlinks)),
        &tigrs_core::cancel::CancellationToken::none(),
    )?;
    Ok(gitlinks_by_tree)
}

fn verify_sha256_trees_dag_bounded_inner(
    git_dir: &Path,
    common_dir: &Path,
    obj_dirs: &[PathBuf],
    root_hexes: &[&str],
    require_roots_present: bool,
    mut out_gitlinks: Option<(&mut Sha256GitlinkMap, usize)>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::process::{Command, Stdio};

    const HARDENED_CAT_FILE_CONFIG: &[(&str, &str)] = &[
        ("core.bare", "true"),
        ("core.multiPackIndex", "false"),
        ("core.commitGraph", "false"),
        ("core.disambiguate", "none"),
        ("core.fsmonitor", "false"),
        ("core.useReplaceRefs", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.pager", "cat"),
        ("core.editor", "/bin/false"),
        ("core.alternateRefsCommand", "/bin/false"),
        ("core.attributesFile", "/dev/null"),
        ("core.excludesFile", "/dev/null"),
        ("core.preloadIndex", "false"),
        ("core.untrackedCache", "false"),
        ("core.splitIndex", "false"),
        ("core.deltaBaseCacheLimit", "16m"),
        ("core.packedGitLimit", "128m"),
        ("pack.deltaCacheSize", "16m"),
        ("pack.threads", "1"),
        ("index.threads", "1"),
        ("protocol.allow", "never"),
        ("gc.auto", "0"),
        ("maintenance.auto", "false"),
    ];

    const PER_IPC_TIMEOUT_MS: u64 = 10_000;
    if root_hexes.is_empty() {
        return Ok(());
    }
    // Pre-validate HEAD, commondir, packed-refs, refs/**, reftable/**, repo/worktree configs,
    // and all `[include]`/`[includeIf]` targets (including C-valid bare-`\r` configs)
    // non-blockingly BEFORE spawning C Git `cat-file`, since `git cat-file --batch-check`
    // opens `packed-refs` / `reftable/tables.list` + `.ref` during object-name resolution.
    for meta_file in [git_dir.join("HEAD"), git_dir.join("commondir")] {
        if meta_file.symlink_metadata().is_ok() {
            verify_regular_git_metadata_file(&meta_file, Some(64 * 1024))
                .map_err(TigError::Security)?;
        }
    }
    verify_head_symref_chain_nonblocking(git_dir, common_dir, None).map_err(TigError::Security)?;
    let mut visited_cfgs = std::collections::BTreeSet::new();
    let mut cfg_edges = std::collections::BTreeMap::new();
    let mut cfg_node_bytes = std::collections::BTreeMap::new();
    let mut total_resolutions = 0usize;
    let mut raw_cfg_dirs = vec![git_dir.to_path_buf()];
    if common_dir != git_dir {
        raw_cfg_dirs.push(common_dir.to_path_buf());
    }
    for dir in expand_with_precomposed_paths(&raw_cfg_dirs) {
        verify_refs_and_reftable_files_nonblocking(&dir, common_dir, &mut None)
            .map_err(TigError::Security)?;
        for name in ["config", "config.worktree"] {
            verify_config_includes_nonblocking(
                git_dir,
                &dir.join(name),
                &mut visited_cfgs,
                &mut cfg_edges,
                &mut cfg_node_bytes,
                &mut total_resolutions,
                0,
            )
            .map_err(TigError::Security)?;
        }
    }

    let git_bin = resolve_safe_git_binary()?;
    ensure_git_config_count_supported(&git_bin)?;

    let mut global_scanner = super::config_scanner::ConfigSanitizationScanner::default();
    global_scanner.scan_global_and_system_drivers(git_dir);
    let safe_directories = global_scanner.user_safe_directories;

    let spawn_cat_file = |flag: &str| -> Result<std::process::Child> {
        let mut cmd = Command::new(&git_bin);
        clear_inherited_git_config_env(&mut cmd);
        sanitize_path_env(&mut cmd);
        cmd.env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_REPLACE_REF_BASE")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env("GIT_DIR", git_dir)
            .env("GIT_INDEX_FILE", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env(
                "GIT_GRAFT_FILE",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("GIT_PROXY_COMMAND", "/bin/false")
            .env("GIT_EDITOR", "/bin/false");
        let mut cfg_idx = 0usize;
        for (k, v) in HARDENED_CAT_FILE_CONFIG {
            cmd.env(format!("GIT_CONFIG_KEY_{cfg_idx}"), k)
                .env(format!("GIT_CONFIG_VALUE_{cfg_idx}"), v);
            cfg_idx += 1;
        }
        for sd in &safe_directories {
            cmd.env(format!("GIT_CONFIG_KEY_{cfg_idx}"), "safe.directory")
                .env(format!("GIT_CONFIG_VALUE_{cfg_idx}"), sd);
            cfg_idx += 1;
        }
        cmd.env("GIT_CONFIG_COUNT", cfg_idx.to_string());
        if common_dir != git_dir {
            cmd.env("GIT_COMMON_DIR", common_dir);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        cmd.args(["--no-pager", "cat-file", flag])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.spawn().map_err(|e| {
            TigError::Security(format!(
                "Failed to spawn isolated git cat-file {flag} for SHA-256 tree validation: {e}"
            ))
        })
    };

    let mut check_child = ProbeChildGuard(spawn_cat_file("--batch-check")?);
    let mut batch_child = ProbeChildGuard(spawn_cat_file("--batch")?);
    let check_pid = check_child.0.id();
    let batch_pid = batch_child.0.id();
    let epoch = std::time::Instant::now();
    let last_activity_ms = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watchdog_state =
        std::sync::Arc::new((parking_lot::Mutex::new(false), parking_lot::Condvar::new()));
    // Per-IPC inactivity & cancellation watchdog: kills both child process groups if a
    // single `cat-file` query stalls (e.g. kernel FIFO block) or cancellation fires, while
    // permitting arbitrarily large multi-commit SHA-256 walks as long as IPC makes progress.
    let _watchdog = {
        let wd_state = std::sync::Arc::clone(&watchdog_state);
        let wd_timed_out = std::sync::Arc::clone(&timed_out);
        let wd_last_activity = std::sync::Arc::clone(&last_activity_ms);
        let wd_cancel = cancel.clone();
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*wd_state;
            let mut finished = lock.lock();
            while !*finished {
                if wd_cancel.is_cancelled() {
                    kill_pid_and_pgrp(check_pid);
                    kill_pid_and_pgrp(batch_pid);
                    break;
                }
                let elapsed_ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                let last_ms = wd_last_activity.load(std::sync::atomic::Ordering::Acquire);
                let idle_ms = elapsed_ms.saturating_sub(last_ms);
                if idle_ms >= PER_IPC_TIMEOUT_MS {
                    wd_timed_out.store(true, std::sync::atomic::Ordering::Release);
                    kill_pid_and_pgrp(check_pid);
                    kill_pid_and_pgrp(batch_pid);
                    break;
                }
                let wait =
                    std::time::Duration::from_millis((PER_IPC_TIMEOUT_MS - idle_ms).min(100));
                let _ = cvar.wait_for(&mut finished, wait);
            }
        });
        ProbeWatchdogGuard {
            state: watchdog_state,
            handle: Some(handle),
        }
    };
    let touch_activity = || {
        let ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        last_activity_ms.store(ms, std::sync::atomic::Ordering::Release);
    };
    let mut check_in = check_child.0.stdin.take().ok_or_else(|| {
        TigError::Security("Missing stdin pipe for SHA-256 cat-file --batch-check".to_string())
    })?;
    let mut check_out = BufReader::new(check_child.0.stdout.take().ok_or_else(|| {
        TigError::Security("Missing stdout pipe for SHA-256 cat-file --batch-check".to_string())
    })?);
    let mut batch_in = batch_child.0.stdin.take().ok_or_else(|| {
        TigError::Security("Missing stdin pipe for SHA-256 cat-file --batch".to_string())
    })?;
    let mut batch_out = BufReader::new(batch_child.0.stdout.take().ok_or_else(|| {
        TigError::Security("Missing stdout pipe for SHA-256 cat-file --batch".to_string())
    })?);

    let collect_gitlinks = out_gitlinks.is_some();
    let max_gitlinks_cap = out_gitlinks.as_ref().map_or(0, |(_, cap)| *cap);
    let mut memo: std::collections::HashMap<String, TreeDagStats> =
        std::collections::HashMap::new();
    let mut cum_obj_bytes = 0u64;
    let mut unique_visited = 0usize;
    let mut header_line = String::new();
    let mut raw_buf: Vec<u8> = Vec::new();

    let mut load_frame = |hex: &str,
                          is_root: bool,
                          cum_bytes: &mut u64,
                          visited_count: &mut usize|
     -> Result<Option<Sha256TreeFrame>> {
        cancel.check_cancelled()?;
        touch_activity();
        if hex.eq_ignore_ascii_case(SHA256_EMPTY_TREE_HEX) {
            return Ok(Some(Sha256TreeFrame {
                oid: hex.to_ascii_lowercase(),
                children: Vec::new(),
                gitlinks: Vec::new(),
                child_idx: 0,
                total_nodes: 0,
                total_path_bytes: 0,
                max_depth: 0,
            }));
        }
        if *visited_count >= MAX_TREE_DAG_UNIQUE_PAIRS {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe unique tree count ({MAX_TREE_DAG_UNIQUE_PAIRS})"
            )));
        }
        verify_loose_object_hex_nonblocking(obj_dirs, hex).map_err(TigError::Security)?;

        writeln!(check_in, "{hex}")
            .and_then(|()| check_in.flush())
            .map_err(|e| {
                TigError::Security(format!(
                    "Failed writing SHA-256 tree check query '{hex}': {e}"
                ))
            })?;
        header_line.clear();
        if check_out.read_line(&mut header_line).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree check response for '{hex}': {e}"
            ))
        })? == 0
        {
            return Err(TigError::Security(format!(
                "SHA-256 cat-file --batch-check closed unexpectedly on '{hex}'"
            )));
        }
        let parts: Vec<&str> = header_line.split_ascii_whitespace().collect();
        if parts.len() == 2 && parts[1] == "missing" {
            if is_root && require_roots_present {
                return Err(TigError::Security(format!(
                    "Untrusted repository SHA-256 tree '{hex}' reported by probe is missing in ODB"
                )));
            }
            return Ok(None);
        }
        if parts.len() != 3 {
            return Err(TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' returned malformed header response"
            )));
        }
        if parts[1] != "tree" {
            return Ok(None);
        }
        let sz: u64 = parts[2].parse().map_err(|_| {
            TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' reported invalid size"
            ))
        })?;
        if sz > MAX_SINGLE_TREE_OBJECT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree object {hex} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
            )));
        }
        *cum_bytes = cum_bytes.saturating_add(sz);
        if *cum_bytes > MAX_CUMULATIVE_TREE_OBJECT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree traversal exceeds maximum safe cumulative tree object bytes ({MAX_CUMULATIVE_TREE_OBJECT_BYTES} bytes)"
            )));
        }

        writeln!(batch_in, "{hex}")
            .and_then(|()| batch_in.flush())
            .map_err(|e| {
                TigError::Security(format!("Failed writing SHA-256 tree fetch '{hex}': {e}"))
            })?;
        header_line.clear();
        if batch_out.read_line(&mut header_line).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree fetch header for '{hex}': {e}"
            ))
        })? == 0
        {
            return Err(TigError::Security(format!(
                "SHA-256 cat-file --batch closed unexpectedly on '{hex}'"
            )));
        }
        let bparts: Vec<&str> = header_line.split_ascii_whitespace().collect();
        if bparts.len() != 3 || bparts[1] != "tree" {
            return Err(TigError::Security(format!(
                "Untrusted repository SHA-256 tree '{hex}' could not be decoded safely"
            )));
        }
        let bsz: usize = bparts[2]
            .parse::<u64>()
            .ok()
            .filter(|&v| v <= MAX_SINGLE_TREE_OBJECT_BYTES)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                TigError::Security(format!(
                    "Untrusted repository SHA-256 tree '{hex}' exceeds maximum safe size"
                ))
            })?;
        raw_buf.resize(bsz, 0);
        batch_out.read_exact(&mut raw_buf).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree payload for '{hex}': {e}"
            ))
        })?;
        let mut lf = [0u8; 1];
        batch_out.read_exact(&mut lf).map_err(|e| {
            TigError::Security(format!(
                "Failed reading SHA-256 tree terminator for '{hex}': {e}"
            ))
        })?;

        // Parse raw SHA-256 tree entries: `<octal-mode> <name>\0<32-byte-oid>`.
        let mut cursor = raw_buf.as_slice();
        let mut base_nodes = 0u64;
        let mut base_path_bytes = 0u64;
        let mut base_max_depth = 0usize;
        let mut children: Vec<(String, Vec<u8>)> = Vec::new();
        let mut frame_gitlinks: Vec<Vec<u8>> = Vec::new();
        let mut prev: Option<(&[u8], bool)> = None;
        let mut seen_names: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();

        while !cursor.is_empty() {
            let Some(sp) = memchr::memchr(b' ', cursor) else {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains malformed entry".to_string(),
                ));
            };
            let mode_bytes = &cursor[..sp];
            if mode_bytes.is_empty()
                || mode_bytes.len() > 7
                || !mode_bytes.iter().all(|b| (b'0'..=b'7').contains(b))
            {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains invalid mode".to_string(),
                ));
            }
            let mut mode_val = 0u32;
            for &b in mode_bytes {
                mode_val = (mode_val << 3) | u32::from(b - b'0');
            }
            let after_sp = &cursor[sp + 1..];
            let Some(nul) = memchr::memchr(0, after_sp) else {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains truncated entry".to_string(),
                ));
            };
            let name = &after_sp[..nul];
            if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains invalid filename"
                        .to_string(),
                ));
            }
            let after_nul = &after_sp[nul + 1..];
            if after_nul.len() < 32 {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains truncated OID".to_string(),
                ));
            }
            let is_tree = (mode_val & 0o170_000) == 0o040_000;
            if let Some((prev_name, prev_is_tree)) = prev
                && gix::objs::tree::name_order(prev_name, prev_is_tree, name, is_tree)
                    != std::cmp::Ordering::Less
            {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object has unsorted or duplicate entries"
                        .to_string(),
                ));
            }
            if !seen_names.insert(name) {
                return Err(TigError::Security(
                    "Untrusted repository SHA-256 tree object contains duplicate entry filename"
                        .to_string(),
                ));
            }
            prev = Some((name, is_tree));

            let child_hex = encode_hex_lower(&after_nul[..32]);
            let name_len = name.len() as u64;
            if is_tree {
                if child_hex == SHA256_EMPTY_TREE_HEX {
                    base_nodes = base_nodes.saturating_add(1);
                    base_path_bytes = base_path_bytes.saturating_add(name_len);
                    base_max_depth = base_max_depth.max(1);
                } else {
                    children.push((child_hex, name.to_vec()));
                }
            } else {
                base_nodes = base_nodes.saturating_add(1);
                base_path_bytes = base_path_bytes.saturating_add(name_len);
                let is_gitlink = !matches!(mode_val & 0o170_000, 0o040_000 | 0o100_000 | 0o120_000);
                if collect_gitlinks && is_gitlink {
                    frame_gitlinks.push(name.to_vec());
                    if frame_gitlinks.len() > max_gitlinks_cap {
                        return Err(TigError::Security(format!(
                            "Untrusted repository exceeds maximum safe gitlink count ({max_gitlinks_cap})"
                        )));
                    }
                }
            }
            if base_nodes.saturating_add(children.len() as u64) > MAX_TREE_DAG_EXPANDED_NODES {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                )));
            }
            if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                )));
            }
            cursor = &after_nul[32..];
        }

        *visited_count += 1;
        Ok(Some(Sha256TreeFrame {
            oid: hex.to_ascii_lowercase(),
            children,
            gitlinks: frame_gitlinks,
            child_idx: 0,
            total_nodes: base_nodes,
            total_path_bytes: base_path_bytes,
            max_depth: base_max_depth,
        }))
    };

    let walk_res: Result<()> = (|| {
        for &root in root_hexes {
            let root_norm = root.to_ascii_lowercase();
            if memo.contains_key(&root_norm) {
                continue;
            }
            cum_obj_bytes = 0;
            let Some(root_frame) =
                load_frame(&root_norm, true, &mut cum_obj_bytes, &mut unique_visited)?
            else {
                memo.insert(root_norm, TreeDagStats::default());
                continue;
            };
            let mut in_progress: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut stack: Vec<Sha256TreeFrame> = Vec::with_capacity(32);
            in_progress.insert(root_frame.oid.clone());
            stack.push(root_frame);

            while !stack.is_empty() {
                let stack_len = stack.len();
                let next_child = {
                    let frame = &stack[stack_len - 1];
                    (frame.child_idx < frame.children.len())
                        .then(|| frame.children[frame.child_idx].clone())
                };
                if let Some((child_hex, child_name)) = next_child {
                    let name_len = child_name.len() as u64;
                    let current_depth = stack_len.saturating_sub(1);
                    if let Some(&child_stats) = memo.get(&child_hex) {
                        let frame = &mut stack[stack_len - 1];
                        frame.child_idx += 1;
                        if let Some((ref gl_map, max_gl)) = out_gitlinks
                            && let Some(child_gl) = gl_map.get(&child_hex)
                        {
                            for rel in child_gl {
                                let mut full = Vec::with_capacity(child_name.len() + 1 + rel.len());
                                full.extend_from_slice(&child_name);
                                full.push(b'/');
                                full.extend_from_slice(rel);
                                frame.gitlinks.push(full);
                                if frame.gitlinks.len() > max_gl {
                                    return Err(TigError::Security(format!(
                                        "Untrusted repository exceeds maximum safe gitlink count ({max_gl})"
                                    )));
                                }
                            }
                        }
                        let edge_nodes = 1u64.saturating_add(child_stats.total_nodes);
                        let edge_path_bytes = name_len
                            .saturating_add(1)
                            .saturating_mul(edge_nodes)
                            .saturating_add(child_stats.total_path_bytes);
                        let edge_depth = 1usize.saturating_add(child_stats.max_depth);
                        frame.total_nodes = frame.total_nodes.saturating_add(edge_nodes);
                        frame.total_path_bytes =
                            frame.total_path_bytes.saturating_add(edge_path_bytes);
                        frame.max_depth = frame.max_depth.max(edge_depth);
                        if frame.total_nodes > MAX_TREE_DAG_EXPANDED_NODES {
                            return Err(TigError::Security(format!(
                                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                            )));
                        }
                        if frame.total_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                            return Err(TigError::Security(format!(
                                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                            )));
                        }
                        if current_depth.saturating_add(edge_depth) > MAX_TREE_DAG_DEPTH {
                            return Err(TigError::Security(format!(
                                "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                            )));
                        }
                        continue;
                    }
                    if in_progress.contains(&child_hex) {
                        return Err(TigError::Security(
                            "Untrusted repository tree DAG contains a cycle".to_string(),
                        ));
                    }
                    if stack_len >= MAX_TREE_DAG_DEPTH {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                        )));
                    }
                    if let Some(child_frame) =
                        load_frame(&child_hex, false, &mut cum_obj_bytes, &mut unique_visited)?
                    {
                        in_progress.insert(child_frame.oid.clone());
                        stack.push(child_frame);
                    } else {
                        memo.insert(child_hex, TreeDagStats::default());
                    }
                } else if let Some(finished) = stack.pop() {
                    in_progress.remove(&finished.oid);
                    if let Some((ref mut gl_map, _)) = out_gitlinks
                        && !finished.gitlinks.is_empty()
                    {
                        gl_map.insert(finished.oid.clone(), finished.gitlinks);
                    }
                    memo.insert(
                        finished.oid,
                        TreeDagStats {
                            total_nodes: finished.total_nodes,
                            total_path_bytes: finished.total_path_bytes,
                            max_depth: finished.max_depth,
                        },
                    );
                }
            }
        }
        Ok(())
    })();
    if timed_out.load(std::sync::atomic::Ordering::Acquire) {
        return Err(TigError::Security(
            "SHA-256 tree DAG validation timed out".to_string(),
        ));
    }
    walk_res
}

/// Opens a standalone, hardened ODB handle for security validation with `use_multi_pack_index`
/// disabled (so a lying `multi-pack-index` can never mask packed objects from the validator)
/// and a strict 128 MiB per-allocation cap.
pub(super) fn open_hardened_fallback_odb(
    objects_dir: &Path,
    hash_kind: gix::hash::Kind,
) -> Result<gix::odb::Handle> {
    let opts = gix::odb::store::init::Options {
        use_multi_pack_index: false,
        alloc_limit_bytes: Some(128 * 1024 * 1024),
        ..Default::default()
    };
    gix::odb::at_opts(objects_dir, hash_kind, std::iter::empty(), opts).map_err(|e| {
        TigError::Security(format!(
            "Failed to open repository ODB '{}' for security validation: {e}",
            objects_dir.display()
        ))
    })
}

/// Validates that a raw Git tree payload contains well-formed, non-empty, slash-free entries with
/// unique filenames in strictly increasing canonical Git tree sort order
/// (`gix::objs::tree::name_order`), rejecting unsorted or duplicate (including file+directory
/// duplicate) tree entries that could trigger `gix-blame` `unreachable!` panics or merge-diff
/// differentials.
pub(crate) fn verify_tree_entries_sorted(
    data: &[u8],
    hash_kind: gix::hash::Kind,
) -> std::result::Result<(), String> {
    let mut prev: Option<(&gix::bstr::BStr, bool)> = None;
    let mut seen_names: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    for entry_res in gix::objs::TreeRefIter::from_bytes(data, hash_kind) {
        let entry = entry_res
            .map_err(|_| "Untrusted repository tree object contains malformed entry".to_string())?;
        let name = entry.filename;
        let name_bytes: &[u8] = name.as_ref();
        if name_bytes.is_empty()
            || name_bytes.contains(&b'/')
            || name_bytes.contains(&0)
            || name_bytes == b"."
            || name_bytes == b".."
        {
            return Err("Untrusted repository tree object contains invalid filename".to_string());
        }
        let is_tree = entry.mode.is_tree();
        if let Some((prev_name, prev_is_tree)) = prev
            && gix::objs::tree::name_order(prev_name, prev_is_tree, name, is_tree)
                != std::cmp::Ordering::Less
        {
            return Err(
                "Untrusted repository tree object has unsorted or duplicate entries".to_string(),
            );
        }
        if !seen_names.insert(name_bytes) {
            return Err(
                "Untrusted repository tree object contains duplicate entry filename".to_string(),
            );
        }
        prev = Some((name, is_tree));
    }
    Ok(())
}

/// Bounded, cycle-checked object peeler replacing `gix::Object::peel_to_kind` (which otherwise
/// loops forever on self-referential tags and calls `.expect("valid commit")` on malformed commits
/// when peeling `Commit -> Tree`).
pub(crate) fn peel_object_to_kind_bounded(
    repo: &gix::Repository,
    start_oid: gix::ObjectId,
    target_kind: gix::objs::Kind,
) -> Result<gix::Object<'_>> {
    const MAX_TAG_PEEL_HOPS: usize = 16;
    const MAX_TAG_OR_COMMIT_BYTES: u64 = 16 * 1024 * 1024;
    let has_alternates = repo
        .common_dir()
        .join("objects")
        .join("info")
        .join("alternates")
        .symlink_metadata()
        .is_ok()
        || repo
            .git_dir()
            .join("objects")
            .join("info")
            .join("alternates")
            .symlink_metadata()
            .is_ok();
    let alt_obj_dirs = if has_alternates {
        Some(
            verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
                .map_err(TigError::Security)?,
        )
    } else {
        None
    };
    let mut cur_oid = start_oid;
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();

    for _hop in 0..=MAX_TAG_PEEL_HOPS {
        if !seen.insert(cur_oid) {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain starting at {start_oid} contains a cycle"
            )));
        }
        if let Some(ref obj_dirs) = alt_obj_dirs {
            verify_loose_object_nonblocking(obj_dirs, cur_oid).map_err(TigError::Security)?;
        } else {
            verify_loose_object_in_repo_nonblocking(repo, cur_oid).map_err(TigError::Security)?;
        }
        let hdr = repo
            .find_header(cur_oid)
            .map_err(|e| TigError::Git(format!("Failed to find object {cur_oid}: {e}")))?;
        let kind = hdr.kind();
        let size_cap = match kind {
            gix::objs::Kind::Tree => MAX_SINGLE_TREE_OBJECT_BYTES,
            gix::objs::Kind::Tag | gix::objs::Kind::Commit => MAX_TAG_OR_COMMIT_BYTES,
            gix::objs::Kind::Blob => crate::diff::MAX_DIFF_BLOB_BYTES as u64,
        };
        if hdr.size() > size_cap {
            return Err(TigError::Security(format!(
                "Untrusted repository object {cur_oid} exceeds maximum safe size ({size_cap} bytes)"
            )));
        }
        if kind == target_kind {
            return repo
                .find_object(cur_oid)
                .map_err(|e| TigError::Git(format!("Failed to read object {cur_oid}: {e}")));
        }
        if kind == gix::objs::Kind::Tag {
            let obj = repo
                .find_object(cur_oid)
                .map_err(|e| TigError::Git(format!("Failed to read tag object {cur_oid}: {e}")))?;
            let next_oid = gix::objs::TagRefIter::from_bytes(&obj.data, cur_oid.kind())
                .target_id()
                .map_err(|e| TigError::Git(format!("Malformed tag object {cur_oid}: {e}")))?;
            cur_oid = next_oid;
            continue;
        }
        if kind == gix::objs::Kind::Commit && target_kind == gix::objs::Kind::Tree {
            let obj = repo.find_object(cur_oid).map_err(|e| {
                TigError::Git(format!("Failed to read commit object {cur_oid}: {e}"))
            })?;
            let tree_oid = gix::objs::CommitRefIter::from_bytes(&obj.data, cur_oid.kind())
                .tree_id()
                .map_err(|e| TigError::Git(format!("Malformed commit object {cur_oid}: {e}")))?;
            cur_oid = tree_oid;
            continue;
        }
        return Err(TigError::Git(format!(
            "Object {start_oid} does not peel to {target_kind:?}"
        )));
    }

    Err(TigError::Security(format!(
        "Untrusted repository tag chain starting at {start_oid} exceeds maximum safe peel depth ({MAX_TAG_PEEL_HOPS})"
    )))
}

/// Bounded, cycle-checked tag-to-commit peeler operating directly on an ODB handle.
pub(super) fn peel_oid_to_commit_bounded_with_odb<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    start_oid: gix::ObjectId,
) -> Result<Option<gix::ObjectId>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    const MAX_TAG_PEEL_HOPS: usize = 16;
    const MAX_TAG_OR_COMMIT_BYTES: u64 = 16 * 1024 * 1024;
    let mut cur_oid = start_oid;
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();
    let mut buf = Vec::new();

    for _hop in 0..=MAX_TAG_PEEL_HOPS {
        if !seen.insert(cur_oid) {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain starting at {start_oid} contains a cycle"
            )));
        }
        verify_loose_object_nonblocking(obj_dirs, cur_oid).map_err(TigError::Security)?;
        let hdr = match odb.try_header(&cur_oid) {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository object {cur_oid} header could not be read safely: {e}"
                )));
            }
        };
        if hdr.kind == gix::objs::Kind::Commit {
            if hdr.size > MAX_TAG_OR_COMMIT_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository commit object {cur_oid} exceeds maximum safe size ({MAX_TAG_OR_COMMIT_BYTES} bytes)"
                )));
            }
            return Ok(Some(cur_oid));
        }
        if hdr.kind != gix::objs::Kind::Tag {
            return Ok(None);
        }
        if hdr.size > MAX_TAG_OR_COMMIT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tag object {cur_oid} exceeds maximum safe size ({MAX_TAG_OR_COMMIT_BYTES} bytes)"
            )));
        }
        buf.clear();
        let data = match odb.try_find(&cur_oid, &mut buf) {
            Ok(Some(d)) if d.kind == gix::objs::Kind::Tag => d,
            Ok(_) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository tag object {cur_oid} could not be decoded safely: {e}"
                )));
            }
        };
        let next_oid = gix::objs::TagRefIter::from_bytes(data.data, cur_oid.kind())
            .target_id()
            .map_err(|e| {
                TigError::Security(format!(
                    "Untrusted repository tag object {cur_oid} is malformed: {e}"
                ))
            })?;
        cur_oid = next_oid;
    }

    Err(TigError::Security(format!(
        "Untrusted repository tag chain starting at {start_oid} exceeds maximum safe peel depth ({MAX_TAG_PEEL_HOPS})"
    )))
}

/// Memoized expanded-size statistics for a single tree object or tree-diff pair.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TreeDagStats {
    total_nodes: u64,
    total_path_bytes: u64,
    max_depth: usize,
}

/// Key identifying a single tree (`(None, Some(id))` / `(Some(id), None)`) or tree-diff pair.
pub(crate) type TreeDagPairKey = (Option<gix::ObjectId>, Option<gix::ObjectId>);

/// Reusable memoization table for [`verify_tree_diff_dag_bounded_with_odb`].
pub(crate) type TreeDagMemo = std::collections::HashMap<TreeDagPairKey, TreeDagStats>;

/// Maximum allowed single tree object size (64 MiB) before aborting tree expansion.
pub(crate) const MAX_SINGLE_TREE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_CUMULATIVE_TREE_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const MAX_TREE_DAG_EXPANDED_NODES: u64 = 2_000_000;
pub(super) const MAX_TREE_DAG_UNIQUE_PAIRS: usize = 500_000;
pub(crate) const MAX_TREE_DAG_DEPTH: usize = 256;
pub(super) const MAX_TREE_DAG_PATH_BYTES: u64 = 256 * 1024 * 1024;

pub(super) struct TreeDagFrame {
    pub(super) key: TreeDagPairKey,
    pub(super) children: Vec<(TreeDagPairKey, u64)>,
    pub(super) child_idx: usize,
    pub(super) total_nodes: u64,
    pub(super) total_path_bytes: u64,
    pub(super) max_depth: usize,
}

pub(super) fn push_single_tree_entry(
    entry: gix::objs::tree::EntryRef<'_>,
    is_rhs: bool,
    base_nodes: &mut u64,
    base_path_bytes: &mut u64,
    base_max_depth: &mut usize,
    children: &mut Vec<(TreeDagPairKey, u64)>,
) {
    let name_len = entry.filename.len() as u64;
    if entry.mode.is_tree() {
        let tid = entry.oid.to_owned();
        if tid.is_empty_tree() {
            *base_nodes = base_nodes.saturating_add(1);
            *base_path_bytes = base_path_bytes.saturating_add(name_len);
            *base_max_depth = (*base_max_depth).max(1);
        } else if is_rhs {
            children.push(((None, Some(tid)), name_len));
        } else {
            children.push(((Some(tid), None), name_len));
        }
    } else {
        *base_nodes = base_nodes.saturating_add(1);
        *base_path_bytes = base_path_bytes.saturating_add(name_len);
    }
}

/// Iteratively validates a tree object or tree-diff pair `(lhs_root, rhs_root)` in $O(|V| + |E|)$
/// time using memoized dynamic programming, rejecting exponential tree-DAG bombs (e.g. a 30-object
/// binary tree DAG expanding to $2^{27}$ paths), long-dirname path-byte bombs, deep nesting, and
/// oversized tree objects before `gix_index::State::from_tree` or `gix_diff::tree_with_rewrites`
/// can exhaust memory.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_tree_diff_dag_bounded_with_odb<O>(
    odb: &O,
    repo_opt: Option<&gix::Repository>,
    obj_dirs: Option<&[PathBuf]>,
    lhs_root: Option<gix::ObjectId>,
    rhs_root: Option<gix::ObjectId>,
    memo: &mut TreeDagMemo,
    cumulative_obj_bytes: &mut u64,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<TreeDagStats>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let norm = |opt: Option<gix::ObjectId>| opt.filter(|id| !id.is_empty_tree());
    let root_key = (norm(lhs_root), norm(rhs_root));
    if root_key.0 == root_key.1 {
        return Ok(TreeDagStats::default());
    }
    if let Some(&stats) = memo.get(&root_key) {
        return Ok(stats);
    }

    let mut scratch = Vec::new();
    let mut lhs_buf = Vec::new();
    let mut rhs_buf = Vec::new();
    let mut in_progress: std::collections::HashSet<TreeDagPairKey> =
        std::collections::HashSet::new();
    let mut stack: Vec<TreeDagFrame> = Vec::with_capacity(32);

    let load_tree_buf = |tid: gix::ObjectId,
                         scratch_buf: &mut Vec<u8>,
                         out_buf: &mut Vec<u8>,
                         cum_bytes: &mut u64|
     -> Result<Option<gix::hash::Kind>> {
        if let Some(dirs) = obj_dirs {
            verify_loose_object_nonblocking(dirs, tid).map_err(TigError::Security)?;
        } else if let Some(repo) = repo_opt {
            verify_loose_object_in_repo_nonblocking(repo, tid).map_err(TigError::Security)?;
        }
        match odb.try_header(&tid) {
            Ok(Some(hdr)) => {
                if hdr.kind != gix::objs::Kind::Tree {
                    return Ok(None);
                }
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
                *cum_bytes = cum_bytes.saturating_add(hdr.size);
                if *cum_bytes > MAX_CUMULATIVE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree traversal exceeds maximum safe cumulative tree object bytes ({MAX_CUMULATIVE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree object {tid} header could not be read safely: {e}"
                )));
            }
        }
        scratch_buf.clear();
        match odb.try_find(&tid, scratch_buf) {
            Ok(Some(data)) if data.kind == gix::objs::Kind::Tree => {
                if data.data.len() as u64 > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
                verify_tree_entries_sorted(data.data, tid.kind()).map_err(TigError::Security)?;
                out_buf.clear();
                out_buf.extend_from_slice(data.data);
                Ok(Some(tid.kind()))
            }
            Ok(_) => Ok(None),
            Err(e) => Err(TigError::Security(format!(
                "Untrusted repository tree object {tid} could not be decoded safely: {e}"
            ))),
        }
    };

    let build_frame = |key: TreeDagPairKey,
                       scratch_buf: &mut Vec<u8>,
                       lhs_buf: &mut Vec<u8>,
                       rhs_buf: &mut Vec<u8>,
                       cum_bytes: &mut u64,
                       unique_count: usize|
     -> Result<Option<TreeDagFrame>> {
        cancel.check_cancelled()?;
        if unique_count >= MAX_TREE_DAG_UNIQUE_PAIRS {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe unique tree count ({MAX_TREE_DAG_UNIQUE_PAIRS})"
            )));
        }
        let lhs_kind = match key.0 {
            Some(lid) => match load_tree_buf(lid, scratch_buf, lhs_buf, cum_bytes)? {
                Some(k) => Some(k),
                None => return Ok(None),
            },
            None => None,
        };
        let rhs_kind = match key.1 {
            Some(rid) => match load_tree_buf(rid, scratch_buf, rhs_buf, cum_bytes)? {
                Some(k) => Some(k),
                None => return Ok(None),
            },
            None => None,
        };

        let mut base_nodes = 0u64;
        let mut base_path_bytes = 0u64;
        let mut base_max_depth = 0usize;
        let mut children: Vec<(TreeDagPairKey, u64)> = Vec::new();

        match (lhs_kind, rhs_kind) {
            (Some(lk), Some(rk)) => {
                let mut l_iter = gix::objs::TreeRefIter::from_bytes(lhs_buf, lk).peekable();
                let mut r_iter = gix::objs::TreeRefIter::from_bytes(rhs_buf, rk).peekable();
                loop {
                    match (l_iter.peek(), r_iter.peek()) {
                        (None, None) => break,
                        (Some(Err(_)), _) | (_, Some(Err(_))) => {
                            return Err(TigError::Security(
                                "Untrusted repository tree object contains malformed entry"
                                    .to_string(),
                            ));
                        }
                        (Some(Ok(_)), None) => {
                            if let Some(Ok(l)) = l_iter.next() {
                                push_single_tree_entry(
                                    l,
                                    false,
                                    &mut base_nodes,
                                    &mut base_path_bytes,
                                    &mut base_max_depth,
                                    &mut children,
                                );
                            }
                        }
                        (None, Some(Ok(_))) => {
                            if let Some(Ok(r)) = r_iter.next() {
                                push_single_tree_entry(
                                    r,
                                    true,
                                    &mut base_nodes,
                                    &mut base_path_bytes,
                                    &mut base_max_depth,
                                    &mut children,
                                );
                            }
                        }
                        (Some(Ok(l)), Some(Ok(r))) => {
                            let ord = gix::objs::tree::name_order(
                                l.filename,
                                l.mode.is_tree(),
                                r.filename,
                                r.mode.is_tree(),
                            );
                            match ord {
                                std::cmp::Ordering::Less => {
                                    if let Some(Ok(l)) = l_iter.next() {
                                        push_single_tree_entry(
                                            l,
                                            false,
                                            &mut base_nodes,
                                            &mut base_path_bytes,
                                            &mut base_max_depth,
                                            &mut children,
                                        );
                                    }
                                }
                                std::cmp::Ordering::Greater => {
                                    if let Some(Ok(r)) = r_iter.next() {
                                        push_single_tree_entry(
                                            r,
                                            true,
                                            &mut base_nodes,
                                            &mut base_path_bytes,
                                            &mut base_max_depth,
                                            &mut children,
                                        );
                                    }
                                }
                                std::cmp::Ordering::Equal => {
                                    if let (Some(Ok(l)), Some(Ok(r))) =
                                        (l_iter.next(), r_iter.next())
                                    {
                                        if l.oid == r.oid && l.mode == r.mode {
                                            continue;
                                        }
                                        let name_len = l.filename.len() as u64;
                                        if l.mode.is_tree() && r.mode.is_tree() {
                                            let child_key = (
                                                norm(Some(l.oid.to_owned())),
                                                norm(Some(r.oid.to_owned())),
                                            );
                                            if child_key.0 != child_key.1 {
                                                children.push((child_key, name_len));
                                            }
                                        } else if l.mode.is_tree() || r.mode.is_tree() {
                                            push_single_tree_entry(
                                                l,
                                                false,
                                                &mut base_nodes,
                                                &mut base_path_bytes,
                                                &mut base_max_depth,
                                                &mut children,
                                            );
                                            push_single_tree_entry(
                                                r,
                                                true,
                                                &mut base_nodes,
                                                &mut base_path_bytes,
                                                &mut base_max_depth,
                                                &mut children,
                                            );
                                        } else {
                                            base_nodes = base_nodes.saturating_add(1);
                                            base_path_bytes =
                                                base_path_bytes.saturating_add(name_len);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (Some(lk), None) => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(lhs_buf, lk) {
                    let Ok(entry) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    push_single_tree_entry(
                        entry,
                        false,
                        &mut base_nodes,
                        &mut base_path_bytes,
                        &mut base_max_depth,
                        &mut children,
                    );
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (None, Some(rk)) => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(rhs_buf, rk) {
                    let Ok(entry) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    push_single_tree_entry(
                        entry,
                        true,
                        &mut base_nodes,
                        &mut base_path_bytes,
                        &mut base_max_depth,
                        &mut children,
                    );
                    if base_nodes.saturating_add(children.len() as u64)
                        > MAX_TREE_DAG_EXPANDED_NODES
                    {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
                        )));
                    }
                    if base_path_bytes > MAX_TREE_DAG_PATH_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
                        )));
                    }
                }
            }
            (None, None) => {}
        }

        Ok(Some(TreeDagFrame {
            key,
            children,
            child_idx: 0,
            total_nodes: base_nodes,
            total_path_bytes: base_path_bytes,
            max_depth: base_max_depth,
        }))
    };

    let accumulate_child = |frame: &mut TreeDagFrame,
                            child_stats: TreeDagStats,
                            name_len: u64,
                            depth_now: usize|
     -> Result<()> {
        let edge_nodes = 1u64.saturating_add(child_stats.total_nodes);
        let edge_path_bytes = name_len
            .saturating_add(1)
            .saturating_mul(edge_nodes)
            .saturating_add(child_stats.total_path_bytes);
        let edge_depth = 1usize.saturating_add(child_stats.max_depth);

        frame.total_nodes = frame.total_nodes.saturating_add(edge_nodes);
        frame.total_path_bytes = frame.total_path_bytes.saturating_add(edge_path_bytes);
        frame.max_depth = frame.max_depth.max(edge_depth);

        if frame.total_nodes > MAX_TREE_DAG_EXPANDED_NODES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_EXPANDED_NODES} entries (possible tree-bomb OOM)"
            )));
        }
        if frame.total_path_bytes > MAX_TREE_DAG_PATH_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG expands to more than {MAX_TREE_DAG_PATH_BYTES} path bytes (possible tree-bomb OOM)"
            )));
        }
        if depth_now.saturating_add(edge_depth) > MAX_TREE_DAG_DEPTH {
            return Err(TigError::Security(format!(
                "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
            )));
        }
        Ok(())
    };

    let mut visited_this_call = 0usize;
    let Some(root_frame) = build_frame(
        root_key,
        &mut scratch,
        &mut lhs_buf,
        &mut rhs_buf,
        cumulative_obj_bytes,
        visited_this_call,
    )?
    else {
        memo.insert(root_key, TreeDagStats::default());
        return Ok(TreeDagStats::default());
    };
    visited_this_call += 1;
    in_progress.insert(root_key);
    stack.push(root_frame);

    while !stack.is_empty() {
        cancel.check_cancelled()?;
        let stack_len = stack.len();
        let next_child = {
            let frame = &stack[stack_len - 1];
            (frame.child_idx < frame.children.len()).then(|| frame.children[frame.child_idx])
        };
        if let Some((child_key, name_len)) = next_child {
            let current_depth = stack_len.saturating_sub(1);
            if let Some(&child_stats) = memo.get(&child_key) {
                let frame = &mut stack[stack_len - 1];
                frame.child_idx += 1;
                accumulate_child(frame, child_stats, name_len, current_depth)?;
                continue;
            }
            if in_progress.contains(&child_key) {
                return Err(TigError::Security(
                    "Untrusted repository tree DAG contains a cycle".to_string(),
                ));
            }
            if stack_len >= MAX_TREE_DAG_DEPTH {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree DAG exceeds maximum safe nesting depth ({MAX_TREE_DAG_DEPTH})"
                )));
            }
            if let Some(child_frame) = build_frame(
                child_key,
                &mut scratch,
                &mut lhs_buf,
                &mut rhs_buf,
                cumulative_obj_bytes,
                visited_this_call,
            )? {
                visited_this_call += 1;
                in_progress.insert(child_key);
                stack.push(child_frame);
            } else {
                memo.insert(child_key, TreeDagStats::default());
                let frame = &mut stack[stack_len - 1];
                frame.child_idx += 1;
                accumulate_child(frame, TreeDagStats::default(), name_len, current_depth)?;
            }
        } else if let Some(finished) = stack.pop() {
            in_progress.remove(&finished.key);
            let stats = TreeDagStats {
                total_nodes: finished.total_nodes,
                total_path_bytes: finished.total_path_bytes,
                max_depth: finished.max_depth,
            };
            memo.insert(finished.key, stats);
        }
    }

    Ok(memo.get(&root_key).copied().unwrap_or_default())
}

/// Validates every sparse-index `040000` (`Mode::DIR`) tree entry in `index` so neither `gix`
/// nor C Git's `ensure_full_index()` can OOM expanding an exponential sparse tree DAG bomb.
pub(crate) fn verify_index_sparse_trees_bounded_in_repo(
    repo: &gix::Repository,
    index: &gix::index::State,
    obj_dirs: Option<&[PathBuf]>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    let mut sparse_oids: Vec<gix::ObjectId> = Vec::new();
    let mut seen: std::collections::HashSet<gix::ObjectId> = std::collections::HashSet::new();
    for entry in index.entries() {
        if entry.mode == gix::index::entry::Mode::DIR && seen.insert(entry.id) {
            sparse_oids.push(entry.id);
        }
    }
    if sparse_oids.is_empty() {
        return Ok(());
    }
    let owned_dirs = match obj_dirs {
        Some(_) => None,
        None => Some(
            verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
                .map_err(TigError::Security)?,
        ),
    };
    let effective_dirs = obj_dirs.or(owned_dirs.as_deref());
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    for tid in sparse_oids {
        let _ = verify_tree_diff_dag_bounded_with_odb(
            &repo.objects,
            Some(repo),
            effective_dirs,
            None,
            Some(tid),
            &mut memo,
            &mut cumulative_obj_bytes,
            cancel,
        )?;
    }
    Ok(())
}

/// Looks up a repository-relative path inside `root_tree` using bounded, non-blocking ODB reads.
pub(super) fn lookup_path_in_tree_nonblocking<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    has_loose_bucket: &[bool; 256],
    root_tree: gix::ObjectId,
    rel_path: &[u8],
) -> Result<Option<(gix::objs::tree::EntryMode, gix::ObjectId)>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let parts: Vec<&[u8]> = rel_path
        .split(|&b| b == b'/')
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() || parts.len() > MAX_TREE_DAG_DEPTH {
        return Ok(None);
    }
    let mut cur_tree = root_tree;
    let mut scratch = Vec::new();
    for (idx, &comp) in parts.iter().enumerate() {
        if has_loose_bucket[usize::from(cur_tree.as_bytes()[0])] {
            verify_loose_object_nonblocking(obj_dirs, cur_tree).map_err(TigError::Security)?;
        }
        match odb.try_header(&cur_tree) {
            Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Tree => {
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {cur_tree} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            _ => return Ok(None),
        }
        scratch.clear();
        let Ok(Some(data)) = odb.try_find(&cur_tree, &mut scratch) else {
            return Ok(None);
        };
        if data.kind != gix::objs::Kind::Tree {
            return Ok(None);
        }
        let mut found: Option<(gix::objs::tree::EntryMode, gix::ObjectId)> = None;
        for entry_res in gix::objs::TreeRefIter::from_bytes(data.data, cur_tree.kind()) {
            let Ok(entry) = entry_res else {
                return Err(TigError::Security(
                    "Untrusted repository tree object contains malformed entry".to_string(),
                ));
            };
            if entry.filename == comp {
                found = Some((entry.mode, entry.oid.to_owned()));
                break;
            }
        }
        let Some((mode, oid)) = found else {
            return Ok(None);
        };
        if idx + 1 == parts.len() {
            return Ok(Some((mode, oid)));
        }
        if !mode.is_tree() {
            return Ok(None);
        }
        cur_tree = oid;
    }
    Ok(None)
}

/// Collects deleted non-tree paths between an already-validated `(lhs_root, rhs_root)` diff pair,
/// returning `Ok(None)` if the count exceeds `max_paths`.
pub(super) fn collect_deleted_blob_paths_bounded<O>(
    odb: &O,
    obj_dirs: &[PathBuf],
    lhs_root: gix::ObjectId,
    rhs_root: gix::ObjectId,
    max_paths: usize,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Option<Vec<Vec<u8>>>>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    let norm = |opt: Option<gix::ObjectId>| opt.filter(|id| !id.is_empty_tree());
    let mut stack: Vec<(Option<gix::ObjectId>, Option<gix::ObjectId>, Vec<u8>)> =
        vec![(norm(Some(lhs_root)), norm(Some(rhs_root)), Vec::new())];
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut scratch = Vec::new();
    let mut lhs_buf = Vec::new();
    let mut rhs_buf = Vec::new();
    let mut steps = 0usize;

    let load_buf = |tid: gix::ObjectId,
                    scratch_buf: &mut Vec<u8>,
                    out_buf: &mut Vec<u8>|
     -> Result<Option<gix::hash::Kind>> {
        verify_loose_object_nonblocking(obj_dirs, tid).map_err(TigError::Security)?;
        match odb.try_header(&tid) {
            Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Tree => {
                if hdr.size > MAX_SINGLE_TREE_OBJECT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository tree object {tid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                    )));
                }
            }
            _ => return Ok(None),
        }
        scratch_buf.clear();
        match odb.try_find(&tid, scratch_buf) {
            Ok(Some(data)) if data.kind == gix::objs::Kind::Tree => {
                out_buf.clear();
                out_buf.extend_from_slice(data.data);
                Ok(Some(tid.kind()))
            }
            _ => Ok(None),
        }
    };

    let join_prefix = |prefix: &[u8], name: &[u8]| -> Vec<u8> {
        let mut p = Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + name.len());
        if !prefix.is_empty() {
            p.extend_from_slice(prefix);
            p.push(b'/');
        }
        p.extend_from_slice(name);
        p
    };

    while let Some((lhs_opt, rhs_opt, prefix)) = stack.pop() {
        cancel.check_cancelled()?;
        steps += 1;
        if steps > MAX_TREE_DAG_UNIQUE_PAIRS {
            return Ok(None);
        }
        if lhs_opt == rhs_opt || lhs_opt.is_none() {
            continue;
        }
        let Some(lid) = lhs_opt else {
            continue;
        };
        let Some(lk) = load_buf(lid, &mut scratch, &mut lhs_buf)? else {
            continue;
        };
        let rhs_kind = match rhs_opt {
            Some(rid) => load_buf(rid, &mut scratch, &mut rhs_buf)?,
            None => None,
        };
        match rhs_kind {
            Some(rk) => {
                let mut l_iter = gix::objs::TreeRefIter::from_bytes(&lhs_buf, lk).peekable();
                let mut r_iter = gix::objs::TreeRefIter::from_bytes(&rhs_buf, rk).peekable();
                loop {
                    match (l_iter.peek(), r_iter.peek()) {
                        (None, _) => break,
                        (Some(Err(_)), _) | (_, Some(Err(_))) => {
                            return Err(TigError::Security(
                                "Untrusted repository tree object contains malformed entry"
                                    .to_string(),
                            ));
                        }
                        (Some(Ok(_)), None) => {
                            if let Some(Ok(l)) = l_iter.next() {
                                let child = join_prefix(&prefix, l.filename.as_ref());
                                if l.mode.is_tree() {
                                    let tid = l.oid.to_owned();
                                    if !tid.is_empty_tree() {
                                        stack.push((Some(tid), None, child));
                                    }
                                } else {
                                    if out.len() >= max_paths {
                                        return Ok(None);
                                    }
                                    out.push(child);
                                }
                            }
                        }
                        (Some(Ok(l)), Some(Ok(r))) => {
                            let ord = gix::objs::tree::name_order(
                                l.filename,
                                l.mode.is_tree(),
                                r.filename,
                                r.mode.is_tree(),
                            );
                            match ord {
                                std::cmp::Ordering::Less => {
                                    if let Some(Ok(l)) = l_iter.next() {
                                        let child = join_prefix(&prefix, l.filename.as_ref());
                                        if l.mode.is_tree() {
                                            let tid = l.oid.to_owned();
                                            if !tid.is_empty_tree() {
                                                stack.push((Some(tid), None, child));
                                            }
                                        } else {
                                            if out.len() >= max_paths {
                                                return Ok(None);
                                            }
                                            out.push(child);
                                        }
                                    }
                                }
                                std::cmp::Ordering::Greater => {
                                    let _ = r_iter.next();
                                }
                                std::cmp::Ordering::Equal => {
                                    if let (Some(Ok(l)), Some(Ok(r))) =
                                        (l_iter.next(), r_iter.next())
                                    {
                                        if l.oid == r.oid && l.mode == r.mode {
                                            continue;
                                        }
                                        if l.mode.is_tree() && r.mode.is_tree() {
                                            let l_tid = norm(Some(l.oid.to_owned()));
                                            let r_tid = norm(Some(r.oid.to_owned()));
                                            if l_tid != r_tid && l_tid.is_some() {
                                                let child =
                                                    join_prefix(&prefix, l.filename.as_ref());
                                                stack.push((l_tid, r_tid, child));
                                            }
                                        } else if l.mode.is_tree() {
                                            let l_tid = norm(Some(l.oid.to_owned()));
                                            if l_tid.is_some() {
                                                let child =
                                                    join_prefix(&prefix, l.filename.as_ref());
                                                stack.push((l_tid, None, child));
                                            }
                                        } else if r.mode.is_tree() {
                                            if out.len() >= max_paths {
                                                return Ok(None);
                                            }
                                            out.push(join_prefix(&prefix, l.filename.as_ref()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                for entry_res in gix::objs::TreeRefIter::from_bytes(&lhs_buf, lk) {
                    let Ok(l) = entry_res else {
                        return Err(TigError::Security(
                            "Untrusted repository tree object contains malformed entry".to_string(),
                        ));
                    };
                    let child = join_prefix(&prefix, l.filename.as_ref());
                    if l.mode.is_tree() {
                        let tid = l.oid.to_owned();
                        if !tid.is_empty_tree() {
                            stack.push((Some(tid), None, child));
                        }
                    } else {
                        if out.len() >= max_paths {
                            return Ok(None);
                        }
                        out.push(child);
                    }
                }
            }
        }
    }
    Ok(Some(out))
}

/// Result of header-first `HEAD` commit & root-tree verification via locked Git plumbing.
pub(super) struct VerifiedHeadCommitAndTree {
    pub(super) commit_hex: String,
    pub(super) tree_hex: String,
    pub(super) tree_present: bool,
}

enum BatchCheckLine {
    Missing,
    Ambiguous,
    Object {
        oid: String,
        kind: String,
        size: u64,
    },
}

fn parse_batch_check_single_line(output: &[u8]) -> Result<BatchCheckLine> {
    let text = String::from_utf8_lossy(output);
    let Some(line) = text.lines().next() else {
        return Err(TigError::Security(
            "Locked git cat-file --batch-check returned empty response".to_string(),
        ));
    };
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    if parts.len() == 2 && parts[1] == "missing" {
        return Ok(BatchCheckLine::Missing);
    }
    if parts.last().is_some_and(|&s| s == "ambiguous") {
        return Ok(BatchCheckLine::Ambiguous);
    }
    if parts.len() == 3 {
        let (oid, kind, size_str) = (parts[0], parts[1], parts[2]);
        if (oid.len() != 40 && oid.len() != 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TigError::Security(format!(
                "Untrusted repository cat-file --batch-check returned invalid object id '{oid}'"
            )));
        }
        let size = size_str.parse::<u64>().map_err(|_| {
            TigError::Security(format!(
                "Untrusted repository cat-file --batch-check returned invalid size '{size_str}'"
            ))
        })?;
        return Ok(BatchCheckLine::Object {
            oid: oid.to_ascii_lowercase(),
            kind: kind.to_string(),
            size,
        });
    }
    Err(TigError::Security(format!(
        "Untrusted repository cat-file --batch-check returned malformed response '{line}'"
    )))
}

const MAX_LOCKED_TAG_PEEL_HOPS: usize = 16;
const MAX_LOCKED_TAG_OR_COMMIT_BYTES: u64 = 16 * 1024 * 1024;

enum PeeledObjectHeader {
    Missing,
    Object {
        oid: String,
        kind: String,
        size: u64,
    },
}

fn peel_rev_to_non_tag_header_first(
    obj_dirs: &[PathBuf],
    rev_query: &str,
    run_locked_git: &mut impl FnMut(&[&str], Option<&[u8]>, u64) -> Result<Vec<u8>>,
) -> Result<PeeledObjectHeader> {
    if rev_query.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(TigError::Security(
            "Untrusted repository revision query contains forbidden control characters".to_string(),
        ));
    }
    if rev_query.is_empty() {
        return Ok(PeeledObjectHeader::Missing);
    }

    let initial_query = format!("{rev_query}\n");
    let initial_check = run_locked_git(
        &["cat-file", "--batch-check"],
        Some(initial_query.as_bytes()),
        4096,
    )?;
    let (mut cur_oid, mut cur_kind, mut cur_size) =
        match parse_batch_check_single_line(&initial_check)? {
            BatchCheckLine::Missing => return Ok(PeeledObjectHeader::Missing),
            BatchCheckLine::Ambiguous => {
                return Err(TigError::Security(format!(
                    "Repository reference '{rev_query}' is ambiguous"
                )));
            }
            BatchCheckLine::Object { oid, kind, size } => (oid, kind, size),
        };

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for hop in 0..=MAX_LOCKED_TAG_PEEL_HOPS {
        if !seen.insert(cur_oid.clone()) {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain for '{rev_query}' contains a cycle at {cur_oid}"
            )));
        }
        verify_loose_object_hex_nonblocking(obj_dirs, &cur_oid).map_err(TigError::Security)?;
        if cur_kind != "tag" {
            return Ok(PeeledObjectHeader::Object {
                oid: cur_oid,
                kind: cur_kind,
                size: cur_size,
            });
        }
        if hop == MAX_LOCKED_TAG_PEEL_HOPS {
            return Err(TigError::Security(format!(
                "Untrusted repository tag chain for '{rev_query}' exceeds maximum safe peel depth ({MAX_LOCKED_TAG_PEEL_HOPS})"
            )));
        }
        if cur_size > MAX_LOCKED_TAG_OR_COMMIT_BYTES {
            return Err(TigError::Security(format!(
                "Untrusted repository tag object {cur_oid} exceeds maximum safe size ({MAX_LOCKED_TAG_OR_COMMIT_BYTES} bytes)"
            )));
        }
        let batch_query = format!("{cur_oid}\n");
        let raw_tag = run_locked_git(
            &["cat-file", "--batch"],
            Some(batch_query.as_bytes()),
            MAX_LOCKED_TAG_OR_COMMIT_BYTES.saturating_add(256),
        )?;
        let Some(nl_pos) = memchr::memchr(b'\n', &raw_tag) else {
            return Err(TigError::Security(format!(
                "Untrusted repository tag object {cur_oid} returned malformed batch response"
            )));
        };
        let payload = &raw_tag[nl_pos + 1..];
        let first_line = payload.split(|&b| b == b'\n').next().unwrap_or(payload);
        let Some(target_bytes) = first_line.strip_prefix(b"object ") else {
            return Err(TigError::Security(format!(
                "Untrusted repository tag object {cur_oid} is missing target object header"
            )));
        };
        let target_hex = std::str::from_utf8(target_bytes)
            .ok()
            .map(str::trim)
            .filter(|s| {
                (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .ok_or_else(|| {
                TigError::Security(format!(
                    "Untrusted repository tag object {cur_oid} has invalid target object id"
                ))
            })?
            .to_ascii_lowercase();
        let next_query = format!("{target_hex}\n");
        let next_check = run_locked_git(
            &["cat-file", "--batch-check"],
            Some(next_query.as_bytes()),
            4096,
        )?;
        match parse_batch_check_single_line(&next_check)? {
            BatchCheckLine::Missing => return Ok(PeeledObjectHeader::Missing),
            BatchCheckLine::Ambiguous => {
                return Err(TigError::Security(format!(
                    "Repository tag target {target_hex} is ambiguous"
                )));
            }
            BatchCheckLine::Object { oid, kind, size } => {
                cur_oid = oid;
                cur_kind = kind;
                cur_size = size;
            }
        }
    }
    Err(TigError::Security(format!(
        "Untrusted repository tag chain for '{rev_query}' exceeds maximum safe peel depth ({MAX_LOCKED_TAG_PEEL_HOPS})"
    )))
}

/// Resolves `rev_query` to a commit OID header-first via locked Git plumbing
/// (`cat-file --batch-check` before any object inflation), peeling annotated tags up to 16 hops
/// with cycle detection and enforcing `<= 16 MiB` on every peeled tag and on the final commit —
/// without inspecting `HEAD^{tree}` or `.git/index` (preserving `R27 P0-4g` open-time semantics).
pub(super) fn resolve_commit_header_first(
    obj_dirs: &[PathBuf],
    rev_query: &str,
    mut run_locked_git: impl FnMut(&[&str], Option<&[u8]>, u64) -> Result<Vec<u8>>,
) -> Result<Option<String>> {
    match peel_rev_to_non_tag_header_first(obj_dirs, rev_query, &mut run_locked_git)? {
        PeeledObjectHeader::Missing => Ok(None),
        PeeledObjectHeader::Object { oid, kind, size } => {
            if kind == "commit" {
                if size > MAX_LOCKED_TAG_OR_COMMIT_BYTES {
                    return Err(TigError::Security(format!(
                        "Untrusted repository commit object {oid} exceeds maximum safe size ({MAX_LOCKED_TAG_OR_COMMIT_BYTES} bytes)"
                    )));
                }
                Ok(Some(oid))
            } else {
                Ok(None)
            }
        }
    }
}

/// Validates header size bounds on `rev_query` (and any annotated tag chain up to 16 hops) via
/// locked `cat-file --batch-check` before `git rev-parse` inflates objects to evaluate peel or
/// ancestry operators (`~`, `^`, `:`). Enforces `<= 16 MiB` on tags and commits and `<= 64 MiB`
/// (`MAX_SINGLE_TREE_OBJECT_BYTES`) on trees; returns `Ok(())` if `rev_query` is missing.
pub(super) fn verify_rev_base_header_bounded(
    obj_dirs: &[PathBuf],
    rev_query: &str,
    mut run_locked_git: impl FnMut(&[&str], Option<&[u8]>, u64) -> Result<Vec<u8>>,
) -> Result<()> {
    match peel_rev_to_non_tag_header_first(obj_dirs, rev_query, &mut run_locked_git)? {
        PeeledObjectHeader::Missing => Ok(()),
        PeeledObjectHeader::Object { oid, kind, size } => {
            if kind == "commit" && size > MAX_LOCKED_TAG_OR_COMMIT_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository commit object {oid} exceeds maximum safe size ({MAX_LOCKED_TAG_OR_COMMIT_BYTES} bytes)"
                )));
            }
            if kind == "tree" && size > MAX_SINGLE_TREE_OBJECT_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository tree object {oid} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                )));
            }
            Ok(())
        }
    }
}

/// Resolves `HEAD` to its peeled commit OID and root `tree` OID header-first via locked Git
/// plumbing (`cat-file --batch-check` before any object inflation), enforcing
/// `<= 16 MiB` on every peeled tag and the `HEAD` commit and `<= 64 MiB` on `HEAD^{tree}`
/// before callers run `rev-list`, `HEAD:.gitmodules`, or tree-DAG expansion.
pub(super) fn resolve_head_commit_and_tree_header_first(
    obj_dirs: &[PathBuf],
    mut run_locked_git: impl FnMut(&[&str], Option<&[u8]>, u64) -> Result<Vec<u8>>,
) -> Result<Option<VerifiedHeadCommitAndTree>> {
    let Some(commit_hex) = resolve_commit_header_first(obj_dirs, "HEAD", &mut run_locked_git)?
    else {
        return Ok(None);
    };
    let rev_out = run_locked_git(
        &["rev-list", "-n", "1", "--format=%T", commit_hex.as_str()],
        None,
        4096,
    )?;
    let rev_text = String::from_utf8_lossy(&rev_out);
    let tree_hex = rev_text
        .lines()
        .nth(1)
        .map(str::trim)
        .filter(|s| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            TigError::Security(format!(
                "Untrusted repository HEAD commit {commit_hex} returned unexpected tree id"
            ))
        })?
        .to_ascii_lowercase();

    verify_loose_object_hex_nonblocking(obj_dirs, &tree_hex).map_err(TigError::Security)?;
    if tree_hex == SHA1_EMPTY_TREE_HEX || tree_hex == SHA256_EMPTY_TREE_HEX {
        return Ok(Some(VerifiedHeadCommitAndTree {
            commit_hex,
            tree_hex,
            tree_present: true,
        }));
    }

    let tree_query = format!("{tree_hex}\n");
    let tree_check = run_locked_git(
        &["cat-file", "--batch-check"],
        Some(tree_query.as_bytes()),
        4096,
    )?;
    match parse_batch_check_single_line(&tree_check)? {
        BatchCheckLine::Missing => Ok(Some(VerifiedHeadCommitAndTree {
            commit_hex,
            tree_hex,
            tree_present: false,
        })),
        BatchCheckLine::Ambiguous => Err(TigError::Security(format!(
            "Repository HEAD tree object {tree_hex} is ambiguous"
        ))),
        BatchCheckLine::Object { kind, size, .. } => {
            if kind != "tree" {
                return Err(TigError::Security(format!(
                    "Untrusted repository HEAD tree object {tree_hex} has unexpected kind '{kind}'"
                )));
            }
            if size > MAX_SINGLE_TREE_OBJECT_BYTES {
                return Err(TigError::Security(format!(
                    "Untrusted repository HEAD tree object {tree_hex} exceeds maximum safe size ({MAX_SINGLE_TREE_OBJECT_BYTES} bytes)"
                )));
            }
            Ok(Some(VerifiedHeadCommitAndTree {
                commit_hex,
                tree_hex,
                tree_present: true,
            }))
        }
    }
}

pub(super) fn run_locked_git_with_stdin_cancellable(
    mut cmd: std::process::Command,
    stdin_bytes: Option<&[u8]>,
    max_bytes: u64,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Vec<u8>> {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    struct ReapGuard(Option<std::process::Child>);
    impl Drop for ReapGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                kill_pid_and_pgrp(c.id());
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    const PER_CMD_TIMEOUT: Duration = Duration::from_secs(10);
    cancel.check_cancelled()?;
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut guard = ReapGuard(Some(cmd.spawn().map_err(|e| {
        TigError::Security(format!("Failed to spawn locked git metadata probe: {e}"))
    })?));
    if let Some(input) = stdin_bytes
        && let Some(mut stdin) = guard.0.as_mut().and_then(|c| c.stdin.take())
    {
        let _ = stdin.write_all(input);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reader_handle = guard
        .0
        .as_mut()
        .and_then(|c| c.stdout.take())
        .map(|stdout| {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let res = stdout
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut out)
                    .map(|_| out);
                let _ = tx.send(res);
            })
        });

    let deadline = Instant::now() + PER_CMD_TIMEOUT;
    let out = if let Some(handle) = reader_handle {
        let buf = loop {
            if cancel.is_cancelled() {
                drop(guard);
                let _ = handle.join();
                return Err(TigError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                drop(guard);
                let _ = handle.join();
                return Err(TigError::Security(
                    "Locked git metadata probe timed out".to_string(),
                ));
            }
            let slice = (deadline - now).min(Duration::from_millis(20));
            match rx.recv_timeout(slice) {
                Ok(Ok(buf)) => break buf,
                Ok(Err(e)) => {
                    drop(guard);
                    let _ = handle.join();
                    return Err(TigError::Security(format!(
                        "Failed to read locked git metadata probe output: {e}"
                    )));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    drop(guard);
                    let _ = handle.join();
                    return Err(TigError::Security(
                        "Locked git metadata probe reader closed unexpectedly".to_string(),
                    ));
                }
            }
        };
        let _ = handle.join();
        buf
    } else {
        Vec::new()
    };

    if out.len() as u64 > max_bytes {
        return Err(TigError::Security(format!(
            "Repository metadata probe output exceeds maximum safe size ({max_bytes} bytes)"
        )));
    }
    let status = loop {
        if cancel.is_cancelled() {
            return Err(TigError::Cancelled);
        }
        let Some(child) = guard.0.as_mut() else {
            return Err(TigError::Security(
                "Locked git metadata probe child missing".to_string(),
            ));
        };
        match child.try_wait() {
            Ok(Some(st)) => {
                guard.0 = None;
                break st;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(TigError::Security(
                        "Locked git metadata probe timed out waiting for exit".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                return Err(TigError::Security(format!(
                    "Failed waiting for locked git metadata probe: {e}"
                )));
            }
        }
    };
    if !status.success() {
        return Err(TigError::Security(format!(
            "Locked git metadata probe failed with status {status}"
        )));
    }
    Ok(out)
}

fn discover_obj_dirs_for_dir_metadata_only(
    work_dir: &Path,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Vec<PathBuf>> {
    cancel.check_cancelled()?;
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let Some(git_dir) = meta.dirs.last().cloned().or(meta.primary_repo_dir.clone()) else {
        return Err(TigError::Git(format!(
            "Not a git repository: '{}'",
            work_dir.display()
        )));
    };
    let common_dirs =
        resolve_common_dir_candidates_for_index(&git_dir).map_err(TigError::Security)?;
    let mut obj_dirs = Vec::new();
    for cd in expand_with_precomposed_paths(&common_dirs) {
        for od in
            verify_objects_and_alternates_nonblocking(&git_dir, &cd).map_err(TigError::Security)?
        {
            if !obj_dirs.contains(&od) {
                obj_dirs.push(od);
            }
        }
    }
    Ok(obj_dirs)
}

/// Resolves `rev_query` in `work_dir` to a commit OID header-first via locked metadata-only Git
/// plumbing (`cat-file --batch-check`), enforcing `<= 16 MiB` on tags and commits without
/// inspecting `.git/index` or `HEAD^{tree}` (preserving `R27 P0-4g`).
pub(crate) fn resolve_commit_header_first_for_dir(
    work_dir: &Path,
    rev_query: &str,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Option<String>> {
    let obj_dirs = discover_obj_dirs_for_dir_metadata_only(work_dir, cancel)?;
    resolve_commit_header_first(&obj_dirs, rev_query, |args, stdin_bytes, max_bytes| {
        let mut cmd = safe_git_command_metadata_only(work_dir)?;
        cmd.args(args);
        run_locked_git_with_stdin_cancellable(cmd, stdin_bytes, max_bytes, cancel)
    })
}

/// Validates header size bounds on `base_rev` (and any tag chain up to 16 hops) in `work_dir`
/// via locked metadata-only Git plumbing (`cat-file --batch-check`) before `git rev-parse`
/// evaluates peel or ancestry operators (`~`, `^`, `:`), without inspecting `.git/index` or
/// `HEAD^{tree}`.
pub(crate) fn verify_rev_base_header_bounded_for_dir(
    work_dir: &Path,
    base_rev: &str,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    let obj_dirs = discover_obj_dirs_for_dir_metadata_only(work_dir, cancel)?;
    verify_rev_base_header_bounded(&obj_dirs, base_rev, |args, stdin_bytes, max_bytes| {
        let mut cmd = safe_git_command_metadata_only(work_dir)?;
        cmd.args(args);
        run_locked_git_with_stdin_cancellable(cmd, stdin_bytes, max_bytes, cancel)
    })
}

fn resolve_head_commit_and_tree_for_work_dir_header_first(
    work_dir: &Path,
    obj_dirs: &[PathBuf],
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<Option<VerifiedHeadCommitAndTree>> {
    resolve_head_commit_and_tree_header_first(obj_dirs, |args, stdin_bytes, max_bytes| {
        let mut cmd = safe_git_command_metadata_only(work_dir)?;
        cmd.args(args);
        run_locked_git_with_stdin_cancellable(cmd, stdin_bytes, max_bytes, cancel)
    })
}

/// Validates `HEAD^{tree}`'s tree DAG (plus `.git/index` and `sharedindex.*` sparse-directory
/// entries) non-blockingly for any repository format (SHA-1 files, reftable, bare-`\r`, SHA-256,
/// or annotated-tag detached `HEAD`) before C Git commands such as `git status`, `git diff --cached`,
/// `git restore --staged`, or `git reset -q HEAD` can traverse `HEAD^{tree}`.
pub(crate) fn verify_head_tree_dag_for_dir_nonblocking(
    work_dir: &Path,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    cancel.check_cancelled()?;
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(work_dir, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let Some(git_dir) = meta.dirs.last().cloned().or(meta.primary_repo_dir.clone()) else {
        return Ok(());
    };
    let common_dirs =
        resolve_common_dir_candidates_for_index(&git_dir).map_err(TigError::Security)?;
    let common_dir = common_dirs
        .iter()
        .find(|d| d.join("objects").is_dir())
        .cloned()
        .unwrap_or_else(|| {
            common_dirs
                .first()
                .cloned()
                .unwrap_or_else(|| git_dir.clone())
        });
    let mut obj_dirs = Vec::new();
    for cd in expand_with_precomposed_paths(&common_dirs) {
        for od in
            verify_objects_and_alternates_nonblocking(&git_dir, &cd).map_err(TigError::Security)?
        {
            if !obj_dirs.contains(&od) {
                obj_dirs.push(od);
            }
        }
    }
    verify_git_index_and_shared_indexes_nonblocking(&git_dir)?;

    let is_reftable = git_dir.join("reftable").symlink_metadata().is_ok()
        || common_dirs
            .iter()
            .any(|cd| cd.join("reftable").symlink_metadata().is_ok());
    if !is_reftable
        && let Ok(repo) = gix::open_opts(
            &git_dir,
            crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
        )
    {
        if let Some(cid) = resolve_head_commit_oid_nonblocking(&repo, &obj_dirs)? {
            let commit = repo.find_commit(cid).map_err(|e| {
                TigError::Security(format!(
                    "Untrusted repository HEAD commit {cid} could not be read safely: {e}"
                ))
            })?;
            let tid = commit
                .tree_id()
                .map_err(|e| {
                    TigError::Security(format!(
                        "Untrusted repository HEAD commit {cid} is malformed: {e}"
                    ))
                })?
                .detach();
            verify_tree_dag_bounded_in_repo(&repo, tid, Some(&obj_dirs), cancel)?;
        }
        return Ok(());
    }

    // Reftable, bare-`\r`, or SHA-256 repository: verify `HEAD` tag/commit (`<= 16 MiB`) and
    // `HEAD^{tree}` (`<= 64 MiB`) header-first via `cat-file --batch-check` before inflating,
    // then validate the tree DAG via hardened SHA-1 fallback ODB or isolated SHA-256 `cat-file`.
    let Some(verified) =
        resolve_head_commit_and_tree_for_work_dir_header_first(work_dir, &obj_dirs, cancel)?
    else {
        return Ok(());
    };
    let hex = verified.tree_hex.as_str();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let require_present = !obj_dirs_have_promisor_pack(&obj_dirs);
        verify_sha256_trees_dag_bounded_nonblocking_with_cancel(
            &git_dir,
            &common_dir,
            &obj_dirs,
            &[hex],
            require_present,
            cancel,
        )
    } else if let Ok(tid) = gix::ObjectId::from_hex(hex.as_bytes()) {
        let odb = open_hardened_fallback_odb(&common_dir.join("objects"), gix::hash::Kind::Sha1)?;
        let mut memo = TreeDagMemo::new();
        let mut cum = 0u64;
        let _ = verify_tree_diff_dag_bounded_with_odb(
            &odb,
            None,
            Some(&obj_dirs),
            None,
            Some(tid),
            &mut memo,
            &mut cum,
            cancel,
        )?;
        Ok(())
    } else {
        Err(TigError::Security(format!(
            "Untrusted repository HEAD^{{tree}} returned unexpected object id '{hex}'"
        )))
    }
}

/// Non-blockingly parses `<git_dir>/MERGE_HEAD` commit OIDs (used by C Git's
/// `blame.c:append_merge_parents` on worktree blame), failing closed on FIFOs, oversized files,
/// excessive parent counts, or malformed hex lines.
pub(super) fn read_merge_head_hexes_nonblocking(git_dir: &Path) -> Result<Vec<String>> {
    const MAX_MERGE_HEAD_PARENTS: usize = 64;
    let merge_head_path = git_dir.join("MERGE_HEAD");
    if merge_head_path.symlink_metadata().is_err() {
        return Ok(Vec::new());
    }
    let raw = match read_raw_bytes_checked(&merge_head_path) {
        ConfigReadOutcome::Bytes(b) => b,
        ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
        ConfigReadOutcome::MissingOrSkipped => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let token = line
            .split(|&b| b == b' ' || b == b'\t')
            .next()
            .unwrap_or(line);
        let Ok(hex) = std::str::from_utf8(token) else {
            return Err(TigError::Security(
                "Untrusted repository MERGE_HEAD contains non-UTF-8 entry".to_string(),
            ));
        };
        if (hex.len() != 40 && hex.len() != 64) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TigError::Security(format!(
                "Untrusted repository MERGE_HEAD contains invalid object id '{hex}'"
            )));
        }
        out.push(hex.to_ascii_lowercase());
        if out.len() > MAX_MERGE_HEAD_PARENTS {
            return Err(TigError::Security(format!(
                "Untrusted repository MERGE_HEAD exceeds maximum safe parent count ({MAX_MERGE_HEAD_PARENTS})"
            )));
        }
    }
    Ok(out)
}

/// Validates ancestor tree diffs along `path`'s blame history before spawning Tier-2 CLI
/// `git blame --porcelain` so ancestor commits, merge parents, rename chains, or direct calls
/// to [`crate::blame::compute_blame_via_cli`] cannot trigger exponential tree-DAG bomb OOM/hangs
/// inside C Git's `find_rename` -> `diff_tree_oid`.
pub(crate) fn verify_blame_cli_history_tree_dags_nonblocking(
    cwd: &Path,
    commit_oid: Option<gix::ObjectId>,
    clean_path: &str,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    const MAX_CLI_BLAME_COMMITS: usize = 2_000_000;
    const MAX_CLI_BLAME_DIFF_EDGES: usize = 100_000;
    const MAX_COMMIT_OBJ_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_RENAME_CANDIDATES: usize = 256;

    cancel.check_cancelled()?;
    let mut sec_err = None;
    let meta = discover_git_metadata_dirs_with_watched(cwd, &mut sec_err);
    if let Some(msg) = sec_err {
        return Err(TigError::Security(msg));
    }
    let Some(git_dir) = meta.dirs.last().cloned().or(meta.primary_repo_dir.clone()) else {
        return Ok(());
    };
    let mut common_dirs =
        resolve_common_dir_candidates_for_index(&git_dir).map_err(TigError::Security)?;
    if let Some(ref primary) = meta.primary_repo_dir
        && !common_dirs.contains(primary)
    {
        common_dirs.push(primary.clone());
    }
    let common_dir = common_dirs
        .iter()
        .find(|d| d.join("objects").is_dir())
        .cloned()
        .or_else(|| meta.primary_repo_dir.clone())
        .unwrap_or_else(|| git_dir.clone());
    let mut obj_dirs = Vec::new();
    for cd in expand_with_precomposed_paths(&common_dirs) {
        for od in
            verify_objects_and_alternates_nonblocking(&git_dir, &cd).map_err(TigError::Security)?
        {
            if !obj_dirs.contains(&od) {
                obj_dirs.push(od);
            }
        }
    }

    // Resolve `clean_path` relative to the repository worktree root when `cwd` is a subdirectory.
    let effective_rel_bytes: Vec<u8> = if let Some(ref wt_root) = meta.repo_worktree_root
        && let (Ok(wt_canon), Ok(cwd_canon)) = (wt_root.canonicalize(), cwd.canonicalize())
        && let Ok(prefix) = cwd_canon.strip_prefix(&wt_canon)
        && !prefix.as_os_str().is_empty()
    {
        let joined = prefix.join(clean_path);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            joined.as_os_str().as_bytes().to_vec()
        }
        #[cfg(not(unix))]
        {
            joined.to_string_lossy().replace('\\', "/").into_bytes()
        }
    } else {
        clean_path.as_bytes().to_vec()
    };

    let gix_repo = gix::open_opts(
        &git_dir,
        crate::discovery::isolated_hardened_open_options().open_path_as_is(true),
    )
    .ok();
    let is_reftable = git_dir.join("reftable").symlink_metadata().is_ok()
        || common_dirs
            .iter()
            .any(|cd| cd.join("reftable").symlink_metadata().is_ok());

    let start_commit = match commit_oid {
        Some(cid) => cid,
        None => {
            if let Some(ref repo) = gix_repo
                && !is_reftable
            {
                match resolve_head_commit_oid_nonblocking(repo, &obj_dirs)? {
                    Some(cid) => cid,
                    None => return Ok(()),
                }
            } else {
                let Some(verified) =
                    resolve_head_commit_and_tree_for_work_dir_header_first(cwd, &obj_dirs, cancel)?
                else {
                    return Ok(());
                };
                let hex = verified.commit_hex.as_str();
                if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    // SHA-256 repository: walk reachable commit headers from HEAD (plus any
                    // `.git/MERGE_HEAD` parents appended by C Git worktree blame) with no
                    // pathspecs (zero tree expansion) and memoize-validate every reachable tree
                    // DAG via isolated `git cat-file` before `git blame` runs.
                    const MAX_SHA256_BLAME_COMMITS: usize = 500_000;
                    let merge_heads = read_merge_head_hexes_nonblocking(&git_dir)?;
                    for mh in &merge_heads {
                        if mh.len() != 64 {
                            return Err(TigError::Security(format!(
                                "Untrusted SHA-256 repository MERGE_HEAD contains invalid hash '{mh}'"
                            )));
                        }
                    }
                    let mut rl = safe_git_command_metadata_only(cwd)?;
                    rl.args([
                        "rev-list",
                        &format!("--max-count={}", MAX_SHA256_BLAME_COMMITS + 1),
                        "--format=%T",
                        hex,
                    ]);
                    for mh in &merge_heads {
                        rl.arg(mh);
                    }
                    let rl_out = crate::status::run_command_cancellable(&mut rl, cancel)?;
                    if !rl_out.status.success() {
                        return Err(TigError::Security(
                            "Failed to enumerate SHA-256 commit history before CLI blame"
                                .to_string(),
                        ));
                    }
                    let mut commit_count = 0usize;
                    let mut tree_hexes: Vec<String> = Vec::new();
                    let mut seen_trees: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    for line in String::from_utf8_lossy(&rl_out.stdout).lines() {
                        let t = line.trim();
                        if t.starts_with("commit ") {
                            commit_count += 1;
                            if commit_count > MAX_SHA256_BLAME_COMMITS {
                                return Err(TigError::Security(format!(
                                    "Untrusted SHA-256 repository history exceeds safe CLI blame pre-validation budget ({MAX_SHA256_BLAME_COMMITS} commits)"
                                )));
                            }
                        } else if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                            let lower = t.to_ascii_lowercase();
                            if seen_trees.insert(lower.clone()) {
                                tree_hexes.push(lower);
                            }
                        }
                    }
                    let tree_refs: Vec<&str> = tree_hexes.iter().map(String::as_str).collect();
                    let require_present = !obj_dirs_have_promisor_pack(&obj_dirs);
                    verify_sha256_trees_dag_bounded_nonblocking_with_cancel(
                        &git_dir,
                        &common_dir,
                        &obj_dirs,
                        &tree_refs,
                        require_present,
                        cancel,
                    )?;
                    return Ok(());
                }
                match gix::ObjectId::from_hex(hex.as_bytes()) {
                    Ok(cid) => cid,
                    Err(_) => {
                        return Err(TigError::Security(format!(
                            "Untrusted repository HEAD^{{commit}} returned unexpected object id '{hex}'"
                        )));
                    }
                }
            }
        }
    };

    // Load shallow boundary commits non-blockingly so we stop at shallow roots like `git blame`.
    let mut shallow_set: std::collections::HashSet<gix::ObjectId> =
        std::collections::HashSet::new();
    for sdir in [&git_dir, &common_dir] {
        let sp = sdir.join("shallow");
        match read_raw_bytes_checked(&sp) {
            ConfigReadOutcome::Bytes(raw) => {
                for line in raw.split(|&b| b == b'\n' || b == b'\r') {
                    let trimmed = line.trim_ascii();
                    if let Ok(oid) = gix::ObjectId::from_hex(trimmed)
                        && oid.kind() == start_commit.kind()
                    {
                        shallow_set.insert(oid);
                    }
                }
            }
            ConfigReadOutcome::SecurityViolation(msg) => return Err(TigError::Security(msg)),
            ConfigReadOutcome::MissingOrSkipped => {}
        }
    }

    let fallback_odb = if gix_repo.is_none() {
        Some(open_hardened_fallback_odb(
            &common_dir.join("objects"),
            start_commit.kind(),
        )?)
    } else {
        None
    };
    let odb: &gix::odb::Handle = if let Some(ref repo) = gix_repo {
        &repo.objects
    } else if let Some(ref h) = fallback_odb {
        h
    } else {
        return Err(TigError::Security(
            "Failed to open repository ODB for CLI blame history validation".to_string(),
        ));
    };

    let Some(start_commit) = peel_oid_to_commit_bounded_with_odb(odb, &obj_dirs, start_commit)?
    else {
        return Ok(());
    };

    let has_loose_bucket = crate::blame::scan_loose_object_buckets(&obj_dirs);

    let read_commit_tree_and_parents =
        |cid: gix::ObjectId| -> Result<Option<(gix::ObjectId, Vec<gix::ObjectId>)>> {
            use gix::objs::{Find as _, FindHeader as _};
            if has_loose_bucket[usize::from(cid.as_bytes()[0])] {
                verify_loose_object_nonblocking(&obj_dirs, cid).map_err(TigError::Security)?;
            }
            match odb.try_header(&cid) {
                Ok(Some(hdr)) if hdr.kind == gix::objs::Kind::Commit => {
                    if hdr.size > MAX_COMMIT_OBJ_BYTES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository commit object {cid} exceeds maximum safe size ({MAX_COMMIT_OBJ_BYTES} bytes)"
                        )));
                    }
                }
                Ok(None) => return Ok(None),
                Ok(Some(_)) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository object {cid} referenced in commit history is not a commit"
                    )));
                }
                Err(e) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository commit object {cid} header could not be read safely: {e}"
                    )));
                }
            }
            let mut buf = Vec::new();
            let data = match odb.try_find(&cid, &mut buf) {
                Ok(Some(d)) if d.kind == gix::objs::Kind::Commit => d,
                Ok(None) => return Ok(None),
                Ok(Some(_)) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository object {cid} referenced in commit history is not a commit"
                    )));
                }
                Err(e) => {
                    return Err(TigError::Security(format!(
                        "Untrusted repository commit object {cid} could not be decoded safely: {e}"
                    )));
                }
            };
            let mut iter = gix::objs::CommitRefIter::from_bytes(data.data, cid.kind());
            let tree_id = iter.tree_id().map_err(|e| {
                TigError::Security(format!(
                    "Untrusted repository commit object {cid} is malformed: {e}"
                ))
            })?;
            let mut parents = Vec::new();
            for token in iter {
                match token {
                    Ok(gix::objs::commit::ref_iter::Token::Parent { id }) => {
                        parents.push(id);
                        if parents.len() > 256 {
                            return Err(TigError::Security(format!(
                                "Untrusted repository commit {cid} exceeds maximum safe parent count (256)"
                            )));
                        }
                    }
                    Ok(gix::objs::commit::ref_iter::Token::Author { .. }) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Ok(Some((tree_id, parents)))
        };

    let is_blameable_file_mode = |m: gix::objs::tree::EntryMode| {
        matches!(
            m.kind(),
            gix::objs::tree::EntryKind::Blob
                | gix::objs::tree::EntryKind::BlobExecutable
                | gix::objs::tree::EntryKind::Link
        )
    };
    let compatible_blame_entry = |entry_c: Option<(gix::objs::tree::EntryMode, gix::ObjectId)>,
                                  entry_p: Option<(gix::objs::tree::EntryMode, gix::ObjectId)>|
     -> Option<(gix::objs::tree::EntryMode, gix::ObjectId)> {
        let (pm, poid) = entry_p?;
        if !is_blameable_file_mode(pm) {
            return None;
        }
        if let Some((cm, _)) = entry_c
            && is_blameable_file_mode(cm)
            && (cm.kind() == gix::objs::tree::EntryKind::Link)
                != (pm.kind() == gix::objs::tree::EntryKind::Link)
        {
            return None;
        }
        Some((pm, poid))
    };

    let mut commit_cache: std::collections::HashMap<
        gix::ObjectId,
        (gix::ObjectId, Vec<gix::ObjectId>),
    > = std::collections::HashMap::new();
    let mut visited: std::collections::HashSet<(gix::ObjectId, Option<Vec<u8>>)> =
        std::collections::HashSet::new();
    let mut validated_edges: std::collections::HashSet<(gix::ObjectId, gix::ObjectId)> =
        std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<(gix::ObjectId, Option<Vec<u8>>)> =
        std::collections::VecDeque::new();
    let mut memo = TreeDagMemo::new();
    let mut primary_path_entry_cache: std::collections::HashMap<
        gix::ObjectId,
        Option<(gix::objs::tree::EntryMode, gix::ObjectId)>,
    > = std::collections::HashMap::new();
    let mut commits_walked = 0usize;
    let mut diff_edges_walked = 0usize;

    let init_state = (start_commit, Some(effective_rel_bytes.clone()));
    visited.insert(init_state.clone());
    queue.push_back(init_state);

    // Worktree blame (`commit_oid == None`) appends every commit in `<git_dir>/MERGE_HEAD` as an
    // additional parent of the fake working-tree commit (`blame.c:append_merge_parents`). Validate
    // each `MERGE_HEAD` tree directly (even if shallow/root) and enqueue wildcard ancestor walks.
    if commit_oid.is_none() {
        for mh_hex in read_merge_head_hexes_nonblocking(&git_dir)? {
            let raw_mh = gix::ObjectId::from_hex(mh_hex.as_bytes())
                .ok()
                .filter(|oid| oid.kind() == start_commit.kind())
                .ok_or_else(|| {
                    TigError::Security(format!(
                        "Untrusted repository MERGE_HEAD contains invalid hash '{mh_hex}'"
                    ))
                })?;
            let Some(mh_cid) = peel_oid_to_commit_bounded_with_odb(odb, &obj_dirs, raw_mh)? else {
                continue;
            };
            if let Some((mh_tree, mh_parents)) = read_commit_tree_and_parents(mh_cid)? {
                let mut mh_cum = 0u64;
                let _ = verify_tree_diff_dag_bounded_with_odb(
                    odb,
                    gix_repo.as_ref(),
                    Some(&obj_dirs),
                    None,
                    Some(mh_tree),
                    &mut memo,
                    &mut mh_cum,
                    cancel,
                )?;
                if commit_cache.len() < 65_536 {
                    commit_cache.insert(mh_cid, (mh_tree, mh_parents));
                }
                let mh_entry = lookup_path_in_tree_nonblocking(
                    odb,
                    &obj_dirs,
                    &has_loose_bucket,
                    mh_tree,
                    &effective_rel_bytes,
                )?;
                let mh_state = if compatible_blame_entry(None, mh_entry).is_some() {
                    (mh_cid, Some(effective_rel_bytes.clone()))
                } else {
                    (mh_cid, None)
                };
                if visited.insert(mh_state.clone()) {
                    queue.push_back(mh_state);
                }
            }
        }
    }

    while let Some((cid, path_opt)) = queue.pop_front() {
        cancel.check_cancelled()?;
        commits_walked += 1;
        if commits_walked > MAX_CLI_BLAME_COMMITS {
            return Err(TigError::Security(format!(
                "Untrusted repository CLI blame history pre-check exceeded safe commit budget ({MAX_CLI_BLAME_COMMITS})"
            )));
        }
        let (c_tree, parents) = if let Some(cached) = commit_cache.get(&cid) {
            cached.clone()
        } else {
            let Some(info) = read_commit_tree_and_parents(cid)? else {
                continue;
            };
            if commit_cache.len() < 65_536 {
                commit_cache.insert(cid, info.clone());
            }
            info
        };

        if let Some(cur_path) = path_opt {
            let is_primary_path = cur_path == effective_rel_bytes;
            let entry_c = if is_primary_path {
                if let Some(&cached) = primary_path_entry_cache.get(&c_tree) {
                    cached
                } else {
                    let looked = lookup_path_in_tree_nonblocking(
                        odb,
                        &obj_dirs,
                        &has_loose_bucket,
                        c_tree,
                        &cur_path,
                    )?;
                    if primary_path_entry_cache.len() < 250_000 {
                        primary_path_entry_cache.insert(c_tree, looked);
                    }
                    looked
                }
            } else {
                lookup_path_in_tree_nonblocking(
                    odb,
                    &obj_dirs,
                    &has_loose_bucket,
                    c_tree,
                    &cur_path,
                )?
            };
            let start_head_incompatible = cid == start_commit
                && match entry_c {
                    None => true,
                    Some((m, _)) if !is_blameable_file_mode(m) => true,
                    Some((m, _)) if commit_oid.is_none() => {
                        std::fs::symlink_metadata(cwd.join(clean_path)).is_ok_and(|meta| {
                            let wt_is_symlink = meta.file_type().is_symlink();
                            let head_is_symlink = m.kind() == gix::objs::tree::EntryKind::Link;
                            wt_is_symlink != head_is_symlink || (!wt_is_symlink && !meta.is_file())
                        })
                    }
                    Some(_) => false,
                };
            if start_head_incompatible {
                if commit_oid.is_some() {
                    return Ok(());
                }
                let mut local_cum = 0u64;
                let _ = verify_tree_diff_dag_bounded_with_odb(
                    odb,
                    gix_repo.as_ref(),
                    Some(&obj_dirs),
                    None,
                    Some(c_tree),
                    &mut memo,
                    &mut local_cum,
                    cancel,
                )?;
                // Worktree blame (`commit_oid == None`) on a renamed/new file (or a file
                // replacing a `040000` directory, `160000` gitlink, or mismatched symlink in
                // `HEAD`) can follow a rename to ANY file deleted between `HEAD` and the worktree
                // and then follow further renames into ancestor commits. Switch to wildcard
                // ancestor-diff validation from `start_commit` so every reachable `(P, C)` diff
                // edge is DAG-validated (unless `start_commit` is itself a shallow boundary).
                if !parents.is_empty() && !shallow_set.contains(&cid) {
                    let wildcard = (start_commit, None);
                    if visited.insert(wildcard.clone()) {
                        queue.push_back(wildcard);
                    }
                }
                continue;
            }
            if parents.is_empty() || shallow_set.contains(&cid) {
                continue;
            }

            let mut parent_infos = Vec::with_capacity(parents.len());
            let mut exact_match_parent: Option<gix::ObjectId> = None;
            for pid in parents {
                let p_tree = if let Some(cached) = commit_cache.get(&pid) {
                    cached.0
                } else {
                    let Some(info) = read_commit_tree_and_parents(pid)? else {
                        continue;
                    };
                    let pt = info.0;
                    if commit_cache.len() < 65_536 {
                        commit_cache.insert(pid, info);
                    }
                    pt
                };
                let raw_entry_p = if p_tree == c_tree {
                    entry_c
                } else if is_primary_path {
                    if let Some(&cached) = primary_path_entry_cache.get(&p_tree) {
                        cached
                    } else {
                        let looked = lookup_path_in_tree_nonblocking(
                            odb,
                            &obj_dirs,
                            &has_loose_bucket,
                            p_tree,
                            &cur_path,
                        )?;
                        if primary_path_entry_cache.len() < 250_000 {
                            primary_path_entry_cache.insert(p_tree, looked);
                        }
                        looked
                    }
                } else {
                    lookup_path_in_tree_nonblocking(
                        odb,
                        &obj_dirs,
                        &has_loose_bucket,
                        p_tree,
                        &cur_path,
                    )?
                };
                let entry_p = compatible_blame_entry(entry_c, raw_entry_p);
                if entry_c.is_some_and(|(m, _)| is_blameable_file_mode(m))
                    && entry_p == entry_c
                    && exact_match_parent.is_none()
                {
                    exact_match_parent = Some(pid);
                }
                parent_infos.push((pid, p_tree, entry_p));
            }

            if let Some(match_pid) = exact_match_parent {
                let next = (match_pid, Some(cur_path));
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
                continue;
            }

            for (pid, p_tree, entry_p) in parent_infos {
                if entry_p.is_some() {
                    let next = (pid, Some(cur_path.clone()));
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                } else {
                    if memo.len() > 250_000 {
                        memo.clear();
                    }
                    if validated_edges.insert((p_tree, c_tree)) {
                        diff_edges_walked += 1;
                        if diff_edges_walked > MAX_CLI_BLAME_DIFF_EDGES {
                            return Err(TigError::Security(format!(
                                "Untrusted repository CLI blame history pre-check exceeded safe tree-diff budget ({MAX_CLI_BLAME_DIFF_EDGES})"
                            )));
                        }
                        let mut edge_cum_bytes = 0u64;
                        let _ = verify_tree_diff_dag_bounded_with_odb(
                            odb,
                            gix_repo.as_ref(),
                            Some(&obj_dirs),
                            Some(p_tree),
                            Some(c_tree),
                            &mut memo,
                            &mut edge_cum_bytes,
                            cancel,
                        )?;
                    }
                    if let Some(deleted) = collect_deleted_blob_paths_bounded(
                        odb,
                        &obj_dirs,
                        p_tree,
                        c_tree,
                        MAX_RENAME_CANDIDATES,
                        cancel,
                    )? {
                        for old_path in deleted {
                            let next = (pid, Some(old_path));
                            if visited.insert(next.clone()) {
                                queue.push_back(next);
                            }
                        }
                    } else {
                        let next = (pid, None);
                        if visited.insert(next.clone()) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        } else {
            if parents.is_empty() || shallow_set.contains(&cid) {
                continue;
            }
            for pid in parents {
                let p_tree = if let Some(cached) = commit_cache.get(&pid) {
                    cached.0
                } else {
                    let Some(info) = read_commit_tree_and_parents(pid)? else {
                        continue;
                    };
                    let pt = info.0;
                    if commit_cache.len() < 65_536 {
                        commit_cache.insert(pid, info);
                    }
                    pt
                };
                if memo.len() > 250_000 {
                    memo.clear();
                }
                if validated_edges.insert((p_tree, c_tree)) {
                    diff_edges_walked += 1;
                    if diff_edges_walked > MAX_CLI_BLAME_DIFF_EDGES {
                        return Err(TigError::Security(format!(
                            "Untrusted repository CLI blame history pre-check exceeded safe tree-diff budget ({MAX_CLI_BLAME_DIFF_EDGES})"
                        )));
                    }
                    let mut edge_cum_bytes = 0u64;
                    let _ = verify_tree_diff_dag_bounded_with_odb(
                        odb,
                        gix_repo.as_ref(),
                        Some(&obj_dirs),
                        Some(p_tree),
                        Some(c_tree),
                        &mut memo,
                        &mut edge_cum_bytes,
                        cancel,
                    )?;
                }
                let next = (pid, None);
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
    }

    Ok(())
}

/// Validates a single tree object's expanded DAG size in `repo` before full-tree inflation
/// (`gix_index::State::from_tree`, `git status`, or submodule status).
pub(crate) fn verify_tree_dag_bounded_in_repo(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    obj_dirs: Option<&[PathBuf]>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    let owned_dirs = match obj_dirs {
        Some(_) => None,
        None => Some(
            verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
                .map_err(TigError::Security)?,
        ),
    };
    let effective_dirs = obj_dirs.or(owned_dirs.as_deref());
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    let _ = verify_tree_diff_dag_bounded_with_odb(
        &repo.objects,
        Some(repo),
        effective_dirs,
        None,
        Some(tree_id),
        &mut memo,
        &mut cumulative_obj_bytes,
        cancel,
    )?;
    Ok(())
}

/// Validates the expanded diff size between `old_tree_id` and `new_tree_id` in `repo`,
/// skipping unchanged subtrees in $O(1)$ while catching exponential DAG bombs in $O(|V| + |E|)$.
pub(crate) fn verify_tree_diff_dag_bounded_in_repo(
    repo: &gix::Repository,
    old_tree_id: gix::ObjectId,
    new_tree_id: gix::ObjectId,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Result<()> {
    if old_tree_id == new_tree_id {
        return Ok(());
    }
    let obj_dirs = verify_objects_and_alternates_nonblocking(repo.git_dir(), repo.common_dir())
        .map_err(TigError::Security)?;
    let mut memo = TreeDagMemo::new();
    let mut cumulative_obj_bytes = 0u64;
    let _ = verify_tree_diff_dag_bounded_with_odb(
        &repo.objects,
        Some(repo),
        Some(&obj_dirs),
        Some(old_tree_id),
        Some(new_tree_id),
        &mut memo,
        &mut cumulative_obj_bytes,
        cancel,
    )?;
    Ok(())
}
