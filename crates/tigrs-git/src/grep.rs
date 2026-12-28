// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Sandboxed `git grep` execution and bounded output parsing.
//!
//! Pins all output-shaping flags (`--no-color`, `--no-heading`, `--no-break`,
//! `--no-column`, `--no-textconv`, `--no-recurse-submodules`, `-n`, `-I`, `-z`) so user Git config cannot alter
//! the wire format, bounds stdout at 16 MiB and 20,000 matches, and strips terminal
//! control characters from matched paths and line text.

use std::io::Read as _;
use std::path::Path;
use tigrs_core::error::{Result, TigError};

/// Maximum stdout bytes buffered from a single `git grep` invocation (16 MiB).
pub const MAX_GREP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of parsed matches returned from a single `git grep` invocation.
pub const MAX_GREP_MATCHES: usize = 20_000;

/// A single repository text search match returned by `git grep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    /// Sanitized repository-relative path of the matched file for terminal display.
    pub path: String,
    /// Original unsanitized raw path bytes when they differ from `path.as_bytes()`.
    pub raw_path: Option<Box<[u8]>>,
    /// 1-based line number of the match.
    pub line_num: usize,
    /// Sanitized text content of the matched line.
    pub content: String,
}

impl GrepMatch {
    /// Returns the exact raw repository-relative path bytes for this match.
    #[must_use]
    pub fn raw_path_bytes(&self) -> &[u8] {
        self.raw_path.as_deref().unwrap_or(self.path.as_bytes())
    }

    /// Returns the exact repository-relative path as UTF-8, or `None` if the raw
    /// path contains non-UTF-8 bytes.
    #[must_use]
    pub fn exact_utf8_path(&self) -> Option<&str> {
        std::str::from_utf8(self.raw_path_bytes()).ok()
    }

    /// Returns `true` when [`Self::path`] is byte-exact and free of terminal control
    /// or `BiDi` override characters.
    #[must_use]
    pub fn has_exact_display_path(&self) -> bool {
        self.raw_path.is_none()
            && tigrs_core::ansi::strip_control_chars(&self.path) == self.path.as_str()
    }
}

/// Runs a sandboxed `git grep` in `work_dir` and returns sanitized [`GrepMatch`] entries.
///
/// # Errors
///
/// Returns [`TigError::Git`] or [`TigError::Security`] if the hardened `git` command cannot
/// be constructed, spawned, or fails with a non-match error exit code (`!= 0` and `!= 1`).
pub fn run_git_grep(pattern: &str, work_dir: Option<&Path>) -> Result<Vec<GrepMatch>> {
    run_git_grep_in_prefix(pattern, work_dir, None)
}

/// Runs a sandboxed `git grep` in `work_dir`, optionally scoped to a subdirectory `prefix`,
/// and returns sanitized [`GrepMatch`] entries with repo-root-relative paths (`--full-name`).
///
/// # Errors
///
/// Returns [`TigError::Git`] or [`TigError::Security`] if the hardened `git` command cannot
/// be constructed, spawned, or fails with a non-match error exit code (`!= 0` and `!= 1`).
pub fn run_git_grep_in_prefix(
    pattern: &str,
    work_dir: Option<&Path>,
    prefix: Option<&Path>,
) -> Result<Vec<GrepMatch>> {
    let dir = work_dir.unwrap_or_else(|| Path::new("."));
    let mut cmd = crate::path_security::safe_git_command(dir)?;
    cmd.args([
        "grep",
        "--no-color",
        "--no-heading",
        "--no-break",
        "--no-column",
        "--no-textconv",
        "--no-recurse-submodules",
        "--threads=1",
        "--full-name",
        "-n",
        "-I",
        "-z",
        "-e",
        pattern,
        "--",
    ]);
    if let Some(pfx) = prefix
        && !pfx.as_os_str().is_empty()
    {
        cmd.arg(pfx);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| TigError::Git(format!("Failed to run git grep: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (mut raw_stdout, raw_stderr) = std::thread::scope(|s| {
        let stderr_handle = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let mut bounded = (&mut err).take(4096);
                let _ = bounded.read_to_end(&mut buf);
                let _ = std::io::copy(&mut err, &mut std::io::sink());
            }
            buf
        });

        let mut out_buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            let mut bounded = (&mut out).take((MAX_GREP_OUTPUT_BYTES + 1) as u64);
            let _ = bounded.read_to_end(&mut out_buf);
        }
        if out_buf.len() > MAX_GREP_OUTPUT_BYTES {
            let _ = child.kill();
        }
        let err_buf = stderr_handle.join().unwrap_or_default();
        (out_buf, err_buf)
    });

    let truncated_output = raw_stdout.len() > MAX_GREP_OUTPUT_BYTES;
    if truncated_output {
        raw_stdout.truncate(MAX_GREP_OUTPUT_BYTES);
        // Trim back to the last complete newline-terminated record so we never decode a
        // mid-UTF-8 or partially truncated match line.
        if let Some(last_nl) = raw_stdout.iter().rposition(|&b| b == b'\n') {
            raw_stdout.truncate(last_nl + 1);
        } else {
            raw_stdout.clear();
        }
    }

    let status = child
        .wait()
        .map_err(|e| TigError::Git(format!("Failed to wait on git grep: {e}")))?;

    if !truncated_output && !status.success() && status.code() != Some(1) {
        let stderr = tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&raw_stderr))
            .into_owned();
        return Err(TigError::Git(format!("git grep failed: {stderr}")));
    }

    let (matches, unique_raw_paths) = parse_git_grep_output_bytes(&raw_stdout);
    crate::path_security::verify_grep_raw_paths_in_worktree(dir, &unique_raw_paths)?;
    Ok(matches)
}

/// Maximum byte length retained per matched line in [`GrepMatch::content`].
const MAX_GREP_LINE_BYTES: usize = 8 * 1024;

fn sanitize_grep_field(raw: &str, max_bytes: Option<usize>) -> String {
    let bounded = match max_bytes {
        Some(limit) if raw.len() > limit => &raw[..raw.floor_char_boundary(limit)],
        _ => raw,
    };
    let clean = tigrs_core::ansi::strip_control_chars(bounded);
    if clean.contains(['\n', '\r']) {
        clean.replace(['\n', '\r'], " ")
    } else {
        clean.into_owned()
    }
}

fn parse_git_grep_output_bytes(raw_stdout: &[u8]) -> (Vec<GrepMatch>, Vec<&[u8]>) {
    let mut matches = Vec::new();
    let mut seen_paths: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    let mut unique_raw_paths: Vec<&[u8]> = Vec::new();

    if raw_stdout.contains(&0) {
        let mut rest = raw_stdout;
        while !rest.is_empty() && matches.len() < MAX_GREP_MATCHES {
            let Some(nul1) = memchr::memchr(0, rest) else {
                break;
            };
            let raw_path = &rest[..nul1];
            let after_path = &rest[nul1 + 1..];
            let Some(nul2) = memchr::memchr(0, after_path) else {
                break;
            };
            let raw_line_num = &after_path[..nul2];
            let after_num = &after_path[nul2 + 1..];
            let (raw_content, next_rest) = match memchr::memchr(b'\n', after_num) {
                Some(nl) => (&after_num[..nl], &after_num[nl + 1..]),
                None => (after_num, &[][..]),
            };
            rest = next_rest;
            let raw_content = raw_content.strip_suffix(b"\r").unwrap_or(raw_content);
            if let Ok(line_num_str) = std::str::from_utf8(raw_line_num)
                && let Ok(line_num) = line_num_str.parse::<usize>()
                && !raw_path.is_empty()
            {
                if seen_paths.insert(raw_path) {
                    unique_raw_paths.push(raw_path);
                }
                let path_lossy = String::from_utf8_lossy(raw_path);
                let display_path = sanitize_grep_field(&path_lossy, None);
                let raw_path_opt =
                    (display_path.as_bytes() != raw_path).then(|| Box::<[u8]>::from(raw_path));
                let content_bounded = if raw_content.len() > MAX_GREP_LINE_BYTES + 4 {
                    &raw_content[..MAX_GREP_LINE_BYTES + 4]
                } else {
                    raw_content
                };
                let content_lossy = String::from_utf8_lossy(content_bounded);
                matches.push(GrepMatch {
                    path: display_path,
                    raw_path: raw_path_opt,
                    line_num,
                    content: sanitize_grep_field(&content_lossy, Some(MAX_GREP_LINE_BYTES)),
                });
            }
        }
        return (matches, unique_raw_paths);
    }

    for line in raw_stdout.split(|&b| b == b'\n') {
        if matches.len() >= MAX_GREP_MATCHES {
            break;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(c1) = memchr::memchr(b':', line) else {
            continue;
        };
        let raw_path = &line[..c1];
        let after_c1 = &line[c1 + 1..];
        let Some(c2) = memchr::memchr(b':', after_c1) else {
            continue;
        };
        let raw_line_num = &after_c1[..c2];
        let raw_content = &after_c1[c2 + 1..];
        if let Ok(line_num_str) = std::str::from_utf8(raw_line_num)
            && let Ok(line_num) = line_num_str.parse::<usize>()
            && !raw_path.is_empty()
        {
            if seen_paths.insert(raw_path) {
                unique_raw_paths.push(raw_path);
            }
            let path_lossy = String::from_utf8_lossy(raw_path);
            let display_path = sanitize_grep_field(&path_lossy, None);
            let raw_path_opt =
                (display_path.as_bytes() != raw_path).then(|| Box::<[u8]>::from(raw_path));
            let content_bounded = if raw_content.len() > MAX_GREP_LINE_BYTES + 4 {
                &raw_content[..MAX_GREP_LINE_BYTES + 4]
            } else {
                raw_content
            };
            let content_lossy = String::from_utf8_lossy(content_bounded);
            matches.push(GrepMatch {
                path: display_path,
                raw_path: raw_path_opt,
                line_num,
                content: sanitize_grep_field(&content_lossy, Some(MAX_GREP_LINE_BYTES)),
            });
        }
    }
    (matches, unique_raw_paths)
}

/// Parses `git grep -n -z` (or colon-delimited `git grep -n`) output into sanitized
/// [`GrepMatch`] entries.
#[must_use]
pub fn parse_git_grep_output(stdout: &str) -> Vec<GrepMatch> {
    let mut matches = Vec::new();
    if stdout.contains('\0') {
        let mut rest = stdout;
        while !rest.is_empty() && matches.len() < MAX_GREP_MATCHES {
            let Some((path, after_path)) = rest.split_once('\0') else {
                break;
            };
            let Some((line_num_str, after_num)) = after_path.split_once('\0') else {
                break;
            };
            let (content_raw, next_rest) = match after_num.split_once('\n') {
                Some((c, r)) => (c, r),
                None => (after_num, ""),
            };
            rest = next_rest;
            let content = content_raw.strip_suffix('\r').unwrap_or(content_raw);
            if let Ok(line_num) = line_num_str.parse::<usize>()
                && !path.is_empty()
            {
                let display_path = sanitize_grep_field(path, None);
                let raw_path = (display_path.as_bytes() != path.as_bytes())
                    .then(|| Box::<[u8]>::from(path.as_bytes()));
                matches.push(GrepMatch {
                    path: display_path,
                    raw_path,
                    line_num,
                    content: sanitize_grep_field(content, Some(MAX_GREP_LINE_BYTES)),
                });
            }
        }
        return matches;
    }

    for line in stdout.lines() {
        if matches.len() >= MAX_GREP_MATCHES {
            break;
        }
        let mut parts = line.splitn(3, ':');
        let Some(p) = parts.next() else { continue };
        let Some(ln) = parts.next().and_then(|s| s.parse::<usize>().ok()) else {
            continue;
        };
        let c = parts.next().unwrap_or_default();
        if !p.is_empty() {
            let display_path = sanitize_grep_field(p, None);
            let raw_path =
                (display_path.as_bytes() != p.as_bytes()).then(|| Box::<[u8]>::from(p.as_bytes()));
            matches.push(GrepMatch {
                path: display_path,
                raw_path,
                line_num: ln,
                content: sanitize_grep_field(c, Some(MAX_GREP_LINE_BYTES)),
            });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_git_grep_output_nul_and_colon() {
        let nul = "src/lib.rs\x0042\0let x = 1;\r\nsrc/evil\x1b[31m.rs\x007\0hello\x1b[2Jworld\n";
        let res = parse_git_grep_output(nul);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].path, "src/lib.rs");
        assert_eq!(res[0].line_num, 42);
        assert_eq!(res[0].content, "let x = 1;");
        assert_eq!(res[1].path, "src/evil.rs");
        assert_eq!(res[1].line_num, 7);
        assert_eq!(res[1].content, "helloworld");

        let colon = "src/main.rs:10:fn main() {}\n";
        let res2 = parse_git_grep_output(colon);
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0].path, "src/main.rs");
        assert_eq!(res2[0].line_num, 10);
        assert_eq!(res2[0].content, "fn main() {}");

        // Oversized minified match lines must be bounded to MAX_GREP_LINE_BYTES on a char boundary.
        let huge = format!("min.js\x001\0{}\n", "é".repeat(MAX_GREP_LINE_BYTES));
        let res3 = parse_git_grep_output(&huge);
        assert_eq!(res3.len(), 1);
        assert!(res3[0].content.len() <= MAX_GREP_LINE_BYTES);
    }

    #[test]
    fn test_parse_git_grep_output_edge_cases_and_match_cap() {
        // Malformed NUL records (missing second NUL, invalid line num, empty path) and missing trailing newline.
        let nul_edge = concat!(
            "\x001\0empty path skipped\n",
            "bad_num.rs\x00notanumber\0skip me\n",
            "ok.rs\x003\0last without newline"
        );
        let res = parse_git_grep_output(nul_edge);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].path, "ok.rs");
        assert_eq!(res[0].line_num, 3);
        assert_eq!(res[0].content, "last without newline");

        // Truncated NUL record missing second NUL terminates loop cleanly without panicking.
        let truncated = "a.rs\x001\0good\ndangling_only_one_nul\x0042";
        let res_trunc = parse_git_grep_output(truncated);
        assert_eq!(res_trunc.len(), 1);
        assert_eq!(res_trunc[0].path, "a.rs");

        // Colon-delimited edge cases: colons in content, malformed lines, empty path.
        let colon_edge = concat!(
            "no_colon_line\n",
            "only_one:colon\n",
            ":5:empty_path\n",
            "bad.rs:abc:non_numeric\n",
            "src/cfg.rs:12:key:value:extra\r\n"
        );
        let res_colon = parse_git_grep_output(colon_edge);
        assert_eq!(res_colon.len(), 1);
        assert_eq!(res_colon[0].path, "src/cfg.rs");
        assert_eq!(res_colon[0].line_num, 12);
        assert_eq!(res_colon[0].content, "key:value:extra");

        // Cap enforcement at MAX_GREP_MATCHES for both NUL and colon formats.
        let mut many_nul = String::with_capacity((MAX_GREP_MATCHES + 5) * 10);
        let mut many_colon = String::with_capacity((MAX_GREP_MATCHES + 5) * 10);
        for i in 1..=(MAX_GREP_MATCHES + 5) {
            use std::fmt::Write as _;
            let _ = writeln!(many_nul, "a.rs\x00{i}\0x");
            let _ = writeln!(many_colon, "a.rs:{i}:x");
        }
        assert_eq!(parse_git_grep_output(&many_nul).len(), MAX_GREP_MATCHES);
        assert_eq!(parse_git_grep_output(&many_colon).len(), MAX_GREP_MATCHES);
    }

    #[test]
    fn test_parse_git_grep_output_bytes_nul_and_colon_dedup_and_bounds() {
        // NUL format: duplicate paths collapse in `unique_raw_paths`, CRLF stripped, oversized bounded.
        let mut nul_bytes = Vec::new();
        nul_bytes.extend_from_slice(b"src/a.rs\x001\0first line\r\n");
        nul_bytes.extend_from_slice(b"src/a.rs\x002\0second line\n");
        nul_bytes.extend_from_slice(b"\x003\0empty path\n");
        nul_bytes.extend_from_slice(b"src/b.rs\0nan\0bad line\n");
        nul_bytes.extend_from_slice(b"src/b.rs\09\0");
        nul_bytes.extend_from_slice(&vec![b'z'; MAX_GREP_LINE_BYTES + 128]);
        nul_bytes.extend_from_slice(b"\n");
        nul_bytes.extend_from_slice(b"trailing_no_nul");

        let (matches, unique_paths) = parse_git_grep_output_bytes(&nul_bytes);
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0].content, "first line");
        assert_eq!(matches[1].content, "second line");
        assert_eq!(matches[2].path, "src/b.rs");
        assert_eq!(matches[2].line_num, 9);
        assert_eq!(matches[2].content.len(), MAX_GREP_LINE_BYTES);
        assert_eq!(unique_paths, vec![&b"src/a.rs"[..], &b"src/b.rs"[..]]);

        // Colon-delimited fallback in byte parser (no NUL bytes present).
        let mut colon_bytes = Vec::new();
        colon_bytes.extend_from_slice(b"skip_no_colon\n");
        colon_bytes.extend_from_slice(b"only:one\n");
        colon_bytes.extend_from_slice(b":4:empty_path\n");
        colon_bytes.extend_from_slice(b"src/c.rs:bad:line\n");
        colon_bytes.extend_from_slice(b"src/c.rs:10:val:with:colons\r\n");
        colon_bytes.extend_from_slice(b"src/c.rs:11:");
        colon_bytes.extend_from_slice(&vec![b'q'; MAX_GREP_LINE_BYTES + 64]);
        colon_bytes.push(b'\n');

        let (c_matches, c_paths) = parse_git_grep_output_bytes(&colon_bytes);
        assert_eq!(c_matches.len(), 2);
        assert_eq!(c_matches[0].path, "src/c.rs");
        assert_eq!(c_matches[0].line_num, 10);
        assert_eq!(c_matches[0].content, "val:with:colons");
        assert_eq!(c_matches[1].line_num, 11);
        assert_eq!(c_matches[1].content.len(), MAX_GREP_LINE_BYTES);
        assert_eq!(c_paths, vec![&b"src/c.rs"[..]]);
    }

    #[test]
    fn test_run_git_grep_matches_no_match_binary_dash_pattern_invalid_regex_and_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Grep Tester"]);
        run(&["config", "user.email", "grep@example.com"]);

        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(
            root.join("root.txt"),
            "alpha NEEDLE\n-dash-pattern here\n\x1b[31mNEEDLE_ANSI\x1b[0m\n",
        )
        .unwrap();
        std::fs::write(root.join("sub/inner.txt"), "inside sub NEEDLE\n").unwrap();
        std::fs::write(root.join("binary.dat"), b"NEEDLE\x00binary_payload\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        // 1. Standard grep finds text matches, skips binary (-I), and strips ANSI sequences.
        let matches = run_git_grep("NEEDLE", Some(root)).expect("run_git_grep");
        assert_eq!(matches.len(), 3);
        assert!(
            matches.iter().all(|m| m.path != "binary.dat"),
            "binary files must be skipped by -I: {matches:?}"
        );
        let ansi_match = matches
            .iter()
            .find(|m| m.path == "root.txt" && m.line_num == 3)
            .expect("line 3 match");
        assert_eq!(ansi_match.content, "NEEDLE_ANSI");

        // 2. Exit code 1 (no matches) returns Ok(empty) rather than an error.
        let empty = run_git_grep("DEFINITELY_ABSENT_TOKEN_XYZ", Some(root))
            .expect("no-match must succeed with empty vec");
        assert!(empty.is_empty());

        // 3. Pattern starting with '-' is safely passed after `-e`.
        let dash = run_git_grep("-dash-pattern", Some(root)).expect("dash-prefixed pattern");
        assert_eq!(dash.len(), 1);
        assert_eq!(dash[0].path, "root.txt");
        assert_eq!(dash[0].line_num, 2);

        // 4. Invalid regex pattern fails with TigError::Git (exit code != 0 and != 1).
        let err = run_git_grep("[unclosed_bracket", Some(root))
            .expect_err("invalid regex must return error");
        assert!(matches!(err, TigError::Git(_)), "got: {err:?}");

        // 5. Prefix scoping limits results to `sub` while preserving repo-root-relative paths.
        let scoped = run_git_grep_in_prefix("NEEDLE", Some(root), Some(Path::new("sub")))
            .expect("prefix grep");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].path, "sub/inner.txt");
        assert_eq!(scoped[0].line_num, 1);

        // 6. Empty prefix behaves identically to repo-wide grep.
        let empty_pfx =
            run_git_grep_in_prefix("NEEDLE", Some(root), Some(Path::new(""))).expect("empty pfx");
        assert_eq!(empty_pfx.len(), 3);
    }

    #[test]
    fn test_grep_match_raw_path_helpers_for_clean_ansi_and_non_utf8() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"src/clean.rs\x001\0ok\n");
        raw.extend_from_slice(b"src/\x1b[31mapp.rs\x002\0ansi\n");
        raw.extend_from_slice(b"note_\x80.txt\x003\0nonutf8\n");

        let (matches, _) = parse_git_grep_output_bytes(&raw);
        assert_eq!(matches.len(), 3);

        assert_eq!(matches[0].path, "src/clean.rs");
        assert_eq!(matches[0].raw_path, None);
        assert_eq!(matches[0].raw_path_bytes(), b"src/clean.rs");
        assert_eq!(matches[0].exact_utf8_path(), Some("src/clean.rs"));
        assert!(matches[0].has_exact_display_path());

        assert_eq!(matches[1].path, "src/app.rs");
        assert_eq!(matches[1].raw_path_bytes(), b"src/\x1b[31mapp.rs");
        assert_eq!(matches[1].exact_utf8_path(), Some("src/\x1b[31mapp.rs"));
        assert!(!matches[1].has_exact_display_path());

        assert_eq!(matches[2].path, "note_\u{FFFD}.txt");
        assert_eq!(matches[2].raw_path_bytes(), b"note_\x80.txt");
        assert_eq!(matches[2].exact_utf8_path(), None);
        assert!(!matches[2].has_exact_display_path());

        // Colon-delimited parser preserves raw_path for control chars too.
        let colon = parse_git_grep_output("src/\x1b[31mapp.rs:5:hit\n");
        assert_eq!(colon.len(), 1);
        assert_eq!(colon[0].path, "src/app.rs");
        assert_eq!(colon[0].exact_utf8_path(), Some("src/\x1b[31mapp.rs"));
        assert!(!colon[0].has_exact_display_path());
    }

    #[test]
    fn test_colon_utf8_4byte_boundary_no_spurious_fffd_and_parser_caps() {
        // 4-byte UTF-8 character straddling `MAX_GREP_LINE_BYTES` (starting at 8189 -> 8189..8193)
        // must be dropped cleanly at `floor_char_boundary(8192)` without emitting `\u{FFFD}`.
        let mut line_8189 = Vec::with_capacity(MAX_GREP_LINE_BYTES + 32);
        line_8189.extend_from_slice(b"src/a.rs:1:");
        line_8189.resize(line_8189.len() + (MAX_GREP_LINE_BYTES - 3), b'a');
        line_8189.extend_from_slice("\u{1F600}tail\n".as_bytes());
        let (parsed_drop, _) = parse_git_grep_output_bytes(&line_8189);
        assert_eq!(parsed_drop.len(), 1);
        assert_eq!(parsed_drop[0].content.len(), MAX_GREP_LINE_BYTES - 3);
        assert!(!parsed_drop[0].content.contains('\u{FFFD}'));

        // 4-byte UTF-8 character ending exactly at `MAX_GREP_LINE_BYTES` (8188..8192) is retained.
        let mut line_8188 = Vec::with_capacity(MAX_GREP_LINE_BYTES + 32);
        line_8188.extend_from_slice(b"src/a.rs:2:");
        line_8188.resize(line_8188.len() + (MAX_GREP_LINE_BYTES - 4), b'b');
        line_8188.extend_from_slice("\u{1F600}tail\n".as_bytes());
        let (parsed_keep, _) = parse_git_grep_output_bytes(&line_8188);
        assert_eq!(parsed_keep.len(), 1);
        assert_eq!(parsed_keep[0].content.len(), MAX_GREP_LINE_BYTES);
        assert!(parsed_keep[0].content.ends_with('\u{1F600}'));
        assert!(!parsed_keep[0].content.contains('\u{FFFD}'));

        // Truncated NUL record (missing second NUL) and trailing NUL record without newline.
        let (truncated_nul, _) = parse_git_grep_output_bytes(b"src/a.rs\x0012");
        assert!(truncated_nul.is_empty());

        let (no_nl_nul, unique) = parse_git_grep_output_bytes(b"src/a.rs\x0012\x00hello");
        assert_eq!(no_nl_nul.len(), 1);
        assert_eq!(no_nl_nul[0].content, "hello");
        assert_eq!(unique, vec![&b"src/a.rs"[..]]);

        // String NUL parser stops cleanly on trailing fragment without a NUL separator.
        let str_trailing = parse_git_grep_output("src/a.rs\x001\x00hi\ntrailing_without_nul");
        assert_eq!(str_trailing.len(), 1);
        assert_eq!(str_trailing[0].content, "hi");

        // Colon-delimited byte parser enforces `MAX_GREP_MATCHES`.
        let many_lines = b"a:1:x\n".repeat(MAX_GREP_MATCHES + 5);
        let (capped, unique_capped) = parse_git_grep_output_bytes(&many_lines);
        assert_eq!(capped.len(), MAX_GREP_MATCHES);
        assert_eq!(unique_capped, vec![&b"a"[..]]);
    }
}
