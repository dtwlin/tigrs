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
    /// Repository-relative path of the matched file.
    pub path: String,
    /// 1-based line number of the match.
    pub line_num: usize,
    /// Sanitized text content of the matched line.
    pub content: String,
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
                let content_bounded = if raw_content.len() > MAX_GREP_LINE_BYTES + 4 {
                    &raw_content[..MAX_GREP_LINE_BYTES + 4]
                } else {
                    raw_content
                };
                let content_lossy = String::from_utf8_lossy(content_bounded);
                matches.push(GrepMatch {
                    path: sanitize_grep_field(&path_lossy, None),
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
            let content_bounded = if raw_content.len() > MAX_GREP_LINE_BYTES {
                &raw_content[..MAX_GREP_LINE_BYTES]
            } else {
                raw_content
            };
            let content_lossy = String::from_utf8_lossy(content_bounded);
            matches.push(GrepMatch {
                path: sanitize_grep_field(&path_lossy, None),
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
                matches.push(GrepMatch {
                    path: sanitize_grep_field(path, None),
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
            matches.push(GrepMatch {
                path: sanitize_grep_field(p, None),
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
}
