// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Git-compatible unified patch text generation.
//!
//! This module renders a [`CommitDiff`] into the exact byte sequence that
//! `git diff-tree -p` produces. It lives in `tigrs-git` rather than the UI
//! layer for two reasons: patch syntax is a Git concern, not a presentation
//! concern, and keeping it here lets the differential test harness compare
//! against upstream Git without going through a terminal.
//!
//! The rules encoded below are subtle and were each established by diffing
//! against real Git output rather than from the documentation:
//!
//! - The `index` line carries a mode suffix only when the mode is unchanged.
//!   For additions and deletions the mode appears on its own `new file mode` /
//!   `deleted file mode` line instead, and a pure mode change uses
//!   `old mode` / `new mode` lines.
//! - A hunk range omits the `,count` suffix when the count is exactly 1.
//! - An empty side is rendered as `-0,0` / `+0,0`.
//! - `\ No newline at end of file` follows the final line of a side whose blob
//!   does not end in a newline.

use crate::diff::{CommitDiff, DiffLineKind, FileChangeStatus, FileDiff};
use std::fmt::Write as _;

/// Controls how object IDs are abbreviated in `index` lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexAbbrev {
    /// Emit the complete 40- (or 64-) character hex ID, matching
    /// `git diff --full-index`. Used by the differential harness because it is
    /// deterministic and free of Git's repo-size-dependent abbreviation logic.
    Full,
    /// Truncate to `n` hex characters for compact display.
    Chars(usize),
}

/// Renders the unified patch body of a commit diff exactly as Git would.
///
/// The output covers only the patch itself, starting at the first
/// `diff --git` line. Commit metadata headers are the caller's concern.
pub fn format_patch(diff: &CommitDiff, abbrev: IndexAbbrev) -> String {
    let mut out = String::new();
    for file in &diff.files {
        format_file_patch(&mut out, file, abbrev);
    }
    out
}

/// Renders the patch for a single file into `out`.
fn format_file_patch(out: &mut String, file: &FileDiff, abbrev: IndexAbbrev) {
    let old_bytes = file.raw_old_path_bytes();
    let new_bytes = file.raw_path_bytes();

    // Git quotes paths containing unusual bytes using C-style escaping.
    let mut a_prefixed = Vec::with_capacity(2 + old_bytes.len());
    a_prefixed.extend_from_slice(b"a/");
    a_prefixed.extend_from_slice(old_bytes);
    let mut b_prefixed = Vec::with_capacity(2 + new_bytes.len());
    b_prefixed.extend_from_slice(b"b/");
    b_prefixed.extend_from_slice(new_bytes);

    let _ = writeln!(
        out,
        "diff --git {} {}",
        quote_path_bytes(&a_prefixed),
        quote_path_bytes(&b_prefixed)
    );

    let mode_changed = matches!((file.old_mode, file.new_mode), (Some(o), Some(n)) if o != n);

    match &file.status {
        FileChangeStatus::Added => {
            if let Some(mode) = file.new_mode {
                let _ = writeln!(out, "new file mode {mode:06o}");
            }
        }
        FileChangeStatus::Deleted => {
            if let Some(mode) = file.old_mode {
                let _ = writeln!(out, "deleted file mode {mode:06o}");
            }
        }
        FileChangeStatus::Renamed { similarity_pct, .. } => {
            emit_mode_change(out, file, mode_changed);
            let _ = writeln!(out, "similarity index {similarity_pct}%");
            let _ = writeln!(out, "rename from {}", quote_path_bytes(old_bytes));
            let _ = writeln!(out, "rename to {}", quote_path_bytes(new_bytes));
        }
        FileChangeStatus::Copied { similarity_pct, .. } => {
            emit_mode_change(out, file, mode_changed);
            let _ = writeln!(out, "similarity index {similarity_pct}%");
            let _ = writeln!(out, "copy from {}", quote_path_bytes(old_bytes));
            let _ = writeln!(out, "copy to {}", quote_path_bytes(new_bytes));
        }
        FileChangeStatus::Modified | FileChangeStatus::TypeChanged => {
            emit_mode_change(out, file, mode_changed);
        }
    }

    // A pure mode change with identical content produces no index line at all.
    let content_changed = file.old_id != file.new_id;
    if content_changed {
        emit_index_line(out, file, abbrev, mode_changed);
    }

    // Derive side presence from semantic file status rather than `old_id`/`new_id` so synthetic
    // working-tree diffs (untracked files, unmerged `diff --cc` entries where OIDs are absent)
    // still emit real `a/<path>` / `b/<path>` headers instead of `/dev/null`.
    let old_present = !matches!(file.status, FileChangeStatus::Added);
    let new_present = !matches!(file.status, FileChangeStatus::Deleted);

    if file.is_binary {
        // `Binary files ... differ` never uses tab disambiguation.
        let _ = writeln!(
            out,
            "Binary files {} and {} differ",
            side_bytes(b'a', old_bytes, old_present, false),
            side_bytes(b'b', new_bytes, new_present, false)
        );
        return;
    }

    if file.hunks.is_empty() {
        return;
    }

    let _ = writeln!(
        out,
        "--- {}",
        side_bytes(b'a', old_bytes, old_present, true)
    );
    let _ = writeln!(
        out,
        "+++ {}",
        side_bytes(b'b', new_bytes, new_present, true)
    );

    for hunk in &file.hunks {
        match &hunk.func_context {
            Some(ctx) if !ctx.is_empty() => {
                let _ = writeln!(
                    out,
                    "@@ -{} +{} @@ {ctx}",
                    range(hunk.old_start, hunk.old_len),
                    range(hunk.new_start, hunk.new_len)
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "@@ -{} +{} @@",
                    range(hunk.old_start, hunk.old_len),
                    range(hunk.new_start, hunk.new_len)
                );
            }
        }
        for line in &hunk.lines {
            let prefix = match line.kind {
                DiffLineKind::Context => ' ',
                DiffLineKind::Add => '+',
                DiffLineKind::Remove => '-',
            };
            let _ = writeln!(out, "{prefix}{}", line.content);
            if line.no_newline_at_eof {
                let _ = writeln!(out, "\\ No newline at end of file");
            }
        }
    }
}

/// Emits `old mode` / `new mode` lines when a mode changed in place.
fn emit_mode_change(out: &mut String, file: &FileDiff, mode_changed: bool) {
    if !mode_changed {
        return;
    }
    if let (Some(old), Some(new)) = (file.old_mode, file.new_mode) {
        let _ = writeln!(out, "old mode {old:06o}");
        let _ = writeln!(out, "new mode {new:06o}");
    }
}

/// Emits the `index <old>..<new>[ mode]` line.
fn emit_index_line(out: &mut String, file: &FileDiff, abbrev: IndexAbbrev, mode_changed: bool) {
    let hex_len = file
        .old_id
        .or(file.new_id)
        .map_or(40, |id| id.to_hex().to_string().len());
    let null = "0".repeat(hex_len);

    let fmt_id = |id: Option<gix::ObjectId>| -> String {
        let full = id.map_or_else(|| null.clone(), |i| i.to_hex().to_string());
        match abbrev {
            IndexAbbrev::Full => full,
            IndexAbbrev::Chars(n) => full.chars().take(n.min(full.len())).collect(),
        }
    };

    // Git appends the mode only when both sides share it. Additions, deletions
    // and mode changes carry the mode on a dedicated line instead.
    let suffix = if mode_changed {
        String::new()
    } else {
        match (file.old_mode, file.new_mode) {
            (Some(o), Some(n)) if o == n => format!(" {n:06o}"),
            _ => String::new(),
        }
    };

    let _ = writeln!(
        out,
        "index {}..{}{}",
        fmt_id(file.old_id),
        fmt_id(file.new_id),
        suffix
    );
}

/// Formats a hunk range.
///
/// Two Git conventions are encoded here. A unit count is omitted entirely
/// (`@@ -1 +1 @@`), and an empty range is anchored to the line *before* the
/// insertion point, so a file created from nothing reads `-0,0` rather than
/// `-1,0`. `gix` reports the insertion point itself, hence the decrement.
pub(crate) fn range(start: u32, len: u32) -> String {
    match len {
        0 => format!("{},0", start.saturating_sub(1)),
        1 => format!("{start}"),
        _ => format!("{start},{len}"),
    }
}

/// Applies Git's C-style quoting to paths containing control or non-ASCII bytes.
///
/// Git leaves ordinary paths untouched and wraps anything requiring escapes in
/// double quotes, so the quoting decision must be made on the whole path.
#[cfg(test)]
pub(crate) fn quote_path(path: &str) -> String {
    quote_path_bytes(path.as_bytes())
}

/// Applies Git's C-style quoting to raw path bytes.
pub(crate) fn quote_path_bytes(path: &[u8]) -> String {
    let needs_quote = path
        .iter()
        .any(|&b| b < 0x20 || b == b'"' || b == b'\\' || b >= 0x7f);
    if !needs_quote && let Ok(s) = std::str::from_utf8(path) {
        return s.to_string();
    }

    let mut out = String::with_capacity(path.len() + 2);
    out.push('"');
    for &b in path {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            other => {
                let _ = write!(out, "\\{other:03o}");
            }
        }
    }
    out.push('"');
    out
}

/// Formats one side of a `---` / `+++` header from raw path bytes.
pub(crate) fn side_bytes(prefix: u8, path: &[u8], present: bool, tab_disambiguate: bool) -> String {
    if !present {
        return "/dev/null".to_string();
    }
    let mut raw = Vec::with_capacity(path.len() + 2);
    raw.push(prefix);
    raw.push(b'/');
    raw.extend_from_slice(path);
    let quoted = quote_path_bytes(&raw);
    if tab_disambiguate && raw.contains(&b' ') {
        format!("{quoted}\t")
    } else {
        quoted
    }
}

/// Unquotes a Git diff header path (handling C-style quotes/octal escapes and trailing tab suffixes)
/// and strips `a/` or `b/` prefix if `strip_ab_prefix` is true.
pub(crate) fn unquote_c_path_bytes(input: &[u8], strip_ab_prefix: bool) -> Vec<u8> {
    let trimmed = input.strip_suffix(b"\r").unwrap_or(input);
    // Git appends a trailing `\t` disambiguator on `---`/`+++` headers whenever the path
    // contains a space, even when the path is C-quoted (literal tabs inside quotes are
    // always escaped as `\t`, so a raw `0x09` byte can never appear inside `"..."`).
    let without_tab = trimmed.split(|&b| b == b'\t').next().unwrap_or(trimmed);
    let mut out =
        if without_tab.len() >= 2 && without_tab.starts_with(b"\"") && without_tab.ends_with(b"\"")
        {
            let inner = &without_tab[1..without_tab.len() - 1];
            let mut buf = Vec::with_capacity(inner.len());
            let mut i = 0;
            while i < inner.len() {
                if inner[i] == b'\\' && i + 1 < inner.len() {
                    i += 1;
                    match inner[i] {
                        b'\\' => buf.push(b'\\'),
                        b'"' => buf.push(b'"'),
                        b'n' => buf.push(b'\n'),
                        b't' => buf.push(b'\t'),
                        b'r' => buf.push(b'\r'),
                        b'a' => buf.push(0x07),
                        b'b' => buf.push(0x08),
                        b'f' => buf.push(0x0c),
                        b'v' => buf.push(0x0b),
                        d @ b'0'..=b'7' => {
                            let mut val = u16::from(d - b'0');
                            for _ in 0..2 {
                                if i + 1 < inner.len() && (b'0'..=b'7').contains(&inner[i + 1]) {
                                    i += 1;
                                    val = (val * 8) + u16::from(inner[i] - b'0');
                                } else {
                                    break;
                                }
                            }
                            buf.push((val & 0xff) as u8);
                        }
                        other => buf.push(other),
                    }
                } else {
                    buf.push(inner[i]);
                }
                i += 1;
            }
            buf
        } else {
            without_tab.to_vec()
        };

    if strip_ab_prefix && out.len() >= 2 && (out.starts_with(b"a/") || out.starts_with(b"b/")) {
        out.drain(..2);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{DiffHunk, DiffSummaryStats, HunkLine};
    use gix::ObjectId;
    use std::sync::Arc;

    fn oid(byte: u8) -> ObjectId {
        ObjectId::from_bytes_or_panic(&[byte; 20])
    }

    fn base_diff(files: Vec<FileDiff>) -> CommitDiff {
        CommitDiff {
            is_shallow: false,
            commit_id: oid(1),
            parent_ids: vec![],
            author_name: Arc::from("A"),
            author_email: Arc::from("a@example.com"),
            author_date: String::new(),
            committer_name: Arc::from("A"),
            committer_email: Arc::from("a@example.com"),
            committer_date: String::new(),
            title: Arc::from("t"),
            body: None,
            files,
            stats: DiffSummaryStats::default(),
            synthetic_kind: None,
        }
    }

    #[test]
    fn test_hunk_range_omits_unit_count() {
        assert_eq!(range(5, 1), "5");
        assert_eq!(range(5, 3), "5,3");
        assert_eq!(range(0, 0), "0,0");
    }

    #[test]
    fn test_index_line_carries_mode_only_when_unchanged() {
        let modified = FileDiff {
            path: "f".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid(1)),
            new_id: Some(oid(2)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 0,
            deletions: 0,
            hunks: vec![],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![modified]), IndexAbbrev::Chars(7));
        assert!(out.contains("index 0101010..0202020 100644"), "{out}");

        let mode_change = FileDiff {
            path: "f".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid(1)),
            new_id: Some(oid(2)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_755),
            is_binary: false,
            additions: 0,
            deletions: 0,
            hunks: vec![],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![mode_change]), IndexAbbrev::Chars(7));
        assert!(out.contains("old mode 100644"), "{out}");
        assert!(out.contains("new mode 100755"), "{out}");
        assert!(
            !out.contains("index 0101010..0202020 100644"),
            "mode must not repeat on index line: {out}"
        );
    }

    #[test]
    fn test_added_file_has_no_mode_on_index_line() {
        let added = FileDiff {
            path: "f".to_string(),
            status: FileChangeStatus::Added,
            old_id: None,
            new_id: Some(oid(2)),
            old_mode: None,
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 0,
            deletions: 0,
            hunks: vec![],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![added]), IndexAbbrev::Chars(7));
        assert!(out.contains("new file mode 100644"), "{out}");
        assert!(out.contains("index 0000000..0202020\n"), "{out}");
    }

    #[test]
    fn test_pure_mode_change_emits_no_index_line() {
        let chmod = FileDiff {
            path: "f".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid(3)),
            new_id: Some(oid(3)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_755),
            is_binary: false,
            additions: 0,
            deletions: 0,
            hunks: vec![],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![chmod]), IndexAbbrev::Full);
        assert!(out.contains("old mode 100644"), "{out}");
        assert!(!out.contains("index "), "{out}");
    }

    #[test]
    fn test_no_newline_marker_is_emitted() {
        let f = FileDiff {
            path: "f".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid(1)),
            new_id: Some(oid(2)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 1,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 1,
                func_context: None,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "old".to_string(),
                        no_newline_at_eof: true,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "new".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![f]), IndexAbbrev::Full);
        assert!(
            out.contains("-old\n\\ No newline at end of file\n+new\n"),
            "{out}"
        );
        assert!(out.contains("@@ -1 +1 @@"), "{out}");
    }

    #[test]
    fn test_binary_file_rendering() {
        let f = FileDiff {
            path: "img.png".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(oid(1)),
            new_id: Some(oid(2)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: true,
            additions: 0,
            deletions: 0,
            hunks: vec![],
            ..Default::default()
        };
        let out = format_patch(&base_diff(vec![f]), IndexAbbrev::Full);
        assert!(
            out.contains("Binary files a/img.png and b/img.png differ"),
            "{out}"
        );
    }

    #[test]
    fn test_path_quoting() {
        assert_eq!(quote_path("normal/path.rs"), "normal/path.rs");
        assert_eq!(quote_path("with space.rs"), "with space.rs");
        assert!(quote_path("tab\there").starts_with('"'));
        assert_eq!(quote_path("quote\"x"), "\"quote\\\"x\"");
    }

    #[test]
    fn test_unquote_c_path_bytes_handles_quoted_trailing_tab_disambiguator() {
        let header = br#""a/caf\303\251 file.txt"	"#;
        assert_eq!(
            unquote_c_path_bytes(header, true),
            "caf\u{00e9} file.txt".as_bytes()
        );
        assert_eq!(
            unquote_c_path_bytes(br#""b/caf\303\251 file.txt"	2026-01-01"#, true),
            "caf\u{00e9} file.txt".as_bytes()
        );
        // Literal tab inside filename is C-escaped as `\t`, never raw 0x09.
        assert_eq!(
            unquote_c_path_bytes(br#""a/has\ttab file.txt"	"#, true),
            b"has\ttab file.txt"
        );
    }

    #[test]
    fn test_format_patch_deleted_copied_renamed_func_context_and_binary_sides() {
        // 1. Deleted file emits deleted file mode and /dev/null on +++ side.
        let deleted = FileDiff {
            path: "gone.txt".to_string(),
            status: FileChangeStatus::Deleted,
            old_id: Some(oid(4)),
            new_id: None,
            old_mode: Some(0o100_644),
            new_mode: None,
            is_binary: false,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 0,
                func_context: Some(String::new()),
                lines: vec![HunkLine {
                    kind: DiffLineKind::Remove,
                    content: "bye".to_string(),
                    no_newline_at_eof: false,
                }],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        };
        let del_out = format_patch(&base_diff(vec![deleted]), IndexAbbrev::Chars(7));
        assert!(del_out.contains("deleted file mode 100644\n"), "{del_out}");
        assert!(
            del_out.contains("--- a/gone.txt\n+++ /dev/null\n"),
            "{del_out}"
        );
        assert!(del_out.contains("@@ -1 +0,0 @@\n"), "{del_out}");

        // 2. Copied file with mode change and non-empty func_context.
        let copied = FileDiff {
            path: "dst copy.rs".to_string(),
            status: FileChangeStatus::Copied {
                source_path: "src orig.rs".to_string(),
                similarity_pct: 92,
            },
            old_id: Some(oid(5)),
            new_id: Some(oid(6)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_755),
            is_binary: false,
            additions: 1,
            hunks: vec![DiffHunk {
                old_start: 10,
                old_len: 1,
                new_start: 10,
                new_len: 2,
                func_context: Some("fn helper()".to_string()),
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "let a = 1;".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "let b = 2;".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        };
        let copy_out = format_patch(&base_diff(vec![copied]), IndexAbbrev::Chars(7));
        assert!(
            copy_out.contains("old mode 100644\nnew mode 100755\n"),
            "{copy_out}"
        );
        assert!(copy_out.contains("similarity index 92%\n"), "{copy_out}");
        assert!(
            copy_out.contains("copy from src orig.rs\ncopy to dst copy.rs\n"),
            "{copy_out}"
        );
        // Unquoted paths containing spaces get a trailing tab disambiguator on ---/+++ headers.
        assert!(
            copy_out.contains("--- a/src orig.rs\t\n+++ b/dst copy.rs\t\n"),
            "{copy_out}"
        );
        assert!(
            copy_out.contains("@@ -10 +10,2 @@ fn helper()\n"),
            "{copy_out}"
        );

        // 3. Renamed file emits rename from/to.
        let renamed = FileDiff {
            path: "new.rs".to_string(),
            status: FileChangeStatus::Renamed {
                source_path: "old.rs".to_string(),
                similarity_pct: 100,
            },
            old_id: Some(oid(7)),
            new_id: Some(oid(7)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            ..Default::default()
        };
        let ren_out = format_patch(&base_diff(vec![renamed]), IndexAbbrev::Full);
        assert!(
            ren_out.contains("similarity index 100%\nrename from old.rs\nrename to new.rs\n"),
            "{ren_out}"
        );
        assert!(!ren_out.contains("\nindex "), "{ren_out}");

        // 4. Added binary file renders /dev/null on old side without tab disambiguation.
        let bin_add = FileDiff {
            path: "my img.bin".to_string(),
            status: FileChangeStatus::Added,
            old_id: None,
            new_id: Some(oid(8)),
            new_mode: Some(0o100_644),
            is_binary: true,
            ..Default::default()
        };
        let bin_out = format_patch(&base_diff(vec![bin_add]), IndexAbbrev::Chars(7));
        assert!(
            bin_out.contains("Binary files /dev/null and b/my img.bin differ\n"),
            "{bin_out}"
        );
    }

    #[test]
    fn test_quote_and_unquote_all_c_escape_sequences() {
        let raw = b"a\\b\"c\nd\te\rf\x07\x08\x0c\x0b\x7f\xc3\xa9";
        let quoted = quote_path_bytes(raw);
        assert_eq!(quoted, r#""a\\b\"c\nd\te\rf\007\010\014\013\177\303\251""#);
        assert_eq!(unquote_c_path_bytes(quoted.as_bytes(), false), raw);

        // Verify named C escapes (\a, \b, \f, \v), short 1-digit octal, unknown escape, and CR strip.
        let escapes = br#""a/\a\b\f\v\7x\q"	"#;
        assert_eq!(
            unquote_c_path_bytes(escapes, true),
            vec![0x07, 0x08, 0x0c, 0x0b, 0x07, b'x', b'q']
        );
        assert_eq!(unquote_c_path_bytes(b"b/plain.txt\r", true), b"plain.txt");
        assert_eq!(
            unquote_c_path_bytes(b"b/plain.txt\r", false),
            b"b/plain.txt"
        );

        // Git appends trailing `\t` disambiguator whenever path contains space, EVEN when C-quoted.
        assert_eq!(
            side_bytes(b'b', "café file.txt".as_bytes(), true, true),
            "\"b/caf\\303\\251 file.txt\"\t"
        );
        // C-quoted path WITHOUT spaces does not get a trailing tab.
        assert_eq!(
            side_bytes(b'b', "café.txt".as_bytes(), true, true),
            "\"b/caf\\303\\251.txt\""
        );
    }

    #[test]
    fn test_round4_format_patch_untracked_and_unmerged_without_oids() {
        // 1. Untracked text file (`old_id: None, new_id: None, status: Added`) emits `+++ b/<path>`.
        let untracked_text = FileDiff {
            path: "new_untracked.rs".to_string(),
            status: FileChangeStatus::Added,
            old_id: None,
            new_id: None,
            new_mode: Some(0o100_644),
            additions: 1,
            hunks: vec![DiffHunk {
                old_start: 0,
                old_len: 0,
                new_start: 1,
                new_len: 1,
                func_context: None,
                lines: vec![HunkLine {
                    kind: DiffLineKind::Add,
                    content: "fn hello() {}".to_string(),
                    no_newline_at_eof: false,
                }],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        };
        let text_out = format_patch(&base_diff(vec![untracked_text]), IndexAbbrev::Chars(7));
        assert!(
            text_out.contains("--- /dev/null\n+++ b/new_untracked.rs\n"),
            "untracked text patch must emit +++ b/<path>, got:\n{text_out}"
        );

        // 2. Untracked binary file (`old_id: None, new_id: None, is_binary: true`) emits `b/<path>`.
        let untracked_bin = FileDiff {
            path: "asset.bin".to_string(),
            status: FileChangeStatus::Added,
            old_id: None,
            new_id: None,
            new_mode: Some(0o100_644),
            is_binary: true,
            ..Default::default()
        };
        let bin_out = format_patch(&base_diff(vec![untracked_bin]), IndexAbbrev::Chars(7));
        assert!(
            bin_out.contains("Binary files /dev/null and b/asset.bin differ\n"),
            "untracked binary patch must emit b/<path>, got:\n{bin_out}"
        );

        // 3. Unmerged conflict (`old_id: None, new_id: None, status: Modified`) emits both a/ and b/.
        let unmerged = FileDiff {
            path: "conflict.rs".to_string(),
            status: FileChangeStatus::Modified,
            old_id: None,
            new_id: None,
            additions: 1,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 2,
                func_context: None,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "line1".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "merged".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        };
        let unmerged_out = format_patch(&base_diff(vec![unmerged]), IndexAbbrev::Chars(7));
        assert!(
            unmerged_out.contains("--- a/conflict.rs\n+++ b/conflict.rs\n"),
            "unmerged patch without OIDs must emit a/<path> and b/<path>, got:\n{unmerged_out}"
        );
    }
}
