// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Commit headers, diffstats, file banners, hunk headers, and trailer classification.

use super::{find_first_changed_lineno, is_file_linguist_generated, push_unified_row};
use crate::diff::document::{DiffLineType, HunkLocation, LineMarker, RowCell, RowPair};
use crate::i18n::{
    catalog,
    fmt::{fmt1, fmt2, fmt3, fmt4, pick_plural},
};
use crate::options::{DiffPresentation, ViewOptions};
use std::collections::BTreeMap;
use tigrs_core::Locale;
use tigrs_core::ansi::{pad_display_width, truncate_display_width_ellipsis};
use tigrs_git::{CommitDiff, FileChangeStatus, FileDiff};
use unicode_width::UnicodeWidthStr;

/// Formats a rename or copy path pair using Git/Gerrit-style brace diffing
/// (e.g. `sound/soc/amd/acp/acp-sdw-{mach → sof-mach}.c`).
#[must_use]
pub fn format_rename_brace_diff(old_path: &str, new_path: &str, ascii: bool) -> String {
    let arrow = if ascii { " -> " } else { " → " };
    if old_path == new_path {
        return new_path.to_string();
    }
    let old_bytes = old_path.as_bytes();
    let new_bytes = new_path.as_bytes();
    let min_len = old_bytes.len().min(new_bytes.len());

    let mut prefix_len = 0;
    while prefix_len < min_len && old_bytes[prefix_len] == new_bytes[prefix_len] {
        prefix_len += 1;
    }
    while prefix_len > 0 && !old_path.is_char_boundary(prefix_len) {
        prefix_len -= 1;
    }
    // Snap prefix back to the nearest delimiter ('/', '-', '_', '.') so tokens stay whole.
    while prefix_len > 0 {
        let prev_b = old_bytes[prefix_len - 1];
        if matches!(prev_b, b'/' | b'-' | b'_' | b'.') {
            break;
        }
        prefix_len -= 1;
    }

    let mut suffix_len = 0;
    while suffix_len < (min_len - prefix_len)
        && old_bytes[old_bytes.len() - 1 - suffix_len]
            == new_bytes[new_bytes.len() - 1 - suffix_len]
    {
        suffix_len += 1;
    }
    while suffix_len > 0
        && (!old_path.is_char_boundary(old_bytes.len() - suffix_len)
            || !new_path.is_char_boundary(new_bytes.len() - suffix_len))
    {
        suffix_len -= 1;
    }
    while suffix_len > 0 {
        let next_b = old_bytes[old_bytes.len() - suffix_len];
        if matches!(next_b, b'/' | b'-' | b'_' | b'.') {
            break;
        }
        suffix_len -= 1;
    }

    if prefix_len == 0 && suffix_len == 0 {
        return format!("{old_path}{arrow}{new_path}");
    }
    let prefix = &old_path[..prefix_len];
    let suffix = &old_path[old_bytes.len() - suffix_len..];
    let old_mid = &old_path[prefix_len..old_bytes.len() - suffix_len];
    let new_mid = &new_path[prefix_len..new_bytes.len() - suffix_len];
    format!("{prefix}{{{old_mid}{arrow}{new_mid}}}{suffix}")
}

/// Middle-elides deep file paths so the leading directory and full filename remain readable.
#[must_use]
pub fn elide_middle_path(path: &str, max_width: usize, ascii: bool) -> String {
    if UnicodeWidthStr::width(path) <= max_width {
        return path.to_string();
    }
    let ellipsis = if ascii { "..." } else { "…" };
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() <= 2 {
        return path.to_string();
    }
    let first = segments[0];
    let last = segments[segments.len() - 1];
    let second_last = segments[segments.len() - 2];
    let candidate_two_tail = format!("{first}/{ellipsis}/{second_last}/{last}");
    if UnicodeWidthStr::width(candidate_two_tail.as_str()) <= max_width {
        return candidate_two_tail;
    }
    format!("{first}/{ellipsis}/{last}")
}

/// Formats a compact 3-cell change-magnitude sparkline (`▏▁▏`..`▏█▉▏` in UTF-8, `[.  ]`..`[###]` in ASCII).
#[must_use]
pub const fn format_magnitude_sparkline(
    additions: usize,
    deletions: usize,
    ascii: bool,
) -> &'static str {
    let total = additions.saturating_add(deletions);
    if ascii {
        if total == 0 {
            "[   ]"
        } else if total <= 5 {
            "[.  ]"
        } else if total <= 25 {
            "[#  ]"
        } else if total <= 100 {
            "[## ]"
        } else {
            "[###]"
        }
    } else if total == 0 {
        "▏ ▏"
    } else if total <= 5 {
        "▏▁▏"
    } else if total <= 25 {
        "▏▃▏"
    } else if total <= 100 {
        "▏▅▏"
    } else if total <= 300 {
        "▏▇▏"
    } else {
        "▏█▉▏"
    }
}

/// Detects invisible or non-content changes (mode changes, CRLF/LF flips, whitespace-only edits).
#[must_use]
pub fn detect_invisible_change_badges(file: &tigrs_git::FileDiff, ascii: bool) -> Vec<String> {
    detect_invisible_change_badges_localized(file, ascii, Locale::En)
}

/// Detects invisible or non-content changes formatted for `locale`.
#[must_use]
pub(crate) fn detect_invisible_change_badges_localized(
    file: &tigrs_git::FileDiff,
    ascii: bool,
    locale: Locale,
) -> Vec<String> {
    let cat = catalog(locale);
    let mut badges = Vec::new();
    let arrow = if ascii { "->" } else { "→" };
    if let (Some(old_m), Some(new_m)) = (file.old_mode, file.new_mode)
        && old_m != new_m
    {
        let old_s = format!("{old_m:06o}");
        let new_s = format!("{new_m:06o}");
        if file.hunks.is_empty() && !file.is_binary {
            let dot = if ascii { "|" } else { "·" };
            badges.push(fmt4(
                cat.diff.badge_mode_no_content,
                &old_s,
                arrow,
                &new_s,
                dot,
            ));
        } else {
            badges.push(fmt3(cat.diff.badge_mode, &old_s, arrow, &new_s));
        }
    }

    if !file.hunks.is_empty() && (file.additions > 0 || file.deletions > 0) {
        let mut removed_lines = Vec::new();
        let mut added_lines = Vec::new();
        for hunk in &file.hunks {
            for line in &hunk.lines {
                match line.kind {
                    tigrs_git::DiffLineKind::Remove => removed_lines.push(line.content.as_str()),
                    tigrs_git::DiffLineKind::Add => added_lines.push(line.content.as_str()),
                    tigrs_git::DiffLineKind::Context => {}
                }
            }
        }
        if !removed_lines.is_empty() && removed_lines.len() == added_lines.len() {
            let rem_has_cr = removed_lines.iter().any(|l| l.ends_with('\r'));
            let add_has_cr = added_lines.iter().any(|l| l.ends_with('\r'));
            let cr_stripped_eq = removed_lines
                .iter()
                .zip(added_lines.iter())
                .all(|(r, a)| r.trim_end_matches('\r') == a.trim_end_matches('\r'));
            if cr_stripped_eq && rem_has_cr != add_has_cr {
                if rem_has_cr {
                    badges.push(fmt1(cat.diff.badge_crlf_to_lf, arrow));
                } else {
                    badges.push(fmt1(cat.diff.badge_lf_to_crlf, arrow));
                }
            } else {
                let ws_eq = removed_lines.iter().zip(added_lines.iter()).all(|(r, a)| {
                    r.chars()
                        .filter(|c| !c.is_whitespace())
                        .eq(a.chars().filter(|c| !c.is_whitespace()))
                });
                if ws_eq {
                    badges.push(cat.diff.badge_whitespace_only.to_string());
                }
            }
        }
    }
    badges
}

/// Infers a concise programming language badge from `path`.
#[must_use]
pub fn detect_file_language_badge(path: &str) -> Option<&'static str> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    match file_name {
        "Makefile" | "GNUmakefile" => return Some("Make"),
        "Dockerfile" => return Some("Docker"),
        "Cargo.toml" => return Some("TOML"),
        _ => {}
    }
    let ext = file_name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "c" | "h" => Some("C"),
        "rs" => Some("Rust"),
        "py" => Some("Python"),
        "go" => Some("Go"),
        "js" | "mjs" | "cjs" => Some("JS"),
        "ts" | "tsx" => Some("TS"),
        "jsx" => Some("JSX"),
        "java" => Some("Java"),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" => Some("C++"),
        "sh" | "bash" | "zsh" => Some("Shell"),
        "rb" => Some("Ruby"),
        "php" => Some("PHP"),
        "swift" => Some("Swift"),
        "kt" | "kts" => Some("Kotlin"),
        "scala" => Some("Scala"),
        "sql" => Some("SQL"),
        "toml" => Some("TOML"),
        "yaml" | "yml" => Some("YAML"),
        "json" => Some("JSON"),
        "md" | "markdown" => Some("Markdown"),
        "html" | "htm" => Some("HTML"),
        "css" | "scss" => Some("CSS"),
        "proto" => Some("Proto"),
        "zig" => Some("Zig"),
        "lua" => Some("Lua"),
        _ => None,
    }
}

/// Formats an enclosing function/symbol context string cleanly for hunk separators and sticky headers.
#[must_use]
pub fn format_enclosing_symbol(func_context: &str) -> String {
    let trimmed = func_context.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().count() <= 48 {
        return trimmed.to_string();
    }
    if let Some((before_paren, _)) = trimmed.split_once('(') {
        let ident = before_paren
            .split_whitespace()
            .last()
            .unwrap_or(before_paren)
            .trim_start_matches('*')
            .trim_start_matches('&');
        if !ident.is_empty() {
            return format!("{ident}()");
        }
    }
    trimmed.chars().take(48).collect()
}

/// Formats the canonical Git `diff --git` multi-line header block for copy fidelity (`y`).
#[must_use]
pub fn format_real_file_header(file: &tigrs_git::FileDiff) -> String {
    let (a_path, b_path) = match &file.status {
        FileChangeStatus::Added => ("/dev/null".to_string(), format!("b/{}", file.path)),
        FileChangeStatus::Deleted => (format!("a/{}", file.path), "/dev/null".to_string()),
        FileChangeStatus::Renamed { source_path, .. }
        | FileChangeStatus::Copied { source_path, .. } => {
            (format!("a/{source_path}"), format!("b/{}", file.path))
        }
        _ => (format!("a/{}", file.path), format!("b/{}", file.path)),
    };
    let mut lines = vec![format!("diff --git {a_path} {b_path}")];
    match &file.status {
        FileChangeStatus::Added => {
            if let Some(mode) = file.new_mode {
                lines.push(format!("new file mode {mode:06o}"));
            }
        }
        FileChangeStatus::Deleted => {
            if let Some(mode) = file.old_mode {
                lines.push(format!("deleted file mode {mode:06o}"));
            }
        }
        FileChangeStatus::Renamed {
            source_path,
            similarity_pct,
        } => {
            lines.push(format!("similarity index {similarity_pct}%"));
            lines.push(format!("rename from {source_path}"));
            lines.push(format!("rename to {}", file.path));
        }
        FileChangeStatus::Copied {
            source_path,
            similarity_pct,
        } => {
            lines.push(format!("similarity index {similarity_pct}%"));
            lines.push(format!("copy from {source_path}"));
            lines.push(format!("copy to {}", file.path));
        }
        _ => {
            if let (Some(old_m), Some(new_m)) = (file.old_mode, file.new_mode)
                && old_m != new_m
            {
                lines.push(format!("old mode {old_m:06o}"));
                lines.push(format!("new mode {new_m:06o}"));
            }
        }
    }
    if let (Some(old_id), Some(new_id)) = (&file.old_id, &file.new_id) {
        let old_hex = old_id.to_hex().to_string();
        let new_hex = new_id.to_hex().to_string();
        let old_short = &old_hex[..7.min(old_hex.len())];
        let new_short = &new_hex[..7.min(new_hex.len())];
        if let Some(mode) = file.new_mode.or(file.old_mode) {
            lines.push(format!("index {old_short}..{new_short} {mode:06o}"));
        } else {
            lines.push(format!("index {old_short}..{new_short}"));
        }
    }
    lines.push(format!("--- {a_path}"));
    lines.push(format!("+++ {b_path}"));
    lines.join("\n")
}

/// Returns the canonical Git unified-diff starting line number for a `(start, len)` range,
/// converting 1-based zero-length anchor coordinates to `0` (or `N - 1` mid-file).
#[inline]
pub(crate) const fn canonical_hunk_range_start(start: u32, len: u32) -> u32 {
    if len == 0 {
        start.saturating_sub(1)
    } else {
        start
    }
}

/// Formats the canonical Git `@@ -old,len +new,len @@ func` header for copy fidelity (`y`).
#[must_use]
pub fn format_real_hunk_header(hunk: &tigrs_git::DiffHunk) -> String {
    let old_start = canonical_hunk_range_start(hunk.old_start, hunk.old_len);
    let new_start = canonical_hunk_range_start(hunk.new_start, hunk.new_len);
    if let Some(ref func) = hunk.func_context {
        format!(
            "@@ -{},{} +{},{} @@ {}",
            old_start, hunk.old_len, new_start, hunk.new_len, func
        )
    } else {
        format!(
            "@@ -{},{} +{},{} @@",
            old_start, hunk.old_len, new_start, hunk.new_len
        )
    }
}

pub(super) fn append_commit_header_rows(
    diff: &CommitDiff,
    locale: Locale,
    rows: &mut Vec<RowPair>,
    line_to_file: &mut Vec<Option<u32>>,
    line_to_hunk: &mut Vec<Option<HunkLocation>>,
) {
    let cat = catalog(locale);
    let commit_header = if diff.is_shallow {
        format!("commit {} ({})", diff.commit_id, cat.chrome.grafted)
    } else {
        format!("commit {}", diff.commit_id)
    };
    push_unified_row(
        RowCell::new(LineMarker::None, commit_header, None),
        None,
        None,
        DiffLineType::CommitHeader,
        rows,
        line_to_file,
        line_to_hunk,
    );

    if diff.parent_ids.len() > 1 {
        let parents_str = diff
            .parent_ids
            .iter()
            .map(|p| {
                let hex = p.to_hex().to_string();
                hex[..7.min(hex.len())].to_string()
            })
            .collect::<Vec<_>>()
            .join(" ");
        push_unified_row(
            RowCell::new(LineMarker::None, format!("Merge: {parents_str}"), None),
            None,
            None,
            DiffLineType::MergeHeader,
            rows,
            line_to_file,
            line_to_hunk,
        );
    }

    let author_name = if diff.synthetic_kind.is_some() {
        cat.diff.working_tree
    } else {
        diff.author_name.as_ref()
    };
    let committer_name = if diff.synthetic_kind.is_some() {
        cat.diff.working_tree
    } else {
        diff.committer_name.as_ref()
    };
    push_unified_row(
        RowCell::new(
            LineMarker::None,
            format!("Author:     {author_name} <{}>", diff.author_email),
            None,
        ),
        None,
        None,
        DiffLineType::AuthorHeader,
        rows,
        line_to_file,
        line_to_hunk,
    );
    push_unified_row(
        RowCell::new(
            LineMarker::None,
            format!("AuthorDate: {}", diff.author_date),
            None,
        ),
        None,
        None,
        DiffLineType::DateHeader,
        rows,
        line_to_file,
        line_to_hunk,
    );
    push_unified_row(
        RowCell::new(
            LineMarker::None,
            format!("Commit:     {committer_name} <{}>", diff.committer_email),
            None,
        ),
        None,
        None,
        DiffLineType::CommitterHeader,
        rows,
        line_to_file,
        line_to_hunk,
    );
    push_unified_row(
        RowCell::new(
            LineMarker::None,
            format!("CommitDate: {}", diff.committer_date),
            None,
        ),
        None,
        None,
        DiffLineType::DateHeader,
        rows,
        line_to_file,
        line_to_hunk,
    );

    push_unified_row(
        RowCell::new(LineMarker::None, String::new(), None),
        None,
        None,
        DiffLineType::Empty,
        rows,
        line_to_file,
        line_to_hunk,
    );
    let display_title = cat.diff.diff_title(diff);
    push_unified_row(
        RowCell::new(LineMarker::None, format!("    {display_title}"), None),
        None,
        None,
        DiffLineType::MessageTitle,
        rows,
        line_to_file,
        line_to_hunk,
    );

    if let Some(body) = &diff.body
        && !body.trim().is_empty()
    {
        push_unified_row(
            RowCell::new(LineMarker::None, String::new(), None),
            None,
            None,
            DiffLineType::Empty,
            rows,
            line_to_file,
            line_to_hunk,
        );
        let raw_lines: Vec<&str> = body.lines().collect();
        let clean_lines: Vec<&str> = raw_lines
            .iter()
            .map(|l| l.strip_prefix("    ").unwrap_or(l))
            .collect();
        let trailer_flags = classify_commit_body_lines(&clean_lines);
        for (body_line, (clean_line, is_trailer)) in raw_lines
            .into_iter()
            .zip(clean_lines.into_iter().zip(trailer_flags))
        {
            if body_line.trim().is_empty() {
                push_unified_row(
                    RowCell::new(LineMarker::None, String::new(), None),
                    None,
                    None,
                    DiffLineType::Empty,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
            } else {
                let row_type = if is_trailer {
                    DiffLineType::CommitTrailer
                } else {
                    DiffLineType::MessageBody
                };
                push_unified_row(
                    RowCell::new(LineMarker::None, format!("    {clean_line}"), None),
                    None,
                    None,
                    row_type,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
            }
        }
    }
    push_unified_row(
        RowCell::new(LineMarker::None, String::new(), None),
        None,
        None,
        DiffLineType::Empty,
        rows,
        line_to_file,
        line_to_hunk,
    );
}

/// Summary notice rendered in `LogView` and `DiffView` when a commit sits on a
/// shallow clone boundary and its parent history is absent locally.
pub const SHALLOW_BOUNDARY_NOTICE: &str =
    " (shallow boundary commit; parent history not available locally)";

pub(super) fn append_diffstat_rows(
    diff: &CommitDiff,
    locale: Locale,
    rows: &mut Vec<RowPair>,
    line_to_file: &mut Vec<Option<u32>>,
    line_to_hunk: &mut Vec<Option<HunkLocation>>,
) {
    let cat = catalog(locale);
    push_unified_row(
        RowCell::new(LineMarker::None, "---".to_string(), None),
        None,
        None,
        DiffLineType::Delimiter,
        rows,
        line_to_file,
        line_to_hunk,
    );

    if diff.files.is_empty() {
        let summary = if diff.is_shallow {
            cat.diff.shallow_boundary_notice.to_string()
        } else {
            cat.diff.zero_files_changed.to_string()
        };
        push_unified_row(
            RowCell::new(LineMarker::None, summary, None),
            None,
            None,
            DiffLineType::StatSummary,
            rows,
            line_to_file,
            line_to_hunk,
        );
    } else {
        let max_path_len = diff
            .files
            .iter()
            .map(|f| UnicodeWidthStr::width(f.path.as_str()))
            .max()
            .unwrap_or(0)
            .clamp(10, 48);

        let max_changes = diff
            .files
            .iter()
            .map(|f| f.additions + f.deletions)
            .max()
            .unwrap_or(0);

        let max_bar_width: usize = 20;

        for (f_idx, file) in diff.files.iter().enumerate() {
            let file_idx_u32 = u32::try_from(f_idx).ok();
            let total_changes = file.additions + file.deletions;
            let (plus_count, minus_count) = if max_changes > 0 {
                let plus = if file.additions > 0 {
                    ((file.additions * max_bar_width) / max_changes.max(max_bar_width)).max(1)
                } else {
                    0
                };
                let minus = if file.deletions > 0 {
                    ((file.deletions * max_bar_width) / max_changes.max(max_bar_width)).max(1)
                } else {
                    0
                };
                (plus, minus)
            } else {
                (0, 0)
            };

            let bar = format!("{}{}", "+".repeat(plus_count), "-".repeat(minus_count));
            let path_disp = truncate_display_width_ellipsis(&file.path, max_path_len);
            let path_padded = pad_display_width(&path_disp, max_path_len);
            let stat_line = format!(" {path_padded} | {total_changes:>4} {bar}");
            push_unified_row(
                RowCell::new(LineMarker::None, stat_line, None),
                file_idx_u32,
                None,
                DiffLineType::StatFile,
                rows,
                line_to_file,
                line_to_hunk,
            );
        }

        let summary_line = crate::i18n::format_diffstat_summary(
            locale,
            diff.stats.files_changed,
            diff.stats.insertions,
            diff.stats.deletions,
            true,
        );
        push_unified_row(
            RowCell::new(LineMarker::None, summary_line, None),
            None,
            None,
            DiffLineType::StatSummary,
            rows,
            line_to_file,
            line_to_hunk,
        );
    }
    push_unified_row(
        RowCell::new(LineMarker::None, String::new(), None),
        None,
        None,
        DiffLineType::Empty,
        rows,
        line_to_file,
        line_to_hunk,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn append_file_header_rows(
    f_idx: usize,
    file: &FileDiff,
    diff: &CommitDiff,
    opts: &ViewOptions,
    is_folded: bool,
    rows: &mut Vec<RowPair>,
    line_to_file: &mut Vec<Option<u32>>,
    line_to_hunk: &mut Vec<Option<HunkLocation>>,
) {
    let cur_f = u32::try_from(f_idx).ok();
    let (a_path, b_path) = match &file.status {
        FileChangeStatus::Added => ("/dev/null".to_string(), format!("b/{}", file.path)),
        FileChangeStatus::Deleted => (format!("a/{}", file.path), "/dev/null".to_string()),
        FileChangeStatus::Renamed { source_path, .. }
        | FileChangeStatus::Copied { source_path, .. } => {
            (format!("a/{source_path}"), format!("b/{}", file.path))
        }
        _ => (format!("a/{}", file.path), format!("b/{}", file.path)),
    };

    let locale = opts.locale();
    let cat = catalog(locale);
    let fold_badge = if is_folded {
        let arrow = if opts.line_graphics == crate::options::LineGraphics::Ascii {
            ">"
        } else {
            "▸"
        };
        let badge_tpl = pick_plural(
            locale,
            file.hunks.len(),
            cat.diff.folded_badge_one,
            cat.diff.folded_badge_many,
        );
        let badge = fmt3(
            badge_tpl,
            &file.additions.to_string(),
            &file.deletions.to_string(),
            &file.hunks.len().to_string(),
        );
        Some((arrow, format!(" {badge}")))
    } else {
        None
    };

    let ascii = opts.line_graphics == crate::options::LineGraphics::Ascii;
    if opts.diff_presentation == DiffPresentation::Banner {
        let total_files = diff.files.len().max(1);
        let status_chip = match &file.status {
            FileChangeStatus::Modified => "M".to_string(),
            FileChangeStatus::Added => "A".to_string(),
            FileChangeStatus::Deleted => "D".to_string(),
            FileChangeStatus::Renamed { similarity_pct, .. } => format!("R{similarity_pct}"),
            FileChangeStatus::Copied { similarity_pct, .. } => format!("C{similarity_pct}"),
            FileChangeStatus::TypeChanged => "T".to_string(),
        };
        let display_path = match &file.status {
            FileChangeStatus::Renamed { source_path, .. }
            | FileChangeStatus::Copied { source_path, .. } => {
                format_rename_brace_diff(source_path, &file.path, ascii)
            }
            _ => elide_middle_path(&file.path, 52, ascii),
        };
        let stats_part = if file.is_binary {
            cat.chrome.binary_paren.to_string()
        } else {
            let spark = format_magnitude_sparkline(file.additions, file.deletions, ascii);
            format!("+{} -{} {spark}", file.additions, file.deletions)
        };
        let mut badges = detect_invisible_change_badges_localized(file, ascii, locale);
        let is_generated = is_file_linguist_generated(file, diff);
        if is_generated {
            badges.push(cat.diff.badge_generated.to_string());
        }
        if is_folded {
            let dot = if ascii { "|" } else { "·" };
            let add_s = file.additions.to_string();
            let del_s = file.deletions.to_string();
            let hunk_s = file.hunks.len().to_string();
            if is_generated {
                let tpl = pick_plural(
                    locale,
                    file.hunks.len(),
                    cat.diff.folded_generated_badge_one,
                    cat.diff.folded_generated_badge_many,
                );
                badges.push(fmt4(tpl, &add_s, &del_s, &hunk_s, dot));
            } else {
                let tpl = pick_plural(
                    locale,
                    file.hunks.len(),
                    cat.diff.folded_badge_one,
                    cat.diff.folded_badge_many,
                );
                badges.push(fmt3(tpl, &add_s, &del_s, &hunk_s));
            }
        }
        let sep = if ascii { " | " } else { " · " };
        let badge_str = if badges.is_empty() {
            String::new()
        } else {
            format!("{sep}{}", badges.join(sep))
        };
        let hints_str = if opts.diff_hints == tigrs_core::DiffHintsMode::Never {
            ""
        } else {
            cat.diff.banner_hints
        };
        let lead = if is_folded {
            if ascii { "> --" } else { "▸ ─" }
        } else if ascii {
            "--"
        } else {
            "─"
        };
        let mid_rule = if ascii { "--" } else { "─" };
        let fill_rule = if ascii { "----" } else { "────" };
        let banner_text = format!(
            "{lead} {}/{total_files} {mid_rule} {status_chip} {mid_rule} {display_path} {fill_rule} {stats_part}{badge_str} {mid_rule}{hints_str}",
            f_idx + 1
        );
        push_unified_row(
            RowCell::new(LineMarker::None, banner_text, None),
            cur_f,
            None,
            DiffLineType::FileHeader,
            rows,
            line_to_file,
            line_to_hunk,
        );
    } else if opts.diff_presentation == DiffPresentation::Fancy {
        let divider = if ascii {
            "-".repeat(80)
        } else {
            "─".repeat(80)
        };
        push_unified_row(
            RowCell::new(LineMarker::None, divider.clone(), None),
            cur_f,
            None,
            DiffLineType::Delimiter,
            rows,
            line_to_file,
            line_to_hunk,
        );

        let status_text = match &file.status {
            FileChangeStatus::Added => fmt1(cat.diff.fancy_added, &file.path),
            FileChangeStatus::Deleted => fmt1(cat.diff.fancy_deleted, &file.path),
            FileChangeStatus::Renamed { source_path, .. } => {
                fmt2(cat.diff.fancy_renamed, source_path, &file.path)
            }
            FileChangeStatus::Copied { source_path, .. } => {
                fmt2(cat.diff.fancy_copied, source_path, &file.path)
            }
            FileChangeStatus::Modified => fmt1(cat.diff.fancy_modified, &file.path),
            FileChangeStatus::TypeChanged => fmt1(cat.diff.fancy_type_changed, &file.path),
        };
        let status_text = if file.is_binary {
            format!("{status_text} {}", cat.chrome.binary_paren)
        } else {
            status_text
        };
        let status_text = if let Some((arrow, ref badge)) = fold_badge {
            format!("{arrow} {status_text}{badge}")
        } else {
            status_text
        };

        push_unified_row(
            RowCell::new(LineMarker::None, status_text, None),
            cur_f,
            None,
            DiffLineType::FileHeader,
            rows,
            line_to_file,
            line_to_hunk,
        );

        push_unified_row(
            RowCell::new(LineMarker::None, divider, None),
            cur_f,
            None,
            DiffLineType::Delimiter,
            rows,
            line_to_file,
            line_to_hunk,
        );

        if !is_folded
            && let (Some(old_m), Some(new_m)) = (file.old_mode, file.new_mode)
            && old_m != new_m
        {
            let mode_text = fmt3(
                cat.diff.fancy_mode_changed,
                &file.path,
                &format!("{old_m:06o}"),
                &format!("{new_m:06o}"),
            );
            push_unified_row(
                RowCell::new(LineMarker::None, mode_text, None),
                cur_f,
                None,
                DiffLineType::ModeChange,
                rows,
                line_to_file,
                line_to_hunk,
            );
        }
    } else {
        let header_text = if let Some((arrow, ref badge)) = fold_badge {
            format!("{arrow} diff --git {a_path} {b_path}{badge}")
        } else {
            format!("diff --git {a_path} {b_path}")
        };
        push_unified_row(
            RowCell::new(LineMarker::None, header_text, None),
            cur_f,
            None,
            DiffLineType::FileHeader,
            rows,
            line_to_file,
            line_to_hunk,
        );

        if is_folded {
            return;
        }

        match &file.status {
            FileChangeStatus::Added => {
                if let Some(mode) = file.new_mode {
                    push_unified_row(
                        RowCell::new(LineMarker::None, format!("new file mode {mode:06o}"), None),
                        cur_f,
                        None,
                        DiffLineType::FileHeader,
                        rows,
                        line_to_file,
                        line_to_hunk,
                    );
                }
            }
            FileChangeStatus::Deleted => {
                if let Some(mode) = file.old_mode {
                    push_unified_row(
                        RowCell::new(
                            LineMarker::None,
                            format!("deleted file mode {mode:06o}"),
                            None,
                        ),
                        cur_f,
                        None,
                        DiffLineType::FileHeader,
                        rows,
                        line_to_file,
                        line_to_hunk,
                    );
                }
            }
            FileChangeStatus::Renamed {
                source_path,
                similarity_pct,
            } => {
                push_unified_row(
                    RowCell::new(
                        LineMarker::None,
                        format!("similarity index {similarity_pct}%"),
                        None,
                    ),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
                push_unified_row(
                    RowCell::new(LineMarker::None, format!("rename from {source_path}"), None),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
                push_unified_row(
                    RowCell::new(LineMarker::None, format!("rename to {}", file.path), None),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
            }
            FileChangeStatus::Copied {
                source_path,
                similarity_pct,
            } => {
                push_unified_row(
                    RowCell::new(
                        LineMarker::None,
                        format!("similarity index {similarity_pct}%"),
                        None,
                    ),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
                push_unified_row(
                    RowCell::new(LineMarker::None, format!("copy from {source_path}"), None),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
                push_unified_row(
                    RowCell::new(LineMarker::None, format!("copy to {}", file.path), None),
                    cur_f,
                    None,
                    DiffLineType::FileHeader,
                    rows,
                    line_to_file,
                    line_to_hunk,
                );
            }
            _ => {}
        }

        let old_hex = file
            .old_id
            .map_or_else(|| "00000000".to_string(), |id| id.to_hex().to_string());
        let new_hex = file
            .new_id
            .map_or_else(|| "00000000".to_string(), |id| id.to_hex().to_string());
        let mode_suffix = file
            .new_mode
            .or(file.old_mode)
            .map(|m| format!(" {m:06o}"))
            .unwrap_or_default();
        push_unified_row(
            RowCell::new(
                LineMarker::None,
                format!(
                    "index {}..{}{}",
                    &old_hex[..7.min(old_hex.len())],
                    &new_hex[..7.min(new_hex.len())],
                    mode_suffix
                ),
                None,
            ),
            cur_f,
            None,
            DiffLineType::FileHeader,
            rows,
            line_to_file,
            line_to_hunk,
        );

        push_unified_row(
            RowCell::new(LineMarker::None, format!("--- {a_path}"), None),
            cur_f,
            None,
            DiffLineType::FileOld,
            rows,
            line_to_file,
            line_to_hunk,
        );
        push_unified_row(
            RowCell::new(LineMarker::None, format!("+++ {b_path}"), None),
            cur_f,
            None,
            DiffLineType::FileNew,
            rows,
            line_to_file,
            line_to_hunk,
        );
    }
}

/// Expansion parameters computed once per file for accurate Banner hunk header gap counts.
#[derive(Clone, Copy)]
pub(super) struct HunkHeaderExpandState {
    pub(super) effective_context: usize,
    pub(super) effective_is_full: bool,
    pub(super) has_validated_blob: bool,
}

pub(super) fn format_hunk_header_text(
    f_idx: usize,
    hunk_idx: usize,
    file: &FileDiff,
    hunk_extra_context: &BTreeMap<(usize, usize), usize>,
    expand: HunkHeaderExpandState,
    opts: &ViewOptions,
) -> String {
    let HunkHeaderExpandState {
        effective_context,
        effective_is_full,
        has_validated_blob,
    } = expand;
    let locale = opts.locale();
    let cat = catalog(locale);
    let ascii = opts.line_graphics == crate::options::LineGraphics::Ascii;
    let hunk = &file.hunks[hunk_idx];
    let hunk_extra = hunk_extra_context
        .get(&(f_idx, hunk_idx))
        .copied()
        .unwrap_or(0);
    let extra_badge = if hunk_extra > 0 {
        fmt1(cat.diff.hunk_extra_ctx, &hunk_extra.to_string())
    } else {
        String::new()
    };
    if opts.diff_presentation == DiffPresentation::Banner {
        let prev_end = if hunk_idx == 0 {
            1u32
        } else {
            let prev = &file.hunks[hunk_idx - 1];
            prev.new_start.saturating_add(prev.new_len)
        };
        let raw_gap = hunk.new_start.saturating_sub(prev_end);
        let curr_leading_ctx = hunk
            .lines
            .iter()
            .take_while(|l| l.kind == tigrs_git::DiffLineKind::Context)
            .count();
        let unchanged = if effective_is_full && has_validated_blob {
            0
        } else if hunk_idx == 0 {
            let curr_ctx = effective_context.saturating_add(hunk_extra);
            let spliced = if has_validated_blob {
                curr_ctx.saturating_sub(3)
            } else {
                0
            };
            let trimmed = curr_leading_ctx.saturating_sub(curr_ctx);
            raw_gap
                .saturating_sub(u32::try_from(spliced).unwrap_or(u32::MAX))
                .saturating_add(u32::try_from(trimmed).unwrap_or(u32::MAX))
        } else {
            let prev = &file.hunks[hunk_idx - 1];
            let prev_trailing_ctx = prev
                .lines
                .iter()
                .rev()
                .take_while(|l| l.kind == tigrs_git::DiffLineKind::Context)
                .count();
            let prev_hunk_extra = hunk_extra_context
                .get(&(f_idx, hunk_idx - 1))
                .copied()
                .unwrap_or(0);
            let prev_ctx = effective_context.saturating_add(prev_hunk_extra);
            let curr_ctx = effective_context.saturating_add(hunk_extra);
            if raw_gap == 0 {
                let prev_missing = prev_trailing_ctx.saturating_sub(prev_ctx);
                let curr_missing = curr_leading_ctx.saturating_sub(curr_ctx);
                let prev_spill = if has_validated_blob {
                    prev_ctx.saturating_sub(prev_trailing_ctx)
                } else {
                    0
                };
                let curr_spill = if has_validated_blob {
                    curr_ctx.saturating_sub(curr_leading_ctx)
                } else {
                    0
                };
                let rem_usize = prev_missing
                    .saturating_sub(curr_spill)
                    .saturating_add(curr_missing.saturating_sub(prev_spill));
                u32::try_from(rem_usize).unwrap_or(u32::MAX)
            } else {
                let prev_extra = if has_validated_blob {
                    prev_ctx.saturating_sub(prev_trailing_ctx)
                } else {
                    0
                };
                let curr_extra = if has_validated_blob {
                    curr_ctx.saturating_sub(curr_leading_ctx)
                } else {
                    0
                };
                let spliced = prev_extra.saturating_add(curr_extra);
                let bridged = has_validated_blob && spliced >= raw_gap as usize;
                let trimmed = if bridged {
                    0
                } else {
                    prev_trailing_ctx
                        .saturating_sub(prev_ctx)
                        .saturating_add(curr_leading_ctx.saturating_sub(curr_ctx))
                };
                raw_gap
                    .saturating_sub(u32::try_from(spliced).unwrap_or(u32::MAX))
                    .saturating_add(u32::try_from(trimmed).unwrap_or(u32::MAX))
            }
        };
        let left_part = if unchanged == 0 {
            let (start_line, end_line) = if hunk.new_len == 0 {
                (
                    hunk.old_start,
                    hunk.old_start
                        .saturating_add(hunk.old_len.saturating_sub(1)),
                )
            } else {
                (
                    hunk.new_start,
                    hunk.new_start
                        .saturating_add(hunk.new_len.saturating_sub(1)),
                )
            };
            let tpl = if ascii {
                cat.diff.hunk_lines_range_ascii
            } else {
                cat.diff.hunk_lines_range_utf8
            };
            fmt3(
                tpl,
                &start_line.to_string(),
                &end_line.to_string(),
                &extra_badge,
            )
        } else {
            let expand_hint = if hunk_idx == 0 {
                cat.diff.hunk_expand_all
            } else {
                cat.diff.hunk_expand
            };
            let tpl = if ascii {
                pick_plural(
                    locale,
                    unchanged as usize,
                    cat.diff.hunk_unchanged_one_ascii,
                    cat.diff.hunk_unchanged_many_ascii,
                )
            } else {
                pick_plural(
                    locale,
                    unchanged as usize,
                    cat.diff.hunk_unchanged_one_utf8,
                    cat.diff.hunk_unchanged_many_utf8,
                )
            };
            fmt3(tpl, &unchanged.to_string(), expand_hint, &extra_badge)
        };
        let lang = detect_file_language_badge(&file.path);
        let sym = hunk
            .func_context
            .as_deref()
            .map(format_enclosing_symbol)
            .filter(|s| !s.is_empty());
        let right_part = match (lang, sym) {
            (Some(l), Some(s)) => {
                if ascii {
                    format!("  | {l} > {s}")
                } else {
                    format!("  ┃ {l} ▸ {s}")
                }
            }
            (None, Some(s)) => {
                if ascii {
                    format!("  | > {s}")
                } else {
                    format!("  ┃ ▸ {s}")
                }
            }
            (Some(l), None) => {
                if ascii {
                    format!("  | {l}")
                } else {
                    format!("  ┃ {l}")
                }
            }
            (None, None) => String::new(),
        };
        format!("{left_part}{right_part}")
    } else if opts.diff_presentation == DiffPresentation::Fancy {
        let first_changed = find_first_changed_lineno(hunk);
        if let Some(ref func) = hunk.func_context {
            format!(
                "@ {}:{} @ {}{}",
                file.path, first_changed, func, extra_badge
            )
        } else {
            format!("@ {}:{} @{}", file.path, first_changed, extra_badge)
        }
    } else {
        let old_start = canonical_hunk_range_start(hunk.old_start, hunk.old_len);
        let new_start = canonical_hunk_range_start(hunk.new_start, hunk.new_len);
        if let Some(ref func) = hunk.func_context {
            format!(
                "@@ -{},{} +{},{} @@ {}{}",
                old_start, hunk.old_len, new_start, hunk.new_len, func, extra_badge
            )
        } else {
            format!(
                "@@ -{},{} +{},{} @@{}",
                old_start, hunk.old_len, new_start, hunk.new_len, extra_badge
            )
        }
    }
}

/// Returns `true` if `key` is a hyphenated RFC-822 / `git interpret-trailers` token
/// (`<Seg1>-<Seg2>(-<SegN>)*`), where every `-`-delimited segment starts with an
/// ASCII alphabetic character and consists solely of ASCII alphanumeric characters.
///
/// Requiring each segment to start with a letter matches standard hyphenated trailer
/// keys (`Signed-off-by`, `Change-Id`, `Tracker-Bug-Id`, `Reviewed-on`, `Tested-with`,
/// `Co-authored-by`, `Closes-Bug`, `Depends-On`, etc.) while rejecting numbered or
/// technical prose labels (`Step-1`, `Phase-2`, `UTF-8`, `SHA-256`).
#[inline]
fn is_hyphenated_trailer_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 64 || !key.contains('-') {
        return false;
    }
    key.split('-').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphabetic()
            && seg.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Returns `true` if `line` has valid RFC-822 `Token: value` syntax suitable for
/// a line inside a trailing `git interpret-trailers` block.
#[inline]
fn is_rfc822_trailer_line(line: &str) -> bool {
    let Some((key, after_colon)) = line.split_once(':') else {
        return false;
    };
    if !after_colon.trim().is_empty() && !after_colon.starts_with([' ', '\t']) {
        return false;
    }
    !key.is_empty()
        && key.len() <= 64
        && key.as_bytes()[0].is_ascii_alphabetic()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `true` if `line` starts with a recognized Git commit trailer or metadata tag
/// (case-insensitive), or a hyphenated RFC-822 trailer token (`<Word>-<Word>: <value>`).
#[must_use]
pub fn is_commit_trailer(line: &str) -> bool {
    const KNOWN_TRAILER_KEYS: &[&str] = &[
        // Upstream Tig canonical trailers
        "signed-off-by",
        "acked-by",
        "reviewed-by",
        "helped-by",
        "reported-by",
        "mentored-by",
        "suggested-by",
        "cc",
        "noticed-by",
        "tested-by",
        "improved-by",
        "thanks-to",
        "based-on-patch-by",
        "contributions-by",
        "co-authored-by",
        "requested-by",
        "original-patch-by",
        "inspired-by",
        "generated-by",
        "assisted-by",
        // Standard Git / Gerrit / issue-tracker / test metadata tags
        "fixes",
        "fixed",
        "closes",
        "closed",
        "resolves",
        "resolved",
        "change-id",
        "bug",
        "bugs",
        "issue",
        "issues",
        "test",
        "tested",
        "tests",
        "testing",
        "link",
        "links",
        "see-also",
        "ref",
        "refs",
        "reference",
        "references",
        "revert",
        "reverts",
        "backport",
        "relates",
        "related",
        "commit-queue",
        "commit-queue-record",
        "tested-with",
    ];

    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return false;
    }

    if trimmed
        .get(..27)
        .is_some_and(|s| s.eq_ignore_ascii_case("(cherry picked from commit "))
        && trimmed.ends_with(')')
    {
        return true;
    }

    let Some((key, after_colon)) = trimmed.split_once(':') else {
        return false;
    };

    // A trailer colon must be followed by whitespace or end-of-line (rejecting URLs like
    // `https://...` and scoped identifiers like `std::io::Error`).
    if !after_colon.trim().is_empty() && !after_colon.starts_with([' ', '\t']) {
        return false;
    }

    if KNOWN_TRAILER_KEYS
        .iter()
        .any(|k| key.eq_ignore_ascii_case(k))
    {
        return true;
    }

    is_hyphenated_trailer_key(key)
}

/// Classifies each line of a commit message body (with the 4-space display indent stripped)
/// as `true` (`CommitTrailer`) or `false` (`MessageBody`).
///
/// Combines three rules for consistent commit message highlighting:
/// 1. Any line matching [`is_commit_trailer`] is classified as a trailer.
/// 2. Indented continuation lines (`starts_with([' ', '\t'])`) immediately following a
///    trailer line in the same paragraph inherit trailer classification (supporting
///    RFC-822 folded values and multi-line `Tested:` lists).
/// 3. Following `git interpret-trailers` semantics, if the final non-empty paragraph of
///    the commit message contains at least one recognized trailer and consists solely of
///    valid RFC-822 `Token: value` lines (plus any indented continuations or cherry-pick
///    lines), all lines in that trailing paragraph are classified as trailers.
#[must_use]
pub fn classify_commit_body_lines(clean_lines: &[&str]) -> Vec<bool> {
    let mut flags = vec![false; clean_lines.len()];
    if clean_lines.is_empty() {
        return flags;
    }

    // Pass 1: Direct trailer recognition + indented continuation lines within each paragraph.
    let mut prev_in_para_is_trailer = false;
    for (idx, &line) in clean_lines.iter().enumerate() {
        if line.trim().is_empty() {
            prev_in_para_is_trailer = false;
            continue;
        }
        let is_indented = line.starts_with([' ', '\t']);
        if (!is_indented && is_commit_trailer(line))
            || (is_indented && (prev_in_para_is_trailer || is_commit_trailer(line)))
        {
            flags[idx] = true;
            prev_in_para_is_trailer = true;
        } else {
            prev_in_para_is_trailer = false;
        }
    }

    // Pass 2: `git interpret-trailers` trailing-paragraph promotion.
    if let Some(last_non_empty) = clean_lines.iter().rposition(|l| !l.trim().is_empty()) {
        let para_start = clean_lines[..=last_non_empty]
            .iter()
            .rposition(|l| l.trim().is_empty())
            .map_or(0, |blank_idx| blank_idx + 1);

        let para = &clean_lines[para_start..=last_non_empty];
        let has_known_trailer = flags[para_start..=last_non_empty].iter().any(|&f| f);
        if has_known_trailer {
            let mut prev_valid = false;
            let all_valid_trailer_syntax = para.iter().all(|&line| {
                let is_indented = line.starts_with([' ', '\t']);
                let valid = if is_indented {
                    prev_valid || is_commit_trailer(line)
                } else {
                    is_commit_trailer(line) || is_rfc822_trailer_line(line)
                };
                prev_valid = valid;
                valid
            });

            if all_valid_trailer_syntax {
                for flag in &mut flags[para_start..=last_non_empty] {
                    *flag = true;
                }
            }
        }
    }

    flags
}
