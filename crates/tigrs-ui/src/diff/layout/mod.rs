// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Layout builder converting a `CommitDiff` into a structured `DiffDocument`.
//!
//! Handles unified and side-by-side row generation, diff-so-fancy style headers,
//! hunk function contexts, context expansion, and intra-line word-diff pairing.

mod headers;
mod side_by_side;
#[cfg(test)]
mod tests;
mod unified;

pub use headers::{
    SHALLOW_BOUNDARY_NOTICE, classify_commit_body_lines, detect_file_language_badge,
    detect_invisible_change_badges, elide_middle_path, format_enclosing_symbol,
    format_magnitude_sparkline, format_real_file_header, format_real_hunk_header,
    format_rename_brace_diff, is_commit_trailer,
};

use headers::{
    append_commit_header_rows, append_diffstat_rows, append_file_header_rows,
    format_hunk_header_text,
};
use side_by_side::build_side_by_side_lines;
use unified::build_unified_lines;

use super::document::{DiffDocument, DiffLineType, HunkLocation, LineMarker, RowCell, RowPair};
use super::expand::{ExpandedItem, ExpandedLine, expand_file_items_with_hunk_context};
use crate::options::{DiffLayout, ViewOptions};
use crate::term_cap::TerminalCapabilities;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use tigrs_git::{CommitDiff, DiffHunk, DiffLineKind, FileChangeStatus, FileDiff, ObjectId};

/// Expands tab characters in `s` to spaces using `tab_size` and Unicode display column width.
/// Skips ANSI CSI escape sequences (`\x1b[...`) when calculating column width.
#[must_use]
pub fn expand_tabs(s: &str, tab_size: usize) -> String {
    if !s.contains('\t') {
        return s.to_string();
    }
    let tab_size = if tab_size == 0 { 8 } else { tab_size };
    let mut out = String::with_capacity(s.len() + 16);
    let mut col = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            out.push(c);
            if let Some(bracket) = chars.next() {
                out.push(bracket);
            }
            for esc_c in chars.by_ref() {
                out.push(esc_c);
                if ('\x40'..='\x7e').contains(&esc_c) {
                    break;
                }
            }
        } else if c == '\t' {
            let spaces = tab_size - (col % tab_size);
            for _ in 0..spaces {
                out.push(' ');
            }
            col += spaces;
        } else {
            out.push(c);
            col += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        }
    }
    out
}

/// Provider function mapping an object ID to loaded line slices.
pub type BlobLineProvider<'a> = &'a dyn Fn(ObjectId) -> Option<Arc<[Arc<str>]>>;

/// Builds a `DiffDocument` from a `CommitDiff` according to the provided `ViewOptions`.
#[must_use]
pub fn build_diff_document(
    diff: &CommitDiff,
    opts: &ViewOptions,
    caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
) -> DiffDocument {
    build_diff_document_cancellable(diff, opts, caps, blob_provider, None).unwrap_or_default()
}

/// Builds a `DiffDocument` from a `CommitDiff` with explicit per-file folding and per-hunk
/// extra context state.
#[must_use]
pub fn build_diff_document_with_state(
    diff: &CommitDiff,
    opts: &ViewOptions,
    caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
    folded_files: &BTreeSet<usize>,
    hunk_extra_context: &BTreeMap<(usize, usize), usize>,
) -> DiffDocument {
    build_diff_document_cancellable_with_state(
        diff,
        opts,
        caps,
        blob_provider,
        folded_files,
        hunk_extra_context,
        None,
    )
    .unwrap_or_default()
}

/// Builds a `DiffDocument` from a `CommitDiff` with cooperative cancellation support.
///
/// Returns `None` if `cancel` is triggered before completion.
#[must_use]
pub fn build_diff_document_cancellable(
    diff: &CommitDiff,
    opts: &ViewOptions,
    caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
    cancel: Option<&tigrs_core::CancellationToken>,
) -> Option<DiffDocument> {
    let default_folds = default_folded_files(diff, opts);
    let empty_hunk_ctx = BTreeMap::new();
    build_diff_document_cancellable_with_state(
        diff,
        opts,
        caps,
        blob_provider,
        &default_folds,
        &empty_hunk_ctx,
        cancel,
    )
}

/// Computes the initial set of folded file indices for `diff` under `opts`.
///
/// When `opts.diff_collapse_generated` is `true`, only files marked `linguist-generated`
/// in `.gitattributes` are auto-folded on open.
#[must_use]
pub fn default_folded_files(diff: &CommitDiff, opts: &ViewOptions) -> BTreeSet<usize> {
    let mut folds = BTreeSet::new();
    if opts.diff_collapse_generated {
        for (idx, file) in diff.files.iter().enumerate() {
            if is_file_linguist_generated(file, diff) {
                folds.insert(idx);
            }
        }
    }
    folds
}

/// Returns `true` if `file` is marked `linguist-generated` via `.gitattributes`
/// (either via [`FileDiff::is_generated`] from the `gix` attribute stack or via a
/// `.gitattributes` diff present in `diff`).
#[must_use]
pub fn is_file_linguist_generated(file: &FileDiff, diff: &CommitDiff) -> bool {
    if file.is_generated {
        return true;
    }
    for attr_file in &diff.files {
        if attr_file.path == ".gitattributes" || attr_file.path.ends_with("/.gitattributes") {
            for hunk in &attr_file.hunks {
                for line in &hunk.lines {
                    if matches!(
                        line.kind,
                        tigrs_git::DiffLineKind::Add | tigrs_git::DiffLineKind::Context
                    ) && gitattributes_line_marks_generated(&line.content, &file.path)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn gitattributes_line_marks_generated(line: &str, file_path: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(pattern) = parts.next() else {
        return false;
    };
    if !simple_gitattr_glob_matches(pattern, file_path) {
        return false;
    }
    let mut generated = false;
    for attr in parts {
        if attr == "linguist-generated"
            || attr == "linguist-generated=true"
            || attr == "linguist-generated=1"
        {
            generated = true;
        } else if attr == "-linguist-generated"
            || attr == "!linguist-generated"
            || attr == "linguist-generated=false"
        {
            generated = false;
        }
    }
    generated
}

fn simple_gitattr_glob_matches(pattern: &str, file_path: &str) -> bool {
    let pat = pattern.trim_start_matches('/');
    if pat == file_path {
        return true;
    }
    let file_name = file_path.rsplit('/').next().unwrap_or(file_path);
    if pat == file_name {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix('*')
        && (file_path.ends_with(suffix) || file_name.ends_with(suffix))
    {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/**")
        && file_path.starts_with(prefix)
    {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/*")
        && file_path.starts_with(prefix)
    {
        return true;
    }
    false
}

#[inline]
pub(super) fn push_unified_row(
    cell: RowCell,
    file_idx: Option<u32>,
    hunk_loc: Option<HunkLocation>,
    row_type: DiffLineType,
    rows: &mut Vec<RowPair>,
    line_to_file: &mut Vec<Option<u32>>,
    line_to_hunk: &mut Vec<Option<HunkLocation>>,
) {
    rows.push(RowPair::unified(cell, hunk_loc, row_type));
    line_to_file.push(file_idx);
    line_to_hunk.push(hunk_loc);
}

fn apply_moved_block_markers(diff: &CommitDiff, rows: &mut [RowPair]) {
    let moved_anchors = detect_moved_blocks(diff);
    if moved_anchors.is_empty() {
        return;
    }
    for row in rows {
        if row.right.is_none() {
            if let Some(HunkLocation {
                file_idx,
                hunk_idx,
                line_idx: Some(line_idx),
            }) = row.anchor
                && moved_anchors.contains(&(file_idx, hunk_idx, line_idx))
                && let Some(ref mut left) = row.left
            {
                left.is_moved = true;
            }
        } else {
            if let Some(HunkLocation {
                file_idx,
                hunk_idx,
                line_idx: Some(line_idx),
            }) = row.anchor
                && moved_anchors.contains(&(file_idx, hunk_idx, line_idx))
                && let Some(ref mut left) = row.left
                && left.marker == LineMarker::Del
            {
                left.is_moved = true;
            }
            let right_anchor = row.paired_anchor.or(row.anchor);
            if let Some(HunkLocation {
                file_idx,
                hunk_idx,
                line_idx: Some(line_idx),
            }) = right_anchor
                && moved_anchors.contains(&(file_idx, hunk_idx, line_idx))
                && let Some(ref mut right) = row.right
                && right.marker == LineMarker::Add
            {
                right.is_moved = true;
            }
        }
    }
}

/// Builds a `DiffDocument` from a `CommitDiff` with per-file folding, per-hunk context overrides,
/// and cooperative cancellation support.
#[must_use]
pub fn build_diff_document_cancellable_with_state(
    diff: &CommitDiff,
    opts: &ViewOptions,
    _caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
    folded_files: &BTreeSet<usize>,
    hunk_extra_context: &BTreeMap<(usize, usize), usize>,
    cancel: Option<&tigrs_core::CancellationToken>,
) -> Option<DiffDocument> {
    let estimated_rows: usize = diff
        .files
        .iter()
        .map(|f| f.hunks.iter().map(|h| h.lines.len() + 2).sum::<usize>() + 6)
        .sum::<usize>()
        + 16;
    let mut rows = Vec::with_capacity(estimated_rows);
    let mut file_indices = Vec::with_capacity(diff.files.len());
    let mut hunk_indices = Vec::new();
    let mut line_to_file = Vec::with_capacity(estimated_rows);
    let mut line_to_hunk = Vec::with_capacity(estimated_rows);

    append_commit_header_rows(diff, &mut rows, &mut line_to_file, &mut line_to_hunk);
    append_diffstat_rows(diff, &mut rows, &mut line_to_file, &mut line_to_hunk);

    // --- 3. Per-File Diff Generation ---
    let is_global_expanded =
        opts.diff_context > 3 || opts.is_full_context() || !hunk_extra_context.is_empty();
    let highlight_limit = crate::options::UiMemoryBudget::for_profile(opts.memory_profile)
        .max_diff_highlight_total_lines;
    let mut remaining_highlight_budget = if is_global_expanded && diff.files.len() <= 2 {
        highlight_limit.max(4_000)
    } else {
        highlight_limit
    };
    let mut remaining_word_diff_budget = crate::highlight::MAX_DIFF_WORD_DIFF_TOTAL_LINES;
    let mut remaining_full_context_budget = if diff.files.len() > 2 {
        opts.diff_context_full_max_lines.min(1_000)
    } else {
        opts.diff_context_full_max_lines
    };

    for (f_idx, file) in diff.files.iter().enumerate() {
        if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
            return None;
        }
        let cur_f = u32::try_from(f_idx).ok();
        file_indices.push(rows.len());

        let is_folded = folded_files.contains(&f_idx);
        append_file_header_rows(
            f_idx,
            file,
            diff,
            opts,
            is_folded,
            &mut rows,
            &mut line_to_file,
            &mut line_to_hunk,
        );
        if is_folded {
            continue;
        }

        if file.is_binary {
            push_unified_row(
                RowCell::new(LineMarker::None, "Binary files differ".to_string(), None),
                cur_f,
                None,
                DiffLineType::BinaryNote,
                &mut rows,
                &mut line_to_file,
                &mut line_to_hunk,
            );
            continue;
        }

        let has_hunk_extra = hunk_extra_context.keys().any(|&(f, _)| f == f_idx);
        let blob_lines = if opts.diff_context > 3 || opts.is_full_context() || has_hunk_extra {
            blob_provider.as_ref().and_then(|provider| {
                let primary_oid = if file.status == FileChangeStatus::Deleted {
                    file.old_id
                } else {
                    file.new_id
                };
                primary_oid
                    .and_then(|oid| provider(oid).filter(|lines| !lines.is_empty()))
                    .or_else(|| {
                        if file.status == FileChangeStatus::Deleted {
                            None
                        } else {
                            provider(ObjectId::from_bytes_or_panic(&[0u8; 20]))
                                .filter(|lines| !lines.is_empty())
                        }
                    })
                    .or_else(|| {
                        file.old_id
                            .and_then(|oid| provider(oid).filter(|lines| !lines.is_empty()))
                    })
            })
        } else {
            None
        };

        let blob_len = blob_lines.as_ref().map_or(0, |b| b.len());
        let (effective_context, effective_is_full) = if opts.is_full_context() {
            if blob_len > 0 && blob_len <= remaining_full_context_budget {
                remaining_full_context_budget =
                    remaining_full_context_budget.saturating_sub(blob_len);
                (opts.diff_context, true)
            } else {
                (20, false)
            }
        } else {
            (opts.diff_context, false)
        };

        let items = expand_file_items_with_hunk_context(
            f_idx,
            file,
            blob_lines.as_deref(),
            effective_context,
            effective_is_full,
            Some(hunk_extra_context),
        );

        let expanded_line_count = items.len();
        let mut file_hl = if opts.syntax_highlighting
            && !file.is_binary
            && remaining_highlight_budget > 0
            && expanded_line_count <= crate::highlight::MAX_HIGHLIGHT_LINES
        {
            FileSyntaxHighlighter::new(&file.path, &opts.syntax_theme)
        } else {
            None
        };

        let mut current_hunk_idx: Option<usize> = (!file.hunks.is_empty()).then_some(0);
        let mut section_lines: Vec<ExpandedLine> = Vec::new();

        let flush_section =
            |lines: &mut Vec<ExpandedLine>,
             hunk_idx: Option<usize>,
             hl: Option<&mut FileSyntaxHighlighter>,
             hl_budget: &mut usize,
             wd_budget: &mut usize,
             rows: &mut Vec<RowPair>,
             line_to_file: &mut Vec<Option<u32>>,
             line_to_hunk: &mut Vec<Option<HunkLocation>>| {
                if lines.is_empty() {
                    return;
                }
                if opts.diff_layout == DiffLayout::SideBySide {
                    build_side_by_side_lines(
                        lines,
                        cur_f,
                        hunk_idx,
                        opts,
                        hl,
                        hl_budget,
                        wd_budget,
                        rows,
                        line_to_file,
                        line_to_hunk,
                    );
                } else {
                    build_unified_lines(
                        lines,
                        cur_f,
                        hunk_idx,
                        opts,
                        hl,
                        hl_budget,
                        wd_budget,
                        rows,
                        line_to_file,
                        line_to_hunk,
                    );
                }
                lines.clear();
            };

        for item in items {
            match item {
                ExpandedItem::HunkHeader { hunk_idx } => {
                    if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
                        return None;
                    }
                    flush_section(
                        &mut section_lines,
                        current_hunk_idx,
                        file_hl.as_mut(),
                        &mut remaining_highlight_budget,
                        &mut remaining_word_diff_budget,
                        &mut rows,
                        &mut line_to_file,
                        &mut line_to_hunk,
                    );

                    current_hunk_idx = Some(hunk_idx);
                    hunk_indices.push(rows.len());

                    let hunk_text =
                        format_hunk_header_text(f_idx, hunk_idx, file, hunk_extra_context, opts);
                    push_unified_row(
                        RowCell::new(LineMarker::None, hunk_text, None),
                        cur_f,
                        Some(HunkLocation {
                            file_idx: f_idx,
                            hunk_idx,
                            line_idx: None,
                        }),
                        DiffLineType::HunkHeader,
                        &mut rows,
                        &mut line_to_file,
                        &mut line_to_hunk,
                    );
                }
                ExpandedItem::Line(line) => {
                    section_lines.push(line);
                }
            }
        }

        flush_section(
            &mut section_lines,
            current_hunk_idx,
            file_hl.as_mut(),
            &mut remaining_highlight_budget,
            &mut remaining_word_diff_budget,
            &mut rows,
            &mut line_to_file,
            &mut line_to_hunk,
        );
    }

    if opts.color_moved {
        apply_moved_block_markers(diff, &mut rows);
    }

    Some(DiffDocument::new(
        rows,
        file_indices,
        hunk_indices,
        line_to_file,
        line_to_hunk,
    ))
}

/// Minimum contiguous lines required to classify a relocated run as a moved block.
const MIN_MOVED_LINES: usize = 3;
/// Minimum total alphanumeric characters across a moved block to avoid trivial brace/blank matches.
const MIN_MOVED_ALNUM_CHARS: usize = 20;

#[derive(Debug)]
struct ChangeRun<'a> {
    file_idx: usize,
    hunk_idx: usize,
    group_id: usize,
    lines: Vec<(usize, &'a str, u64)>,
}

fn hash_normalized_line(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// Detects moved code blocks (`git diff --color-moved`) across a `CommitDiff`.
///
/// Returns the set of canonical `(file_idx, hunk_idx, line_idx)` anchors belonging
/// to relocated blocks of at least `MIN_MOVED_LINES` (3) contiguous lines and
/// `MIN_MOVED_ALNUM_CHARS` (20) alphanumeric characters.
#[must_use]
pub fn detect_moved_blocks(diff: &CommitDiff) -> HashSet<(usize, usize, usize)> {
    let has_enough_deletions = diff.files.iter().any(|f| {
        !f.is_binary
            && (f.deletions >= MIN_MOVED_LINES
                || f.hunks.iter().any(|h| {
                    h.lines
                        .iter()
                        .filter(|l| l.kind == DiffLineKind::Remove)
                        .count()
                        >= MIN_MOVED_LINES
                }))
    });
    if !has_enough_deletions {
        return HashSet::new();
    }
    let has_enough_additions = diff.files.iter().any(|f| {
        !f.is_binary
            && (f.additions >= MIN_MOVED_LINES
                || f.hunks.iter().any(|h| {
                    h.lines
                        .iter()
                        .filter(|l| l.kind == DiffLineKind::Add)
                        .count()
                        >= MIN_MOVED_LINES
                }))
    });
    if !has_enough_additions {
        return HashSet::new();
    }

    let mut del_runs: Vec<ChangeRun<'_>> = Vec::new();
    let mut add_runs: Vec<ChangeRun<'_>> = Vec::new();
    let mut next_group_id: usize = 0;

    for (f_idx, file) in diff.files.iter().enumerate() {
        if file.is_binary {
            continue;
        }
        for (h_idx, hunk) in file.hunks.iter().enumerate() {
            let mut l_idx = 0;
            while l_idx < hunk.lines.len() {
                if hunk.lines[l_idx].kind == DiffLineKind::Context {
                    l_idx += 1;
                    continue;
                }
                let group_id = next_group_id;
                next_group_id += 1;

                let mut del_lines = Vec::new();
                while l_idx < hunk.lines.len() && hunk.lines[l_idx].kind == DiffLineKind::Remove {
                    let norm = hunk.lines[l_idx].content.trim();
                    del_lines.push((l_idx, norm, hash_normalized_line(norm)));
                    l_idx += 1;
                }
                if del_lines.len() >= MIN_MOVED_LINES {
                    del_runs.push(ChangeRun {
                        file_idx: f_idx,
                        hunk_idx: h_idx,
                        group_id,
                        lines: del_lines,
                    });
                }

                let mut add_lines = Vec::new();
                while l_idx < hunk.lines.len() && hunk.lines[l_idx].kind == DiffLineKind::Add {
                    let norm = hunk.lines[l_idx].content.trim();
                    add_lines.push((l_idx, norm, hash_normalized_line(norm)));
                    l_idx += 1;
                }
                if add_lines.len() >= MIN_MOVED_LINES {
                    add_runs.push(ChangeRun {
                        file_idx: f_idx,
                        hunk_idx: h_idx,
                        group_id,
                        lines: add_lines,
                    });
                }
            }
        }
    }

    if del_runs.is_empty() || add_runs.is_empty() {
        return HashSet::new();
    }

    // Index 3-line hash windows across all deletion runs
    let mut trigram_index: HashMap<(u64, u64, u64), Vec<(usize, usize)>> = HashMap::new();
    for (r_idx, run) in del_runs.iter().enumerate() {
        if run.lines.len() < MIN_MOVED_LINES {
            continue;
        }
        for offset in 0..=run.lines.len() - MIN_MOVED_LINES {
            let key = (
                run.lines[offset].2,
                run.lines[offset + 1].2,
                run.lines[offset + 2].2,
            );
            trigram_index.entry(key).or_default().push((r_idx, offset));
        }
    }

    let mut moved: HashSet<(usize, usize, usize)> = HashSet::new();

    for add_run in &add_runs {
        if add_run.lines.len() < MIN_MOVED_LINES {
            continue;
        }
        for j in 0..=add_run.lines.len() - MIN_MOVED_LINES {
            let key = (
                add_run.lines[j].2,
                add_run.lines[j + 1].2,
                add_run.lines[j + 2].2,
            );
            let Some(candidates) = trigram_index.get(&key) else {
                continue;
            };
            for &(del_r_idx, i) in candidates {
                let del_run = &del_runs[del_r_idx];
                // Must be relocated from a different change group (not an in-place replacement)
                if del_run.group_id == add_run.group_id {
                    continue;
                }
                let max_len = (del_run.lines.len() - i).min(add_run.lines.len() - j);
                let mut match_len = 0;
                while match_len < max_len
                    && del_run.lines[i + match_len].1 == add_run.lines[j + match_len].1
                {
                    match_len += 1;
                }
                if match_len >= MIN_MOVED_LINES {
                    let alnum_count: usize = add_run.lines[j..j + match_len]
                        .iter()
                        .map(|(_, s, _)| s.chars().filter(|c| c.is_alphanumeric()).count())
                        .sum();
                    if alnum_count >= MIN_MOVED_ALNUM_CHARS {
                        for k in 0..match_len {
                            moved.insert((
                                del_run.file_idx,
                                del_run.hunk_idx,
                                del_run.lines[i + k].0,
                            ));
                            moved.insert((
                                add_run.file_idx,
                                add_run.hunk_idx,
                                add_run.lines[j + k].0,
                            ));
                        }
                    }
                }
            }
        }
    }

    moved
}

/// Computes the 1-based line number of the first modified line in a hunk.
pub(super) fn find_first_changed_lineno(hunk: &DiffHunk) -> u32 {
    let mut cur_new = hunk.new_start;
    let mut cur_old = hunk.old_start;
    for line in &hunk.lines {
        match line.kind {
            DiffLineKind::Context => {
                cur_new = cur_new.saturating_add(1);
                cur_old = cur_old.saturating_add(1);
            }
            DiffLineKind::Add => {
                return cur_new;
            }
            DiffLineKind::Remove => {
                return cur_old;
            }
        }
    }
    hunk.new_start
}

pub(super) struct FileSyntaxHighlighter {
    path: String,
    theme: String,
    new_hl: crate::highlight::IncrementalHighlighter,
    old_hl: Option<crate::highlight::IncrementalHighlighter>,
}

impl FileSyntaxHighlighter {
    fn new(path: &str, theme: &str) -> Option<Self> {
        Some(Self {
            path: path.to_string(),
            theme: theme.to_string(),
            new_hl: crate::highlight::IncrementalHighlighter::with_theme_if_supported(path, theme)?,
            old_hl: None,
        })
    }

    #[inline]
    fn highlight_with(
        hl: &mut crate::highlight::IncrementalHighlighter,
        text: &str,
        budget: &mut usize,
    ) -> Arc<[crate::highlight::SyntaxSpan]> {
        if *budget == 0 {
            return Arc::from([]);
        }
        if !text.trim().is_empty() {
            *budget -= 1;
        }
        let spans = hl.highlight_line_spans(text);
        if spans.is_empty() {
            // Preserve a zero-width sentinel span so blank/whitespace-only lines inside a
            // syntax-highlighted file still receive the syntax diff background tint (`has_syntax`).
            Arc::from([crate::highlight::SyntaxSpan {
                start: 0,
                end: 0,
                fg: crate::headless::Color::White,
                bold: false,
                italic: false,
            }])
        } else {
            Arc::from(spans)
        }
    }

    #[inline]
    pub(super) fn highlight_old(
        &mut self,
        text: &str,
        budget: &mut usize,
    ) -> Arc<[crate::highlight::SyntaxSpan]> {
        if *budget == 0 {
            return Arc::from([]);
        }
        if self.old_hl.is_none() {
            self.old_hl = crate::highlight::IncrementalHighlighter::with_theme_if_supported(
                &self.path,
                &self.theme,
            );
        }
        if let Some(hl) = self.old_hl.as_mut() {
            Self::highlight_with(hl, text, budget)
        } else {
            Arc::from([])
        }
    }

    #[inline]
    pub(super) fn highlight_new(
        &mut self,
        text: &str,
        budget: &mut usize,
    ) -> Arc<[crate::highlight::SyntaxSpan]> {
        Self::highlight_with(&mut self.new_hl, text, budget)
    }

    #[inline]
    pub(super) fn highlight_context(
        &mut self,
        text: &str,
        budget: &mut usize,
    ) -> (
        Arc<[crate::highlight::SyntaxSpan]>,
        Arc<[crate::highlight::SyntaxSpan]>,
    ) {
        if *budget > 0
            && let Some(old_hl) = self.old_hl.as_mut()
        {
            let _ = old_hl.highlight_line_spans(text);
        }
        let spans = Self::highlight_with(&mut self.new_hl, text, budget);
        (Arc::clone(&spans), spans)
    }
}
