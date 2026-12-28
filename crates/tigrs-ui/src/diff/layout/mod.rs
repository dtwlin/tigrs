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

pub(crate) use headers::canonical_hunk_range_start;
pub use headers::{
    SHALLOW_BOUNDARY_NOTICE, classify_commit_body_lines, detect_file_language_badge,
    detect_invisible_change_badges, elide_middle_path, format_enclosing_symbol,
    format_magnitude_sparkline, format_real_file_header, format_real_hunk_header,
    format_rename_brace_diff, is_commit_trailer,
};

use headers::{
    HunkHeaderExpandState, append_commit_header_rows, append_diffstat_rows,
    append_file_header_rows, format_hunk_header_text,
};
use side_by_side::build_side_by_side_lines;
use unified::build_unified_lines;

use super::document::{DiffDocument, DiffLineType, HunkLocation, LineMarker, RowCell, RowPair};
use super::expand::{ExpandedItem, ExpandedLine, expand_file_items_with_hunk_context};
use crate::options::{DiffLayout, IgnoreSpace, ViewOptions};
use crate::term_cap::TerminalCapabilities;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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

/// Provider function mapping a repository-relative worktree path to loaded line slices
/// for worktree-backed synthetic diffs (`Unstaged`, `Untracked`, `Unmerged`).
pub type WorktreeLineProvider<'a> = &'a dyn Fn(&str) -> Option<Arc<[Arc<str>]>>;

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
    let mut matching_attrs: Vec<(usize, &FileDiff, &str)> = Vec::new();
    for attr_file in &diff.files {
        let scoped_target = if attr_file.path == ".gitattributes" {
            Some((0usize, file.path.as_str()))
        } else if let Some(dir) = attr_file.path.strip_suffix("/.gitattributes") {
            file.path
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
                .map(|rel| (dir.matches('/').count() + 1, rel))
        } else {
            None
        };
        if let Some((depth, target_path)) = scoped_target {
            matching_attrs.push((depth, attr_file, target_path));
        }
    }
    // Evaluate `.gitattributes` files from shallowest (repo root) to deepest, and lines
    // top-to-bottom within each file, so later negations (`-linguist-generated`) and deeper
    // overrides take precedence per Git's gitattributes rules.
    matching_attrs.sort_by_key(|(depth, _, _)| *depth);
    let mut diff_rule: Option<bool> = None;
    for (_, attr_file, target_path) in matching_attrs {
        for hunk in &attr_file.hunks {
            for line in &hunk.lines {
                if matches!(
                    line.kind,
                    tigrs_git::DiffLineKind::Add | tigrs_git::DiffLineKind::Context
                ) && let Some(val) =
                    gitattributes_line_marks_generated(&line.content, target_path)
                {
                    diff_rule = Some(val);
                }
            }
        }
    }
    diff_rule.unwrap_or(file.is_generated)
}

fn gitattributes_line_marks_generated(line: &str, file_path: &str) -> Option<bool> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let pattern = parts.next()?;
    if !simple_gitattr_glob_matches(pattern, file_path) {
        return None;
    }
    let mut generated = None;
    for attr in parts {
        if attr == "linguist-generated"
            || attr == "linguist-generated=true"
            || attr == "linguist-generated=1"
        {
            generated = Some(true);
        } else if attr == "-linguist-generated"
            || attr == "!linguist-generated"
            || attr == "linguist-generated=false"
        {
            generated = Some(false);
        }
    }
    generated
}

fn simple_gitattr_glob_matches(pattern: &str, file_path: &str) -> bool {
    let pat = pattern.trim_start_matches('/');
    let anchored = pattern.starts_with('/') || pat.contains('/');
    if pat == file_path {
        return true;
    }
    let file_name = file_path.rsplit('/').next().unwrap_or(file_path);
    if !anchored && pat == file_name {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix('*')
        && !pat.contains('/')
    {
        if anchored {
            if !file_path.contains('/') && file_path.ends_with(suffix) {
                return true;
            }
        } else if file_path.ends_with(suffix) || file_name.ends_with(suffix) {
            return true;
        }
    }
    if let Some(prefix) = pat.strip_suffix("/**") {
        let p = prefix.trim_end_matches('/');
        if file_path == p
            || file_path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return true;
        }
    }
    if let Some(prefix) = pat.strip_suffix("/*") {
        let p = prefix.trim_end_matches('/');
        if let Some(rest) = file_path.strip_prefix(p).and_then(|r| r.strip_prefix('/'))
            && !rest.contains('/')
        {
            return true;
        }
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

fn apply_moved_block_markers(
    diff: &CommitDiff,
    rows: &mut [RowPair],
    cancel: Option<&tigrs_core::CancellationToken>,
) -> bool {
    let Some(moved_anchors) = detect_moved_blocks_cancellable(diff, cancel) else {
        return false;
    };
    if moved_anchors.is_empty() {
        return true;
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
    true
}

/// Builds a `DiffDocument` from a `CommitDiff` with per-file folding, per-hunk context overrides,
/// and cooperative cancellation support.
#[must_use]
pub fn build_diff_document_cancellable_with_state(
    diff: &CommitDiff,
    opts: &ViewOptions,
    caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
    folded_files: &BTreeSet<usize>,
    hunk_extra_context: &BTreeMap<(usize, usize), usize>,
    cancel: Option<&tigrs_core::CancellationToken>,
) -> Option<DiffDocument> {
    build_diff_document_cancellable_with_state_and_worktree(
        diff,
        opts,
        caps,
        blob_provider,
        None,
        folded_files,
        hunk_extra_context,
        cancel,
    )
}

/// Builds a `DiffDocument` from a `CommitDiff` with per-file folding, per-hunk context overrides,
/// per-file worktree blob lookup, and cooperative cancellation support.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_diff_document_cancellable_with_state_and_worktree(
    diff: &CommitDiff,
    opts: &ViewOptions,
    _caps: &TerminalCapabilities,
    blob_provider: Option<BlobLineProvider>,
    worktree_provider: Option<WorktreeLineProvider>,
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

    let locale = opts.locale();
    append_commit_header_rows(
        diff,
        locale,
        &mut rows,
        &mut line_to_file,
        &mut line_to_hunk,
    );
    append_diffstat_rows(
        diff,
        locale,
        &mut rows,
        &mut line_to_file,
        &mut line_to_hunk,
    );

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
            let binary_note = crate::i18n::catalog(opts.locale())
                .diff
                .binary_files_differ
                .to_string();
            push_unified_row(
                RowCell::new(LineMarker::None, binary_note, None),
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
        let has_new_lines =
            file.status != FileChangeStatus::Deleted && file.hunks.iter().any(|h| h.new_len > 0);
        let blob_lines = if has_new_lines
            && (opts.diff_context > 3 || opts.is_full_context() || has_hunk_extra)
        {
            // For worktree-backed synthetic diffs (`Unstaged`, `Untracked`, `Unmerged`),
            // resolve each file's live worktree lines by its own path so multi-file diffs
            // never cross-contaminate via a shared null OID or fall back to `old_id`.
            worktree_provider
                .as_ref()
                .and_then(|wt| wt(&file.path).filter(|lines| !lines.is_empty()))
                .or_else(|| {
                    blob_provider.as_ref().and_then(|provider| {
                        file.new_id
                            .filter(|oid| !oid.is_null())
                            .and_then(|oid| provider(oid).filter(|lines| !lines.is_empty()))
                            .or_else(|| {
                                // Legacy single-file null-OID fallback for direct callers
                                // without `worktree_provider` (never used on multi-file diffs).
                                if worktree_provider.is_none() && diff.files.len() == 1 {
                                    provider(ObjectId::from_bytes_or_panic(&[0u8; 20]))
                                        .filter(|lines| !lines.is_empty())
                                } else {
                                    None
                                }
                            })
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

        let has_validated_blob = blob_lines
            .as_deref()
            .is_some_and(|b| super::expand::validate_blob_match(file, b));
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
                if opts.ignore_space != IgnoreSpace::No {
                    apply_ignore_space_filter(lines, opts.ignore_space);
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

                    let hunk_text = format_hunk_header_text(
                        f_idx,
                        hunk_idx,
                        file,
                        hunk_extra_context,
                        HunkHeaderExpandState {
                            effective_context,
                            effective_is_full,
                            has_validated_blob,
                        },
                        opts,
                    );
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

    if opts.color_moved && !apply_moved_block_markers(diff, &mut rows, cancel) {
        return None;
    }

    Some(
        DiffDocument::new(rows, file_indices, hunk_indices, line_to_file, line_to_hunk)
            .with_side_by_side(opts.diff_layout == DiffLayout::SideBySide),
    )
}

fn normalize_space_for_ignore(line: &str, mode: IgnoreSpace) -> Cow<'_, str> {
    match mode {
        IgnoreSpace::No => Cow::Borrowed(line),
        IgnoreSpace::AtEol => Cow::Borrowed(line.trim_end_matches([' ', '\t', '\r'])),
        IgnoreSpace::Some => {
            let trimmed = line.trim_end_matches([' ', '\t', '\r']);
            let mut out = String::with_capacity(trimmed.len());
            let mut in_ws = false;
            for ch in trimmed.chars() {
                if ch == ' ' || ch == '\t' {
                    if !in_ws {
                        out.push(' ');
                        in_ws = true;
                    }
                } else {
                    in_ws = false;
                    out.push(ch);
                }
            }
            Cow::Owned(out)
        }
        IgnoreSpace::All => {
            let mut out = String::with_capacity(line.len());
            for ch in line.chars() {
                if ch != ' ' && ch != '\t' && ch != '\r' {
                    out.push(ch);
                }
            }
            Cow::Owned(out)
        }
    }
}

/// Converts whitespace-only change pairs within each contiguous delete/add change block
/// into unchanged context lines according to `mode`, leaving non-whitespace changes and
/// their canonical staging anchors intact.
fn apply_ignore_space_filter(lines: &mut Vec<ExpandedLine>, mode: IgnoreSpace) {
    let input = std::mem::take(lines);
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        if !matches!(input[i].marker, LineMarker::Del | LineMarker::Add) {
            out.push(input[i].clone());
            i += 1;
            continue;
        }
        let block_start = i;
        while i < input.len() && matches!(input[i].marker, LineMarker::Del | LineMarker::Add) {
            i += 1;
        }
        let block = &input[block_start..i];
        let mut dels: Vec<&ExpandedLine> = Vec::new();
        let mut adds: Vec<&ExpandedLine> = Vec::new();
        for line in block {
            match line.marker {
                LineMarker::Del => dels.push(line),
                LineMarker::Add => adds.push(line),
                _ => {}
            }
        }
        if dels.is_empty() || adds.is_empty() {
            out.extend(block.iter().cloned());
            continue;
        }

        let norm_dels: Vec<Cow<'_, str>> = dels
            .iter()
            .map(|l| normalize_space_for_ignore(&l.content, mode))
            .collect();
        let norm_adds: Vec<Cow<'_, str>> = adds
            .iter()
            .map(|l| normalize_space_for_ignore(&l.content, mode))
            .collect();

        // Greedily align equal normalized lines in order (`del_i`, `add_j`) so
        // whitespace-only replacements become context lines while preserving real edits.
        // Buffer unmatched deletions and additions separately and flush `Del*` followed
        // by `Add*` before each matched context line (and at block end) so multi-line
        // replacement hunks never interleave `- + - +` and preserve `align_runs` / word-diff.
        let mut pending_dels: Vec<ExpandedLine> = Vec::new();
        let mut pending_adds: Vec<ExpandedLine> = Vec::new();
        let flush_pending = |out: &mut Vec<ExpandedLine>,
                             p_dels: &mut Vec<ExpandedLine>,
                             p_adds: &mut Vec<ExpandedLine>| {
            out.append(p_dels);
            out.append(p_adds);
        };

        let mut del_positions: HashMap<&str, VecDeque<usize>> =
            HashMap::with_capacity(norm_dels.len());
        for (idx, nd) in norm_dels.iter().enumerate() {
            del_positions.entry(nd.as_ref()).or_default().push_back(idx);
        }
        let mut add_positions: HashMap<&str, VecDeque<usize>> =
            HashMap::with_capacity(norm_adds.len());
        for (idx, na) in norm_adds.iter().enumerate() {
            add_positions.entry(na.as_ref()).or_default().push_back(idx);
        }

        let next_pos_after = |positions: &mut HashMap<&str, VecDeque<usize>>,
                              key: &str,
                              after: usize|
         -> Option<usize> {
            let queue = positions.get_mut(key)?;
            while queue.front().is_some_and(|&pos| pos <= after) {
                queue.pop_front();
            }
            queue.front().copied()
        };

        let mut d_idx = 0usize;
        let mut a_idx = 0usize;
        while d_idx < dels.len() && a_idx < adds.len() {
            if norm_dels[d_idx] == norm_adds[a_idx] {
                flush_pending(&mut out, &mut pending_dels, &mut pending_adds);
                out.push(ExpandedLine {
                    marker: LineMarker::Context,
                    content: Arc::clone(&adds[a_idx].content),
                    old_lineno: dels[d_idx].old_lineno,
                    new_lineno: adds[a_idx].new_lineno,
                    anchor: None,
                    no_newline_at_eof: adds[a_idx].no_newline_at_eof,
                });
                d_idx += 1;
                a_idx += 1;
                continue;
            }
            // Look ahead in adds or dels for the nearest matching normalized line in O(1) amortized time.
            let next_add = next_pos_after(&mut add_positions, norm_dels[d_idx].as_ref(), a_idx);
            let next_del = next_pos_after(&mut del_positions, norm_adds[a_idx].as_ref(), d_idx);
            match (next_del, next_add) {
                (Some(nd), Some(na)) => {
                    if (nd - d_idx) <= (na - a_idx) {
                        for del in &dels[d_idx..nd] {
                            pending_dels.push((*del).clone());
                        }
                        d_idx = nd;
                    } else {
                        for add in &adds[a_idx..na] {
                            pending_adds.push((*add).clone());
                        }
                        a_idx = na;
                    }
                }
                (Some(nd), None) => {
                    for del in &dels[d_idx..nd] {
                        pending_dels.push((*del).clone());
                    }
                    d_idx = nd;
                }
                (None, Some(na)) => {
                    for add in &adds[a_idx..na] {
                        pending_adds.push((*add).clone());
                    }
                    a_idx = na;
                }
                (None, None) => {
                    pending_dels.push(dels[d_idx].clone());
                    pending_adds.push(adds[a_idx].clone());
                    d_idx += 1;
                    a_idx += 1;
                }
            }
        }
        while d_idx < dels.len() {
            pending_dels.push(dels[d_idx].clone());
            d_idx += 1;
        }
        while a_idx < adds.len() {
            pending_adds.push(adds[a_idx].clone());
            a_idx += 1;
        }
        flush_pending(&mut out, &mut pending_dels, &mut pending_adds);
    }

    *lines = out;
}

/// Minimum contiguous lines required to classify a relocated run as a moved block.
const MIN_MOVED_LINES: usize = 3;
/// Minimum total alphanumeric characters across a moved block to avoid trivial brace/blank matches.
const MIN_MOVED_ALNUM_CHARS: usize = 20;
/// Maximum candidate offsets retained per 3-line trigram bucket to bound repetitive-line work.
const MAX_TRIGRAM_CANDIDATES: usize = 32;
/// Maximum line comparisons performed during moved-block detection before stopping early.
const MAX_MOVED_WORK: usize = 250_000;

#[derive(Debug)]
struct ChangeRun<'a> {
    file_idx: usize,
    hunk_idx: usize,
    group_id: usize,
    lines: Vec<(usize, &'a str, u64)>,
    alnum_prefix: Vec<usize>,
}

fn hash_normalized_line(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn build_alnum_prefix(lines: &[(usize, &str, u64)]) -> Vec<usize> {
    let mut prefix = Vec::with_capacity(lines.len() + 1);
    prefix.push(0);
    let mut acc = 0usize;
    for &(_, s, _) in lines {
        acc += s.chars().filter(|c| c.is_alphanumeric()).count();
        prefix.push(acc);
    }
    prefix
}

/// Returns `true` when the 3-line window starting at `offset` is a uniform run of
/// identical lines continuing directly from `offset - 1`.
#[inline]
fn is_uniform_continuation(lines: &[(usize, &str, u64)], offset: usize) -> bool {
    offset > 0
        && offset + 2 < lines.len()
        && lines[offset - 1].2 == lines[offset].2
        && lines[offset].2 == lines[offset + 1].2
        && lines[offset + 1].2 == lines[offset + 2].2
        && lines[offset - 1].1 == lines[offset].1
        && lines[offset].1 == lines[offset + 1].1
        && lines[offset + 1].1 == lines[offset + 2].1
}

/// Detects moved code blocks (`git diff --color-moved`) across a `CommitDiff`.
///
/// Returns the set of canonical `(file_idx, hunk_idx, line_idx)` anchors belonging
/// to relocated blocks of at least `MIN_MOVED_LINES` (3) contiguous lines and
/// `MIN_MOVED_ALNUM_CHARS` (20) alphanumeric characters.
#[must_use]
pub fn detect_moved_blocks(diff: &CommitDiff) -> HashSet<(usize, usize, usize)> {
    detect_moved_blocks_cancellable(diff, None).unwrap_or_default()
}

/// Cancellable, complexity-bounded implementation of [`detect_moved_blocks`].
///
/// Returns `None` if `cancel` is triggered before completion.
fn detect_moved_blocks_cancellable(
    diff: &CommitDiff,
    cancel: Option<&tigrs_core::CancellationToken>,
) -> Option<HashSet<(usize, usize, usize)>> {
    if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
        return None;
    }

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
        return Some(HashSet::new());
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
        return Some(HashSet::new());
    }

    let mut del_runs: Vec<ChangeRun<'_>> = Vec::new();
    let mut add_runs: Vec<ChangeRun<'_>> = Vec::new();
    let mut next_group_id: usize = 0;

    for (f_idx, file) in diff.files.iter().enumerate() {
        if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
            return None;
        }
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
                    let alnum_prefix = build_alnum_prefix(&del_lines);
                    del_runs.push(ChangeRun {
                        file_idx: f_idx,
                        hunk_idx: h_idx,
                        group_id,
                        lines: del_lines,
                        alnum_prefix,
                    });
                }

                let mut add_lines = Vec::new();
                while l_idx < hunk.lines.len() && hunk.lines[l_idx].kind == DiffLineKind::Add {
                    let norm = hunk.lines[l_idx].content.trim();
                    add_lines.push((l_idx, norm, hash_normalized_line(norm)));
                    l_idx += 1;
                }
                if add_lines.len() >= MIN_MOVED_LINES {
                    let alnum_prefix = build_alnum_prefix(&add_lines);
                    add_runs.push(ChangeRun {
                        file_idx: f_idx,
                        hunk_idx: h_idx,
                        group_id,
                        lines: add_lines,
                        alnum_prefix,
                    });
                }
            }
        }
    }

    if del_runs.is_empty() || add_runs.is_empty() {
        return Some(HashSet::new());
    }

    // Index 3-line hash windows across deletion runs, deduplicating uniform runs
    // and bounding per-trigram candidate buckets.
    let mut trigram_index: HashMap<(u64, u64, u64), Vec<(usize, usize)>> = HashMap::new();
    for (r_idx, run) in del_runs.iter().enumerate() {
        if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
            return None;
        }
        if run.lines.len() < MIN_MOVED_LINES {
            continue;
        }
        for offset in 0..=run.lines.len() - MIN_MOVED_LINES {
            if is_uniform_continuation(&run.lines, offset) {
                continue;
            }
            let key = (
                run.lines[offset].2,
                run.lines[offset + 1].2,
                run.lines[offset + 2].2,
            );
            let bucket = trigram_index.entry(key).or_default();
            if bucket.len() < MAX_TRIGRAM_CANDIDATES {
                bucket.push((r_idx, offset));
            }
        }
    }

    let mut moved: HashSet<(usize, usize, usize)> = HashSet::new();
    let mut work: usize = 0;

    for add_run in &add_runs {
        if cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled) {
            return None;
        }
        if work >= MAX_MOVED_WORK {
            break;
        }
        if add_run.lines.len() < MIN_MOVED_LINES {
            continue;
        }
        for j in 0..=add_run.lines.len() - MIN_MOVED_LINES {
            if j.is_multiple_of(256)
                && cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled)
            {
                return None;
            }
            if work >= MAX_MOVED_WORK {
                return Some(moved);
            }
            if is_uniform_continuation(&add_run.lines, j) {
                continue;
            }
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
                work += 1;
                if work > MAX_MOVED_WORK {
                    return Some(moved);
                }
                if work.is_multiple_of(1024)
                    && cancel.is_some_and(tigrs_core::CancellationToken::is_cancelled)
                {
                    return None;
                }
                // Verify exact 3-line match before left/right extension
                if del_run.lines[i].1 != add_run.lines[j].1
                    || del_run.lines[i + 1].1 != add_run.lines[j + 1].1
                    || del_run.lines[i + 2].1 != add_run.lines[j + 2].1
                {
                    continue;
                }

                // Left-maximal guard: skip diagonals already covered by an earlier (i-1, j-1)
                // start, while stepping left across uniform-run offsets skipped during
                // deduplication so asymmetric overlaps (e.g. A,A,A,A,B vs A,A,A,B) still find
                // their full maximal match.
                let mut start_i = i;
                let mut start_j = j;
                let mut already_covered = false;
                while start_i > 0
                    && start_j > 0
                    && del_run.lines[start_i - 1].1 == add_run.lines[start_j - 1].1
                {
                    if !is_uniform_continuation(&del_run.lines, start_i - 1)
                        && !is_uniform_continuation(&add_run.lines, start_j - 1)
                    {
                        already_covered = true;
                        break;
                    }
                    start_i -= 1;
                    start_j -= 1;
                    work += 1;
                    if work > MAX_MOVED_WORK {
                        return Some(moved);
                    }
                }
                if already_covered {
                    continue;
                }

                let max_right = (del_run.lines.len() - i).min(add_run.lines.len() - j);
                let mut right_len = MIN_MOVED_LINES;
                while right_len < max_right
                    && del_run.lines[i + right_len].1 == add_run.lines[j + right_len].1
                {
                    right_len += 1;
                    work += 1;
                    if work > MAX_MOVED_WORK {
                        break;
                    }
                }
                let match_len = (i - start_i) + right_len;
                if match_len >= MIN_MOVED_LINES {
                    let alnum_count =
                        add_run.alnum_prefix[start_j + match_len] - add_run.alnum_prefix[start_j];
                    if alnum_count >= MIN_MOVED_ALNUM_CHARS {
                        for (del_line, add_line) in del_run.lines[start_i..start_i + match_len]
                            .iter()
                            .zip(&add_run.lines[start_j..start_j + match_len])
                        {
                            moved.insert((del_run.file_idx, del_run.hunk_idx, del_line.0));
                            moved.insert((add_run.file_idx, add_run.hunk_idx, add_line.0));
                        }
                    }
                }
                if work > MAX_MOVED_WORK {
                    return Some(moved);
                }
            }
        }
    }

    Some(moved)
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
    new_hl: crate::highlight::IncrementalHighlighter,
    old_hl: Option<crate::highlight::IncrementalHighlighter>,
}

impl FileSyntaxHighlighter {
    fn new(path: &str, theme: &str) -> Option<Self> {
        Some(Self {
            new_hl: crate::highlight::IncrementalHighlighter::with_theme_if_supported(path, theme)?,
            old_hl: None,
        })
    }

    #[inline]
    fn highlight_spans_raw(
        hl: &mut crate::highlight::IncrementalHighlighter,
        text: &str,
    ) -> Arc<[crate::highlight::SyntaxSpan]> {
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
        Self::highlight_spans_raw(hl, text)
    }

    /// Forks `old_hl` from `new_hl` right before old/new lexical streams diverge so `old_hl`
    /// inherits any multi-line comment/string state opened by preceding context lines.
    #[inline]
    fn ensure_old_forked(&mut self) {
        if self.old_hl.is_none() {
            self.old_hl = Some(self.new_hl.clone());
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
        self.ensure_old_forked();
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
        if *budget == 0 {
            return Arc::from([]);
        }
        self.ensure_old_forked();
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
        if *budget == 0 {
            return (Arc::from([]), Arc::from([]));
        }
        if !text.trim().is_empty() {
            *budget -= 1;
        }
        let new_spans = Self::highlight_spans_raw(&mut self.new_hl, text);
        if let Some(old_hl) = self.old_hl.as_mut() {
            let old_spans = Self::highlight_spans_raw(old_hl, text);
            (old_spans, new_spans)
        } else {
            (Arc::clone(&new_spans), new_spans)
        }
    }
}
