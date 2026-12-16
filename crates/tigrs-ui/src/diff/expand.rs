// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Context expansion and full-file blob splicing.
//!
//! Provides display-only context trimming and blob gap splicing while preserving
//! the canonical `-U3` `CommitDiff` hunks intact for staging operations.

use super::document::{HunkLocation, LineMarker};
use std::sync::Arc;
use tigrs_git::{DiffHunk, DiffLineKind, FileChangeStatus, FileDiff};

/// A display line produced by context expansion or trimming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedLine {
    /// Line marker (+/-/space/none).
    pub marker: LineMarker,
    /// Line text content.
    pub content: Arc<str>,
    /// Old file line number (1-based), if applicable.
    pub old_lineno: Option<u32>,
    /// New file line number (1-based), if applicable.
    pub new_lineno: Option<u32>,
    /// Anchor pointing into canonical `-U3` hunk for staging, or `None` for spliced lines.
    pub anchor: Option<HunkLocation>,
    /// True if line has no trailing newline at end of file.
    pub no_newline_at_eof: bool,
}

/// An expanded display item within a file (either a hunk header or a diff line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpandedItem {
    /// Hunk header marker with hunk index.
    HunkHeader {
        /// 0-based index of the diff hunk within the file.
        hunk_idx: usize,
    },
    /// Expanded line (content or spliced).
    Line(ExpandedLine),
}

/// Expands or trims hunks for a file according to `context` and `is_full`,
/// returning a sequence of items (hunk headers and lines) in display order.
#[must_use]
pub fn expand_file_items(
    file_idx: usize,
    file: &FileDiff,
    blob_lines: Option<&[Arc<str>]>,
    context: usize,
    is_full: bool,
) -> Vec<ExpandedItem> {
    expand_file_items_with_hunk_context(file_idx, file, blob_lines, context, is_full, None)
}

#[inline]
fn sanitize_blob_line(line: &Arc<str>) -> Arc<str> {
    match tigrs_core::ansi::strip_control_chars(line) {
        std::borrow::Cow::Borrowed(_) => Arc::clone(line),
        std::borrow::Cow::Owned(clean) => Arc::from(clean),
    }
}

/// Expands or trims hunks for a file according to `context`, `is_full`, and optional
/// per-hunk extra context overrides `hunk_extra_context` keyed by `(file_idx, hunk_idx)`.
#[must_use]
pub fn expand_file_items_with_hunk_context(
    file_idx: usize,
    file: &FileDiff,
    blob_lines: Option<&[Arc<str>]>,
    context: usize,
    is_full: bool,
    hunk_extra_context: Option<&std::collections::BTreeMap<(usize, usize), usize>>,
) -> Vec<ExpandedItem> {
    if file.hunks.is_empty() {
        return Vec::new();
    }

    let hunk_ctx = |h_idx: usize| -> usize {
        if is_full {
            return usize::MAX;
        }
        let extra = hunk_extra_context
            .and_then(|m| m.get(&(file_idx, h_idx)).copied())
            .unwrap_or(0);
        context.saturating_add(extra)
    };

    // Check if we can/should splice from the blob
    let can_splice = is_full || (0..file.hunks.len()).any(|h_idx| hunk_ctx(h_idx) > 3);
    let validated_blob = if can_splice {
        blob_lines.filter(|lines| validate_blob_match(file, lines))
    } else {
        None
    };

    let mut out = Vec::new();

    // Helper: determines how many gap lines between `left_idx` and `left_idx + 1` are
    // spliced onto the tail of `left_idx`, onto the head of `left_idx + 1`, and whether
    // the boundary is completely bridged. Also handles abutting `-U3` hunks (`gap_end <= gap_start`)
    // where canonical context was trimmed below 3 (e.g. `diff-context < 3`) and one side expands
    // past its own trimmed context into the abutting hunk's trimmed canonical lines.
    let gap_plan = |left_idx: usize| -> (usize, usize, bool) {
        let Some(left_hunk) = file.hunks.get(left_idx) else {
            return (0, 0, false);
        };
        let Some(right_hunk) = file.hunks.get(left_idx + 1) else {
            return (0, 0, false);
        };
        let gap_start = (left_hunk.new_start + left_hunk.new_len) as usize;
        let gap_end = right_hunk.new_start as usize;
        let prev_canon_trail = left_hunk
            .lines
            .iter()
            .rev()
            .take_while(|l| l.kind == DiffLineKind::Context)
            .count();
        let curr_canon_lead = right_hunk
            .lines
            .iter()
            .take_while(|l| l.kind == DiffLineKind::Context)
            .count();
        let prev_ctx = hunk_ctx(left_idx);
        let curr_ctx = hunk_ctx(left_idx + 1);
        if gap_end <= gap_start {
            let prev_missing = prev_canon_trail.saturating_sub(prev_ctx);
            let curr_missing = curr_canon_lead.saturating_sub(curr_ctx);
            if is_full {
                return (0, 0, true);
            }
            let prev_spill = prev_ctx.saturating_sub(prev_canon_trail);
            let curr_spill = curr_ctx.saturating_sub(curr_canon_lead);
            let prev_take = prev_spill.min(curr_missing);
            let next_take = curr_spill.min(prev_missing);
            let bridged = prev_missing.saturating_sub(next_take) == 0
                && curr_missing.saturating_sub(prev_take) == 0;
            if bridged {
                // Both hunks restore their full canonical context (`base_ctx.max(3)`) when
                // `bridged == true`, so return zero spliced lines to avoid duplicating boundary lines.
                return (0, 0, true);
            }
            return (prev_take, next_take, false);
        }
        let total_gap = gap_end - gap_start;
        if is_full {
            return (total_gap, 0, true);
        }
        let prev_extra = prev_ctx.saturating_sub(prev_canon_trail);
        let next_extra = curr_ctx.saturating_sub(curr_canon_lead);
        let prev_take = prev_extra.min(total_gap);
        let remaining = total_gap.saturating_sub(prev_take);
        let next_take = next_extra.min(remaining);
        let bridged = prev_take.saturating_add(next_take) >= total_gap;
        (prev_take, next_take, bridged)
    };

    for (h_idx, hunk) in file.hunks.iter().enumerate() {
        // Emit hunk header first so any leading spliced context for this hunk (including
        // hunk 0's prefix lines) sits below its gap banner / `@@` header rather than above it.
        out.push(ExpandedItem::HunkHeader { hunk_idx: h_idx });

        if h_idx == 0
            && let Some(blob) = validated_blob
        {
            let first_new_start = hunk.new_start as usize;
            let prefix_delta = i64::from(hunk.old_start) - i64::from(hunk.new_start);
            let prefix_count = if is_full {
                first_new_start.saturating_sub(1)
            } else {
                let extra = hunk_ctx(0).saturating_sub(3);
                extra.min(first_new_start.saturating_sub(1))
            };
            let end_0 = first_new_start.saturating_sub(1).min(blob.len());
            let start_0 = end_0.saturating_sub(prefix_count);
            for (offset, line) in blob[start_0..end_0].iter().enumerate() {
                let new_ln = (start_0 + offset + 1) as u32;
                let old_ln = u32::try_from(i64::from(new_ln) + prefix_delta)
                    .ok()
                    .filter(|&n| n > 0);
                out.push(ExpandedItem::Line(ExpandedLine {
                    marker: LineMarker::Context,
                    content: sanitize_blob_line(line),
                    old_lineno: old_ln,
                    new_lineno: Some(new_ln),
                    anchor: None,
                    no_newline_at_eof: false,
                }));
            }
        }

        let prev_gap_bridged = if h_idx > 0 && validated_blob.is_some() {
            let (prev_take, next_take, bridged) = gap_plan(h_idx - 1);
            if !is_full
                && next_take > 0
                && let Some(blob) = validated_blob
            {
                let prev_hunk = &file.hunks[h_idx - 1];
                let gap_start = (prev_hunk.new_start + prev_hunk.new_len) as usize;
                let gap_end = hunk.new_start as usize;
                let prev_delta = i64::from(prev_hunk.old_start + prev_hunk.old_len)
                    - i64::from(prev_hunk.new_start + prev_hunk.new_len);
                let (start_0, end_0) = if gap_end <= gap_start {
                    // Abutting hunks: reveal lines from `prev_hunk`'s trimmed canonical tail
                    // immediately before `gap_start` (just above this hunk's displayed leading lines).
                    let curr_lead = hunk
                        .lines
                        .iter()
                        .take_while(|l| l.kind == DiffLineKind::Context)
                        .count();
                    let shown_lead = hunk_ctx(h_idx).min(curr_lead);
                    let end_ln = gap_start.saturating_sub(curr_lead.saturating_sub(shown_lead));
                    let start_ln = end_ln.saturating_sub(next_take);
                    (
                        start_ln.saturating_sub(1),
                        end_ln.saturating_sub(1).min(blob.len()),
                    )
                } else {
                    let remaining_start = gap_start.saturating_add(prev_take);
                    let splice_start = gap_end.saturating_sub(next_take).max(remaining_start);
                    (
                        splice_start.saturating_sub(1),
                        gap_end.saturating_sub(1).min(blob.len()),
                    )
                };
                if end_0 > start_0 {
                    for (offset, line) in blob[start_0..end_0].iter().enumerate() {
                        let new_ln = (start_0 + offset + 1) as u32;
                        let old_ln = u32::try_from(i64::from(new_ln) + prev_delta)
                            .ok()
                            .filter(|&n| n > 0);
                        out.push(ExpandedItem::Line(ExpandedLine {
                            marker: LineMarker::Context,
                            content: sanitize_blob_line(line),
                            old_lineno: old_ln,
                            new_lineno: Some(new_ln),
                            anchor: None,
                            no_newline_at_eof: false,
                        }));
                    }
                }
            }
            bridged
        } else {
            false
        };

        let (next_prev_take, _, next_gap_bridged) =
            if h_idx + 1 < file.hunks.len() && validated_blob.is_some() {
                gap_plan(h_idx)
            } else {
                (0, 0, false)
            };

        let base_ctx = hunk_ctx(h_idx);
        let leading_ctx = if prev_gap_bridged {
            base_ctx.max(3)
        } else {
            base_ctx
        };
        let trailing_ctx = if next_gap_bridged {
            base_ctx.max(3)
        } else {
            base_ctx
        };

        // Collect lines for this hunk
        let hunk_expanded = expand_single_hunk(file_idx, h_idx, hunk, leading_ctx, trailing_ctx);
        out.extend(hunk_expanded.into_iter().map(ExpandedItem::Line));

        // Splice trailing gap requested by this hunk between `h_idx` and `h_idx + 1`
        if next_prev_take > 0
            && let Some(blob) = validated_blob
            && let Some(next_hunk) = file.hunks.get(h_idx + 1)
        {
            let gap_start = (hunk.new_start + hunk.new_len) as usize;
            let gap_end = next_hunk.new_start as usize;
            let cur_delta =
                i64::from(hunk.old_start + hunk.old_len) - i64::from(hunk.new_start + hunk.new_len);
            let (start_0, end_0) = if gap_end <= gap_start {
                // Abutting hunks: reveal lines from `next_hunk`'s trimmed canonical leading
                // context immediately starting at `gap_end`.
                let splice_start = gap_end;
                let splice_end = splice_start.saturating_add(next_prev_take);
                (
                    splice_start.saturating_sub(1),
                    splice_end.saturating_sub(1).min(blob.len()),
                )
            } else {
                let splice_end = gap_start.saturating_add(next_prev_take).min(gap_end);
                (
                    gap_start.saturating_sub(1),
                    splice_end.saturating_sub(1).min(blob.len()),
                )
            };
            if end_0 > start_0 {
                for (offset, line) in blob[start_0..end_0].iter().enumerate() {
                    let new_ln = (start_0 + offset + 1) as u32;
                    let old_ln = u32::try_from(i64::from(new_ln) + cur_delta)
                        .ok()
                        .filter(|&n| n > 0);
                    out.push(ExpandedItem::Line(ExpandedLine {
                        marker: LineMarker::Context,
                        content: sanitize_blob_line(line),
                        old_lineno: old_ln,
                        new_lineno: Some(new_ln),
                        anchor: None,
                        no_newline_at_eof: false,
                    }));
                }
            }
        }
    }

    // Splice suffix after last hunk
    if let Some(blob) = validated_blob
        && let Some(last_hunk) = file.hunks.last()
    {
        let last_idx = file.hunks.len().saturating_sub(1);
        let last_new_end = (last_hunk.new_start + last_hunk.new_len) as usize;
        let last_delta = i64::from(last_hunk.old_start + last_hunk.old_len)
            - i64::from(last_hunk.new_start + last_hunk.new_len);
        if last_new_end > 0 && last_new_end <= blob.len() {
            let suffix_count = if is_full {
                blob.len().saturating_sub(last_new_end.saturating_sub(1))
            } else {
                let extra = hunk_ctx(last_idx).saturating_sub(3);
                extra.min(blob.len().saturating_sub(last_new_end.saturating_sub(1)))
            };

            let start_0 = last_new_end.saturating_sub(1);
            let end_0 = (start_0 + suffix_count).min(blob.len());
            if end_0 > start_0 {
                for (offset, line) in blob[start_0..end_0].iter().enumerate() {
                    let new_ln = (start_0 + offset + 1) as u32;
                    let old_ln = u32::try_from(i64::from(new_ln) + last_delta)
                        .ok()
                        .filter(|&n| n > 0);
                    out.push(ExpandedItem::Line(ExpandedLine {
                        marker: LineMarker::Context,
                        content: sanitize_blob_line(line),
                        old_lineno: old_ln,
                        new_lineno: Some(new_ln),
                        anchor: None,
                        no_newline_at_eof: false,
                    }));
                }
            }
        }
    }

    out
}

/// Expands or trims hunks for a file according to `context` and `is_full`.
///
/// If `blob_lines` is provided and valid, gaps between hunks and surrounding file
/// contents are spliced in with `anchor: None`.
#[must_use]
pub fn expand_file_lines(
    file_idx: usize,
    file: &FileDiff,
    blob_lines: Option<&[Arc<str>]>,
    context: usize,
    is_full: bool,
) -> Vec<ExpandedLine> {
    expand_file_items(file_idx, file, blob_lines, context, is_full)
        .into_iter()
        .filter_map(|item| match item {
            ExpandedItem::Line(l) => Some(l),
            ExpandedItem::HunkHeader { .. } => None,
        })
        .collect()
}

/// Expands or trims a single hunk's lines, computing line numbers and anchors.
fn expand_single_hunk(
    file_idx: usize,
    hunk_idx: usize,
    hunk: &DiffHunk,
    leading_ctx: usize,
    trailing_ctx: usize,
) -> Vec<ExpandedLine> {
    let mut out = Vec::with_capacity(hunk.lines.len());
    let mut cur_old = hunk.old_start;
    let mut cur_new = hunk.new_start;

    // In context trimming (context < 3), identify leading/trailing context runs
    let leading_context_len = hunk
        .lines
        .iter()
        .take_while(|l| l.kind == DiffLineKind::Context)
        .count();
    let trailing_context_len = hunk
        .lines
        .iter()
        .rev()
        .take_while(|l| l.kind == DiffLineKind::Context)
        .count();

    let total = hunk.lines.len();

    for (l_idx, line) in hunk.lines.iter().enumerate() {
        let (marker, old_num, new_num) = match line.kind {
            DiffLineKind::Context => {
                let old = cur_old;
                let new = cur_new;
                cur_old = cur_old.saturating_add(1);
                cur_new = cur_new.saturating_add(1);
                (LineMarker::Context, Some(old), Some(new))
            }
            DiffLineKind::Add => {
                let new = cur_new;
                cur_new = cur_new.saturating_add(1);
                (LineMarker::Add, None, Some(new))
            }
            DiffLineKind::Remove => {
                let old = cur_old;
                cur_old = cur_old.saturating_add(1);
                (LineMarker::Del, Some(old), None)
            }
        };

        // Context trimming when leading or trailing context is below canonical 3 lines
        if line.kind == DiffLineKind::Context {
            if leading_ctx < 3 && l_idx < leading_context_len {
                let skip_count = leading_context_len.saturating_sub(leading_ctx);
                if l_idx < skip_count {
                    continue;
                }
            } else if trailing_ctx < 3 && l_idx >= total.saturating_sub(trailing_context_len) {
                let trailing_start = total.saturating_sub(trailing_context_len);
                if l_idx >= trailing_start.saturating_add(trailing_ctx) {
                    continue;
                }
            }
        }

        let clean = tigrs_core::ansi::strip_control_chars(&line.content);
        out.push(ExpandedLine {
            marker,
            content: Arc::from(clean.as_ref()),
            old_lineno: old_num,
            new_lineno: new_num,
            anchor: Some(HunkLocation {
                file_idx,
                hunk_idx,
                line_idx: Some(l_idx),
            }),
            no_newline_at_eof: line.no_newline_at_eof,
        });
    }

    out
}

/// Verifies that `blob` represents the new-side file matching `file`'s hunks.
///
/// Rejects deleted or emptied files (no new-side lines to splice) and checks the
/// first non-`Remove` (`Context` or `Add`) line against the corresponding 1-based
/// `new_lineno` in `blob`.
pub(super) fn validate_blob_match(file: &FileDiff, blob: &[Arc<str>]) -> bool {
    if file.status == FileChangeStatus::Deleted
        || blob.is_empty()
        || file.hunks.iter().all(|h| h.new_len == 0)
    {
        return false;
    }
    for hunk in &file.hunks {
        if hunk.new_start == 0 || hunk.new_len == 0 {
            continue;
        }
        let mut cur_new = hunk.new_start as usize;
        for line in &hunk.lines {
            match line.kind {
                DiffLineKind::Remove => {}
                DiffLineKind::Context | DiffLineKind::Add => {
                    let idx = cur_new.saturating_sub(1);
                    let Some(blob_line) = blob.get(idx) else {
                        return false;
                    };
                    return sanitize_blob_line(blob_line).as_ref()
                        == tigrs_core::ansi::strip_control_chars(&line.content).as_ref();
                }
            }
            if line.kind != DiffLineKind::Remove {
                cur_new = cur_new.saturating_add(1);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tigrs_git::{DiffHunk, DiffLineKind, HunkLine};

    fn make_test_file() -> FileDiff {
        FileDiff {
            path: "foo.rs".to_string(),
            old_id: Some(gix::ObjectId::empty_tree(gix::hash::Kind::Sha1)),
            new_id: Some(gix::ObjectId::empty_tree(gix::hash::Kind::Sha1)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            status: tigrs_git::FileChangeStatus::Modified,
            is_binary: false,
            additions: 2,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 3,
                old_len: 3,
                new_start: 3,
                new_len: 4,
                func_context: Some("fn main()".to_string()),
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "line 3".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "old 4".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "new 4a".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "new 4b".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "line 5".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn test_expand_preserves_canonical_anchors() {
        let file = make_test_file();
        let expanded = expand_file_lines(0, &file, None, 3, false);
        assert_eq!(expanded.len(), 5);

        // Anchors point to canonical line indices
        assert_eq!(expanded[0].anchor.unwrap().line_idx, Some(0));
        assert_eq!(expanded[1].anchor.unwrap().line_idx, Some(1));
        assert_eq!(expanded[2].anchor.unwrap().line_idx, Some(2));
        assert_eq!(expanded[3].anchor.unwrap().line_idx, Some(3));
        assert_eq!(expanded[4].anchor.unwrap().line_idx, Some(4));
    }

    #[test]
    fn test_expand_full_file_splices_unanchored_lines() {
        let file = make_test_file();
        let blob: Vec<Arc<str>> = vec![
            Arc::from("line 1"),
            Arc::from("line 2"),
            Arc::from("line 3"),
            Arc::from("new 4a"),
            Arc::from("new 4b"),
            Arc::from("line 5"),
            Arc::from("line 6"),
            Arc::from("line 7"),
        ];

        let expanded = expand_file_lines(0, &file, Some(&blob), 3, true);
        // Spliced prefix (line 1, 2) + hunk (5 lines) + spliced suffix (line 6, 7) = 9 lines
        assert_eq!(expanded.len(), 9);

        // Spliced lines must have None anchor
        assert_eq!(expanded[0].anchor, None);
        assert_eq!(expanded[0].content.as_ref(), "line 1");
        assert_eq!(expanded[1].anchor, None);
        assert_eq!(expanded[1].content.as_ref(), "line 2");

        // Hunk lines must have real anchor
        assert!(expanded[2].anchor.is_some());
        assert_eq!(expanded[2].content.as_ref(), "line 3");

        // Suffix spliced lines carry cumulative old_lineno delta (+1 line inserted => old = new - 1)
        assert_eq!(expanded[7].anchor, None);
        assert_eq!(expanded[7].content.as_ref(), "line 6");
        assert_eq!(expanded[7].new_lineno, Some(7));
        assert_eq!(expanded[7].old_lineno, Some(6));
        assert_eq!(expanded[8].anchor, None);
        assert_eq!(expanded[8].content.as_ref(), "line 7");
        assert_eq!(expanded[8].new_lineno, Some(8));
        assert_eq!(expanded[8].old_lineno, Some(7));
    }

    #[test]
    fn test_deleted_and_emptied_files_never_splice_phantom_context() {
        let blob: Vec<Arc<str>> = vec![
            Arc::from("line 1"),
            Arc::from("line 2"),
            Arc::from("line 3"),
        ];

        // Deleted file (both `new_start: 0` and `new_start: 1, new_len: 0` shapes)
        for new_start in [0u32, 1u32] {
            let deleted = FileDiff {
                path: "gone.rs".to_string(),
                status: FileChangeStatus::Deleted,
                deletions: 3,
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: 3,
                    new_start,
                    new_len: 0,
                    lines: vec![
                        HunkLine {
                            kind: DiffLineKind::Remove,
                            content: "line 1".to_string(),
                            no_newline_at_eof: false,
                        },
                        HunkLine {
                            kind: DiffLineKind::Remove,
                            content: "line 2".to_string(),
                            no_newline_at_eof: false,
                        },
                        HunkLine {
                            kind: DiffLineKind::Remove,
                            content: "line 3".to_string(),
                            no_newline_at_eof: false,
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            };
            let lines = expand_file_lines(0, &deleted, Some(&blob), 10, true);
            assert_eq!(
                lines.len(),
                3,
                "deleted file spliced phantom context: {lines:?}"
            );
            assert!(lines.iter().all(|l| l.marker == LineMarker::Del));
        }

        // Emptied tracked file (`status: Modified`, `new_start: 0, new_len: 0`)
        let emptied = FileDiff {
            path: "emptied.rs".to_string(),
            status: FileChangeStatus::Modified,
            deletions: 2,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 2,
                new_start: 0,
                new_len: 0,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "line 1".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "line 2".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let emptied_lines = expand_file_lines(0, &emptied, Some(&blob), 10, true);
        assert_eq!(emptied_lines.len(), 2);
        assert!(emptied_lines.iter().all(|l| l.marker == LineMarker::Del));
    }

    #[test]
    fn test_expand_file_items_out_of_bounds_blob_does_not_panic() {
        let mut file = make_test_file();
        file.hunks[0].new_start = 25;
        // Short blob with only 2 lines where new_start is 25
        let short_blob: Vec<Arc<str>> = vec![Arc::from("short 1"), Arc::from("short 2")];
        let items = expand_file_items(0, &file, Some(&short_blob), 6, true);
        assert!(!items.is_empty());
    }

    #[test]
    fn test_round23_ui_p0_10_abutting_u3_hunks_trim_and_expand_cleanly_without_duplication() {
        let blob: Vec<Arc<str>> = (1..=20).map(|i| Arc::from(format!("line {i}"))).collect();
        let mk_lines = |start: u32, mod_ln: u32| -> Vec<HunkLine> {
            (start..start + 7)
                .map(|n| HunkLine {
                    kind: if n == mod_ln {
                        DiffLineKind::Add
                    } else {
                        DiffLineKind::Context
                    },
                    content: format!("line {n}"),
                    no_newline_at_eof: false,
                })
                .collect()
        };
        let file = FileDiff {
            path: "abut.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![
                DiffHunk {
                    old_start: 2,
                    old_len: 6,
                    new_start: 2,
                    new_len: 7,
                    func_context: None,
                    lines: mk_lines(2, 5),
                    ..Default::default()
                },
                DiffHunk {
                    old_start: 8,
                    old_len: 6,
                    new_start: 9,
                    new_len: 7,
                    func_context: None,
                    lines: mk_lines(9, 12),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        // 1. Trimmed -U1 leaves gap of 4 context lines (7, 8, 9, 10) between lines 6 and 11.
        let items_u1 = expand_file_items(0, &file, Some(&blob), 1, false);
        let linos_u1: Vec<u32> = items_u1
            .iter()
            .filter_map(|it| match it {
                ExpandedItem::Line(l) => l.new_lineno,
                ExpandedItem::HunkHeader { .. } => None,
            })
            .collect();
        assert_eq!(linos_u1, vec![4, 5, 6, 11, 12, 13]);

        // 2. Expanded context 5 spills across abutting -U3 hunks without duplicating overlapping lines.
        let items_u5 = expand_file_items(0, &file, Some(&blob), 5, false);
        let linos_u5: Vec<u32> = items_u5
            .iter()
            .filter_map(|it| match it {
                ExpandedItem::Line(l) => l.new_lineno,
                ExpandedItem::HunkHeader { .. } => None,
            })
            .collect();
        let mut dedup = linos_u5.clone();
        dedup.dedup();
        assert_eq!(
            linos_u5, dedup,
            "expanded abutting hunks must never duplicate overlapping lines: {linos_u5:?}"
        );
        assert!(linos_u5.windows(2).all(|w| w[0] < w[1]));

        // 3. Asymmetric per-hunk expansion (+10 on hunk 0 only, or hunk 1 only) under diff-context=1
        //    bridges the abutting boundary without duplicating lines 9..=10 or 7..=8.
        for expanded_hunk in [0usize, 1usize] {
            let mut extra = std::collections::BTreeMap::new();
            extra.insert((0usize, expanded_hunk), 10usize);
            let items =
                expand_file_items_with_hunk_context(0, &file, Some(&blob), 1, false, Some(&extra));
            let linos: Vec<u32> = items
                .iter()
                .filter_map(|it| match it {
                    ExpandedItem::Line(l) => l.new_lineno,
                    ExpandedItem::HunkHeader { .. } => None,
                })
                .collect();
            let mut sorted_dedup = linos.clone();
            sorted_dedup.dedup();
            assert_eq!(
                linos, sorted_dedup,
                "asymmetric expansion on hunk {expanded_hunk} must not duplicate boundary lines: {linos:?}"
            );
            assert!(
                linos.windows(2).all(|w| w[0] < w[1]),
                "asymmetric expansion on hunk {expanded_hunk} must stay strictly increasing: {linos:?}"
            );
            // Every boundary line 6..=11 must be present exactly once.
            for expected in 6..=11 {
                assert_eq!(
                    linos.iter().filter(|&&n| n == expected).count(),
                    1,
                    "line {expected} missing or duplicated for hunk {expanded_hunk}: {linos:?}"
                );
            }
        }

        // 4. Partial unbridged asymmetric expansion (diff-context=0, +4 on hunk 0 or hunk 1)
        //    reveals the single spilled line without duplication.
        for (expanded_hunk, expected_linos) in [
            (0usize, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 12]),
            (1usize, vec![5, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
        ] {
            let mut extra = std::collections::BTreeMap::new();
            extra.insert((0usize, expanded_hunk), 4usize);
            let items =
                expand_file_items_with_hunk_context(0, &file, Some(&blob), 0, false, Some(&extra));
            let linos: Vec<u32> = items
                .iter()
                .filter_map(|it| match it {
                    ExpandedItem::Line(l) => l.new_lineno,
                    ExpandedItem::HunkHeader { .. } => None,
                })
                .collect();
            assert_eq!(
                linos, expected_linos,
                "partial asymmetric expansion on hunk {expanded_hunk} mismatch"
            );
        }
    }
}
