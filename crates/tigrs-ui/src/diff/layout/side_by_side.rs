// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Side-by-side dual-pane diff hunk line layout with similarity alignment and syntax highlighting.

use super::{FileSyntaxHighlighter, expand_tabs};
use crate::diff::align::align_runs;
use crate::diff::document::{DiffLineType, HunkLocation, LineMarker, RowCell, RowPair};
use crate::diff::expand::ExpandedLine;
use crate::options::{DiffLayout, ViewOptions};
use std::sync::Arc;
use tigrs_git::word_diff;

/// Formats side-by-side dual pane diff rows with paired alignments and syntax highlighting.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_side_by_side_lines(
    lines: &[ExpandedLine],
    cur_f: Option<u32>,
    hunk_idx: Option<usize>,
    opts: &ViewOptions,
    mut hl: Option<&mut FileSyntaxHighlighter>,
    hl_budget: &mut usize,
    wd_budget: &mut usize,
    rows: &mut Vec<RowPair>,
    line_to_file: &mut Vec<Option<u32>>,
    line_to_hunk: &mut Vec<Option<HunkLocation>>,
) {
    let tab_size = opts.tab_size;
    let enclosing_hunk = cur_f.zip(hunk_idx).map(|(f_u32, h_idx)| HunkLocation {
        file_idx: f_u32 as usize,
        hunk_idx: h_idx,
        line_idx: None,
    });
    let mut i = 0;

    while i < lines.len() {
        let line = &lines[i];

        if line.marker == LineMarker::Context {
            let expanded_text = expand_tabs(&line.content, tab_size);
            let mut left_cell = RowCell::new(
                LineMarker::Context,
                Arc::from(expanded_text.as_str()),
                line.old_lineno,
            );
            let mut right_cell = RowCell::new(
                LineMarker::Context,
                Arc::from(expanded_text.as_str()),
                line.new_lineno,
            );
            if let Some(ref mut highlighter) = hl {
                let (old_spans, new_spans) =
                    highlighter.highlight_context(&expanded_text, hl_budget);
                left_cell.syntax_spans = old_spans;
                right_cell.syntax_spans = new_spans;
            }

            rows.push(RowPair::paired(
                Some(left_cell),
                Some(right_cell),
                line.anchor,
                DiffLineType::DiffContext,
            ));
            line_to_file.push(cur_f);
            line_to_hunk.push(line.anchor.or(enclosing_hunk));

            if line.no_newline_at_eof {
                let eof_cell = RowCell::new(LineMarker::None, "\\ No newline at end of file", None);
                rows.push(RowPair::paired(
                    Some(eof_cell.clone()),
                    Some(eof_cell),
                    None,
                    DiffLineType::Delimiter,
                ));
                line_to_file.push(cur_f);
                line_to_hunk.push(enclosing_hunk);
            }
            i += 1;
            continue;
        }

        // Change run
        let del_start = i;
        while i < lines.len() && lines[i].marker == LineMarker::Del {
            i += 1;
        }
        let del_end = i;

        let add_start = i;
        while i < lines.len() && lines[i].marker == LineMarker::Add {
            i += 1;
        }
        let add_end = i;

        let old_texts: Vec<String> = lines[del_start..del_end]
            .iter()
            .map(|l| expand_tabs(&l.content, tab_size))
            .collect();
        let new_texts: Vec<String> = lines[add_start..add_end]
            .iter()
            .map(|l| expand_tabs(&l.content, tab_size))
            .collect();

        // Pre-compute syntax spans sequentially across old and new change runs
        let old_syntax_spans: Vec<Arc<[crate::highlight::SyntaxSpan]>> =
            if let Some(ref mut highlighter) = hl {
                old_texts
                    .iter()
                    .map(|t| highlighter.highlight_old(t, hl_budget))
                    .collect()
            } else {
                vec![Arc::from([]); old_texts.len()]
            };

        let new_syntax_spans: Vec<Arc<[crate::highlight::SyntaxSpan]>> =
            if let Some(ref mut highlighter) = hl {
                new_texts
                    .iter()
                    .map(|t| highlighter.highlight_new(t, hl_budget))
                    .collect()
            } else {
                vec![Arc::from([]); new_texts.len()]
            };

        let old_slices: Vec<&str> = old_texts.iter().map(String::as_str).collect();
        let new_slices: Vec<&str> = new_texts.iter().map(String::as_str).collect();

        let alignment = align_runs(&old_slices, &new_slices, opts.word_diff_pairing.into());
        // Side-by-side mode always computes intra-line word diff on paired modification rows
        // (Gerrit-style two-tone row + word background highlighting).
        let run_word_diff = (opts.word_diff || opts.diff_layout == DiffLayout::SideBySide)
            && !old_texts.is_empty()
            && !new_texts.is_empty()
            && *wd_budget > 0;
        if run_word_diff {
            *wd_budget = wd_budget.saturating_sub(old_texts.len() + new_texts.len());
        }

        for (oi_opt, ni_opt) in alignment {
            match (oi_opt, ni_opt) {
                (Some(oi), Some(ni)) => {
                    let old_line = &lines[del_start + oi];
                    let new_line = &lines[add_start + ni];

                    let mut left_cell = RowCell::new(
                        LineMarker::Del,
                        Arc::from(old_texts[oi].as_str()),
                        old_line.old_lineno,
                    );
                    let mut right_cell = RowCell::new(
                        LineMarker::Add,
                        Arc::from(new_texts[ni].as_str()),
                        new_line.new_lineno,
                    );

                    left_cell.syntax_spans = old_syntax_spans[oi].clone();
                    right_cell.syntax_spans = new_syntax_spans[ni].clone();

                    if run_word_diff && let Some(wd) = word_diff(&old_texts[oi], &new_texts[ni]) {
                        left_cell.emphasis = wd
                            .old
                            .iter()
                            .map(|s| (s.start as u32, s.end as u32))
                            .collect();
                        right_cell.emphasis = wd
                            .new
                            .iter()
                            .map(|s| (s.start as u32, s.end as u32))
                            .collect();
                    }

                    let anchor = old_line.anchor.or(new_line.anchor);
                    let paired_anchor = if old_line.anchor.is_some() {
                        new_line.anchor
                    } else {
                        None
                    };
                    rows.push(RowPair::paired_with_anchors(
                        Some(left_cell),
                        Some(right_cell),
                        anchor,
                        paired_anchor,
                        DiffLineType::DiffAdd,
                    ));
                    line_to_file.push(cur_f);
                    line_to_hunk.push(anchor.or(enclosing_hunk));
                    if old_line.no_newline_at_eof || new_line.no_newline_at_eof {
                        let eof_cell =
                            RowCell::new(LineMarker::None, "\\ No newline at end of file", None);
                        rows.push(RowPair::paired(
                            old_line.no_newline_at_eof.then(|| eof_cell.clone()),
                            new_line.no_newline_at_eof.then_some(eof_cell),
                            None,
                            DiffLineType::Delimiter,
                        ));
                        line_to_file.push(cur_f);
                        line_to_hunk.push(enclosing_hunk);
                    }
                }
                (Some(oi), None) => {
                    let old_line = &lines[del_start + oi];
                    let mut left_cell = RowCell::new(
                        LineMarker::Del,
                        Arc::from(old_texts[oi].as_str()),
                        old_line.old_lineno,
                    );
                    left_cell.syntax_spans = old_syntax_spans[oi].clone();
                    rows.push(RowPair::paired(
                        Some(left_cell),
                        None,
                        old_line.anchor,
                        DiffLineType::DiffDel,
                    ));
                    line_to_file.push(cur_f);
                    line_to_hunk.push(old_line.anchor.or(enclosing_hunk));
                    if old_line.no_newline_at_eof {
                        let eof_cell =
                            RowCell::new(LineMarker::None, "\\ No newline at end of file", None);
                        rows.push(RowPair::paired(
                            Some(eof_cell),
                            None,
                            None,
                            DiffLineType::Delimiter,
                        ));
                        line_to_file.push(cur_f);
                        line_to_hunk.push(enclosing_hunk);
                    }
                }
                (None, Some(ni)) => {
                    let new_line = &lines[add_start + ni];
                    let mut right_cell = RowCell::new(
                        LineMarker::Add,
                        Arc::from(new_texts[ni].as_str()),
                        new_line.new_lineno,
                    );
                    right_cell.syntax_spans = new_syntax_spans[ni].clone();
                    rows.push(RowPair::paired(
                        None,
                        Some(right_cell),
                        new_line.anchor,
                        DiffLineType::DiffAdd,
                    ));
                    line_to_file.push(cur_f);
                    line_to_hunk.push(new_line.anchor.or(enclosing_hunk));
                    if new_line.no_newline_at_eof {
                        let eof_cell =
                            RowCell::new(LineMarker::None, "\\ No newline at end of file", None);
                        rows.push(RowPair::paired(
                            None,
                            Some(eof_cell),
                            None,
                            DiffLineType::Delimiter,
                        ));
                        line_to_file.push(cur_f);
                        line_to_hunk.push(enclosing_hunk);
                    }
                }
                (None, None) => {}
            }
        }
    }
}
