// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Unified diff hunk line layout with intra-line word-diff and syntax highlighting.

use super::{FileSyntaxHighlighter, expand_tabs};
use crate::diff::align::align_runs;
use crate::diff::document::{DiffLineType, HunkLocation, LineMarker, RowCell, RowPair};
use crate::diff::expand::ExpandedLine;
use crate::options::ViewOptions;
use tigrs_git::word_diff;

/// Formats unified diff rows, performing intra-line word-diff and syntax highlighting on modified runs.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_unified_lines(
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
            let mut cell = RowCell::new(
                LineMarker::Context,
                expanded_text.clone(),
                line.new_lineno.or(line.old_lineno),
            );
            if let Some(ref mut highlighter) = hl {
                let (_, new_spans) = highlighter.highlight_context(&expanded_text, hl_budget);
                cell.syntax_spans = new_spans;
            }
            rows.push(RowPair::unified(
                cell,
                line.anchor,
                DiffLineType::DiffContext,
            ));
            line_to_file.push(cur_f);
            line_to_hunk.push(line.anchor.or(enclosing_hunk));

            if line.no_newline_at_eof {
                rows.push(RowPair::unified(
                    RowCell::new(LineMarker::None, "\\ No newline at end of file", None),
                    None,
                    DiffLineType::Delimiter,
                ));
                line_to_file.push(cur_f);
                line_to_hunk.push(enclosing_hunk);
            }
            i += 1;
            continue;
        }

        // Change run: collect contiguous deletions followed by additions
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

        let del_count = del_end - del_start;
        let add_count = add_end - add_start;

        let mut old_spans: Vec<Vec<(u32, u32)>> = vec![Vec::new(); del_count];
        let mut new_spans: Vec<Vec<(u32, u32)>> = vec![Vec::new(); add_count];

        let old_texts: Vec<String> = lines[del_start..del_end]
            .iter()
            .map(|l| expand_tabs(&l.content, tab_size))
            .collect();
        let new_texts: Vec<String> = lines[add_start..add_end]
            .iter()
            .map(|l| expand_tabs(&l.content, tab_size))
            .collect();

        if opts.word_diff && del_count > 0 && add_count > 0 && *wd_budget > 0 {
            *wd_budget = wd_budget.saturating_sub(del_count + add_count);
            let old_slices: Vec<&str> = old_texts.iter().map(String::as_str).collect();
            let new_slices: Vec<&str> = new_texts.iter().map(String::as_str).collect();

            let alignment = align_runs(&old_slices, &new_slices, opts.word_diff_pairing.into());

            for (oi_opt, ni_opt) in alignment {
                if let (Some(oi), Some(ni)) = (oi_opt, ni_opt)
                    && let Some(wd) = word_diff(&old_texts[oi], &new_texts[ni])
                {
                    old_spans[oi] = wd
                        .old
                        .iter()
                        .map(|s| (s.start as u32, s.end as u32))
                        .collect();
                    new_spans[ni] = wd
                        .new
                        .iter()
                        .map(|s| (s.start as u32, s.end as u32))
                        .collect();
                }
            }
        }

        // Emit deletions
        for (idx, line) in lines[del_start..del_end].iter().enumerate() {
            let expanded_text = &old_texts[idx];
            let mut cell = RowCell::new(LineMarker::Del, expanded_text.clone(), line.old_lineno);
            cell.emphasis.clone_from(&old_spans[idx]);
            if let Some(ref mut highlighter) = hl {
                cell.syntax_spans = highlighter.highlight_old(expanded_text, hl_budget);
            }
            rows.push(RowPair::unified(cell, line.anchor, DiffLineType::DiffDel));
            line_to_file.push(cur_f);
            line_to_hunk.push(line.anchor.or(enclosing_hunk));

            if line.no_newline_at_eof {
                rows.push(RowPair::unified(
                    RowCell::new(LineMarker::None, "\\ No newline at end of file", None),
                    None,
                    DiffLineType::Delimiter,
                ));
                line_to_file.push(cur_f);
                line_to_hunk.push(enclosing_hunk);
            }
        }

        // Emit additions
        for (idx, line) in lines[add_start..add_end].iter().enumerate() {
            let expanded_text = &new_texts[idx];
            let mut cell = RowCell::new(LineMarker::Add, expanded_text.clone(), line.new_lineno);
            cell.emphasis.clone_from(&new_spans[idx]);
            if let Some(ref mut highlighter) = hl {
                cell.syntax_spans = highlighter.highlight_new(expanded_text, hl_budget);
            }
            rows.push(RowPair::unified(cell, line.anchor, DiffLineType::DiffAdd));
            line_to_file.push(cur_f);
            line_to_hunk.push(line.anchor.or(enclosing_hunk));

            if line.no_newline_at_eof {
                rows.push(RowPair::unified(
                    RowCell::new(LineMarker::None, "\\ No newline at end of file", None),
                    None,
                    DiffLineType::Delimiter,
                ));
                line_to_file.push(cur_f);
                line_to_hunk.push(enclosing_hunk);
            }
        }
    }
}
