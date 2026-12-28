// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Direct [`Canvas`] rendering and painting logic for unified and side-by-side diff views.
//!
//! Handles terminal column geometry, two-pane layout, line number gutters,
//! sign stripping, intra-line word emphasis, syntax highlighting, grapheme-safe
//! soft line wrapping, and horizontal scrolling without emitting intermediate
//! ANSI strings or hardcoded color tuples.

use super::document::{DiffDocument, DiffLineType, LineMarker, RowCell, RowPair};
use super::theme::{Attrs, DiffStyle, DiffTheme};
use crate::canvas::{Canvas, RenderContext};
use crate::options::{DiffLayout, LineGraphics, ViewOptions};
use crate::term_cap::ColorProfile;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Resolves the base `DiffStyle` for a given row type from the theme.
#[must_use]
pub fn style_for_type(theme: &DiffTheme, row_type: DiffLineType) -> DiffStyle {
    match row_type {
        DiffLineType::CommitHeader => theme.commit,
        DiffLineType::MergeHeader => theme.merge,
        DiffLineType::AuthorHeader => theme.author,
        DiffLineType::CommitterHeader => theme.committer,
        DiffLineType::DateHeader => theme.date,
        DiffLineType::MessageTitle => theme.message_title,
        DiffLineType::MessageBody => theme.message_body,
        DiffLineType::CommitTrailer => theme.trailer,
        DiffLineType::StatFile => theme.stat_file,
        DiffLineType::StatSummary => theme.stat_summary,
        DiffLineType::FileHeader
        | DiffLineType::FileMeta
        | DiffLineType::ModeChange
        | DiffLineType::StatusHint
        | DiffLineType::DiffHeader => theme.header,
        DiffLineType::FileOld | DiffLineType::BinaryNote => theme.file_old,
        DiffLineType::FileNew => theme.file_new,
        DiffLineType::HunkHeader => theme.hunk_header,
        DiffLineType::DiffContext => theme.context,
        DiffLineType::DiffAdd => theme.add,
        DiffLineType::DiffDel => theme.del,
        DiffLineType::Delimiter => theme.delimiter,
        DiffLineType::Empty => DiffStyle::default(),
    }
}

/// Viewport geometry and coordinates for painting a diff document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffViewport {
    /// Screen width in columns.
    pub width: u16,
    /// Screen height in rows.
    pub height: u16,
    /// Vertical scroll offset.
    pub scroll_offset: usize,
    /// Horizontal scroll offset.
    pub col_offset: usize,
    /// Cursor row index.
    pub cursor: usize,
    /// Whether document lines carry pre-formatted SGR output from an external `diff_formatter`.
    pub is_external_formatter: bool,
}

/// A display-width-bounded soft-wrap chunk over extended grapheme clusters:
/// `(starting_char_offset, clusters, display_width)`.
type WrapChunk<'a> = (usize, Vec<&'a str>, usize);
type WrapSliceRef<'a> = (usize, &'a [&'a str], usize);

struct UnifiedRowParams<'a> {
    row: &'a RowPair,
    ctx: &'a RenderContext<'a>,
    width: usize,
    col_offset: usize,
    is_cursor: bool,
    is_external_formatter: bool,
    lineno_digits: usize,
    wrap_chunk: Option<(usize, usize, &'a [&'a str], usize, bool)>,
    selection: Option<(usize, usize, bool)>,
}

struct CellContentParams<'a> {
    base_style: &'a DiffStyle,
    emph_style: &'a DiffStyle,
    selection_style: DiffStyle,
    selection_range: Option<(usize, usize, bool)>,
    theme: &'a DiffTheme,
    target_width: usize,
    col_offset: usize,
    is_cursor: bool,
    is_continuation: bool,
    profile: ColorProfile,
    wrap_slice: Option<(WrapSliceRef<'a>, bool)>,
}

#[inline]
fn cluster_width(g: &str) -> usize {
    UnicodeWidthStr::width(g).min(2)
}

/// Splits `text` into display-width-bounded grapheme slices `(char_offset, clusters, display_width)`
/// for soft line wrapping without ever splitting combining marks or ZWJ sequences.
///
/// The first visual chunk is bounded to `first_max_width` columns and every
/// continuation chunk (`chunk_idx > 0`) to `cont_max_width` columns.
fn split_wrap_slices(
    text: &str,
    first_max_width: usize,
    cont_max_width: usize,
) -> Vec<WrapChunk<'_>> {
    if text.is_empty() || first_max_width == 0 {
        return vec![(0, Vec::new(), 0)];
    }
    let cont_limit = cont_max_width.max(1);
    let mut slices = Vec::new();
    let mut cur_clusters: Vec<&str> = Vec::new();
    let mut cur_width = 0usize;
    let mut chunk_start_char = 0usize;
    let mut char_idx = 0usize;
    let mut cur_limit = first_max_width;

    for g in text.graphemes(true) {
        let cw = cluster_width(g);
        let g_chars = g.chars().count();
        if cur_width + cw > cur_limit && !cur_clusters.is_empty() {
            slices.push((
                chunk_start_char,
                std::mem::take(&mut cur_clusters),
                cur_width,
            ));
            chunk_start_char = char_idx;
            cur_width = 0;
            cur_limit = cont_limit;
        }
        cur_clusters.push(g);
        cur_width += cw;
        char_idx += g_chars;
    }
    if !cur_clusters.is_empty() || slices.is_empty() {
        slices.push((chunk_start_char, cur_clusters, cur_width));
    }
    slices
}

/// Counts display-width-bounded soft-wrapped lines for `text` without heap allocation.
fn count_wrap_slices(text: &str, first_max_width: usize, cont_max_width: usize) -> usize {
    if text.is_empty() || first_max_width == 0 {
        return 1;
    }
    let cont_limit = cont_max_width.max(1);
    let mut count = 1usize;
    let mut cur_width = 0usize;
    let mut has_clusters_in_chunk = false;
    let mut cur_limit = first_max_width;

    for g in text.graphemes(true) {
        let cw = cluster_width(g);
        if cur_width + cw > cur_limit && has_clusters_in_chunk {
            count += 1;
            cur_width = 0;
            cur_limit = cont_limit;
        }
        has_clusters_in_chunk = true;
        cur_width += cw;
    }
    count
}

/// Computes `(first_chunk_width, continuation_chunk_width)` for a soft-wrapped
/// unified content row so continuation rows that emit `cont_marker` (`↪` / `\`)
/// at column 0 never clip trailing glyphs.
/// Wrap widths `(first_line_width, continuation_line_width)` for unified diff rows.
fn unified_wrap_widths_with(
    cell_opt: Option<&RowCell>,
    line_number: bool,
    strip_signs: bool,
    w: usize,
    lineno_digits: usize,
) -> (usize, usize) {
    let mut gutter_cols = 0usize;
    if line_number && let Some(num) = cell_opt.and_then(|c| c.lineno).map(|n| n as usize) {
        let num_w = lineno_digits
            .max(num.checked_ilog10().map_or(1, |d| d as usize + 1))
            .max(4);
        gutter_cols += num_w + 1;
    }
    let has_sign_col = !strip_signs && cell_opt.and_then(|c| c.marker.as_char()).is_some();
    if has_sign_col {
        gutter_cols += 1;
    }
    let first_w = w.saturating_sub(gutter_cols).max(1);
    let cont_w = if !has_sign_col && !line_number && w >= 2 {
        w.saturating_sub(1).max(1)
    } else {
        first_w
    };
    (first_w, cont_w)
}

fn unified_wrap_widths(
    cell_opt: Option<&RowCell>,
    theme: &DiffTheme,
    options: &ViewOptions,
    w: usize,
    lineno_digits: usize,
) -> (usize, usize) {
    unified_wrap_widths_with(
        cell_opt,
        options.line_number,
        theme.strip_signs,
        w,
        lineno_digits,
    )
}

/// Returns `true` if `options.colors` contains an explicit custom emphasis override.
fn has_custom_emphasis_color(options: &ViewOptions, is_add: bool) -> bool {
    options.colors.keys().any(|k| {
        let low = k.trim().to_ascii_lowercase();
        if is_add {
            low == "diff-add-emphasis" || low == "diff_add_emphasis"
        } else {
            low == "diff-del-emphasis" || low == "diff_del_emphasis"
        }
    })
}

/// Computed horizontal column geometry shared by side-by-side height calculation,
/// soft-wrap slicing, and dual-pane row painting.
/// Sign-column configuration for [`WrapLayoutKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrapSignConfig {
    pub(crate) strip_unified: bool,
    pub(crate) show_sbs: bool,
}

/// Cached layout parameters needed by [`DiffView`](crate::view::DiffView) to compute
/// wrapped row heights during viewport scrolling and navigation without repainting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrapLayoutKey {
    pub(crate) wrap_lines: bool,
    pub(crate) is_side_by_side: bool,
    pub(crate) width: usize,
    pub(crate) line_number: bool,
    pub(crate) signs: WrapSignConfig,
}

impl WrapLayoutKey {
    #[must_use]
    pub(crate) fn from_context(
        is_side_by_side: bool,
        width: usize,
        options: &ViewOptions,
        theme: &DiffTheme,
    ) -> Self {
        Self {
            wrap_lines: options.wrap_lines,
            is_side_by_side,
            width,
            line_number: options.line_number,
            signs: WrapSignConfig {
                strip_unified: theme.strip_signs,
                show_sbs: sbs_show_signs(options, theme),
            },
        }
    }
}

#[inline]
fn sbs_show_signs(options: &ViewOptions, theme: &DiffTheme) -> bool {
    theme.profile == ColorProfile::Monochrome
        || options.diff_indicator == crate::options::DiffIndicator::Yes
}

#[derive(Debug, Clone, Copy)]
struct SbsGeometry {
    num_w: usize,
    gutter_w: usize,
    left_w: usize,
    right_w: usize,
    show_signs: bool,
    left_content_w: usize,
    right_content_w: usize,
}

impl SbsGeometry {
    fn compute_with(
        width: usize,
        lineno_digits: usize,
        line_number: bool,
        show_signs: bool,
    ) -> Self {
        let num_w = lineno_digits.max(4);
        let gutter_w = if line_number { num_w + 1 } else { 0 };
        let sep_w = 1;
        let avail = width.saturating_sub(gutter_w * 2 + sep_w);
        let left_w = avail / 2;
        let right_w = avail.saturating_sub(left_w);
        let sign_w = usize::from(show_signs);
        Self {
            num_w,
            gutter_w,
            left_w,
            right_w,
            show_signs,
            left_content_w: left_w.saturating_sub(sign_w).max(1),
            right_content_w: right_w.saturating_sub(sign_w).max(1),
        }
    }

    fn compute(
        width: usize,
        lineno_digits: usize,
        options: &ViewOptions,
        theme: &DiffTheme,
    ) -> Self {
        Self::compute_with(
            width,
            lineno_digits,
            options.line_number,
            sbs_show_signs(options, theme),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SbsSide {
    Left,
    Right,
}

impl SbsSide {
    const fn primary_marker(self) -> LineMarker {
        match self {
            Self::Left => LineMarker::Del,
            Self::Right => LineMarker::Add,
        }
    }

    const fn is_add(self) -> bool {
        matches!(self, Self::Right)
    }

    const fn pane_width(self, geom: SbsGeometry) -> usize {
        match self {
            Self::Left => geom.left_w,
            Self::Right => geom.right_w,
        }
    }

    const fn diff_style(self, theme: &DiffTheme) -> DiffStyle {
        match self {
            Self::Left => theme.del,
            Self::Right => theme.add,
        }
    }

    const fn emph_style(self, theme: &DiffTheme) -> DiffStyle {
        match self {
            Self::Left => theme.del_emphasis,
            Self::Right => theme.add_emphasis,
        }
    }
}

/// Returns the rendered terminal row height for `row` using a cached [`WrapLayoutKey`].
#[must_use]
pub(crate) fn wrapped_row_height_with_key(
    row: &RowPair,
    key: WrapLayoutKey,
    lineno_digits: usize,
) -> usize {
    if !key.wrap_lines {
        return 1;
    }
    let is_dual_pane = key.is_side_by_side && is_sbs_dual_pane_row(row);
    if !(is_dual_pane || is_content_row(row.row_type)) {
        return 1;
    }
    if is_dual_pane {
        let geom = SbsGeometry::compute_with(
            key.width,
            lineno_digits,
            key.line_number,
            key.signs.show_sbs,
        );
        let left_len = row.left.as_ref().map_or(0, |c| {
            count_wrap_slices(&c.text, geom.left_content_w, geom.left_content_w)
        });
        let right_len = row.right.as_ref().map_or(0, |c| {
            count_wrap_slices(&c.text, geom.right_content_w, geom.right_content_w)
        });
        left_len.max(right_len).max(1)
    } else {
        let cell_opt = row.left.as_ref().or(row.right.as_ref());
        let (first_w, cont_w) = unified_wrap_widths_with(
            cell_opt,
            key.line_number,
            key.signs.strip_unified,
            key.width,
            lineno_digits,
        );
        cell_opt
            .map_or(1, |c| count_wrap_slices(&c.text, first_w, cont_w))
            .max(1)
    }
}

fn wrapped_row_height(
    row: &RowPair,
    is_side_by_side: bool,
    theme: &DiffTheme,
    options: &ViewOptions,
    w: usize,
    lineno_digits: usize,
) -> usize {
    let mut key = WrapLayoutKey::from_context(is_side_by_side, w, options, theme);
    key.wrap_lines = true;
    wrapped_row_height_with_key(row, key, lineno_digits)
}

/// Paints the visible viewport of a `DiffDocument` directly onto `canvas`
/// (body rows `1 .. height - 1`).
pub fn paint_diff(
    canvas: &mut Canvas<'_>,
    doc: &DiffDocument,
    ctx: &RenderContext<'_>,
    viewport: &DiffViewport,
) {
    let _ = paint_diff_with_top_row(canvas, doc, ctx, viewport);
}

/// Side of a diff row targeted by code text selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DiffSelectionSide {
    /// Unified diff row (or full-width header/message row in side-by-side mode).
    Unified,
    /// Left (old/removed) pane of a side-by-side dual-pane row.
    Left,
    /// Right (new/added) pane of a side-by-side dual-pane row.
    Right,
}

/// Logical document endpoint of a diff code selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct DiffSelectionPoint {
    /// 0-based logical row index inside the active (primary or narrow fallback) [`DiffDocument`].
    pub row: usize,
    /// Inclusive starting Unicode scalar (`char`) index of the targeted grapheme (or line char len when past EOL).
    pub char_start: usize,
    /// Exclusive ending Unicode scalar (`char`) index of the targeted grapheme (or line char len when past EOL).
    pub char_end: usize,
    /// `true` when the pointer landed past the final character on this row.
    pub past_eol: bool,
}

/// Active multi-line or single-line code selection inside [`crate::view::DiffView`].
///
/// Stored in logical document coordinates `(row, side, char_idx)` so soft line wrapping,
/// horizontal scrolling, and vertical scrolling preserve exact text boundaries without
/// injecting wrap newlines, line numbers, or `+`/`-` diff markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct DiffCodeSelection {
    /// Document identity hash from `DiffView::document_identity_hash()` preventing stale reuse.
    pub doc_identity: u64,
    /// `true` when coordinates refer to `DiffView`'s transient narrow unified fallback document.
    pub is_fallback: bool,
    /// Locked diff side (`Unified`, `Left`, or `Right` in side-by-side mode).
    pub side: DiffSelectionSide,
    /// `true` when the drag began on a code line, skipping hunk/file header rows when spanning hunks.
    pub code_only: bool,
    /// `true` when the drag began in the line-number/sign gutter (selects whole lines).
    pub line_mode: bool,
    /// Fixed anchor endpoint where the drag started.
    pub anchor: DiffSelectionPoint,
    /// Moving active endpoint under the pointer.
    pub active: DiffSelectionPoint,
}

impl DiffCodeSelection {
    /// Returns ordered `(start_row, end_row)` inclusive logical row bounds.
    #[inline]
    #[must_use]
    pub(crate) const fn row_bounds(&self) -> (usize, usize) {
        if self.anchor.row <= self.active.row {
            (self.anchor.row, self.active.row)
        } else {
            (self.active.row, self.anchor.row)
        }
    }

    /// Returns `true` if `doc_row` in document mode `is_fallback` lies inside this selection's row span.
    #[inline]
    #[must_use]
    pub(crate) const fn contains_row(&self, doc_row: usize, is_fallback: bool) -> bool {
        let (lo, hi) = self.row_bounds();
        self.is_fallback == is_fallback && doc_row >= lo && doc_row <= hi
    }

    /// Resolves the selected `(start_char, end_char, highlight_empty_line)` range for `(doc_row, side)`,
    /// or `None` if this cell does not participate in the selection.
    #[must_use]
    pub(crate) fn row_char_range(
        &self,
        doc_row: usize,
        row_type: DiffLineType,
        side: DiffSelectionSide,
        line_char_len: usize,
    ) -> Option<(usize, usize, bool)> {
        if self.side != side {
            return None;
        }
        if self.code_only && !is_content_row(row_type) {
            return None;
        }
        let (lo_row, hi_row) = self.row_bounds();
        if doc_row < lo_row || doc_row > hi_row {
            return None;
        }
        if self.line_mode {
            return Some((0, line_char_len, true));
        }

        let forward = (
            self.anchor.row,
            self.anchor.char_start,
            self.anchor.char_end,
            self.anchor.past_eol,
        ) <= (
            self.active.row,
            self.active.char_start,
            self.active.char_end,
            self.active.past_eol,
        );
        let (start, end) = if forward {
            (self.anchor, self.active)
        } else {
            (self.active, self.anchor)
        };

        if start.row == end.row {
            if start.past_eol && end.past_eol {
                return None;
            }
            let s = start.char_start.min(line_char_len);
            let e = if end.past_eol {
                line_char_len
            } else {
                end.char_end.min(line_char_len)
            };
            if s >= e {
                return None;
            }
            Some((s, e, false))
        } else if doc_row == start.row {
            if line_char_len > 0 && (start.past_eol || start.char_start >= line_char_len) {
                // Drag started in empty space past EOL (or in a wrapped continuation gutter at
                // EOL) of a non-empty line: exclude this row cleanly so visual highlight and
                // copied text stay in sync without a spurious leading `\n`.
                return None;
            }
            let s = if start.past_eol {
                line_char_len
            } else {
                start.char_start.min(line_char_len)
            };
            Some((s, line_char_len, line_char_len == 0))
        } else if doc_row == end.row {
            let e = if end.past_eol {
                line_char_len
            } else {
                end.char_end.min(line_char_len)
            };
            if e == 0 && !end.past_eol {
                // Pointer sits before column 0 (in gutter) on the trailing row: exclude it cleanly.
                return None;
            }
            Some((0, e, line_char_len == 0 && end.past_eol))
        } else {
            Some((0, line_char_len, true))
        }
    }
}

/// Exact painted text-column span for one side of one physical diff screen row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PaintedTextSpan {
    /// Pane-local starting column of the rendered text (after line number, sign, and `<` indicator).
    pub text_start_x: u16,
    /// Number of visible terminal columns occupied by rendered text glyphs (excluding `$` and trailing pad).
    pub text_cols: u16,
    /// Starting Unicode scalar (`char`) index in `cell.text` for the first visible glyph.
    pub char_start: u32,
    /// Exclusive ending Unicode scalar (`char`) index in `cell.text` for the last visible glyph.
    pub char_end: u32,
    /// `true` when this screen row reaches the end of the logical line (not wrapped or `$`-truncated).
    pub reaches_eol: bool,
    /// `true` when this screen row is a soft-wrapped continuation chunk (`chunk_idx > 0`).
    pub is_continuation: bool,
}

/// Returns the displayed text slice for a unified diff row cell, stripping adaptive
/// `FileHeader` banner hints when `pane_width < 100` under `Banner` + `Auto` mode so
/// painting, mouse hit-testing, and code-selection extraction agree on exact character bounds.
#[must_use]
pub(crate) fn visible_unified_cell_text<'a>(
    row_type: DiffLineType,
    text: &'a str,
    options: &ViewOptions,
    pane_width: usize,
) -> &'a str {
    if row_type == DiffLineType::FileHeader
        && options.diff_presentation == crate::options::DiffPresentation::Banner
        && options.diff_hints == tigrs_core::DiffHintsMode::Auto
        && pane_width < 100
    {
        let hints = crate::i18n::catalog(options.locale()).diff.banner_hints;
        text.strip_suffix(hints).unwrap_or(text)
    } else {
        text
    }
}

/// Maps a pane-local terminal column `local_x` against a painted [`PaintedTextSpan`] and its
/// underlying plain text, returning `(char_start, char_end, past_eol)` at exact grapheme bounds.
#[must_use]
pub(crate) fn hit_test_text_span(
    plain_text: &str,
    span: PaintedTextSpan,
    local_x: u16,
) -> (usize, usize, bool) {
    let total_chars = plain_text.chars().count();
    let span_start = (span.char_start as usize).min(total_chars);
    let span_end = (span.char_end as usize).min(total_chars);

    if local_x < span.text_start_x {
        // On a horizontally scrolled non-continuation row, pointer in the gutter sits before
        // logical column 0 (`(0, 0, false)`), not at `span_start` (which would silently copy
        // unhighlighted off-screen `[0..col_offset)` text when dragging downward into the gutter).
        return if span.is_continuation {
            (span_start, span_start, false)
        } else {
            (0, 0, false)
        };
    }
    let rel_target = usize::from(local_x.saturating_sub(span.text_start_x));
    let span_cols = usize::from(span.text_cols);
    if rel_target >= span_cols {
        return if span.reaches_eol {
            (total_chars, total_chars, true)
        } else {
            (span_end, span_end, false)
        };
    }

    let mut col = 0usize;
    let mut char_idx = 0usize;
    for g in plain_text.graphemes(true) {
        let g_chars = g.chars().count();
        let next_char = char_idx + g_chars;
        if next_char <= span_start {
            char_idx = next_char;
            continue;
        }
        if char_idx >= span_end {
            break;
        }
        let cw = cluster_width(g);
        if rel_target < col + cw {
            return (char_idx, next_char.min(total_chars), false);
        }
        col += cw;
        char_idx = next_char;
    }

    if span.reaches_eol {
        (total_chars, total_chars, true)
    } else {
        (span_end, span_end, false)
    }
}

/// Slices `s` by Unicode scalar (`char`) range `[start_char .. end_char)` safely.
#[must_use]
pub(crate) fn slice_chars(s: &str, start_char: usize, end_char: usize) -> &str {
    if start_char >= end_char || s.is_empty() {
        return "";
    }
    let mut start_byte = s.len();
    let mut end_byte = s.len();
    for (i, (byte_idx, _)) in s.char_indices().enumerate() {
        if i == start_char {
            start_byte = byte_idx;
        }
        if i == end_char {
            end_byte = byte_idx;
            break;
        }
    }
    if start_byte >= end_byte {
        ""
    } else {
        &s[start_byte..end_byte]
    }
}

/// Semantic identity and painted column geometry of one physical body row emitted by [`paint_diff_recording`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PaintedDiffRow {
    /// Filler `~` row past document EOF.
    Empty,
    /// Logical document row (primary or narrow unified fallback) painted at this screen row.
    Document {
        /// Logical row index inside the painted [`DiffDocument`].
        row: usize,
        /// `true` when painted from the transient narrow unified fallback document.
        is_fallback: bool,
        /// `true` when painted as a dual-pane side-by-side row.
        is_sbs: bool,
        /// Pane-local column of the vertical side-by-side separator (`0` in unified rows).
        sbs_sep_x: u16,
        /// Painted text column span for unified rows or side-by-side left pane.
        left_span: Option<PaintedTextSpan>,
        /// Painted text column span for side-by-side right pane.
        right_span: Option<PaintedTextSpan>,
    },
    /// Adaptive sticky file/function header painted over body row 0.
    Sticky {
        /// 0-based index into `CommitDiff::files`.
        file_idx: usize,
        /// `true` when painted while `DiffView` is rendering its narrow unified fallback.
        is_fallback: bool,
    },
}

/// Paints the visible viewport of a `DiffDocument` directly onto `canvas` and returns
/// `(effective_top_row, top_row_wraps_multiple_lines)`, where `effective_top_row` is the
/// first painted document row index (which may advance past `viewport.scroll_offset` when
/// `wrap_lines` is active to keep the cursor on-screen) and `top_row_wraps_multiple_lines`
/// is `true` when that top row spans more than one visual screen row.
pub(crate) fn paint_diff_with_top_row(
    canvas: &mut Canvas<'_>,
    doc: &DiffDocument,
    ctx: &RenderContext<'_>,
    viewport: &DiffViewport,
) -> (usize, bool) {
    paint_diff_recording(canvas, doc, ctx, viewport, false, None, None)
}

/// Single diff painter optionally highlighting `selection` and recording each painted
/// physical body row (with exact text-column spans) into `recorded`.
///
/// Reuses `recorded`'s buffer (sized strictly to the visible body height) so hit-testing
/// never re-runs soft-wrapping or drifts from `effective_top_row` or narrow fallback layout.
pub(crate) fn paint_diff_recording(
    canvas: &mut Canvas<'_>,
    doc: &DiffDocument,
    ctx: &RenderContext<'_>,
    viewport: &DiffViewport,
    is_fallback: bool,
    selection: Option<&DiffCodeSelection>,
    mut recorded: Option<&mut Vec<PaintedDiffRow>>,
) -> (usize, bool) {
    if let Some(ref mut rec) = recorded {
        rec.clear();
    }
    let w = canvas.width().min(viewport.width as usize);
    let h = canvas.height().min(viewport.height as usize);
    if w == 0 || h == 0 {
        return (viewport.scroll_offset, false);
    }

    let theme = ctx.diff_theme;
    let options = ctx.options;
    let visible_height = h.saturating_sub(2);
    if let Some(ref mut rec) = recorded {
        rec.reserve(visible_height);
    }
    let lineno_digits = doc.max_lineno_digits.max(4);
    let base_empty = ctx.base_style();

    let is_side_by_side = !viewport.is_external_formatter
        && doc.is_side_by_side
        && options.diff_layout == DiffLayout::SideBySide
        && w >= options.side_by_side_min_width as usize;
    let soft_wrap =
        !viewport.is_external_formatter && options.wrap_lines && viewport.col_offset == 0;

    if soft_wrap {
        let mut screen_row = 0usize;
        let mut line_idx = viewport.scroll_offset;
        if viewport.cursor > line_idx && viewport.cursor < doc.len() && visible_height > 0 {
            let cursor_h = wrapped_row_height(
                &doc.rows[viewport.cursor],
                is_side_by_side,
                theme,
                options,
                w,
                lineno_digits,
            )
            .min(visible_height);
            let mut rows_before_cursor = 0usize;
            let mut min_start = viewport.cursor;
            for idx in (viewport.scroll_offset..viewport.cursor).rev() {
                let rh = wrapped_row_height(
                    &doc.rows[idx],
                    is_side_by_side,
                    theme,
                    options,
                    w,
                    lineno_digits,
                );
                if rows_before_cursor + rh + cursor_h > visible_height {
                    break;
                }
                rows_before_cursor += rh;
                min_start = idx;
            }
            line_idx = line_idx.max(min_start);
        }
        let effective_top_row = line_idx;
        let top_row_wraps = doc.rows.get(effective_top_row).is_some_and(|row| {
            wrapped_row_height(row, is_side_by_side, theme, options, w, lineno_digits) > 1
        });

        while screen_row < visible_height {
            if line_idx >= doc.len() {
                let y = screen_row + 1;
                canvas.fill_row(y, base_empty);
                canvas.put_char(0, y, '~', base_empty);
                if let Some(ref mut rec) = recorded {
                    rec.push(PaintedDiffRow::Empty);
                }
                screen_row += 1;
                continue;
            }

            let row = &doc.rows[line_idx];
            let is_cursor = line_idx == viewport.cursor;
            let active_sel = selection.filter(|s| s.is_fallback == is_fallback);

            if is_side_by_side && is_sbs_dual_pane_row(row) {
                let geom = SbsGeometry::compute(w, lineno_digits, options, theme);

                let left_slices = row
                    .left
                    .as_ref()
                    .map(|c| split_wrap_slices(&c.text, geom.left_content_w, geom.left_content_w))
                    .unwrap_or_default();
                let right_slices = row
                    .right
                    .as_ref()
                    .map(|c| split_wrap_slices(&c.text, geom.right_content_w, geom.right_content_w))
                    .unwrap_or_default();
                let total_chunks = left_slices.len().max(right_slices.len()).max(1);
                let left_sel = active_sel.and_then(|s| {
                    let len = row.left.as_ref().map_or(0, |c| c.text.chars().count());
                    s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Left, len)
                });
                let right_sel = active_sel.and_then(|s| {
                    let len = row.right.as_ref().map_or(0, |c| c.text.chars().count());
                    s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Right, len)
                });

                for chunk_idx in 0..total_chunks {
                    if screen_row >= visible_height {
                        break;
                    }
                    let y = screen_row + 1;
                    let left_is_last = chunk_idx + 1 >= left_slices.len();
                    let right_is_last = chunk_idx + 1 >= right_slices.len();
                    let left_slice = left_slices
                        .get(chunk_idx)
                        .map(|(off, chs, dw)| ((*off, chs.as_slice(), *dw), left_is_last));
                    let right_slice = right_slices
                        .get(chunk_idx)
                        .map(|(off, chs, dw)| ((*off, chs.as_slice(), *dw), right_is_last));
                    let (sbs_sep_x, left_span, right_span) = paint_side_by_side_row(
                        canvas,
                        y,
                        row,
                        ctx,
                        w,
                        0,
                        is_cursor,
                        lineno_digits,
                        Some((chunk_idx, left_slice, right_slice)),
                        left_sel,
                        right_sel,
                    );
                    if let Some(ref mut rec) = recorded {
                        rec.push(PaintedDiffRow::Document {
                            row: line_idx,
                            is_fallback,
                            is_sbs: true,
                            sbs_sep_x,
                            left_span,
                            right_span,
                        });
                    }
                    screen_row += 1;
                }
            } else if is_content_row(row.row_type) {
                let cell_opt = row.left.as_ref().or(row.right.as_ref());
                let (first_w, cont_w) =
                    unified_wrap_widths(cell_opt, theme, options, w, lineno_digits);
                let slices = cell_opt.map_or_else(
                    || vec![(0, Vec::new(), 0)],
                    |c| split_wrap_slices(&c.text, first_w, cont_w),
                );
                let uni_sel = active_sel.and_then(|s| {
                    let len = cell_opt.map_or(0, |c| c.text.chars().count());
                    s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Unified, len)
                });
                let total_slices = slices.len();

                for (chunk_idx, (char_off, chs, dw)) in slices.iter().enumerate() {
                    if screen_row >= visible_height {
                        break;
                    }
                    let y = screen_row + 1;
                    let is_last_chunk = chunk_idx + 1 >= total_slices;
                    let params = UnifiedRowParams {
                        row,
                        ctx,
                        width: w,
                        col_offset: 0,
                        is_cursor,
                        is_external_formatter: false,
                        lineno_digits,
                        wrap_chunk: Some((
                            chunk_idx,
                            *char_off,
                            chs.as_slice(),
                            *dw,
                            is_last_chunk,
                        )),
                        selection: uni_sel,
                    };
                    let left_span = paint_unified_row(canvas, y, &params);
                    if let Some(ref mut rec) = recorded {
                        rec.push(PaintedDiffRow::Document {
                            row: line_idx,
                            is_fallback,
                            is_sbs: false,
                            sbs_sep_x: 0,
                            left_span,
                            right_span: None,
                        });
                    }
                    screen_row += 1;
                }
            } else {
                let y = screen_row + 1;
                let cell_opt = row.left.as_ref().or(row.right.as_ref());
                let uni_sel = active_sel.and_then(|s| {
                    let len = cell_opt.map_or(0, |c| {
                        visible_unified_cell_text(row.row_type, &c.text, options, w)
                            .chars()
                            .count()
                    });
                    s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Unified, len)
                });
                let params = UnifiedRowParams {
                    row,
                    ctx,
                    width: w,
                    col_offset: 0,
                    is_cursor,
                    is_external_formatter: false,
                    lineno_digits,
                    wrap_chunk: None,
                    selection: uni_sel,
                };
                let left_span = paint_unified_row(canvas, y, &params);
                if let Some(ref mut rec) = recorded {
                    rec.push(PaintedDiffRow::Document {
                        row: line_idx,
                        is_fallback,
                        is_sbs: false,
                        sbs_sep_x: 0,
                        left_span,
                        right_span: None,
                    });
                }
                screen_row += 1;
            }

            line_idx += 1;
        }
        (effective_top_row, top_row_wraps)
    } else {
        let active_sel = selection.filter(|s| s.is_fallback == is_fallback);
        for row_idx in 0..visible_height {
            let y = row_idx + 1;
            let line_idx = viewport.scroll_offset + row_idx;

            if line_idx < doc.len() {
                let row = &doc.rows[line_idx];
                let is_cursor = line_idx == viewport.cursor;

                let painted = if is_side_by_side && is_sbs_dual_pane_row(row) {
                    let left_sel = active_sel.and_then(|s| {
                        let len = row.left.as_ref().map_or(0, |c| c.text.chars().count());
                        s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Left, len)
                    });
                    let right_sel = active_sel.and_then(|s| {
                        let len = row.right.as_ref().map_or(0, |c| c.text.chars().count());
                        s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Right, len)
                    });
                    let (sbs_sep_x, left_span, right_span) = paint_side_by_side_row(
                        canvas,
                        y,
                        row,
                        ctx,
                        w,
                        viewport.col_offset,
                        is_cursor,
                        lineno_digits,
                        None,
                        left_sel,
                        right_sel,
                    );
                    PaintedDiffRow::Document {
                        row: line_idx,
                        is_fallback,
                        is_sbs: true,
                        sbs_sep_x,
                        left_span,
                        right_span,
                    }
                } else {
                    let cell_opt = row.left.as_ref().or(row.right.as_ref());
                    let uni_sel = active_sel.and_then(|s| {
                        let len = cell_opt.map_or(0, |c| {
                            if viewport.is_external_formatter {
                                external_formatter_plain_line(&c.text, options.tab_size)
                                    .chars()
                                    .count()
                            } else {
                                visible_unified_cell_text(row.row_type, &c.text, options, w)
                                    .chars()
                                    .count()
                            }
                        });
                        s.row_char_range(line_idx, row.row_type, DiffSelectionSide::Unified, len)
                    });
                    let params = UnifiedRowParams {
                        row,
                        ctx,
                        width: w,
                        col_offset: viewport.col_offset,
                        is_cursor,
                        is_external_formatter: viewport.is_external_formatter,
                        lineno_digits,
                        wrap_chunk: None,
                        selection: uni_sel,
                    };
                    let left_span = paint_unified_row(canvas, y, &params);
                    PaintedDiffRow::Document {
                        row: line_idx,
                        is_fallback,
                        is_sbs: false,
                        sbs_sep_x: 0,
                        left_span,
                        right_span: None,
                    }
                };
                if let Some(ref mut rec) = recorded {
                    rec.push(painted);
                }
            } else {
                canvas.fill_row(y, base_empty);
                canvas.put_char(0, y, '~', base_empty);
                if let Some(ref mut rec) = recorded {
                    rec.push(PaintedDiffRow::Empty);
                }
            }
        }
        (viewport.scroll_offset, false)
    }
}

/// Returns true if `row_type` should be displayed as dual-pane in side-by-side mode.
const NO_NEWLINE_TEXT: &str = "\\ No newline at end of file";

pub(crate) fn is_content_row(row_type: DiffLineType) -> bool {
    matches!(
        row_type,
        DiffLineType::DiffContext | DiffLineType::DiffAdd | DiffLineType::DiffDel
    )
}

#[inline]
pub(crate) fn is_no_newline_row(row: &RowPair) -> bool {
    row.row_type == DiffLineType::Delimiter
        && (row
            .left
            .as_ref()
            .is_some_and(|c| c.marker == LineMarker::None && c.text.as_ref() == NO_NEWLINE_TEXT)
            || row.right.as_ref().is_some_and(|c| {
                c.marker == LineMarker::None && c.text.as_ref() == NO_NEWLINE_TEXT
            }))
}

#[inline]
pub(crate) fn is_sbs_dual_pane_row(row: &RowPair) -> bool {
    is_content_row(row.row_type) || is_no_newline_row(row)
}

/// Resolves the effective style for a cell on row `is_cursor`.
#[inline]
fn resolve_cursor_aware(style: DiffStyle, is_cursor: bool, ctx: &RenderContext<'_>) -> DiffStyle {
    if is_cursor { ctx.cursor_style() } else { style }
}

/// Renders visible grapheme clusters with composite `SyntaxSpan` foreground tokens and
/// word-diff emphasis backgrounds directly onto `canvas`.
///
/// Uses monotonic index cursors (`emph_idx`, `syntax_idx`) for $O(1)$ amortized
/// span lookup per cluster.
#[allow(clippy::too_many_arguments)]
fn paint_styled_clusters(
    canvas: &mut Canvas<'_>,
    mut x: usize,
    y: usize,
    visible_clusters: &[&str],
    char_offset: usize,
    cell: &RowCell,
    base_style: &DiffStyle,
    emph_style: &DiffStyle,
    selection_style: DiffStyle,
    selection_range: Option<(usize, usize)>,
    theme: &DiffTheme,
    options: &ViewOptions,
    profile: ColorProfile,
) -> usize {
    let has_syntax = options.syntax_highlighting
        && !cell.syntax_spans.is_empty()
        && profile != ColorProfile::Monochrome;
    let has_emph = (options.word_diff || options.diff_layout == DiffLayout::SideBySide)
        && !cell.emphasis.is_empty();

    let start_x = x;
    let mut emph_idx = 0usize;
    let mut syntax_idx = 0usize;
    let mut orig_idx = char_offset as u32;

    for &g in visible_clusters {
        let g_chars = g.chars().count() as u32;
        if selection_range.is_some_and(|(s, e)| (orig_idx as usize) >= s && (orig_idx as usize) < e)
        {
            let adv = canvas.put_grapheme(x, y, g, selection_style);
            x += adv;
            orig_idx = orig_idx.saturating_add(g_chars);
            continue;
        }
        let is_emph = if has_emph {
            while emph_idx < cell.emphasis.len() && cell.emphasis[emph_idx].1 <= orig_idx {
                emph_idx += 1;
            }
            emph_idx < cell.emphasis.len() && cell.emphasis[emph_idx].0 <= orig_idx
        } else {
            false
        };

        let bg = if is_emph {
            emph_style
                .bg
                .or_else(|| {
                    if has_syntax || options.diff_layout == DiffLayout::SideBySide {
                        theme.sbs_emph_bg(cell.marker)
                    } else {
                        None
                    }
                })
                .or(base_style.bg)
        } else {
            base_style.bg
        };

        let (fg, attrs) = if has_syntax {
            while syntax_idx < cell.syntax_spans.len()
                && cell.syntax_spans[syntax_idx].end <= orig_idx
            {
                syntax_idx += 1;
            }
            let active_span = if syntax_idx < cell.syntax_spans.len()
                && cell.syntax_spans[syntax_idx].start <= orig_idx
            {
                Some(&cell.syntax_spans[syntax_idx])
            } else {
                None
            };
            if let Some(span) = active_span {
                let mut attrs = if is_emph {
                    emph_style.attrs
                } else {
                    base_style.attrs
                };
                if span.bold || is_emph {
                    attrs |= Attrs::BOLD;
                }
                if span.italic {
                    attrs |= Attrs::ITALIC;
                }
                (Some(span.fg.downsample(profile)), attrs)
            } else if is_emph {
                (emph_style.fg.or(base_style.fg), emph_style.attrs)
            } else {
                (base_style.fg, base_style.attrs)
            }
        } else if is_emph {
            (emph_style.fg.or(base_style.fg), emph_style.attrs)
        } else {
            (base_style.fg, base_style.attrs)
        };

        let char_style = DiffStyle { fg, bg, attrs };
        let adv = canvas.put_grapheme(x, y, g, char_style);
        x += adv;
        orig_idx = orig_idx.saturating_add(g_chars);
    }

    x - start_x
}

/// Slices visible grapheme clusters starting at `col_offset` characters up to `max_cols`.
///
/// Returns `(clusters, actual_char_offset, display_width, truncated)`, where
/// `actual_char_offset` is the exact scalar index of `clusters[0]` (which may exceed
/// `col_offset` when a multi-codepoint cluster straddles `col_offset`).
fn slice_visible_clusters<'a>(
    text: &'a str,
    col_offset: usize,
    max_cols: usize,
) -> (Vec<&'a str>, usize, usize, bool) {
    let mut clusters: Vec<&'a str> = Vec::new();
    let mut dw = 0usize;
    let mut truncated = false;
    let mut skipped_chars = 0usize;

    for g in text.graphemes(true) {
        let g_chars = g.chars().count();
        if skipped_chars < col_offset {
            skipped_chars += g_chars;
            continue;
        }
        let cw = cluster_width(g);
        if dw + cw > max_cols {
            truncated = true;
            break;
        }
        clusters.push(g);
        dw += cw;
    }
    (clusters, skipped_chars, dw, truncated)
}

/// Strips control/ANSI sequences and expands tabs using the exact `1..=32` clamp
/// matching [`Canvas::put_sgr_str`].
#[must_use]
pub(crate) fn external_formatter_plain_line(raw: &str, tab_size: usize) -> String {
    let clean = tigrs_core::ansi::strip_control_chars(raw);
    crate::diff::layout::expand_tabs(&clean, tab_size.clamp(1, 32))
}

/// Slices visible grapheme clusters by display-column offset (`col_offset`) up to `max_cols`,
/// matching [`Canvas::put_sgr_str`] cell-for-cell.
///
/// Returns `(clusters_with_orig_char_idx, char_start, char_end, lead_pad_cols, display_width, truncated)`.
fn slice_visible_clusters_by_display_col(
    text: &str,
    col_offset: usize,
    max_cols: usize,
) -> (Vec<(&str, usize)>, usize, usize, usize, usize, bool) {
    let mut clusters: Vec<(&str, usize)> = Vec::new();
    let mut src_col = 0usize;
    let mut char_idx = 0usize;
    let mut first_char_idx: Option<usize> = None;
    let mut last_char_end: Option<usize> = None;
    let mut lead_pad_cols = 0usize;
    let mut dw = 0usize;
    let mut truncated = false;

    for g in text.graphemes(true) {
        let g_chars = g.chars().count();
        let gw = cluster_width(g);
        if gw == 0 {
            char_idx += g_chars;
            continue;
        }
        if src_col + gw <= col_offset {
            src_col += gw;
            char_idx += g_chars;
            continue;
        }
        if src_col < col_offset && src_col + gw > col_offset {
            if max_cols == 0 {
                truncated = true;
                break;
            }
            lead_pad_cols = 1;
            src_col += gw;
            char_idx += g_chars;
            continue;
        }
        if lead_pad_cols + dw + gw > max_cols {
            truncated = true;
            break;
        }
        if first_char_idx.is_none() {
            first_char_idx = Some(char_idx);
        }
        clusters.push((g, char_idx));
        dw += gw;
        src_col += gw;
        char_idx += g_chars;
        last_char_end = Some(char_idx);
    }
    let char_start = first_char_idx.unwrap_or(char_idx);
    let char_end = if truncated {
        last_char_end.unwrap_or(char_start)
    } else {
        char_idx
    };
    (clusters, char_start, char_end, lead_pad_cols, dw, truncated)
}

/// Paints a single unified row directly onto `canvas` at row `y`, returning its
/// exact painted text-column span for mouse code-selection hit-testing.
fn paint_unified_row(
    canvas: &mut Canvas<'_>,
    y: usize,
    params: &UnifiedRowParams<'_>,
) -> Option<PaintedTextSpan> {
    use std::fmt::Write as _;

    let theme = params.ctx.diff_theme;
    let options = params.ctx.options;
    let mut base_style = if params.is_external_formatter {
        DiffStyle::default()
    } else {
        style_for_type(theme, params.row.row_type)
    };
    if !options.no_color && base_style.bg.is_none() {
        base_style.bg = params.ctx.palette.canvas_bg;
    }

    let Some(cell) = params.row.left.as_ref().or(params.row.right.as_ref()) else {
        let fill = resolve_cursor_aware(base_style, params.is_cursor, params.ctx);
        canvas.fill_row(y, fill);
        return None;
    };

    if !params.is_external_formatter && !theme.custom_rules.is_empty() {
        let raw = cell.text.as_ref();
        let trimmed = raw.trim_start();
        for rule in &theme.custom_rules {
            let rule_prefix = rule.prefix.as_str();
            let rule_trimmed = rule_prefix.trim_start();
            if raw
                .get(..rule_prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(rule_prefix))
                || (!rule_trimmed.is_empty()
                    && trimmed
                        .get(..rule_trimmed.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(rule_trimmed)))
            {
                base_style = rule.style;
                if !options.no_color && base_style.bg.is_none() {
                    base_style.bg = params.ctx.palette.canvas_bg;
                }
                break;
            }
        }
    }

    let is_moved_line =
        options.color_moved && cell.is_moved && theme.profile != ColorProfile::Monochrome;

    let has_syntax = options.syntax_highlighting
        && !cell.syntax_spans.is_empty()
        && theme.profile != ColorProfile::Monochrome;
    let mut applied_syntax_tint = false;
    if is_moved_line && !params.is_cursor {
        base_style.bg = theme.moved_diff_bg(cell.marker);
    } else if has_syntax
        && !params.is_cursor
        && (base_style.bg.is_none() || base_style.bg == params.ctx.palette.canvas_bg)
        && let Some(tint) = theme.syntax_diff_bg(cell.marker)
    {
        base_style.bg = Some(tint);
        applied_syntax_tint = true;
    }

    let row_paint_style = resolve_cursor_aware(base_style, params.is_cursor, params.ctx);
    let fill_style = if params.is_cursor || base_style.bg.is_some() {
        row_paint_style
    } else {
        params.ctx.base_style()
    };
    canvas.fill_row(y, fill_style);

    let mut used_cols = 0usize;
    let is_continuation = params
        .wrap_chunk
        .is_some_and(|(chunk_idx, _, _, _, _)| chunk_idx > 0);
    let cont_marker = if options.line_graphics == LineGraphics::Ascii {
        '\\'
    } else {
        '↪'
    };

    // 1. Line Number Gutter (only for source code diff lines carrying a file line number)
    if options.line_number
        && let Some(num) = cell.lineno.map(|n| n as usize)
    {
        let gutter_style = if params.is_cursor {
            row_paint_style
        } else {
            let mut g = theme.gutter;
            if is_moved_line {
                g.bg = base_style.bg;
            } else if !options.no_color && g.bg.is_none() {
                g.bg = params.ctx.palette.canvas_bg;
            }
            g
        };
        let num_w = params
            .lineno_digits
            .max(num.checked_ilog10().map_or(1, |d| d as usize + 1))
            .max(4);
        let mut num_buf = String::with_capacity(num_w + 2);
        if is_continuation {
            let _ = write!(num_buf, "{cont_marker:>num_w$} ");
        } else {
            let _ = write!(num_buf, "{num:>num_w$} ");
        }
        used_cols += canvas.put_str(used_cols, y, &num_buf, gutter_style);
    }

    // 2. Marker (+/-/' ')
    if !theme.strip_signs
        && let Some(m) = cell.marker.as_char()
    {
        let m_disp = if is_continuation {
            if options.line_number {
                ' '
            } else {
                cont_marker
            }
        } else {
            m
        };
        used_cols += canvas.put_char(used_cols, y, m_disp, row_paint_style);
    } else if is_continuation && !options.line_number && params.width >= 2 {
        used_cols += canvas.put_char(used_cols, y, cont_marker, row_paint_style);
    }

    // 3. Line Content
    let raw_text = if cell.is_empty_line
        && (params.row.row_type == DiffLineType::DiffAdd
            || params.row.row_type == DiffLineType::DiffDel)
    {
        if cell.text.is_empty() {
            " "
        } else {
            &cell.text
        }
    } else {
        visible_unified_cell_text(params.row.row_type, &cell.text, options, params.width)
    };

    let max_avail = params.width.saturating_sub(used_cols);
    if max_avail == 0 {
        return Some(PaintedTextSpan {
            text_start_x: u16::try_from(used_cols).unwrap_or(u16::MAX),
            text_cols: 0,
            char_start: 0,
            char_end: 0,
            reaches_eol: cell.text.is_empty(),
            is_continuation,
        });
    }

    let sel_style = params.ctx.selection_style();

    // External diff formatter lines contain SGR color codes: render via `Canvas::put_sgr_str`.
    if params.is_external_formatter {
        canvas.put_sgr_str(
            used_cols,
            y,
            raw_text,
            params.col_offset,
            options.tab_size,
            row_paint_style,
            max_avail,
        );
        let expanded = external_formatter_plain_line(raw_text, options.tab_size);
        let (clusters, skipped_chars, char_end, lead_pad_cols, dw, truncated) =
            slice_visible_clusters_by_display_col(&expanded, params.col_offset, max_avail);
        let text_start = used_cols + lead_pad_cols;
        if let Some((sel_s, sel_e, show_empty)) = params.selection {
            if clusters.is_empty() && show_empty {
                if text_start < params.width {
                    canvas.put_char(text_start, y, ' ', sel_style);
                }
            } else {
                let mut col = 0usize;
                for &(g, orig_idx) in &clusters {
                    let cw = cluster_width(g);
                    if orig_idx < sel_e && orig_idx + g.chars().count() > sel_s {
                        canvas.restyle_span(text_start + col, y, cw, sel_style);
                    }
                    col += cw;
                }
            }
        }
        return Some(PaintedTextSpan {
            text_start_x: u16::try_from(text_start).unwrap_or(u16::MAX),
            text_cols: u16::try_from(dw).unwrap_or(u16::MAX),
            char_start: u32::try_from(skipped_chars).unwrap_or(u32::MAX),
            char_end: u32::try_from(char_end).unwrap_or(u32::MAX),
            reaches_eol: !truncated,
            is_continuation: false,
        });
    }

    let show_left_scroll = params.col_offset > 0
        && params.wrap_chunk.is_none()
        && is_content_row(params.row.row_type)
        && !cell.text.is_empty()
        && max_avail >= 2;
    if show_left_scroll {
        let scroll_char = if options.line_graphics == LineGraphics::Ascii {
            '<'
        } else {
            '‹'
        };
        let ind_style = if params.is_cursor {
            row_paint_style
        } else {
            row_paint_style.add_attrs(Attrs::DIM)
        };
        used_cols += canvas.put_char(used_cols, y, scroll_char, ind_style);
    }

    let content_avail = params.width.saturating_sub(used_cols);
    let synthetic_empty_space = cell.is_empty_line
        && cell.text.is_empty()
        && (params.row.row_type == DiffLineType::DiffAdd
            || params.row.row_type == DiffLineType::DiffDel);
    let (char_offset, visible_clusters, reaches_eol) =
        if let Some((_, char_off, chs, _, is_last)) = params.wrap_chunk {
            (char_off, chs.to_vec(), is_last)
        } else {
            let (clusters, skipped_chars, _, truncated) =
                slice_visible_clusters(raw_text, params.col_offset, content_avail);
            (skipped_chars, clusters, !truncated)
        };
    let sel_char_range = params.selection.map(|(s, e, _)| (s, e));
    let show_empty_sel = params.selection.is_some_and(|(_, _, empty)| empty);

    let has_emph = options.word_diff && !cell.emphasis.is_empty();
    let written = if (has_syntax || has_emph) && !params.is_cursor && !synthetic_empty_space {
        let is_add = params.row.row_type == DiffLineType::DiffAdd;
        let mut emph_style = if is_add {
            theme.add_emphasis
        } else {
            theme.del_emphasis
        };
        if is_moved_line {
            emph_style.bg = theme.moved_emph_bg(cell.marker);
        } else if applied_syntax_tint
            && options.ui_theme != tigrs_core::UiThemeId::Default
            && !has_custom_emphasis_color(options, is_add)
        {
            emph_style.bg = theme.sbs_emph_bg(cell.marker);
        }
        paint_styled_clusters(
            canvas,
            used_cols,
            y,
            &visible_clusters,
            char_offset,
            cell,
            &base_style,
            &emph_style,
            sel_style,
            sel_char_range,
            theme,
            options,
            theme.profile,
        )
    } else if params.row.row_type == DiffLineType::MessageTitle
        && options.commit_title_overflow.is_some()
        && !params.is_cursor
    {
        let limit = options.commit_title_overflow.unwrap_or(50);
        // The commit message title is formatted as "    {title}", with 4 spaces indent.
        let overflow_threshold = 4 + limit;
        let mut overflow_style = theme.overflow;
        if !options.no_color && overflow_style.bg.is_none() {
            overflow_style.bg = params.ctx.palette.canvas_bg;
        }
        let mut col = used_cols;
        let mut orig_idx = char_offset;
        for &g in &visible_clusters {
            let st = if sel_char_range.is_some_and(|(s, e)| orig_idx >= s && orig_idx < e) {
                sel_style
            } else if orig_idx >= overflow_threshold {
                overflow_style
            } else {
                base_style
            };
            col += canvas.put_grapheme(col, y, g, st);
            orig_idx += g.chars().count();
        }
        col - used_cols
    } else {
        let mut col = used_cols;
        let mut orig_idx = char_offset;
        for &g in &visible_clusters {
            let st = if synthetic_empty_space {
                if show_empty_sel {
                    sel_style
                } else {
                    row_paint_style
                }
            } else if sel_char_range.is_some_and(|(s, e)| orig_idx >= s && orig_idx < e) {
                sel_style
            } else {
                row_paint_style
            };
            col += canvas.put_grapheme(col, y, g, st);
            orig_idx += g.chars().count();
        }
        col - used_cols
    };

    if visible_clusters.is_empty() && show_empty_sel && content_avail > 0 {
        canvas.put_char(used_cols, y, ' ', sel_style);
    }

    if synthetic_empty_space {
        Some(PaintedTextSpan {
            text_start_x: u16::try_from(used_cols).unwrap_or(u16::MAX),
            text_cols: 0,
            char_start: 0,
            char_end: 0,
            reaches_eol: true,
            is_continuation,
        })
    } else {
        let vis_chars: usize = visible_clusters.iter().map(|g| g.chars().count()).sum();
        Some(PaintedTextSpan {
            text_start_x: u16::try_from(used_cols).unwrap_or(u16::MAX),
            text_cols: u16::try_from(written).unwrap_or(u16::MAX),
            char_start: u32::try_from(char_offset).unwrap_or(u32::MAX),
            char_end: u32::try_from(char_offset.saturating_add(vis_chars)).unwrap_or(u32::MAX),
            reaches_eol,
            is_continuation,
        })
    }
}

type SbsWrapSlice<'a> = (
    usize,
    Option<(WrapSliceRef<'a>, bool)>,
    Option<(WrapSliceRef<'a>, bool)>,
);

struct SbsPaneParams<'a> {
    side: SbsSide,
    cell: Option<&'a RowCell>,
    wrap_slice: Option<(WrapSliceRef<'a>, bool)>,
    selection: Option<(usize, usize, bool)>,
    geom: SbsGeometry,
    ctx: &'a RenderContext<'a>,
    col_offset: usize,
    is_cursor: bool,
    is_continuation: bool,
    is_adaptive_default: bool,
    cont_marker: char,
}

/// Paints one side (left or right) of a dual-pane side-by-side row, returning
/// `(next_x, painted_text_span)`.
fn paint_sbs_pane(
    canvas: &mut Canvas<'_>,
    mut x: usize,
    y: usize,
    p: &SbsPaneParams<'_>,
) -> (usize, Option<PaintedTextSpan>) {
    use std::fmt::Write as _;

    let theme = p.ctx.diff_theme;
    let options = p.ctx.options;
    let primary_marker = p.side.primary_marker();

    let is_moved = options.color_moved
        && p.cell.is_some_and(|c| c.is_moved)
        && theme.profile != ColorProfile::Monochrome;
    let mut pane_style = match p.cell.map(|c| c.marker) {
        Some(marker) if marker == primary_marker => {
            let mut s = p.side.diff_style(theme);
            if theme.profile != ColorProfile::Monochrome && !p.is_cursor {
                if is_moved {
                    s.bg = theme.moved_diff_bg(primary_marker);
                } else if s.bg.is_none() || s.bg == p.ctx.palette.canvas_bg {
                    s.bg = theme.sbs_diff_bg(primary_marker);
                }
                if p.is_adaptive_default {
                    s.fg = None;
                }
            }
            s
        }
        Some(LineMarker::Context) => theme.context,
        Some(LineMarker::None) => {
            let mut s = theme.delimiter;
            if theme.profile != ColorProfile::Monochrome && !p.is_cursor && s.bg.is_none() {
                s.bg = theme.sbs_filler_bg;
            }
            s
        }
        _ => {
            let mut s = theme.context;
            if theme.profile != ColorProfile::Monochrome && !p.is_cursor {
                s.bg = theme.sbs_filler_bg;
            }
            s
        }
    };
    if let Some(cell) = p.cell
        && options.syntax_highlighting
        && !cell.syntax_spans.is_empty()
        && theme.profile != ColorProfile::Monochrome
        && !p.is_cursor
        && (pane_style.bg.is_none() || pane_style.bg == p.ctx.palette.canvas_bg)
    {
        pane_style.bg = theme.sbs_diff_bg(cell.marker);
    }
    if !options.no_color && pane_style.bg.is_none() {
        pane_style.bg = p.ctx.palette.canvas_bg;
    }

    let mut emph_style = p.side.emph_style(theme);
    if theme.profile != ColorProfile::Monochrome {
        let has_custom_emph = has_custom_emphasis_color(options, p.side.is_add());
        if is_moved {
            emph_style.bg = theme.moved_emph_bg(primary_marker);
        } else if p.is_adaptive_default || !has_custom_emph || emph_style.bg.is_none() {
            emph_style.bg = theme.sbs_emph_bg(primary_marker);
        }
        if p.is_adaptive_default {
            emph_style.fg = None;
        }
    }

    let paint_style = resolve_cursor_aware(pane_style, p.is_cursor, p.ctx);

    // Line-number gutter
    if options.line_number {
        let mut gutter_style = theme.gutter;
        if pane_style.bg.is_some() {
            gutter_style.bg = pane_style.bg;
        }
        let g_style = resolve_cursor_aware(gutter_style, p.is_cursor, p.ctx);
        let mut buf = String::with_capacity(p.geom.gutter_w);
        let num_w = p.geom.num_w;
        if p.is_continuation {
            if p.wrap_slice.is_some() {
                let _ = write!(buf, "{:>num_w$} ", p.cont_marker);
            }
        } else if let Some(num) = p.cell.and_then(|c| c.lineno) {
            let _ = write!(buf, "{num:>num_w$} ");
        }
        x += canvas.put_str_padded(x, y, &buf, p.geom.gutter_w, g_style);
    }

    // Optional diff sign column
    let mut sign_used = 0usize;
    if p.geom.show_signs {
        let m_char = if p.is_continuation {
            ' '
        } else {
            p.cell.and_then(|c| c.marker.as_char()).unwrap_or(' ')
        };
        x += canvas.put_char(x, y, m_char, paint_style);
        sign_used += 1;
    }

    // Pane text content
    let content_w = p.side.pane_width(p.geom).saturating_sub(sign_used);
    let mut painted_span = None;
    if let Some(cell) = p.cell {
        if p.is_continuation && p.wrap_slice.is_none() {
            canvas.fill_rect(x, y, content_w, 1, ' ', paint_style);
            let total_chars = u32::try_from(cell.text.chars().count()).unwrap_or(u32::MAX);
            painted_span = Some(PaintedTextSpan {
                text_start_x: u16::try_from(x).unwrap_or(u16::MAX),
                text_cols: 0,
                char_start: total_chars,
                char_end: total_chars,
                reaches_eol: true,
                is_continuation: p.is_continuation,
            });
        } else {
            let params = CellContentParams {
                base_style: &paint_style,
                emph_style: &emph_style,
                selection_style: p.ctx.selection_style(),
                selection_range: p.selection,
                theme,
                target_width: content_w,
                col_offset: p.col_offset,
                is_cursor: p.is_cursor,
                is_continuation: p.is_continuation,
                profile: theme.profile,
                wrap_slice: p.wrap_slice,
            };
            painted_span = Some(paint_cell_content(canvas, x, y, cell, options, &params));
        }
        x += content_w;
    } else if content_w > 0 {
        canvas.fill_rect(x, y, content_w, 1, ' ', paint_style);
        x += content_w;
    }
    (x, painted_span)
}

/// Paints a single dual-pane side-by-side row directly onto `canvas` at row `y`
/// using Gerrit-style row background highlighting, returning `(sep_x, left_span, right_span)`.
#[allow(clippy::too_many_arguments)]
fn paint_side_by_side_row(
    canvas: &mut Canvas<'_>,
    y: usize,
    row: &RowPair,
    ctx: &RenderContext<'_>,
    width: usize,
    col_offset: usize,
    is_cursor: bool,
    lineno_digits: usize,
    wrap_slices: Option<SbsWrapSlice<'_>>,
    left_selection: Option<(usize, usize, bool)>,
    right_selection: Option<(usize, usize, bool)>,
) -> (u16, Option<PaintedTextSpan>, Option<PaintedTextSpan>) {
    let theme = ctx.diff_theme;
    let options = ctx.options;
    let geom = SbsGeometry::compute(width, lineno_digits, options, theme);
    let is_adaptive_default =
        options.ui_theme == tigrs_core::UiThemeId::Default && options.colors.is_empty();
    let is_continuation = wrap_slices.is_some_and(|(chunk_idx, _, _)| chunk_idx > 0);
    let cont_marker = if options.line_graphics == LineGraphics::Ascii {
        '\\'
    } else {
        '↪'
    };

    canvas.fill_row(
        y,
        if is_cursor {
            ctx.cursor_style()
        } else {
            ctx.base_style()
        },
    );

    // --- LEFT PANE (Old / Removed) ---
    let (mut x, left_span) = paint_sbs_pane(
        canvas,
        0,
        y,
        &SbsPaneParams {
            side: SbsSide::Left,
            cell: row.left.as_ref(),
            wrap_slice: wrap_slices.and_then(|(_, l_s, _)| l_s),
            selection: left_selection,
            geom,
            ctx,
            col_offset,
            is_cursor,
            is_continuation,
            is_adaptive_default,
            cont_marker,
        },
    );

    // --- SEPARATOR ---
    let sep_x = u16::try_from(x).unwrap_or(u16::MAX);
    let sep_char = if options.line_graphics == LineGraphics::Ascii {
        '|'
    } else {
        '│'
    };
    let mut sep_style = theme.delimiter;
    if !options.no_color && sep_style.bg.is_none() {
        sep_style.bg = ctx.palette.canvas_bg;
    }
    let sep_paint_style = resolve_cursor_aware(sep_style, is_cursor, ctx);
    x += canvas.put_char(x, y, sep_char, sep_paint_style);

    // --- RIGHT PANE (New / Added) ---
    let (_, right_span) = paint_sbs_pane(
        canvas,
        x,
        y,
        &SbsPaneParams {
            side: SbsSide::Right,
            cell: row.right.as_ref(),
            wrap_slice: wrap_slices.and_then(|(_, _, r_s)| r_s),
            selection: right_selection,
            geom,
            ctx,
            col_offset,
            is_cursor,
            is_continuation,
            is_adaptive_default,
            cont_marker,
        },
    );
    (sep_x, left_span, right_span)
}

/// Helper to render a cell's text onto `canvas`, applying syntax highlighting,
/// word emphasis, selection highlight, scrolling, truncation indicator (`$`), and trailing padding.
fn paint_cell_content(
    canvas: &mut Canvas<'_>,
    mut x: usize,
    y: usize,
    cell: &RowCell,
    options: &ViewOptions,
    params: &CellContentParams<'_>,
) -> PaintedTextSpan {
    let show_left_scroll = params.col_offset > 0
        && params.wrap_slice.is_none()
        && !cell.text.is_empty()
        && params.target_width >= 2;
    let avail_width = if show_left_scroll {
        params.target_width - 1
    } else {
        params.target_width
    };

    if show_left_scroll {
        let scroll_char = if options.line_graphics == LineGraphics::Ascii {
            '<'
        } else {
            '‹'
        };
        let ind_style = if params.is_cursor {
            *params.base_style
        } else {
            params.base_style.add_attrs(Attrs::DIM)
        };
        x += canvas.put_char(x, y, scroll_char, ind_style);
    }

    let (char_offset, visible_clusters, display_w, is_truncated, reaches_eol) =
        if let Some(((off, chs, dw), is_last)) = params.wrap_slice {
            (off, chs.to_vec(), dw, false, is_last)
        } else {
            let (mut clusters, skipped_chars, mut dw, trunc) =
                slice_visible_clusters(&cell.text, params.col_offset, avail_width);
            if trunc && avail_width > 0 {
                while let Some(&last_g) = clusters.last() {
                    let cw = cluster_width(last_g);
                    if dw + 1 > avail_width {
                        clusters.pop();
                        dw = dw.saturating_sub(cw);
                    } else {
                        break;
                    }
                }
            }
            (skipped_chars, clusters, dw, trunc, !trunc)
        };

    let has_syntax = options.syntax_highlighting
        && !cell.syntax_spans.is_empty()
        && params.profile != ColorProfile::Monochrome;
    let has_emph = (options.word_diff || options.diff_layout == DiffLayout::SideBySide)
        && !cell.emphasis.is_empty();
    let sel_char_range = params.selection_range.map(|(s, e, _)| (s, e));
    let show_empty_sel = params.selection_range.is_some_and(|(_, _, empty)| empty);

    let written = if (has_syntax || has_emph) && !params.is_cursor {
        paint_styled_clusters(
            canvas,
            x,
            y,
            &visible_clusters,
            char_offset,
            cell,
            params.base_style,
            params.emph_style,
            params.selection_style,
            sel_char_range,
            params.theme,
            options,
            params.profile,
        )
    } else {
        let mut col = x;
        let mut orig_idx = char_offset;
        for &g in &visible_clusters {
            let st = if sel_char_range.is_some_and(|(s, e)| orig_idx >= s && orig_idx < e) {
                params.selection_style
            } else {
                *params.base_style
            };
            col += canvas.put_grapheme(col, y, g, st);
            orig_idx += g.chars().count();
        }
        col - x
    };
    let end_x = x + written;

    if is_truncated && avail_width > 0 {
        let trunc_style = if params.is_cursor {
            *params.base_style
        } else {
            params.base_style.add_attrs(Attrs::DIM)
        };
        let trunc_adv = canvas.put_char(end_x, y, '$', trunc_style);
        let pad_after = avail_width.saturating_sub(display_w.max(written) + trunc_adv);
        if pad_after > 0 {
            canvas.fill_rect(end_x + trunc_adv, y, pad_after, 1, ' ', *params.base_style);
        }
    } else {
        let mut pad_start = end_x;
        let mut padding = avail_width.saturating_sub(written);
        if visible_clusters.is_empty() && show_empty_sel && padding > 0 {
            canvas.put_char(pad_start, y, ' ', params.selection_style);
            pad_start += 1;
            padding -= 1;
        }
        if padding > 0 {
            canvas.fill_rect(pad_start, y, padding, 1, ' ', *params.base_style);
        }
    }

    let vis_chars: usize = visible_clusters.iter().map(|g| g.chars().count()).sum();
    PaintedTextSpan {
        text_start_x: u16::try_from(x).unwrap_or(u16::MAX),
        text_cols: u16::try_from(written).unwrap_or(u16::MAX),
        char_start: u32::try_from(char_offset).unwrap_or(u32::MAX),
        char_end: u32::try_from(char_offset.saturating_add(vis_chars)).unwrap_or(u32::MAX),
        reaches_eol,
        is_continuation: params.is_continuation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Color, GraphemeTable, ScreenGrid, write_screen_grid_to_spool};
    use crate::options::{DiffIndicator, DiffPresentation};
    use crate::term_cap::TerminalCapabilities;

    #[test]
    fn test_style_for_type_and_paint_diff_viewport() {
        let caps = TerminalCapabilities {
            color_profile: ColorProfile::TrueColor,
            supports_kitty_keyboard: true,
            supports_unicode_box: true,
            supports_synchronized_output: true,
        };
        let theme = DiffTheme::for_presentation(DiffPresentation::Classic)
            .for_capabilities(&caps, DiffIndicator::Yes);
        assert_eq!(style_for_type(&theme, DiffLineType::DiffAdd), theme.add);
        assert_eq!(style_for_type(&theme, DiffLineType::DiffDel), theme.del);
        assert_eq!(
            style_for_type(&theme, DiffLineType::HunkHeader),
            theme.hunk_header
        );

        let options = ViewOptions::default();
        let palette = options.ui_palette();
        let doc = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new(LineMarker::Add, "fn added() {}", Some(5)),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        );

        let viewport = DiffViewport {
            width: 80,
            height: 20,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 0,
            is_external_formatter: false,
        };

        let mut grid = ScreenGrid::new(80, 20);
        let mut graphemes = GraphemeTable::new();
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(&mut canvas, &doc, &ctx, &viewport);
        }
        let mut out = Vec::new();
        write_screen_grid_to_spool(&grid, None, &graphemes, &mut out);
        let rendered = String::from_utf8_lossy(&out);
        assert!(rendered.contains("fn added() {}"));
    }

    #[test]
    fn test_horizontal_scroll_past_multibyte_cluster_preserves_emphasis_alignment() {
        // "// " (3 chars) + ZWJ family emoji (7 scalars!) + " let x = 42;"
        let line = "// 👨\u{200D}👩\u{200D}👧\u{200D}👦 let x = 42;";
        let (clusters, skipped_chars, _, _) = slice_visible_clusters(line, 4, 40);
        // Skipping across the 7-scalar ZWJ cluster lands at scalar index 3 + 7 = 10 (" let x = 42;")
        assert_eq!(skipped_chars, 10);
        assert_eq!(clusters.concat(), " let x = 42;");

        // Paint with word-diff emphasis on "42" (scalar indices 19..21) scrolled to col_offset = 4
        let mut row_cell = RowCell::new(LineMarker::Add, line, None);
        row_cell.emphasis = vec![(19, 21)];
        let doc = DiffDocument::new(
            vec![RowPair::unified(row_cell, None, DiffLineType::DiffAdd)],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        );

        let options = ViewOptions {
            line_number: false,
            syntax_highlighting: false,
            word_diff: true,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let viewport = DiffViewport {
            width: 40,
            height: 6,
            scroll_offset: 0,
            col_offset: 4,
            cursor: 99,
            is_external_formatter: false,
        };
        let mut grid = ScreenGrid::new(40, 6);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(&mut canvas, &doc, &ctx, &viewport);
        }

        // Locate '4' and '2' on row 1 and verify emphasis style landed exactly on "42" (not shifted left!)
        let row1 = grid.row(1).unwrap();
        let pos_4 = row1.iter().position(|c| c.ch == '4').expect("find '4'");
        assert_eq!(row1[pos_4 + 1].ch, '2');
        assert_eq!(row1[pos_4].bg, theme.add_emphasis.bg);
        assert_eq!(row1[pos_4 + 1].bg, theme.add_emphasis.bg);
        assert_ne!(
            row1[pos_4 - 1].bg,
            theme.add_emphasis.bg,
            "space before '42' must not receive shifted emphasis"
        );
    }

    #[test]
    fn test_side_by_side_named_themes_apply_sbs_row_tints_and_contrasting_emphasis() {
        use tigrs_core::UiThemeId;

        let mut left_cell = RowCell::new(LineMarker::Del, "let x = old_val;", Some(1));
        left_cell.emphasis = vec![(8, 15)];
        let mut right_cell = RowCell::new(LineMarker::Add, "let x = new_val;", Some(1));
        right_cell.emphasis = vec![(8, 15)];

        let doc = DiffDocument::new(
            vec![RowPair {
                left: Some(left_cell),
                right: Some(right_cell),
                row_type: DiffLineType::DiffAdd,
                anchor: None,
                paired_anchor: None,
                search_text: std::sync::Arc::from(""),
            }],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        );

        let caps = TerminalCapabilities::default();
        for &theme_id in UiThemeId::ALL {
            let options = ViewOptions {
                ui_theme: theme_id,
                diff_layout: DiffLayout::SideBySide,
                line_number: false,
                word_diff: true,
                ..Default::default()
            };
            let palette = options.ui_palette();
            let theme = DiffTheme::from_options(&options, &caps);
            let ctx = RenderContext {
                options: &options,
                palette: &palette,
                diff_theme: &theme,
                caps: &caps,
                is_active_pane: true,
            };
            let viewport = DiffViewport {
                width: 80,
                height: 6,
                scroll_offset: 0,
                col_offset: 0,
                cursor: 99,
                is_external_formatter: false,
            };
            let mut grid = ScreenGrid::new(80, 6);
            let mut graphemes = GraphemeTable::new();
            {
                let mut canvas = Canvas::new(&mut grid, &mut graphemes);
                paint_diff(&mut canvas, &doc, &ctx, &viewport);
            }
            let row1 = grid.row(1).unwrap();
            let pos_old = row1
                .iter()
                .position(|c| c.ch == 'o')
                .expect("find 'o' in old_val");
            let pos_new = row1
                .iter()
                .position(|c| c.ch == 'n')
                .expect("find 'n' in new_val");
            assert_eq!(
                row1[0].bg, theme.sbs_del_bg,
                "Theme {theme_id:?} left SBS deleted row must apply sbs_del_bg"
            );
            assert_eq!(
                row1[pos_old].bg, theme.sbs_del_emph_bg,
                "Theme {theme_id:?} left SBS emphasis must apply contrasting sbs_del_emph_bg"
            );
            assert_ne!(
                row1[0].bg, row1[pos_old].bg,
                "Theme {theme_id:?} SBS del emphasis bg must contrast with row bg"
            );
            assert_eq!(
                row1[pos_new - 8].bg,
                theme.sbs_add_bg,
                "Theme {theme_id:?} right SBS added row must apply sbs_add_bg"
            );
            assert_eq!(
                row1[pos_new].bg, theme.sbs_add_emph_bg,
                "Theme {theme_id:?} right SBS emphasis must apply contrasting sbs_add_emph_bg"
            );
            assert_ne!(
                row1[pos_new - 8].bg,
                row1[pos_new].bg,
                "Theme {theme_id:?} SBS add emphasis bg must contrast with row bg"
            );
        }
    }

    #[test]
    fn test_unified_syntax_plus_word_diff_emphasis_contrasts_across_all_14_themes() {
        use tigrs_core::UiThemeId;

        let mut add_cell = RowCell::new(LineMarker::Add, "let x = new_val;", Some(1));
        add_cell.syntax_spans = vec![crate::highlight::SyntaxSpan {
            start: 0,
            end: 16,
            fg: crate::canvas::Color::Rgb(100, 180, 220),
            bold: false,
            italic: false,
        }]
        .into();
        add_cell.emphasis = vec![(8, 15)];

        let mut del_cell = RowCell::new(LineMarker::Del, "let x = old_val;", Some(1));
        del_cell.syntax_spans = vec![crate::highlight::SyntaxSpan {
            start: 0,
            end: 16,
            fg: crate::canvas::Color::Rgb(100, 180, 220),
            bold: false,
            italic: false,
        }]
        .into();
        del_cell.emphasis = vec![(8, 15)];

        let doc = DiffDocument::new(
            vec![
                RowPair::unified(del_cell, None, DiffLineType::DiffDel),
                RowPair::unified(add_cell, None, DiffLineType::DiffAdd),
            ],
            vec![],
            vec![],
            vec![Some(0), Some(0)],
            vec![None, None],
        );

        let caps = TerminalCapabilities::default();
        for &theme_id in UiThemeId::ALL {
            let options = ViewOptions {
                ui_theme: theme_id,
                diff_layout: DiffLayout::Unified,
                line_number: false,
                syntax_highlighting: true,
                word_diff: true,
                ..Default::default()
            };
            let palette = options.ui_palette();
            let theme = DiffTheme::from_options(&options, &caps);
            let ctx = RenderContext {
                options: &options,
                palette: &palette,
                diff_theme: &theme,
                caps: &caps,
                is_active_pane: true,
            };
            let viewport = DiffViewport {
                width: 60,
                height: 6,
                scroll_offset: 0,
                col_offset: 0,
                cursor: 99,
                is_external_formatter: false,
            };
            let mut grid = ScreenGrid::new(60, 6);
            let mut graphemes = GraphemeTable::new();
            {
                let mut canvas = Canvas::new(&mut grid, &mut graphemes);
                paint_diff(&mut canvas, &doc, &ctx, &viewport);
            }

            let del_row = grid.row(1).unwrap();
            let pos_old = del_row.iter().position(|c| c.ch == 'o').expect("find 'o'");
            let del_base_bg = del_row[pos_old - 2].bg;
            let del_emph_bg = del_row[pos_old].bg;
            assert_eq!(del_base_bg, theme.syntax_del_bg);
            assert_ne!(
                del_base_bg, del_emph_bg,
                "Theme {theme_id:?} unified syntax+word-diff del emphasis bg must differ from row bg"
            );

            let add_row = grid.row(2).unwrap();
            let pos_new = add_row.iter().position(|c| c.ch == 'n').expect("find 'n'");
            let add_base_bg = add_row[pos_new - 2].bg;
            let add_emph_bg = add_row[pos_new].bg;
            assert_eq!(add_base_bg, theme.syntax_add_bg);
            assert_ne!(
                add_base_bg, add_emph_bg,
                "Theme {theme_id:?} unified syntax+word-diff add emphasis bg must differ from row bg"
            );
        }
    }

    #[test]
    fn test_unified_soft_wrap_strip_signs_no_line_number_preserves_every_char() {
        let source = "01234567890123456789ABCDEFGHIJKLMNOPQRSTU零拷";
        let cell = RowCell::new(LineMarker::Add, source, Some(1));
        let doc = DiffDocument::new(
            vec![RowPair::unified(cell, None, DiffLineType::DiffAdd)],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        );

        let options = ViewOptions {
            diff_presentation: crate::options::DiffPresentation::Fancy,
            diff_indicator: crate::options::DiffIndicator::No,
            line_number: false,
            wrap_lines: true,
            syntax_highlighting: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        assert!(theme.strip_signs);

        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let viewport = DiffViewport {
            width: 20,
            height: 8,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        let mut grid = ScreenGrid::new(20, 8);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(&mut canvas, &doc, &ctx, &viewport);
        }

        // Collect all rendered characters across body rows, stripping leading `↪` on continuation rows.
        let mut reconstructed = String::new();
        for y in 1..7 {
            let row_str: String = grid
                .row(y)
                .unwrap()
                .iter()
                .filter(|c| c.ch != '\0')
                .map(|c| c.ch)
                .collect();
            let trimmed = row_str.trim_end();
            if trimmed.is_empty() || trimmed == "~" {
                break;
            }
            if y == 1 {
                reconstructed.push_str(trimmed);
            } else {
                assert!(
                    trimmed.starts_with('↪'),
                    "continuation row {y} must start with '↪': {trimmed:?}"
                );
                reconstructed.push_str(trimmed.strip_prefix('↪').unwrap());
            }
        }
        assert_eq!(
            reconstructed, source,
            "Unified soft-wrap with strip_signs && !line_number must preserve 100% of characters"
        );
    }

    #[test]
    fn test_round23_ui_p0_8_external_formatter_renders_neutral_without_theme_or_custom_rule_override()
     {
        let doc = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new_sgr_sanitized(LineMarker::None, "\x1b[32m+kept\x1b[0m plain", None),
                None,
                DiffLineType::DiffContext,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        );
        let options = ViewOptions {
            line_number: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let mut theme = DiffTheme::from_options(&options, &caps);
        theme.context = DiffStyle::fg(Color::Red);
        theme.custom_rules.push(crate::diff::theme::LineColorRule {
            prefix: "\x1b".to_string(),
            style: DiffStyle::fg(Color::Magenta),
        });
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let viewport = DiffViewport {
            width: 30,
            height: 3,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: true,
        };
        let mut grid = ScreenGrid::new(30, 3);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(&mut canvas, &doc, &ctx, &viewport);
        }
        let plus_cell = grid.cell(0, 1).unwrap();
        assert_eq!(plus_cell.ch, '+');
        assert_eq!(
            plus_cell.fg,
            Some(Color::Green),
            "external formatter SGR fg must survive"
        );
        let plain_cell = grid.cell(6, 1).unwrap();
        assert_eq!(plain_cell.ch, 'p');
        assert_eq!(
            plain_cell.fg, None,
            "external formatter plain text must not be tinted by theme.context or custom_rules"
        );
    }

    #[test]
    fn test_round23_ui_p0_9_sbs_no_newline_renders_in_correct_panes() {
        let doc = DiffDocument::new(
            vec![
                RowPair::paired(
                    Some(RowCell::new(LineMarker::None, NO_NEWLINE_TEXT, None)),
                    None,
                    None,
                    DiffLineType::Delimiter,
                ),
                RowPair::paired(
                    None,
                    Some(RowCell::new(LineMarker::None, NO_NEWLINE_TEXT, None)),
                    None,
                    DiffLineType::Delimiter,
                ),
                RowPair::paired(
                    Some(RowCell::new(LineMarker::None, NO_NEWLINE_TEXT, None)),
                    Some(RowCell::new(LineMarker::None, NO_NEWLINE_TEXT, None)),
                    None,
                    DiffLineType::Delimiter,
                ),
            ],
            vec![],
            vec![],
            vec![None, None, None],
            vec![None, None, None],
        )
        .with_side_by_side(true);

        let options = ViewOptions {
            diff_layout: DiffLayout::SideBySide,
            line_number: false,
            wrap_lines: true,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let viewport = DiffViewport {
            width: 80,
            height: 5,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        let mut grid = ScreenGrid::new(80, 5);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(&mut canvas, &doc, &ctx, &viewport);
        }

        let row_str = |y: usize, cols: std::ops::Range<usize>| -> String {
            grid.row(y).unwrap()[cols]
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
        };

        // Row 0 -> screen y = 1: left-only no-newline
        assert!(row_str(1, 0..39).contains(NO_NEWLINE_TEXT));
        assert!(row_str(1, 40..80).trim().is_empty());

        // Row 1 -> screen y = 2: right-only no-newline must paint ONLY in the right pane (>= col 40).
        assert!(row_str(2, 0..39).trim().is_empty());
        assert!(row_str(2, 40..80).contains(NO_NEWLINE_TEXT));

        // Row 2 -> screen y = 3: both-panes no-newline must paint in BOTH panes.
        assert!(row_str(3, 0..39).contains(NO_NEWLINE_TEXT));
        assert!(row_str(3, 40..80).contains(NO_NEWLINE_TEXT));
        assert_eq!(
            grid.cell(41, 3)
                .unwrap()
                .fg
                .or(grid.cell(40, 3).unwrap().fg),
            theme.delimiter.fg
        );

        // Narrow SBS width wraps `\ No newline at end of file` across multiple visual lines.
        let narrow_key = WrapLayoutKey::from_context(true, 30, &options, &theme);
        assert!(wrapped_row_height_with_key(&doc.rows[1], narrow_key, 4) > 1);
    }

    #[test]
    fn test_paint_moved_blocks_and_custom_emphasis_color_overrides() {
        let mut options = ViewOptions {
            ui_theme: tigrs_core::UiThemeId::CatppuccinMocha,
            word_diff: true,
            syntax_highlighting: true,
            side_by_side_min_width: 60,
            ..Default::default()
        };
        options.colors.insert(
            "diff-add-emphasis".to_string(),
            tigrs_core::ColorSpec::String("yellow blue bold".to_string()),
        );
        options.colors.insert(
            "diff_del_emphasis".to_string(),
            tigrs_core::ColorSpec::String("cyan magenta".to_string()),
        );
        assert!(has_custom_emphasis_color(&options, true));
        assert!(has_custom_emphasis_color(&options, false));

        let mut moved_del = RowCell::new(LineMarker::Del, "let old_val = 1;", Some(1));
        moved_del.is_moved = true;
        moved_del.emphasis = vec![(4, 11)];
        let mut moved_add = RowCell::new(LineMarker::Add, "let new_val = 1;", Some(1));
        moved_add.is_moved = true;
        moved_add.emphasis = vec![(4, 11)];

        // Unified painting of moved rows (cursor on row 0, unselected on row 1)
        let udoc = DiffDocument::new(
            vec![
                RowPair::unified(moved_del.clone(), None, DiffLineType::DiffDel),
                RowPair::unified(moved_add.clone(), None, DiffLineType::DiffAdd),
            ],
            vec![],
            vec![],
            vec![None, None],
            vec![None, None],
        );
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let mut grid = ScreenGrid::new(60, 5);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(
                &mut canvas,
                &udoc,
                &ctx,
                &DiffViewport {
                    width: 60,
                    height: 5,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 0,
                    is_external_formatter: false,
                },
            );
        }
        // Unselected moved add row (screen y = 2) uses moved_diff_bg on non-emphasized cells
        let row2 = grid.row(2).unwrap();
        let pos_let = row2.iter().position(|c| c.ch == 'l').expect("find 'l'");
        assert_eq!(row2[pos_let].bg, theme.moved_diff_bg(LineMarker::Add));

        // Side-by-side painting of moved paired cells with custom emphasis colors
        options.diff_layout = crate::options::DiffLayout::SideBySide;
        let sbs_ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let sdoc = DiffDocument::new(
            vec![RowPair::paired(
                Some(moved_del),
                Some(moved_add),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        )
        .with_side_by_side(true);
        let mut sgrid = ScreenGrid::new(80, 4);
        let mut sgraphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut sgrid, &mut sgraphemes);
            paint_diff(
                &mut canvas,
                &sdoc,
                &sbs_ctx,
                &DiffViewport {
                    width: 80,
                    height: 4,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 99,
                    is_external_formatter: false,
                },
            );
        }
        let srow = sgrid.row(1).unwrap();
        let left_l = srow[..39]
            .iter()
            .position(|c| c.ch == 'l')
            .expect("left 'l'");
        let right_l = 40
            + srow[40..]
                .iter()
                .position(|c| c.ch == 'l')
                .expect("right 'l'");
        assert_eq!(srow[left_l].bg, theme.moved_diff_bg(LineMarker::Del));
        assert_eq!(srow[right_l].bg, theme.moved_diff_bg(LineMarker::Add));
    }

    #[test]
    fn test_round1_c4_c5_d20_gutter_hscroll_past_eol_and_whitespace_custom_rule() {
        // C4: Clicking/dragging in gutter of a horizontally scrolled non-continuation row must
        // report logical column `(0, 0, false)` (excluding off-screen `[0..col_offset)`), while a
        // soft-wrapped continuation chunk still anchors at its chunk's `char_start`.
        let hscroll_span = PaintedTextSpan {
            text_start_x: 8,
            text_cols: 10,
            char_start: 5,
            char_end: 15,
            reaches_eol: true,
            is_continuation: false,
        };
        assert_eq!(
            hit_test_text_span("0123456789abcde", hscroll_span, 2),
            (0, 0, false)
        );
        let cont_span = PaintedTextSpan {
            is_continuation: true,
            ..hscroll_span
        };
        assert_eq!(
            hit_test_text_span("0123456789abcde", cont_span, 2),
            (5, 5, false)
        );

        // C5: Multi-line downward drag starting past EOL on a non-empty line excludes the start
        // row (preventing a spurious leading `\n`), while an empty start line is still selected.
        let sel = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Unified,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 1,
                char_start: 10,
                char_end: 10,
                past_eol: true,
            },
            active: DiffSelectionPoint {
                row: 2,
                char_start: 4,
                char_end: 5,
                past_eol: false,
            },
        };
        assert_eq!(
            sel.row_char_range(1, DiffLineType::DiffAdd, DiffSelectionSide::Unified, 10),
            None,
            "start row with past_eol=true on non-empty line must be excluded"
        );
        assert_eq!(
            sel.row_char_range(1, DiffLineType::DiffAdd, DiffSelectionSide::Unified, 0),
            Some((0, 0, true)),
            "start row that is genuinely empty must still be included"
        );

        // D20: Whitespace-only custom color rule prefix must NOT match non-indented lines via
        // empty trimmed fallback.
        let doc = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new(LineMarker::Context, "plain_code_line", Some(1)),
                None,
                DiffLineType::DiffContext,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        );
        let options = ViewOptions {
            line_number: false,
            syntax_highlighting: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let mut theme = DiffTheme::from_options(&options, &caps);
        theme.custom_rules.push(crate::diff::theme::LineColorRule {
            prefix: "    ".to_string(),
            style: DiffStyle::fg(Color::Magenta),
        });
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let mut grid = ScreenGrid::new(30, 3);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff(
                &mut canvas,
                &doc,
                &ctx,
                &DiffViewport {
                    width: 30,
                    height: 3,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 99,
                    is_external_formatter: false,
                },
            );
        }
        let pos_p = grid
            .row(1)
            .unwrap()
            .iter()
            .position(|c| c.ch == 'p')
            .expect("find 'p'");
        assert_ne!(
            grid.cell(pos_p, 1).unwrap().fg,
            Some(Color::Magenta),
            "whitespace-only custom color rule must not match non-indented row"
        );
    }

    #[test]
    fn test_round3_blank_syntax_highlighted_diff_line_paints_selection_bg() {
        let mut blank_add = RowCell::new(LineMarker::Add, "", Some(2));
        blank_add.is_empty_line = true;
        blank_add.syntax_spans = std::sync::Arc::from(vec![crate::highlight::SyntaxSpan {
            start: 0,
            end: 0,
            fg: Color::Cyan,
            bold: false,
            italic: false,
        }]);
        let doc = DiffDocument::new(
            vec![
                RowPair::unified(
                    RowCell::new(LineMarker::Add, "fn first() {}", Some(1)),
                    None,
                    DiffLineType::DiffAdd,
                ),
                RowPair::unified(blank_add, None, DiffLineType::DiffAdd),
                RowPair::unified(
                    RowCell::new(LineMarker::Add, "fn second() {}", Some(3)),
                    None,
                    DiffLineType::DiffAdd,
                ),
            ],
            vec![],
            vec![],
            vec![None, None, None],
            vec![None, None, None],
        );
        let options = ViewOptions {
            line_number: false,
            syntax_highlighting: true,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let sel = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Unified,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 0,
                char_start: 0,
                char_end: 1,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 2,
                char_start: 5,
                char_end: 6,
                past_eol: false,
            },
        };
        let mut grid = ScreenGrid::new(40, 6);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff_recording(
                &mut canvas,
                &doc,
                &ctx,
                &DiffViewport {
                    width: 40,
                    height: 6,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 99,
                    is_external_formatter: false,
                },
                false,
                Some(&sel),
                None,
            );
        }
        // Document row 1 is screen row 2 (`y = 2`); marker `+` is at x = 0, synthetic blank content at x = 1.
        let sel_bg = ctx.selection_style().bg;
        assert!(sel_bg.is_some(), "selection style must define a background");
        let blank_cell = grid.cell(1, 2).expect("blank line content cell");
        assert_eq!(
            blank_cell.bg, sel_bg,
            "selected blank syntax-highlighted DiffAdd line must paint selection_style bg, got: {blank_cell:?}"
        );
    }

    #[test]
    fn test_round4_selection_gutter_bounds_and_blank_line_hscroll() {
        // R4-10a: Multi-line selection starting in a wrapped continuation gutter at
        // `char_start == line_char_len` (`past_eol == false`) excludes the start row cleanly.
        let sel_cont = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Left,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 6,
                char_start: 2,
                char_end: 3,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 5,
                char_start: 9,
                char_end: 9,
                past_eol: false,
            },
        };
        assert_eq!(
            sel_cont.row_char_range(5, DiffLineType::DiffDel, DiffSelectionSide::Left, 9),
            None,
            "start row at char_start == line_char_len must be excluded so no leading newline is copied"
        );

        // R4-10b: Single-row leftward drag from char 0 into gutter `(0..0)` preserves char 0 (`0..1`).
        let sel_left_gutter = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Unified,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 5,
                char_start: 0,
                char_end: 1,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 5,
                char_start: 0,
                char_end: 0,
                past_eol: false,
            },
        };
        assert_eq!(
            sel_left_gutter.row_char_range(
                5,
                DiffLineType::DiffAdd,
                DiffSelectionSide::Unified,
                10
            ),
            Some((0, 1, false)),
            "dragging left from char 0 into gutter must keep char 0 selected"
        );

        // R4-11: Horizontally scrolled 0-char blank `DiffAdd` must NOT paint left-scroll `‹`/`<`
        // and must paint selection highlight aligned with blank context lines at x = 1.
        let mut blank_add = RowCell::new(LineMarker::Add, "", Some(2));
        blank_add.is_empty_line = true;
        let doc = DiffDocument::new(
            vec![
                RowPair::unified(
                    RowCell::new(LineMarker::Context, "0123456789abcdef", Some(1)),
                    None,
                    DiffLineType::DiffContext,
                ),
                RowPair::unified(blank_add, None, DiffLineType::DiffAdd),
                RowPair::unified(
                    RowCell::new(LineMarker::Context, "0123456789abcdef", Some(3)),
                    None,
                    DiffLineType::DiffContext,
                ),
            ],
            vec![],
            vec![],
            vec![None, None, None],
            vec![None, None, None],
        );
        let options = ViewOptions {
            line_number: false,
            syntax_highlighting: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };
        let sel = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Unified,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 0,
                char_start: 0,
                char_end: 1,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 2,
                char_start: 6,
                char_end: 7,
                past_eol: false,
            },
        };
        let mut grid = ScreenGrid::new(30, 6);
        let mut graphemes = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_diff_recording(
                &mut canvas,
                &doc,
                &ctx,
                &DiffViewport {
                    width: 30,
                    height: 6,
                    scroll_offset: 0,
                    col_offset: 4,
                    cursor: 99,
                    is_external_formatter: false,
                },
                false,
                Some(&sel),
                None,
            );
        }
        let blank_cell = grid.cell(1, 2).expect("blank DiffAdd cell at x=1");
        assert_ne!(
            blank_cell.ch, '‹',
            "0-char blank DiffAdd line must never paint left-scroll indicator"
        );
        assert_ne!(blank_cell.ch, '<');
        assert_eq!(
            blank_cell.bg,
            ctx.selection_style().bg,
            "horizontally scrolled blank DiffAdd line must keep selection bg aligned at x=1"
        );
    }

    /// BUG-26: External-formatter painting drops zero-width clusters from `char_end` and
    /// selection highlight indices, shifting highlights right and truncating copied characters.
    #[test]
    fn bug_26_external_formatter_zero_width_clusters_selection_and_hit_test() {
        let options = ViewOptions {
            line_number: false,
            syntax_highlighting: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let theme = DiffTheme::from_options(&options, &caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &theme,
            caps: &caps,
            is_active_pane: true,
        };

        // Case 1: Highlight alignment with leading BOM (`\u{feff}`) in external-formatter row.
        // Plain text is `"+\u{feff}abc"` (chars: 0='+', 1='\u{feff}', 2='a', 3='b', 4='c').
        // Selecting chars 2..4 (`"ab"`) must highlight screen cols 1 (`'a'`) and 2 (`'b'`) ONLY.
        let doc_hi = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new(LineMarker::None, "\x1b[32m+\u{feff}abc\x1b[0m", None),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        );
        let sel = DiffCodeSelection {
            doc_identity: 0,
            side: DiffSelectionSide::Unified,
            is_fallback: false,
            code_only: true,
            line_mode: false,
            anchor: DiffSelectionPoint {
                row: 0,
                char_start: 2,
                char_end: 3,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 0,
                char_start: 3,
                char_end: 4,
                past_eol: false,
            },
        };
        let mut grid_hi = ScreenGrid::new(20, 6);
        let mut graphemes_hi = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid_hi, &mut graphemes_hi);
            paint_diff_recording(
                &mut canvas,
                &doc_hi,
                &ctx,
                &DiffViewport {
                    width: 20,
                    height: 6,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 99,
                    is_external_formatter: true,
                },
                false,
                Some(&sel),
                None,
            );
        }
        let sel_bg = ctx.selection_style().bg;
        assert_ne!(
            grid_hi.cell(0, 1).expect("col 0 '+'").bg,
            sel_bg,
            "BUG-26 Case 1: col 0 ('+') must not be highlighted"
        );
        assert_eq!(
            grid_hi.cell(1, 1).expect("col 1 'a'").bg,
            sel_bg,
            "BUG-26 Case 1: col 1 ('a') must carry selection highlight bg"
        );
        assert_eq!(
            grid_hi.cell(2, 1).expect("col 2 'b'").bg,
            sel_bg,
            "BUG-26 Case 1: col 2 ('b') must carry selection highlight bg"
        );
        assert_ne!(
            grid_hi.cell(3, 1).expect("col 3 'c'").bg,
            sel_bg,
            "BUG-26 Case 1: col 3 ('c') must not be highlighted"
        );

        // Case 2: Horizontally truncated external-formatter row with BOM on width 4.
        // Visible 4 columns: '+' (0), 'a' (2), 'b' (3), 'c' (4) -> char_start=0, char_end=5.
        let doc_trunc = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new(LineMarker::None, "\x1b[32m+\u{feff}abcdef\x1b[0m", None),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        );
        let mut grid_tr = ScreenGrid::new(4, 6);
        let mut graphemes_tr = GraphemeTable::new();
        let mut recorded = Vec::new();
        {
            let mut canvas = Canvas::new(&mut grid_tr, &mut graphemes_tr);
            paint_diff_recording(
                &mut canvas,
                &doc_trunc,
                &ctx,
                &DiffViewport {
                    width: 4,
                    height: 6,
                    scroll_offset: 0,
                    col_offset: 0,
                    cursor: 99,
                    is_external_formatter: true,
                },
                false,
                None,
                Some(&mut recorded),
            );
        }
        let span = match recorded.first() {
            Some(PaintedDiffRow::Document {
                left_span: Some(s), ..
            }) => *s,
            other => panic!("expected recorded Document span, got {other:?}"),
        };
        assert_eq!(span.char_start, 0, "BUG-26 Case 2: char_start must be 0");
        assert_eq!(
            span.char_end, 5,
            "BUG-26 Case 2: char_end must account for zero-width BOM and reach char 5 (past 'c')"
        );
        assert!(
            !span.reaches_eol,
            "BUG-26 Case 2: truncated external-formatter row must set reaches_eol = false"
        );
        assert_eq!(
            hit_test_text_span("+\u{feff}abcdef", span, 3),
            (4, 5, false),
            "BUG-26 Case 2: col 3 must hit `'c'` (char 4..5)"
        );
    }

    #[test]
    fn test_paint_selection_helpers_recording_sbs_wrap_and_cjk_truncation() {
        let pt = |row, char_start, char_end, past_eol| DiffSelectionPoint {
            row,
            char_start,
            char_end,
            past_eol,
        };
        let make_sel = |side, code_only, line_mode, anchor, active| DiffCodeSelection {
            doc_identity: 1,
            is_fallback: false,
            side,
            code_only,
            line_mode,
            anchor,
            active,
        };

        // `split_wrap_slices`, `wrapped_row_height_with_key`, `slice_chars`, `slice_visible_clusters_by_display_col`.
        assert_eq!(split_wrap_slices("", 10, 10), vec![(0, Vec::new(), 0)]);
        assert_eq!(split_wrap_slices("abc", 0, 0), vec![(0, Vec::new(), 0)]);
        let caps = TerminalCapabilities::default();
        let mut opts = ViewOptions {
            wrap_lines: false,
            ..Default::default()
        };
        let mut dt = opts.diff_theme(&caps);
        let nowrap_key = WrapLayoutKey::from_context(false, 80, &opts, &dt);
        let sample_row = RowPair::unified(
            RowCell::new(LineMarker::Add, "hello", Some(1)),
            None,
            DiffLineType::DiffAdd,
        );
        assert_eq!(wrapped_row_height_with_key(&sample_row, nowrap_key, 4), 1);
        // `unified_wrap_widths_with` clamps `first_w >= 1`, so `"hello"` wraps to 5 rows at `w = 0`;
        // `count_wrap_slices` directly returns `1` for empty text or `first_max_width == 0`.
        assert_eq!(wrapped_row_height(&sample_row, false, &dt, &opts, 0, 4), 5);
        assert_eq!(count_wrap_slices("", 10, 10), 1);
        assert_eq!(count_wrap_slices("hello", 0, 0), 1);
        assert_eq!(slice_chars("abc", 10, 20), "");
        assert_eq!(slice_chars("a中b", 1, 2), "中");
        let (_, _, _, _, _, trunc) = slice_visible_clusters_by_display_col("中a", 1, 0);
        assert!(trunc);

        // `row_char_range` edge branches.
        let sel_eol = make_sel(
            DiffSelectionSide::Unified,
            false,
            false,
            pt(0, 5, 5, true),
            pt(0, 5, 5, true),
        );
        assert_eq!(
            sel_eol.row_char_range(0, DiffLineType::DiffAdd, DiffSelectionSide::Unified, 5),
            None
        );
        let sel_empty = make_sel(
            DiffSelectionSide::Unified,
            false,
            false,
            pt(0, 2, 2, false),
            pt(0, 2, 2, false),
        );
        assert_eq!(
            sel_empty.row_char_range(0, DiffLineType::DiffAdd, DiffSelectionSide::Unified, 5),
            None
        );
        assert_eq!(
            sel_empty.row_char_range(0, DiffLineType::DiffAdd, DiffSelectionSide::Left, 5),
            None
        );
        let sel_code = make_sel(
            DiffSelectionSide::Unified,
            true,
            false,
            pt(0, 0, 1, false),
            pt(2, 0, 0, false),
        );
        assert_eq!(
            sel_code.row_char_range(1, DiffLineType::HunkHeader, DiffSelectionSide::Unified, 8),
            None
        );
        assert_eq!(
            sel_code.row_char_range(2, DiffLineType::DiffAdd, DiffSelectionSide::Unified, 8),
            None
        );

        // `hit_test_text_span` edge branches (gutter, truncated span end, loop exit).
        let span_trunc = PaintedTextSpan {
            text_start_x: 4,
            text_cols: 10,
            char_start: 1,
            char_end: 3,
            reaches_eol: false,
            is_continuation: true,
        };
        assert_eq!(hit_test_text_span("abcdef", span_trunc, 1), (1, 1, false));
        assert_eq!(hit_test_text_span("abcdef", span_trunc, 20), (3, 3, false));
        assert_eq!(hit_test_text_span("abcdef", span_trunc, 9), (3, 3, false));
        let span_eol = PaintedTextSpan {
            reaches_eol: true,
            is_continuation: false,
            ..span_trunc
        };
        assert_eq!(hit_test_text_span("abcdef", span_eol, 1), (0, 0, false));
        assert_eq!(hit_test_text_span("abcdef", span_eol, 9), (6, 6, true));

        // `paint_diff_recording` zero-size clear, unified wrap + null-cell + moved + overflow + ext empty.
        let mut gt = GraphemeTable::new();
        let pal = opts.ui_palette();
        opts.wrap_lines = true;
        opts.line_number = true;
        opts.color_moved = true;
        opts.commit_title_overflow = Some(5);
        dt = opts.diff_theme(&caps);
        let ctx = RenderContext {
            options: &opts,
            palette: &pal,
            diff_theme: &dt,
            caps: &caps,
            is_active_pane: true,
        };

        let mut moved_cell = RowCell::new(LineMarker::Add, "moved_line", Some(1));
        moved_cell.is_moved = true;
        let mut ws_empty_cell = RowCell::new(LineMarker::Add, "   ", Some(2));
        ws_empty_cell.is_empty_line = true;
        let null_row = RowPair {
            left: None,
            right: None,
            anchor: None,
            paired_anchor: None,
            row_type: DiffLineType::DiffAdd,
            search_text: std::sync::Arc::from(""),
        };
        let u_rows = vec![
            RowPair::unified(
                RowCell::new(LineMarker::None, "    very long commit subject line", None),
                None,
                DiffLineType::MessageTitle,
            ),
            RowPair::unified(
                RowCell::new(LineMarker::None, "src/lib.rs", None),
                None,
                DiffLineType::FileHeader,
            ),
            RowPair::unified(moved_cell, None, DiffLineType::DiffAdd),
            RowPair::unified(ws_empty_cell, None, DiffLineType::DiffAdd),
            null_row,
        ];
        let u_doc = DiffDocument::new(
            u_rows,
            vec![1],
            vec![],
            vec![None, Some(0), Some(0), Some(0), Some(0)],
            vec![None; 5],
        );
        let u_sel = make_sel(
            DiffSelectionSide::Unified,
            false,
            true,
            pt(0, 0, 0, false),
            pt(4, 0, 0, true),
        );
        let mut rec = vec![PaintedDiffRow::Empty];
        let mut g0 = ScreenGrid::new(0, 0);
        let vp0 = DiffViewport {
            width: 0,
            height: 0,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        paint_diff_recording(
            &mut Canvas::new(&mut g0, &mut gt),
            &u_doc,
            &ctx,
            &vp0,
            false,
            Some(&u_sel),
            Some(&mut rec),
        );
        assert!(rec.is_empty());

        let mut gu = ScreenGrid::new(40, 12);
        let vpu = DiffViewport {
            width: 40,
            height: 12,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        paint_diff_recording(
            &mut Canvas::new(&mut gu, &mut gt),
            &u_doc,
            &ctx,
            &vpu,
            false,
            Some(&u_sel),
            Some(&mut rec),
        );
        assert!(rec.iter().any(|r| matches!(r, PaintedDiffRow::Empty)));

        // `max_avail == 0` after line-number gutter.
        let mut g_tiny = ScreenGrid::new(4, 5);
        let vp_tiny = DiffViewport {
            width: 4,
            height: 5,
            scroll_offset: 2,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        paint_diff_recording(
            &mut Canvas::new(&mut g_tiny, &mut gt),
            &u_doc,
            &ctx,
            &vp_tiny,
            false,
            None,
            Some(&mut rec),
        );

        // External formatter empty row with `show_empty_sel`.
        let ext_doc = DiffDocument::new(
            vec![RowPair::unified(
                RowCell::new(LineMarker::None, "", None),
                None,
                DiffLineType::DiffContext,
            )],
            vec![],
            vec![],
            vec![None],
            vec![None],
        );
        let mut g_ext = ScreenGrid::new(20, 4);
        let vp_ext = DiffViewport {
            width: 20,
            height: 4,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: true,
        };
        paint_diff_recording(
            &mut Canvas::new(&mut g_ext, &mut gt),
            &ext_doc,
            &ctx,
            &vp_ext,
            false,
            Some(&u_sel),
            Some(&mut rec),
        );

        // SBS asymmetric soft-wrap with `show_signs` + selection + `screen_row >= visible_height`.
        opts.diff_layout = DiffLayout::SideBySide;
        opts.side_by_side_min_width = 20;
        opts.line_graphics = LineGraphics::Utf8;
        opts.diff_indicator = DiffIndicator::Yes;
        let mut dt_sbs = (*opts.diff_theme(&caps)).clone();
        dt_sbs.strip_signs = false;
        let ctx_sbs = RenderContext {
            options: &opts,
            palette: &pal,
            diff_theme: &dt_sbs,
            caps: &caps,
            is_active_pane: true,
        };
        let sbs_doc = DiffDocument::new(
            vec![RowPair::paired(
                Some(RowCell::new(
                    LineMarker::Del,
                    "abcdefghij".repeat(6),
                    Some(1),
                )),
                Some(RowCell::new(LineMarker::Add, "hi", Some(1))),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        )
        .with_side_by_side(true);
        let sbs_sel = make_sel(
            DiffSelectionSide::Left,
            false,
            false,
            pt(0, 0, 1, false),
            pt(0, 10, 11, false),
        );
        let mut g_sbs = ScreenGrid::new(36, 5);
        let vp_sbs = DiffViewport {
            width: 36,
            height: 5,
            scroll_offset: 0,
            col_offset: 0,
            cursor: 99,
            is_external_formatter: false,
        };
        paint_diff_recording(
            &mut Canvas::new(&mut g_sbs, &mut gt),
            &sbs_doc,
            &ctx_sbs,
            &vp_sbs,
            false,
            Some(&sbs_sel),
            Some(&mut rec),
        );
        assert!(rec.iter().any(|r| matches!(
            r,
            PaintedDiffRow::Document {
                is_sbs: true,
                right_span: Some(PaintedTextSpan {
                    is_continuation: true,
                    text_cols: 0,
                    reaches_eol: true,
                    ..
                }),
                ..
            }
        )));

        // SBS horizontal scroll (`col_offset > 0`, UTF-8 `‹`, `is_cursor = true`) + CJK truncation pad.
        opts.wrap_lines = false;
        let ctx_sbs_hs = RenderContext {
            options: &opts,
            palette: &pal,
            diff_theme: &dt_sbs,
            caps: &caps,
            is_active_pane: true,
        };
        let cjk_doc = DiffDocument::new(
            vec![RowPair::paired(
                Some(RowCell::new(
                    LineMarker::Del,
                    "abcd中中中中中中中中",
                    Some(1),
                )),
                Some(RowCell::new(
                    LineMarker::Add,
                    "abcde中中中中中中中",
                    Some(1),
                )),
                None,
                DiffLineType::DiffAdd,
            )],
            vec![],
            vec![],
            vec![Some(0)],
            vec![None],
        )
        .with_side_by_side(true);
        for w in [30usize, 31] {
            let mut g_cjk = ScreenGrid::new(w, 4);
            let vp_cjk = DiffViewport {
                width: w as u16,
                height: 4,
                scroll_offset: 0,
                col_offset: 2,
                cursor: 0,
                is_external_formatter: false,
            };
            paint_diff_recording(
                &mut Canvas::new(&mut g_cjk, &mut gt),
                &cjk_doc,
                &ctx_sbs_hs,
                &vp_cjk,
                false,
                None,
                None,
            );
        }
    }
}
