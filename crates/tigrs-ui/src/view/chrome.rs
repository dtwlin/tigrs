// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Standardized Row 0 title bar, Row `height - 1` status bar, and empty-list
//! placeholder chrome shared across all 13 interactive views.

use crate::canvas::{Canvas, RenderContext, display_width_graphemes};

/// Badge drawn at the right edge of Row 0 whenever Read-Only Mode is active.
pub(crate) const READ_ONLY_BADGE: &str = "[RO] ";

/// Minimum pane width required to display the `[RO] ` badge without crowding the title.
pub(crate) const READ_ONLY_BADGE_MIN_WIDTH: usize = 40;

/// Computes the 1-based cursor line number and scroll completion percentage
/// `(current, pct)` safely for any `(cursor, total)` pair.
#[inline]
#[must_use]
pub(crate) fn format_position_pct(cursor: usize, total: usize) -> (usize, usize) {
    if total == 0 {
        (0, 100)
    } else {
        let current = cursor.saturating_add(1).min(total);
        let pct = current.saturating_mul(100) / total;
        (current, pct)
    }
}

/// Paints a uniform Row 0 title bar using `ctx.title_style()` (`title_bar_active`
/// for the focused pane, `title_bar_inactive` for unfocused split panes).
///
/// When `ctx.options.read_only` is enabled and `canvas.width() >= 40`, reserves
/// the rightmost 5 columns for the `[RO] ` badge painted with
/// `ctx.read_only_badge_style()`, ensuring neither `left_text` nor `right_hint`
/// collides with the badge.
pub(crate) fn render_title_bar(
    canvas: &mut Canvas<'_>,
    ctx: &RenderContext<'_>,
    left_text: &str,
    right_hint: Option<&str>,
) {
    let width = canvas.width();
    if width == 0 || canvas.height() == 0 {
        return;
    }

    let title_style = ctx.title_style();
    canvas.fill_row(0, title_style);

    let show_ro = ctx.options.read_only && width >= READ_ONLY_BADGE_MIN_WIDTH;
    let badge_cols = if show_ro {
        display_width_graphemes(READ_ONLY_BADGE)
    } else {
        0
    };
    let avail = width.saturating_sub(badge_cols);

    if avail > 0 {
        if let Some(right) = right_hint.filter(|s| !s.is_empty()) {
            let left_w = display_width_graphemes(left_text);
            let right_w = display_width_graphemes(right);
            if left_w + right_w + 2 <= avail {
                canvas.put_str_max(0, 0, left_text, avail, title_style);
                canvas.put_str_max(avail - right_w, 0, right, right_w, title_style);
            } else {
                canvas.put_str_max(0, 0, left_text, avail, title_style);
            }
        } else {
            canvas.put_str_max(0, 0, left_text, avail, title_style);
        }
    }

    if show_ro {
        let col = width.saturating_sub(badge_cols);
        canvas.put_str(col, 0, READ_ONLY_BADGE, ctx.read_only_badge_style());
    }
}

/// Paints a uniform Row `height - 1` status bar using `ctx.status_bar_style()`.
///
/// No-ops gracefully when `canvas.height() < 2` so the Row 0 title bar is never
/// overwritten on single-row terminals or split panes.
pub(crate) fn render_status_bar(
    canvas: &mut Canvas<'_>,
    ctx: &RenderContext<'_>,
    left_text: &str,
    right_hint: Option<&str>,
) {
    let width = canvas.width();
    let height = canvas.height();
    if width == 0 || height < 2 {
        return;
    }

    let y = height - 1;
    let status_style = ctx.status_bar_style();
    canvas.fill_row(y, status_style);

    if let Some(right) = right_hint.filter(|s| !s.is_empty()) {
        let left_w = display_width_graphemes(left_text);
        let right_w = display_width_graphemes(right);
        if left_w + right_w + 2 <= width {
            canvas.put_str(0, y, left_text, status_style);
            canvas.put_str(width - right_w, y, right, status_style);
            return;
        }
    }

    canvas.put_str(0, y, left_text, status_style);
}

/// Renders an empty-list placeholder message on Row 1 and clears all remaining
/// body rows (`2 ..= content_height`) with the canvas base style.
pub(crate) fn render_empty_placeholder(
    canvas: &mut Canvas<'_>,
    ctx: &RenderContext<'_>,
    content_height: usize,
    msg: &str,
) {
    let base_style = ctx.base_style();
    for row_idx in 0..content_height {
        let y = row_idx + 1;
        canvas.fill_row(y, base_style);
        if row_idx == 0 {
            canvas.put_str(0, y, msg, ctx.muted_style(false));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{GraphemeTable, ScreenGrid};
    use crate::options::ViewOptions;
    use crate::term_cap::TerminalCapabilities;
    use tigrs_core::UiThemeId;

    fn make_grid_and_render(
        width: usize,
        height: usize,
        options: &ViewOptions,
        is_active: bool,
        f: impl FnOnce(&mut Canvas<'_>, &RenderContext<'_>),
    ) -> ScreenGrid {
        let mut grid = ScreenGrid::new(width, height);
        let mut graphemes = GraphemeTable::new();
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let diff_theme = options.diff_theme(&caps);
        let ctx = RenderContext {
            options,
            palette: &palette,
            diff_theme: &diff_theme,
            caps: &caps,
            is_active_pane: is_active,
        };
        let mut canvas = Canvas::new(&mut grid, &mut graphemes);
        f(&mut canvas, &ctx);
        grid
    }

    #[test]
    fn test_title_bar_reserves_read_only_badge_without_colliding_with_right_hint() {
        let opts = ViewOptions {
            read_only: true,
            ui_theme: UiThemeId::Dracula,
            ..Default::default()
        };
        let grid = make_grid_and_render(60, 4, &opts, true, |canvas, ctx| {
            render_title_bar(canvas, ctx, "[help] title", Some(" /:Search q:Close "));
            render_status_bar(canvas, ctx, "[help] line 1 of 10 (10%)", None);
        });

        let row0: String = grid.row(0).unwrap().iter().map(|c| c.ch).collect();
        assert!(row0.starts_with("[help] title"), "row0={row0:?}");
        assert!(row0.ends_with("[RO] "), "row0={row0:?}");
        assert!(
            row0.contains("/:Search q:Close [RO] "),
            "right hint must sit immediately before [RO] badge without collision: {row0:?}"
        );

        // Verify `[RO]` uses palette.read_only_badge style
        let badge_cell = grid.cell(55, 0).unwrap();
        let palette = opts.ui_palette();
        assert_eq!(badge_cell.fg, palette.read_only_badge.fg);
        assert_eq!(badge_cell.bg, palette.read_only_badge.bg);

        let row3: String = grid.row(3).unwrap().iter().map(|c| c.ch).collect();
        assert!(row3.starts_with("[help] line 1 of 10 (10%)"));
    }

    #[test]
    fn test_status_bar_preserves_title_bar_when_height_is_one() {
        let opts = ViewOptions::default();
        let grid = make_grid_and_render(40, 1, &opts, true, |canvas, ctx| {
            render_title_bar(canvas, ctx, "[main] title", None);
            render_status_bar(canvas, ctx, "[main] status", None);
        });
        let row0: String = grid.row(0).unwrap().iter().map(|c| c.ch).collect();
        assert!(
            row0.starts_with("[main] title"),
            "height=1 must keep title bar instead of overwriting with status bar: {row0:?}"
        );
    }

    #[test]
    fn test_format_position_pct_handles_empty_and_out_of_bounds_cursor() {
        assert_eq!(format_position_pct(0, 0), (0, 100));
        assert_eq!(format_position_pct(0, 10), (1, 10));
        assert_eq!(format_position_pct(9, 10), (10, 100));
        assert_eq!(format_position_pct(50, 10), (10, 100));
    }
}
