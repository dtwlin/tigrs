// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! TUI view modules (main commit log, pager, diff, status).

pub mod blame_view;
pub mod blob_view;
pub mod cursor;
pub mod diff_view;
pub mod grep_view;
pub mod help_view;
pub mod log_view;
pub mod main_view;
pub mod pager_view;
pub mod reflog_view;
pub mod refs_view;
pub mod stash_view;
pub mod status_view;
pub mod tree_view;

pub use blame_view::{BlameHistoryEntry, BlameView};
pub use blob_view::BlobView;
pub use cursor::ViewportCursor;
pub use diff_view::{DiffLineType, DiffView, DiffViewLine};
pub use grep_view::{GrepMatch, GrepView};
pub use help_view::{HelpRow, HelpView};
pub use log_view::{LogLine, LogLineKind, LogView};
pub use main_view::{ChangesKind, ChangesRow, LARGE_HISTORY_THRESHOLD, MainRow, MainView};
pub use pager_view::PagerView;
pub use reflog_view::ReflogView;
pub use refs_view::RefsView;
pub use stash_view::StashView;
pub use status_view::{StatusRow, StatusView};
pub use tree_view::{TreeRow, TreeView};

/// Common polymorphic interface for all list- and document-based TUI views.
///
/// Implementors only supply the four required accessors plus [`View::render`];
/// every cursor and viewport motion is derived from [`ViewportCursor`] by the
/// default method bodies below. Views with bespoke selection rules (for
/// example [`StatusView`], which skips non-selectable section headers) override
/// the individual motions they need.
pub trait View {
    /// Returns the semantic view kind.
    fn kind(&self) -> crate::app::layout::ViewKind;

    /// Total number of items or lines in the view.
    fn line_count(&self) -> usize;

    /// Returns the view's cursor and scroll viewport.
    fn nav(&self) -> &ViewportCursor;

    /// Returns the view's cursor and scroll viewport mutably.
    fn nav_mut(&mut self) -> &mut ViewportCursor;

    /// Renders the view directly onto `canvas` using the resolved theme and options in `ctx`.
    fn render(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        ctx: &crate::canvas::RenderContext<'_>,
    );

    /// Returns `true` if the view performed a frame-budgeted incremental step (such as
    /// lazy syntax highlighting) and requests a follow-up render frame.
    fn needs_followup_render(&self) -> bool {
        false
    }

    /// Current zero-based cursor index.
    fn cursor(&self) -> usize {
        self.nav().cursor
    }

    /// Current vertical scroll offset.
    fn scroll_offset(&self) -> usize {
        self.nav().scroll_offset
    }

    /// Positions cursor at row `pos` and adjusts scroll viewport.
    fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        let total = self.line_count();
        self.nav_mut().set_cursor(pos, total, visible_height);
    }

    /// Moves cursor down by `n` rows.
    fn move_down_by(&mut self, n: usize, visible_height: usize) {
        let total = self.line_count();
        self.nav_mut().move_down_by(n, total, visible_height);
    }

    /// Moves cursor up by `n` rows.
    fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.nav_mut().move_up_by(n, visible_height);
    }

    /// Moves cursor down by one full page (`visible_height`).
    fn page_down(&mut self, visible_height: usize) {
        let total = self.line_count();
        self.nav_mut().page_down(total, visible_height);
    }

    /// Moves cursor up by one full page (`visible_height`).
    fn page_up(&mut self, visible_height: usize) {
        self.nav_mut().page_up(visible_height);
    }

    /// Moves cursor to the very top (first row).
    fn scroll_top(&mut self) {
        self.nav_mut().scroll_top();
    }

    /// Moves cursor to the very bottom (last row).
    fn scroll_bottom(&mut self, visible_height: usize) {
        let total = self.line_count();
        self.nav_mut().scroll_bottom(total, visible_height);
    }

    /// Scrolls viewport down by `n` rows, keeping cursor in view.
    fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        let total = self.line_count();
        self.nav_mut().scroll_line_down(n, total, visible_height);
    }

    /// Scrolls viewport up by `n` rows, keeping cursor in view.
    fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav_mut().scroll_line_up(n, visible_height);
    }

    /// Scrolls the viewport `n` columns to the left. No-op for views without
    /// horizontal scrolling.
    fn scroll_left(&mut self, _n: usize) {}

    /// Scrolls the viewport `n` columns to the right. No-op for views without
    /// horizontal scrolling.
    fn scroll_right(&mut self, _n: usize) {}

    /// Resets the horizontal scroll to the first column. No-op for views
    /// without horizontal scrolling.
    fn scroll_first_col(&mut self) {}

    /// Returns the commit ID currently selected under the cursor, if applicable.
    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        None
    }

    /// Reports whether the view currently has anything worth painting.
    ///
    /// Drives the "first frame with content" heuristic in the render loop, so
    /// views that are meaningful while empty (a binary blob, for instance)
    /// override this.
    fn has_content(&self) -> bool {
        self.line_count() > 0
    }

    /// Returns `true` if row `index` matches `pat`.
    fn matches_search(&self, _index: usize, _pat: &crate::search::SearchPattern) -> bool {
        false
    }

    /// Populates contextual file/directory/lineno variables in `ctx` for macro expansion.
    fn populate_macro_context(&self, _ctx: &mut tigrs_core::macro_ctx::MacroContext) {}
}

/// Renders an empty-state placeholder message on content row `1` and fills remaining
/// viewport rows (`1..=content_height`) with the base canvas style.
pub(crate) fn render_empty_list_placeholder(
    canvas: &mut crate::canvas::Canvas<'_>,
    ctx: &crate::canvas::RenderContext<'_>,
    content_height: usize,
    empty_msg: &str,
) {
    let base = ctx.base_style();
    for row_idx in 0..content_height {
        let y = row_idx + 1;
        canvas.fill_row(y, base);
        if row_idx == 0 {
            canvas.put_str(0, y, empty_msg, base);
        }
    }
}

/// Paints the `[RO]` read-only indicator badge at the right edge of Row 0 when
/// read-only mode is active and the pane is wide enough.
pub(crate) fn render_read_only_badge(
    canvas: &mut crate::canvas::Canvas<'_>,
    ctx: &crate::canvas::RenderContext<'_>,
) {
    let w = canvas.width();
    if ctx.options.read_only && w >= 40 && canvas.height() >= 1 {
        let badge = "[RO] ";
        let col = w.saturating_sub(badge.len());
        canvas.put_str(col, 0, badge, ctx.read_only_badge_style());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Canvas, GraphemeTable, RenderContext, ScreenGrid};
    use crate::options::ViewOptions;
    use crate::term_cap::TerminalCapabilities;

    #[test]
    fn test_render_empty_list_placeholder_on_canvas() {
        let mut grid = ScreenGrid::new(40, 6);
        let mut graphemes = GraphemeTable::new();
        let options = ViewOptions::default();
        let caps = TerminalCapabilities::default();
        let palette = options.ui_palette();
        let diff_theme = options.diff_theme(&caps);
        let ctx = RenderContext {
            options: &options,
            palette: &palette,
            diff_theme: &diff_theme,
            caps: &caps,
            is_active_pane: true,
        };
        let mut canvas = Canvas::new(&mut grid, &mut graphemes);
        render_empty_list_placeholder(&mut canvas, &ctx, 4, "No entries available.");
        let row1: String = grid.row(1).unwrap().iter().map(|c| c.ch).collect();
        assert!(row1.starts_with("No entries available."));
        assert_eq!(grid.row(2).unwrap()[0].ch, ' ');
    }
}
