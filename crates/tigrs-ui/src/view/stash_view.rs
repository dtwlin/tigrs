// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive stash view listing git stashes.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use std::io::Write;
use tigrs_core::error::Result;
use tigrs_git::StashEntry;

/// Interactive stash view component.
#[derive(Debug)]
pub struct StashView {
    stashes: Vec<StashEntry>,
    nav: ViewportCursor,
}

impl StashView {
    /// Creates a new `StashView` from a list of stash entries.
    pub fn new(stashes: Vec<StashEntry>) -> Self {
        Self {
            stashes,
            nav: ViewportCursor::new(),
        }
    }

    /// Total number of stashes.
    pub fn line_count(&self) -> usize {
        self.stashes.len()
    }

    /// Returns the currently selected stash entry, if any.
    pub fn selected_stash(&self) -> Option<&StashEntry> {
        self.stashes.get(self.nav.cursor())
    }

    /// Returns the stash entry at display row `index`, if any.
    #[inline]
    pub(crate) fn entry_at(&self, index: usize) -> Option<&StashEntry> {
        self.stashes.get(index)
    }

    /// Selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Moves cursor down.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        self.nav.move_down_by(n, self.stashes.len(), visible_height);
    }

    /// Moves cursor up.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.stashes.len(), visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Sets cursor position.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.stashes.len(), visible_height);
    }

    /// Returns searchable text for a given row index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        let s = self.stashes.get(idx)?;
        Some(format!(
            "stash@{{{}}} {} {}",
            s.index, s.commit_id, s.summary
        ))
    }

    /// Scrolls to top.
    pub fn scroll_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Scrolls to bottom.
    pub fn scroll_bottom(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.stashes.len(), visible_height);
    }

    /// Returns the current vertical scroll offset.
    #[inline]
    #[must_use]
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset()
    }

    /// Scrolls the viewport down by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.nav
            .scroll_line_down(n, self.stashes.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Renders the stash view into the writer.
    pub fn render<W: Write>(&self, w: &mut W, width: usize, height: usize) -> Result<()> {
        crate::canvas::render_view_to_writer(
            self,
            w,
            width.min(u16::MAX as usize) as u16,
            height.min(u16::MAX as usize) as u16,
            &crate::options::ViewOptions::default(),
            &crate::term_cap::TerminalCapabilities::default(),
        )
    }

    fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        use std::fmt::Write as _;

        let width = canvas.width();
        let height = canvas.height();
        if width == 0 || height == 0 {
            return;
        }
        let locale = ctx.options.locale();
        let cat = crate::i18n::catalog(locale);
        let total = self.stashes.len();
        let title_tpl = crate::i18n::fmt::pick_plural(
            locale,
            total,
            cat.views.stash_title_one,
            cat.views.stash_title_many,
        );
        let title_raw = crate::i18n::fmt::fmt1(title_tpl, &total.to_string());
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let content_height = height.saturating_sub(2);
        let start = self.scroll_offset();
        let end = (start + content_height).min(total);

        if self.stashes.is_empty() {
            super::chrome::render_empty_placeholder(
                canvas,
                ctx,
                content_height,
                cat.views.stash_empty,
            );
        } else {
            let mut tag_buf = String::with_capacity(16);
            let mut line_buf = String::with_capacity(128);
            let base_style = ctx.base_style();

            for row_idx in 0..content_height {
                let y = row_idx + 1;
                let item_idx = start + row_idx;

                if item_idx < end {
                    let s = &self.stashes[item_idx];
                    let is_selected = item_idx == self.cursor();
                    let row_style = ctx.row_style(is_selected);
                    canvas.fill_row(y, row_style);

                    tag_buf.clear();
                    let _ = write!(tag_buf, "stash@{{{}}}", s.index);
                    let tag_style = ctx.semantic_style(
                        ctx.palette.ref_stash_fg,
                        CellAttrs::empty(),
                        is_selected,
                    );
                    let tag_target = 14.min(width);
                    let col = canvas.put_str_padded(0, y, &tag_buf, tag_target, tag_style);

                    let rem_after_tag = width.saturating_sub(col);
                    if rem_after_tag > 0 {
                        let short_oid = s.commit_id.to_hex_with_len(7);
                        line_buf.clear();
                        let _ = write!(line_buf, "{short_oid:>7} {}", s.summary);
                        canvas.put_str_max(col, y, &line_buf, rem_after_tag, row_style);
                    }
                } else {
                    canvas.fill_row(y, base_style);
                }
            }
        }

        let (current, pct) = super::chrome::format_position_pct(self.cursor(), total);
        let status_left = crate::i18n::fmt::fmt3(
            cat.views.stash_status,
            &current.to_string(),
            &total.to_string(),
            &pct.to_string(),
        );
        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for StashView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Stash
    }

    fn line_count(&self) -> usize {
        self.line_count()
    }

    fn nav(&self) -> &ViewportCursor {
        &self.nav
    }

    fn nav_mut(&mut self) -> &mut ViewportCursor {
        &mut self.nav
    }

    fn render(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        self.render_to_canvas(canvas, ctx);
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        _locale: tigrs_core::Locale,
    ) -> bool {
        self.row_text(index).is_some_and(|text| pat.is_match(&text))
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        self.selected_stash().map(|entry| entry.commit_id)
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        if let Some(entry) = self.selected_stash() {
            ctx.stash = Some(format!("stash@{{{}}}", entry.index));
            ctx.text = Some(entry.summary.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tigrs_git::ObjectId;

    fn sample_stashes() -> Vec<StashEntry> {
        vec![
            StashEntry {
                index: 0,
                commit_id: ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap(),
                summary: "WIP on main: work in progress".to_string(),
                time_secs: 1_700_000_000,
            },
            StashEntry {
                index: 1,
                commit_id: ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap(),
                summary: "WIP on feature: experimental changes".to_string(),
                time_secs: 1_700_001_000,
            },
        ]
    }

    #[test]
    fn test_stash_view_navigation_and_render() {
        let stashes = sample_stashes();
        let mut view = StashView::new(stashes);
        assert_eq!(view.line_count(), 2);
        assert_eq!(view.cursor(), 0);
        assert_eq!(view.selected_stash().unwrap().index, 0);

        view.move_down(1, 10);
        assert_eq!(view.cursor(), 1);
        assert_eq!(view.selected_stash().unwrap().index, 1);

        view.move_down(10, 10);
        assert_eq!(view.cursor(), 1);

        view.move_up(1, 10);
        assert_eq!(view.cursor(), 0);

        view.scroll_bottom(10);
        assert_eq!(view.cursor(), 1);

        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        assert!(view.row_text(0).unwrap().contains("stash@{0}"));
        assert!(view.row_text(1).unwrap().contains("stash@{1}"));

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("stash@{0}"));
    }

    #[test]
    fn test_stash_view_empty_state() {
        let mut view = StashView::new(Vec::new());
        assert_eq!(view.line_count(), 0);
        assert_eq!(view.cursor(), 0);
        assert!(view.selected_stash().is_none());
        assert!(view.row_text(0).is_none());

        view.move_down(10, 10);
        assert_eq!(view.cursor(), 0);
        view.move_up(10, 10);
        assert_eq!(view.cursor(), 0);
        view.scroll_bottom(10);
        assert_eq!(view.cursor(), 0);
        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("No stashes found"));

        let mut narrow_buf = Vec::new();
        view.render(&mut narrow_buf, 20, 10).unwrap();
    }

    #[test]
    fn test_stash_view_paging_and_set_cursor() {
        let oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let stashes: Vec<StashEntry> = (0..15)
            .map(|i| StashEntry {
                index: i,
                commit_id: oid,
                summary: format!("WIP entry {i}"),
                time_secs: 1_700_000_000 + i as i64,
            })
            .collect();
        let mut view = StashView::new(stashes);
        assert_eq!(view.line_count(), 15);

        view.page_down(5);
        assert_eq!(view.cursor(), 5);

        view.page_down(5);
        assert_eq!(view.cursor(), 10);

        view.page_up(4);
        assert_eq!(view.cursor(), 6);

        view.set_cursor(12, 5);
        assert_eq!(view.cursor(), 12);

        view.set_cursor(999, 5);
        assert_eq!(view.cursor(), 14);
    }

    #[test]
    fn test_stash_view_scroll_line_viewport() {
        let oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let stashes: Vec<StashEntry> = (0..20)
            .map(|i| StashEntry {
                index: i,
                commit_id: oid,
                summary: format!("WIP entry {i}"),
                time_secs: 1_700_000_000 + i as i64,
            })
            .collect();
        let mut view = StashView::new(stashes);

        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(50, 10);
        assert_eq!(view.scroll_offset(), 0);
    }

    #[test]
    fn test_stash_view_zero_visible_height_and_truncation() {
        let oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let stashes = vec![StashEntry {
            index: 0,
            commit_id: oid,
            summary: "Extremely long summary message ".repeat(10),
            time_secs: 1_700_000_000,
        }];
        let mut view = StashView::new(stashes);

        view.move_down(1, 0);
        view.move_up(1, 0);
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 25, 6)
            .expect("render narrow with long summary");
        assert!(!buf.is_empty());
    }
}
