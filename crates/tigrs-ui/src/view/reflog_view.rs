// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive reflog view listing git reference transitions.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use std::io::Write;
use tigrs_core::error::Result;
use tigrs_git::ReflogEntry;

/// Interactive reflog view component.
#[derive(Debug)]
pub struct ReflogView {
    ref_name: String,
    entries: Vec<ReflogEntry>,
    nav: ViewportCursor,
}

impl ReflogView {
    /// Creates a new `ReflogView` for a reference name and entries.
    pub fn new(ref_name: String, entries: Vec<ReflogEntry>) -> Self {
        Self {
            ref_name,
            entries,
            nav: ViewportCursor::new(),
        }
    }

    /// Reference name being inspected.
    pub fn ref_name(&self) -> &str {
        &self.ref_name
    }

    /// Total number of reflog entries.
    pub fn line_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the currently selected reflog entry, if any.
    pub fn selected_entry(&self) -> Option<&ReflogEntry> {
        self.entries.get(self.nav.cursor())
    }

    /// Returns the reflog entry at display row `index`, if any.
    #[inline]
    pub(crate) fn entry_at(&self, index: usize) -> Option<&ReflogEntry> {
        self.entries.get(index)
    }

    /// Selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Moves cursor down.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        self.nav.move_down_by(n, self.entries.len(), visible_height);
    }

    /// Moves cursor up.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.entries.len(), visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Sets cursor position.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.entries.len(), visible_height);
    }

    /// Returns searchable text for a given row index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        let e = self.entries.get(idx)?;
        Some(format!(
            "{} {} {} {}",
            e.index, e.new_id, e.message, e.committer_name
        ))
    }

    /// Scrolls to top.
    pub fn scroll_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Scrolls to bottom.
    pub fn scroll_bottom(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.entries.len(), visible_height);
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
            .scroll_line_down(n, self.entries.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Renders the reflog view into the writer.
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
        let total = self.entries.len();
        let clean_ref = tigrs_core::ansi::strip_control_chars(&self.ref_name);
        let title_tpl = crate::i18n::fmt::pick_plural(
            locale,
            total,
            cat.views.reflog_title_one,
            cat.views.reflog_title_many,
        );
        let title_raw = crate::i18n::fmt::fmt2(title_tpl, clean_ref.as_ref(), &total.to_string());
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let content_height = height.saturating_sub(2);
        let start = self.scroll_offset();
        let end = (start + content_height).min(total);

        if self.entries.is_empty() {
            super::chrome::render_empty_placeholder(
                canvas,
                ctx,
                content_height,
                cat.views.reflog_empty,
            );
        } else {
            let mut tag_buf = String::with_capacity(16);
            let base_style = ctx.base_style();

            for row_idx in 0..content_height {
                let y = row_idx + 1;
                let item_idx = start + row_idx;

                if item_idx < end {
                    let e = &self.entries[item_idx];
                    let is_selected = item_idx == self.cursor();
                    let row_style = ctx.row_style(is_selected);
                    canvas.fill_row(y, row_style);

                    tag_buf.clear();
                    let _ = write!(tag_buf, "{}@{{{}}}", self.ref_name, e.index);
                    let tag_style = ctx.semantic_style(
                        ctx.palette.ref_head_fg,
                        CellAttrs::empty(),
                        is_selected,
                    );
                    let tag_max = 13.min(width);
                    let tag_target = 14.min(width);
                    let written = canvas.put_str_max(0, y, &tag_buf, tag_max, tag_style);
                    if written < tag_target {
                        canvas.fill_rect(written, y, tag_target - written, 1, ' ', tag_style);
                    }
                    let mut col = tag_target;

                    if col < width {
                        let short_oid = e.new_id.to_hex_with_len(7);
                        col += canvas.put_str_right_aligned(
                            col,
                            y,
                            &short_oid.to_string(),
                            7,
                            row_style,
                        );
                    }
                    if col < width {
                        col += canvas.put_char(col, y, ' ', row_style);
                    }
                    if col < width {
                        col += canvas.put_str_padded(col, y, &e.committer_name, 14, row_style);
                    }
                    if col < width {
                        col += canvas.put_char(col, y, ' ', row_style);
                    }
                    if col < width {
                        canvas.put_str(col, y, &e.message, row_style);
                    }
                } else {
                    canvas.fill_row(y, base_style);
                }
            }
        }

        let (current, pct) = super::chrome::format_position_pct(self.cursor(), total);
        let status_left = crate::i18n::fmt::fmt3(
            cat.views.reflog_status,
            &current.to_string(),
            &total.to_string(),
            &pct.to_string(),
        );
        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for ReflogView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Reflog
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
        self.selected_entry().map(|entry| entry.new_id)
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        if let Some(entry) = self.selected_entry() {
            ctx.text = Some(entry.message.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tigrs_git::ObjectId;

    fn sample_reflog() -> Vec<ReflogEntry> {
        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        vec![
            ReflogEntry {
                index: 0,
                old_id: oid1,
                new_id: oid2,
                committer_name: "Alice".to_string(),
                time_secs: 1_700_000_000,
                message: "commit: feat: add reflog view".to_string(),
            },
            ReflogEntry {
                index: 1,
                old_id: oid2,
                new_id: oid1,
                committer_name: "Bob".to_string(),
                time_secs: 1_700_001_000,
                message: "checkout: moving from feat to main".to_string(),
            },
        ]
    }

    #[test]
    fn test_reflog_view_navigation_and_render() {
        let entries = sample_reflog();
        let mut view = ReflogView::new("HEAD".to_string(), entries);
        assert_eq!(view.line_count(), 2);
        assert_eq!(view.cursor(), 0);
        assert_eq!(view.ref_name(), "HEAD");
        assert_eq!(view.selected_entry().unwrap().index, 0);

        view.move_down(1, 10);
        assert_eq!(view.cursor(), 1);
        assert_eq!(view.selected_entry().unwrap().index, 1);

        view.move_down(10, 10);
        assert_eq!(view.cursor(), 1);

        view.move_up(1, 10);
        assert_eq!(view.cursor(), 0);

        view.scroll_bottom(10);
        assert_eq!(view.cursor(), 1);

        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        assert!(view.row_text(0).unwrap().contains("add reflog view"));
        assert!(view.row_text(1).unwrap().contains("checkout"));

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("HEAD@{0}"));
    }

    #[test]
    fn test_reflog_view_empty_state() {
        let mut view = ReflogView::new("HEAD".to_string(), Vec::new());
        assert_eq!(view.line_count(), 0);
        assert_eq!(view.cursor(), 0);
        assert!(view.selected_entry().is_none());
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
        assert!(output.contains("No reflog entries found"));

        let mut narrow_buf = Vec::new();
        view.render(&mut narrow_buf, 20, 10).unwrap();
    }

    #[test]
    fn test_reflog_view_paging_and_set_cursor() {
        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        let entries: Vec<ReflogEntry> = (0..15)
            .map(|i| ReflogEntry {
                index: i,
                old_id: oid1,
                new_id: oid2,
                committer_name: "Developer".to_string(),
                time_secs: 1_700_000_000 + i as i64,
                message: format!("commit: work on item {i}"),
            })
            .collect();
        let mut view = ReflogView::new("HEAD".to_string(), entries);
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
    fn test_reflog_view_scroll_line_viewport() {
        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        let entries: Vec<ReflogEntry> = (0..20)
            .map(|i| ReflogEntry {
                index: i,
                old_id: oid1,
                new_id: oid2,
                committer_name: "Committer".to_string(),
                time_secs: 1_700_000_000 + i as i64,
                message: format!("merge: feature branch {i}"),
            })
            .collect();
        let mut view = ReflogView::new("HEAD".to_string(), entries);

        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(50, 10);
        assert_eq!(view.scroll_offset(), 0);
    }

    #[test]
    fn test_reflog_view_zero_visible_height_and_truncation() {
        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        let entries = vec![ReflogEntry {
            index: 0,
            old_id: oid1,
            new_id: oid2,
            committer_name: "Alice Longname That Exceeds Normal Length".to_string(),
            time_secs: 1_700_000_000,
            message: "Extremely long reflog message describing checkout transition ".repeat(5),
        }];
        let mut view = ReflogView::new("refs/heads/main".to_string(), entries);

        view.move_down(1, 0);
        view.move_up(1, 0);
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 25, 6).expect("render narrow reflog");
        assert!(!buf.is_empty());

        let mut term = crate::headless::HeadlessTerminal::new(60, 5);
        view.render(&mut term, 60, 5).unwrap();
        let row1 = term.line_text(1);
        assert!(
            row1.starts_with("refs/heads/ma"),
            "ReflogView should render custom ref_name truncated to tag column: {row1:?}"
        );

        let mut mctx = tigrs_core::macro_ctx::MacroContext::default();
        crate::view::View::populate_macro_context(&view, &mut mctx);
        assert!(
            mctx.text
                .as_deref()
                .is_some_and(|t| t.contains("checkout transition"))
        );
    }
}
