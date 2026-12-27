// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive grep search view for repository text searches.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use std::io::Write;
use tigrs_core::error::Result;

pub use tigrs_git::GrepMatch;

/// Interactive grep view component.
#[derive(Debug)]
pub struct GrepView {
    pattern: String,
    matches: Vec<GrepMatch>,
    nav: ViewportCursor,
    col_offset: usize,
    /// Whether refreshes should scope `git grep` to `GitEngine::info().prefix`
    /// (true when opened via `tigrs [-C <subdir>] grep`).
    scope_to_prefix: bool,
}

impl GrepView {
    /// Creates a new `GrepView` with a search pattern and matches.
    pub fn new(pattern: impl Into<String>, matches: Vec<GrepMatch>) -> Self {
        let pattern = pattern.into();
        Self {
            pattern: tigrs_core::ansi::strip_control_chars(&pattern).into_owned(),
            matches,
            nav: ViewportCursor::new(),
            col_offset: 0,
            scope_to_prefix: false,
        }
    }

    /// Marks whether this grep view was scoped to the invocation subdirectory prefix.
    #[must_use]
    pub const fn with_scope_to_prefix(mut self, scoped: bool) -> Self {
        self.scope_to_prefix = scoped;
        self
    }

    /// Returns `true` when this grep view is scoped to the invocation subdirectory prefix.
    #[inline]
    #[must_use]
    pub const fn is_scoped_to_prefix(&self) -> bool {
        self.scope_to_prefix
    }

    /// Search pattern.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Total number of matches.
    pub fn line_count(&self) -> usize {
        self.matches.len()
    }

    /// Returns the currently selected match, if any.
    pub fn selected_match(&self) -> Option<&GrepMatch> {
        self.matches.get(self.nav.cursor())
    }

    /// Returns the grep match at display row `index`, if any.
    #[inline]
    pub(crate) fn match_at(&self, index: usize) -> Option<&GrepMatch> {
        self.matches.get(index)
    }

    /// Selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Moves cursor down.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        self.nav.move_down_by(n, self.matches.len(), visible_height);
    }

    /// Moves cursor up.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.matches.len(), visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Sets cursor position.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.matches.len(), visible_height);
    }

    /// Returns searchable text for a given row index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        let m = self.matches.get(idx)?;
        Some(format!("{}:{}:{}", m.path, m.line_num, m.content))
    }

    /// Scrolls to top.
    pub fn scroll_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Scrolls to bottom.
    pub fn scroll_bottom(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.matches.len(), visible_height);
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
            .scroll_line_down(n, self.matches.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Returns the current horizontal scroll column offset.
    #[inline]
    #[must_use]
    pub fn col_offset(&self) -> usize {
        self.col_offset
    }

    /// Scrolls grep match content left by `n` columns.
    pub fn scroll_left(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_sub(n);
    }

    /// Scrolls grep match content right by `n` columns.
    pub fn scroll_right(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_add(n);
    }

    /// Resets horizontal scroll offset to column 0.
    pub fn scroll_first_col(&mut self) {
        self.col_offset = 0;
    }

    /// Renders the grep view into the writer with explicit view options.
    pub fn render_with_options<W: Write>(
        &self,
        w: &mut W,
        width: usize,
        height: usize,
        options: &crate::options::ViewOptions,
    ) -> Result<()> {
        crate::canvas::render_view_to_writer(
            self,
            w,
            width.min(u16::MAX as usize) as u16,
            height.min(u16::MAX as usize) as u16,
            options,
            &crate::term_cap::TerminalCapabilities::default(),
        )
    }

    /// Renders the grep view into the writer using default options.
    pub fn render<W: Write>(&self, w: &mut W, width: usize, height: usize) -> Result<()> {
        self.render_with_options(w, width, height, &crate::options::ViewOptions::default())
    }

    fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        let width = canvas.width();
        let height = canvas.height();
        if width == 0 || height == 0 {
            return;
        }
        let locale = ctx.options.locale();
        let cat = crate::i18n::catalog(locale);
        let total = self.matches.len();
        let title_tpl = crate::i18n::fmt::pick_plural(
            locale,
            total,
            cat.views.grep_title_one,
            cat.views.grep_title_many,
        );
        let title_raw = crate::i18n::fmt::fmt2(title_tpl, &self.pattern, &total.to_string());
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let content_height = height.saturating_sub(2);
        let start = self.nav.scroll_offset();
        let end = (start + content_height).min(total);

        if self.matches.is_empty() {
            let msg = crate::i18n::fmt::fmt1(cat.views.grep_empty, &self.pattern);
            super::chrome::render_empty_placeholder(canvas, ctx, content_height, &msg);
        } else {
            let mut loc_buf = String::with_capacity(64);
            let base_style = ctx.base_style();

            for row_idx in 0..content_height {
                let y = row_idx + 1;
                let item_idx = start + row_idx;

                if item_idx < end {
                    let m = &self.matches[item_idx];
                    let is_selected = item_idx == self.nav.cursor();
                    let row_style = ctx.row_style(is_selected);
                    canvas.fill_row(y, row_style);

                    loc_buf.clear();
                    if ctx.options.file_name {
                        let _ = std::fmt::Write::write_fmt(
                            &mut loc_buf,
                            format_args!("{}:{}: ", m.path, m.line_num),
                        );
                    } else {
                        let _ = std::fmt::Write::write_fmt(
                            &mut loc_buf,
                            format_args!("{}: ", m.line_num),
                        );
                    }
                    let loc_style = ctx.semantic_style(
                        ctx.palette.commit_id_fg,
                        CellAttrs::empty(),
                        is_selected,
                    );
                    let (col, truncated) =
                        canvas.put_str_max_checked(0, y, &loc_buf, width, loc_style);

                    let rem = width.saturating_sub(col);
                    if !truncated && rem > 0 {
                        canvas.put_str_tabs(
                            col,
                            y,
                            &m.content,
                            ctx.options.tab_size,
                            self.col_offset,
                            rem,
                            row_style,
                        );
                    }
                } else {
                    canvas.fill_row(y, base_style);
                }
            }
        }

        let (current, pct) = super::chrome::format_position_pct(self.nav.cursor(), total);
        let status_left = crate::i18n::fmt::fmt3(
            cat.views.grep_status,
            &current.to_string(),
            &total.to_string(),
            &pct.to_string(),
        );
        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for GrepView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Grep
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

    fn col_offset(&self) -> usize {
        self.col_offset()
    }

    fn supports_horizontal_scroll(&self) -> bool {
        true
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        _locale: tigrs_core::Locale,
    ) -> bool {
        self.row_text(index).is_some_and(|text| pat.is_match(&text))
    }

    fn scroll_left(&mut self, n: usize) {
        self.scroll_left(n);
    }

    fn scroll_right(&mut self, n: usize) {
        self.scroll_right(n);
    }

    fn scroll_first_col(&mut self) {
        self.scroll_first_col();
    }

    fn selected_file_target(&self) -> Option<super::SelectedFileTarget> {
        let m = self.selected_match()?;
        let path = m.exact_utf8_path()?.to_string();
        Some(super::SelectedFileTarget::File {
            path,
            commit_id: None,
            blob_oid: None,
            line: Some(m.line_num as u32),
            is_submodule: false,
            is_deleted: false,
        })
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        if let Some(m) = self.selected_match() {
            ctx.file = m.has_exact_display_path().then(|| m.path.clone());
            ctx.lineno = Some(m.line_num);
            ctx.text = Some(m.content.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_matches() -> Vec<GrepMatch> {
        vec![
            GrepMatch {
                path: "src/main.rs".to_string(),
                raw_path: None,
                line_num: 42,
                content: "fn main() { println!(\"hello\"); }".to_string(),
            },
            GrepMatch {
                path: "src/lib.rs".to_string(),
                raw_path: None,
                line_num: 15,
                content: "pub fn hello() -> &'static str { \"world\" }".to_string(),
            },
        ]
    }

    #[test]
    fn test_grep_view_navigation_and_render() {
        let matches = sample_matches();
        let mut view = GrepView::new("hello".to_string(), matches);
        assert_eq!(view.line_count(), 2);
        assert_eq!(view.cursor(), 0);
        assert_eq!(view.pattern(), "hello");
        assert_eq!(view.selected_match().unwrap().path, "src/main.rs");

        view.move_down(1, 10);
        assert_eq!(view.cursor(), 1);
        assert_eq!(view.selected_match().unwrap().path, "src/lib.rs");

        view.move_down(10, 10);
        assert_eq!(view.cursor(), 1);

        view.move_up(1, 10);
        assert_eq!(view.cursor(), 0);

        view.scroll_bottom(10);
        assert_eq!(view.cursor(), 1);

        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        assert!(view.row_text(0).unwrap().contains("src/main.rs"));
        assert!(view.row_text(1).unwrap().contains("src/lib.rs"));

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("src/main.rs:42:"));
    }

    #[test]
    fn test_grep_view_empty_state() {
        let mut view = GrepView::new("not_found".to_string(), Vec::new());
        assert_eq!(view.line_count(), 0);
        assert_eq!(view.cursor(), 0);
        assert!(view.selected_match().is_none());
        assert!(view.row_text(0).is_none());
        assert_eq!(view.pattern(), "not_found");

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
        assert!(output.contains("No grep matches found for 'not_found'"));

        let mut narrow_buf = Vec::new();
        view.render(&mut narrow_buf, 20, 10).unwrap();
    }

    #[test]
    fn test_grep_view_paging_and_set_cursor() {
        let matches: Vec<GrepMatch> = (0..15)
            .map(|i| GrepMatch {
                path: format!("src/file_{i}.rs"),
                raw_path: None,
                line_num: i * 10 + 1,
                content: format!("let value_{i} = calculate({i});"),
            })
            .collect();
        let mut view = GrepView::new("calculate".to_string(), matches);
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
    fn test_grep_view_scroll_line_viewport() {
        let matches: Vec<GrepMatch> = (0..20)
            .map(|i| GrepMatch {
                path: format!("src/module_{i}.rs"),
                raw_path: None,
                line_num: i + 1,
                content: format!("println!(\"hit {i}\");"),
            })
            .collect();
        let mut view = GrepView::new("hit".to_string(), matches);

        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(50, 10);
        assert_eq!(view.scroll_offset(), 0);
    }

    #[test]
    fn test_grep_view_zero_visible_height_and_truncation() {
        let matches = vec![GrepMatch {
            path: "deep/nested/path/to/very/long/filename_example.rs".to_string(),
            raw_path: None,
            line_num: 12345,
            content: "very long line content with search term ".repeat(6),
        }];
        let mut view = GrepView::new("search".to_string(), matches);

        view.move_down(1, 0);
        view.move_up(1, 0);
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 25, 6).expect("render narrow grep");
        assert!(!buf.is_empty());
    }
}
