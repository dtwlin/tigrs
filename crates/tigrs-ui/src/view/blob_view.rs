// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive blob view for displaying file contents with syntax highlighting and line numbers.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use crate::highlight::{INITIAL_HIGHLIGHT_LINES, LazySyntaxCache};
use std::io::Write;
use std::sync::Arc;
use tigrs_core::error::Result;
use tigrs_git::{BlobContent, ObjectId, format_human_size};

/// Backing source used by [`BlobView`] when reloading content on `Action::Refresh` (`R`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobSource {
    /// Immutable file at `(commit_oid, path)`.
    CommitPath,
    /// Live working-tree file on disk at `path`.
    Worktree,
    /// Stage-0 blob currently staged in the Git index for `path`.
    IndexStaged,
    /// Specific object ID (e.g., deleted file snapshot or explicit diff blob OID).
    BlobOid(ObjectId),
}

/// View displaying file contents at a given commit.
#[derive(Debug)]
pub struct BlobView {
    /// Commit ID the file was loaded from.
    commit_oid: ObjectId,
    /// Sanitized display path of the file relative to repository root (for terminal rendering only).
    display_path: String,
    /// Shared decoded blob payload (OID, size, binary flag, contiguous line buffer).
    blob: Arc<BlobContent>,
    /// Shared lazy, frame-budgeted syntax-span cache.
    syntax_cache: LazySyntaxCache,
    /// Active cursor line index and scroll offset.
    nav: ViewportCursor,
    /// Horizontal scroll column offset.
    col_offset: usize,
    /// Backing source used to reload this blob view on refresh.
    source: BlobSource,
}

impl BlobView {
    /// Creates a new `BlobView` from a `BlobContent` (or `Arc<BlobContent>`) and commit OID.
    pub fn new(commit_oid: ObjectId, blob: impl Into<Arc<BlobContent>>) -> Self {
        Self::new_with_options(commit_oid, blob, &crate::options::ViewOptions::default())
    }

    /// Creates a new `BlobView` using explicit `ViewOptions` (for syntax highlighting and theme).
    pub fn new_with_options(
        commit_oid: ObjectId,
        blob: impl Into<Arc<BlobContent>>,
        options: &crate::options::ViewOptions,
    ) -> Self {
        let blob = blob.into();
        let display_path = tigrs_core::ansi::strip_control_chars(&blob.path).into_owned();
        let syntax_cache = LazySyntaxCache::new();
        syntax_cache.refresh(
            &blob.path,
            &options.syntax_theme,
            options.syntax_highlighting,
            blob.is_binary,
            blob.lines.len(),
            INITIAL_HIGHLIGHT_LINES,
            |idx| &blob.lines[idx],
        );
        Self {
            commit_oid,
            display_path,
            blob,
            syntax_cache,
            nav: ViewportCursor::new(),
            col_offset: 0,
            source: BlobSource::CommitPath,
        }
    }

    /// Configures the backing [`BlobSource`] used when refreshing this blob view.
    #[must_use]
    pub const fn with_source(mut self, source: BlobSource) -> Self {
        self.source = source;
        self
    }

    /// Returns the backing [`BlobSource`] for this blob view.
    #[inline]
    #[must_use]
    pub const fn source(&self) -> BlobSource {
        self.source
    }

    /// Marks whether this blob view was loaded from the live working tree.
    #[must_use]
    pub const fn with_worktree_backed(mut self, is_worktree: bool) -> Self {
        self.source = if is_worktree {
            BlobSource::Worktree
        } else {
            BlobSource::CommitPath
        };
        self
    }

    /// Returns `true` when this blob view displays live working-tree contents.
    #[inline]
    #[must_use]
    pub const fn is_worktree_backed(&self) -> bool {
        matches!(self.source, BlobSource::Worktree)
    }

    /// Rebuilds syntax highlighting for all visible lines when `syntax_highlighting` or `syntax_theme` changes.
    pub fn refresh_highlighting(&mut self, options: &crate::options::ViewOptions) {
        let initial = self.scroll_offset() + INITIAL_HIGHLIGHT_LINES;
        self.syntax_cache.refresh(
            &self.blob.path,
            &options.syntax_theme,
            options.syntax_highlighting,
            self.blob.is_binary,
            self.blob.lines.len(),
            initial,
            |idx| &self.blob.lines[idx],
        );
    }

    /// Ensures that syntax highlighting is computed toward `target_line` within the per-frame budget.
    pub fn ensure_highlighted(&self, target_line: usize) {
        self.syntax_cache
            .ensure_highlighted(target_line, self.blob.lines.len(), |idx| {
                &self.blob.lines[idx]
            });
    }

    /// Returns the number of lines currently highlighted.
    #[must_use]
    pub fn highlighted_lines_len(&self) -> usize {
        self.syntax_cache.len()
    }

    /// Returns the commit ID.
    pub fn commit_oid(&self) -> ObjectId {
        self.commit_oid
    }

    /// Returns the file path.
    pub fn path(&self) -> &str {
        &self.blob.path
    }

    /// Returns the blob OID.
    pub fn blob_oid(&self) -> ObjectId {
        self.blob.oid
    }

    /// Returns the file size in bytes.
    pub fn size(&self) -> usize {
        self.blob.size
    }

    /// Returns whether the file is binary.
    pub fn is_binary(&self) -> bool {
        self.blob.is_binary
    }

    /// Returns total line count.
    pub fn line_count(&self) -> usize {
        self.blob.lines.len()
    }

    /// Returns current cursor line index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Returns the zero-allocation contiguous line buffer of raw text lines.
    pub fn raw_lines(&self) -> &tigrs_core::LineBuffer {
        &self.blob.lines
    }

    /// Moves cursor up by one line.
    pub fn move_up(&mut self) {
        self.nav.move_up();
    }

    /// Moves cursor up by `n` lines and adjusts scroll.
    pub fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor down by one line.
    pub fn move_down(&mut self, visible_height: usize) {
        self.nav.move_down(self.blob.lines.len(), visible_height);
    }

    /// Moves cursor down by `n` lines and adjusts scroll.
    pub fn move_down_by(&mut self, n: usize, visible_height: usize) {
        self.nav
            .move_down_by(n, self.blob.lines.len(), visible_height);
    }

    /// Moves cursor up by a page.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Moves cursor down by a page.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.blob.lines.len(), visible_height);
    }

    /// Moves cursor to top of file.
    pub fn move_to_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Moves cursor to bottom of file.
    pub fn move_to_bottom(&mut self, visible_height: usize) {
        self.nav
            .scroll_bottom(self.blob.lines.len(), visible_height);
    }

    /// Sets cursor position with bounds checking.
    pub fn set_cursor(&mut self, cursor: usize, visible_height: usize) {
        self.nav
            .set_cursor(cursor, self.blob.lines.len(), visible_height);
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
            .scroll_line_down(n, self.blob.lines.len(), visible_height);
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

    /// Scrolls the viewport left by `n` columns.
    pub fn scroll_left(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_sub(n);
    }

    /// Scrolls the viewport right by `n` columns.
    pub fn scroll_right(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_add(n);
    }

    /// Resets horizontal scroll offset to column 0.
    pub fn scroll_first_col(&mut self) {
        self.col_offset = 0;
    }

    /// Renders the blob view to the terminal using default options.
    pub fn render<W: Write>(&self, writer: &mut W, width: u16, height: u16) -> Result<()> {
        self.render_with_options(
            writer,
            width,
            height,
            &crate::options::ViewOptions::default(),
        )
    }

    /// Renders the blob view to the terminal with specified options.
    pub fn render_with_options<W: Write>(
        &self,
        writer: &mut W,
        width: u16,
        height: u16,
        options: &crate::options::ViewOptions,
    ) -> Result<()> {
        crate::canvas::render_view_to_writer(
            self,
            writer,
            width,
            height,
            options,
            &crate::term_cap::TerminalCapabilities::default(),
        )
    }

    fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        use std::fmt::Write as _;

        let w = canvas.width();
        let h = canvas.height();

        if w == 0 || h == 0 {
            self.syntax_cache.clear_pending();
            return;
        }

        let visible_height = h.saturating_sub(2);
        let short_oid = self.commit_oid.to_hex_with_len(7).to_string();
        let formatted_sz = format_human_size(self.blob.size as u64);

        // 1. Header bar (Row 0)
        let cat = crate::i18n::catalog(ctx.options.locale());
        let total_lines = self.blob.lines.len();
        let title_raw = if self.blob.is_binary {
            crate::i18n::fmt::fmt3(
                cat.views.blob_title_binary,
                &short_oid,
                &self.display_path,
                &formatted_sz,
            )
        } else {
            let tmpl = crate::i18n::fmt::pick_plural(
                ctx.options.locale(),
                total_lines,
                cat.views.blob_title_lines_one,
                cat.views.blob_title_lines_many,
            );
            crate::i18n::fmt::fmt4(
                tmpl,
                &short_oid,
                &self.display_path,
                &total_lines.to_string(),
                &formatted_sz,
            )
        };
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let base_style = ctx.base_style();

        // 2. Body rows (Row 1 .. height - 1)
        if visible_height == 0 || self.blob.is_binary || !ctx.options.syntax_highlighting {
            self.syntax_cache.clear_pending();
        }
        if visible_height > 0 && self.blob.is_binary {
            canvas.fill_row(1, base_style);
            let warn_style =
                ctx.semantic_style(ctx.palette.commit_id_fg, CellAttrs::empty(), false);
            let msg =
                crate::i18n::fmt::fmt1(cat.views.blob_binary_notice, &self.blob.size.to_string());
            canvas.put_str(0, 1, &msg, warn_style);
            for row_idx in 1..visible_height {
                let y = row_idx + 1;
                canvas.fill_row(y, base_style);
                canvas.put_char(0, y, '~', base_style);
            }
        } else if visible_height > 0 {
            let gutter_w = total_lines.to_string().len().max(3);
            let content_max_w = w.saturating_sub(gutter_w + 3);
            let sep = if ctx.is_ascii() { '|' } else { '│' };
            let cursor_gutter_style = ctx.cursor_style().add_attrs(CellAttrs::BOLD);
            let normal_gutter_style = ctx.muted_style(false);
            let profile = ctx.effective_profile();

            // Ensure highlighting up to visible viewport plus 32 lines lookahead (frame-budgeted)
            if ctx.options.syntax_highlighting {
                self.ensure_highlighted(self.scroll_offset() + visible_height + 32);
            }

            let mut gutter_buf = String::with_capacity(gutter_w + 4);
            self.syntax_cache.with_spans(|spans_by_line| {
                for row_idx in 0..visible_height {
                    let y = row_idx + 1;
                    let line_idx = self.scroll_offset() + row_idx;
                    canvas.fill_row(y, base_style);

                    if line_idx < self.blob.lines.len() {
                        let line_num = line_idx + 1;
                        let is_cursor = line_idx == self.cursor();
                        gutter_buf.clear();
                        let col = if is_cursor {
                            let _ = write!(gutter_buf, "{line_num:>gutter_w$} >");
                            canvas.put_str(0, y, &gutter_buf, cursor_gutter_style)
                        } else {
                            let _ = write!(gutter_buf, "{line_num:>gutter_w$} {sep}");
                            canvas.put_str(0, y, &gutter_buf, normal_gutter_style)
                        };
                        let col = col + canvas.put_char(col, y, ' ', base_style);
                        if content_max_w > 0 && col < w {
                            let raw_line = &self.blob.lines[line_idx];
                            let line_spans = if ctx.options.syntax_highlighting {
                                spans_by_line.get(line_idx).map_or(&[][..], Vec::as_slice)
                            } else {
                                &[]
                            };
                            canvas.put_highlighted_str(
                                col,
                                y,
                                raw_line,
                                line_spans,
                                self.col_offset,
                                ctx.options.tab_size,
                                base_style,
                                profile,
                                w.saturating_sub(col),
                            );
                        }
                    } else {
                        canvas.put_char(0, y, '~', base_style);
                    }
                }
            });
        }

        // 3. Status bar (Row height - 1)
        let total = self.blob.lines.len();
        let current = if total == 0 { 0 } else { self.cursor() + 1 };
        let pct = (current * 100).checked_div(total).unwrap_or(100);

        let status_left = if self.blob.is_binary {
            crate::i18n::fmt::fmt2(
                cat.views.blob_status_binary,
                &formatted_sz,
                &self.display_path,
            )
        } else {
            crate::i18n::fmt::fmt4(
                cat.views.blob_status_lines,
                &current.to_string(),
                &total.to_string(),
                &pct.to_string(),
                &self.display_path,
            )
        };

        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for BlobView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Blob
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

    fn needs_followup_render(&self) -> bool {
        self.syntax_cache.has_pending_work()
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        _locale: tigrs_core::Locale,
    ) -> bool {
        self.raw_lines()
            .get(index)
            .is_some_and(|line| pat.is_match(line))
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        let cid = self.commit_oid();
        if cid.is_null() || cid == tigrs_git::ObjectId::empty_tree(cid.kind()) {
            None
        } else {
            Some(cid)
        }
    }

    fn selected_file_target(&self) -> Option<super::SelectedFileTarget> {
        Some(super::SelectedFileTarget::File {
            path: self.path().to_string(),
            commit_id: self.selected_commit_id(),
            blob_oid: Some(self.blob_oid()),
            line: Some((self.cursor() + 1) as u32),
            is_submodule: false,
            is_deleted: false,
        })
    }

    fn has_content(&self) -> bool {
        self.line_count() > 0 || self.is_binary()
    }

    fn is_row_selectable(&self, index: usize) -> bool {
        !self.is_binary() && index < self.line_count()
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        ctx.file = (self.blob.path == self.display_path).then(|| self.blob.path.clone());
        ctx.lineno = Some(self.cursor() + 1);
        if let Some(line) = self.blob.lines.get(self.cursor()) {
            ctx.text = Some(line.to_string());
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use tigrs_git::{BlobContent, ObjectId};

    fn make_test_blob(is_binary: bool) -> BlobContent {
        let oid = ObjectId::from_hex(b"1122334455667788990011223344556677889900").unwrap();
        if is_binary {
            BlobContent {
                oid,
                path: "image.png".to_string(),
                size: 1024,
                is_binary: true,
                lines: tigrs_core::LineBuffer::empty(),
            }
        } else {
            BlobContent {
                oid,
                path: "hello.rs".to_string(),
                size: 40,
                is_binary: false,
                lines: vec![
                    "fn main() {".to_string(),
                    "    println!(\"hello\");".to_string(),
                    "}".to_string(),
                ]
                .into(),
            }
        }
    }

    #[test]
    fn test_blob_view_navigation() {
        let blob = make_test_blob(false);
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let mut view = BlobView::new(commit_oid, blob);

        assert_eq!(view.line_count(), 3);
        assert_eq!(view.cursor(), 0);

        view.move_down(10);
        assert_eq!(view.cursor(), 1);

        view.move_down(10);
        assert_eq!(view.cursor(), 2);

        // Clamped at bottom
        view.move_down(10);
        assert_eq!(view.cursor(), 2);

        view.move_up();
        assert_eq!(view.cursor(), 1);

        view.move_to_top();
        assert_eq!(view.cursor(), 0);
    }

    #[test]
    fn test_blob_view_render_text_and_binary() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();

        // Text rendering
        let text_blob = make_test_blob(false);
        let text_view = BlobView::new(commit_oid, text_blob);
        let mut buf = Vec::new();
        text_view.render(&mut buf, 80, 24).expect("render text");
        let rendered_text = String::from_utf8_lossy(&buf);

        assert!(rendered_text.contains("[blob] 0011223:hello.rs - 3 lines"));
        assert!(rendered_text.contains("1 >"));
        let clean = tigrs_core::ansi::strip_control_chars(&rendered_text);
        assert!(clean.contains("fn main()"));

        // Binary rendering
        let bin_blob = make_test_blob(true);
        let bin_view = BlobView::new(commit_oid, bin_blob);
        let mut bin_buf = Vec::new();
        bin_view.render(&mut bin_buf, 80, 24).expect("render bin");
        let rendered_bin = String::from_utf8_lossy(&bin_buf);

        assert!(rendered_bin.contains("Binary file: 1024 bytes"));
    }

    #[test]
    fn test_blob_view_paging_and_set_cursor() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let lines: Vec<String> = (0..25).map(|i| format!("println!(\"{i}\");")).collect();
        let blob = BlobContent {
            oid: commit_oid,
            path: "src/many_lines.rs".to_string(),
            size: 500,
            is_binary: false,
            lines: lines.into(),
        };
        let mut view = BlobView::new(commit_oid, blob);
        assert_eq!(view.line_count(), 25);
        assert_eq!(view.path(), "src/many_lines.rs");
        assert_eq!(view.size(), 500);
        assert!(!view.is_binary());
        assert_eq!(view.raw_lines().len(), 25);

        view.page_down(5);
        assert_eq!(view.cursor(), 5);

        view.page_down(5);
        assert_eq!(view.cursor(), 10);

        view.page_up(4);
        assert_eq!(view.cursor(), 6);

        view.set_cursor(18, 5);
        assert_eq!(view.cursor(), 18);

        view.move_to_bottom(5);
        assert_eq!(view.cursor(), 24);

        view.move_to_top();
        assert_eq!(view.cursor(), 0);
    }

    #[test]
    fn test_blob_view_scroll_line_viewport() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let lines: Vec<String> = (0..30).map(|i| format!("code line {i}")).collect();
        let blob = BlobContent {
            oid: commit_oid,
            path: "src/scroll.rs".to_string(),
            size: 600,
            is_binary: false,
            lines: lines.into(),
        };
        let mut view = BlobView::new(commit_oid, blob);

        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(100, 10);
        assert_eq!(view.scroll_offset(), 0);
    }

    #[test]
    fn test_blob_view_empty_and_zero_height() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let blob = BlobContent {
            oid: commit_oid,
            path: "empty.rs".to_string(),
            size: 0,
            is_binary: false,
            lines: tigrs_core::LineBuffer::empty(),
        };
        let mut view = BlobView::new(commit_oid, blob);

        assert_eq!(view.line_count(), 0);
        view.move_down(10);
        assert_eq!(view.cursor(), 0);
        view.move_up();
        assert_eq!(view.cursor(), 0);
        view.page_down(5);
        assert_eq!(view.cursor(), 0);
        view.page_up(5);
        assert_eq!(view.cursor(), 0);
        view.move_to_bottom(5);
        assert_eq!(view.cursor(), 0);
        view.set_cursor(10, 5);
        assert_eq!(view.cursor(), 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).expect("render empty");
        assert!(!buf.is_empty());
    }

    #[test]
    fn test_blob_view_lazy_syntax_highlighting() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        // Generate 1000 lines of Rust code
        let lines: Vec<String> = (0..1000)
            .map(|i| format!("fn test_{i}() {{ let val = {i} * 2; }}"))
            .collect();

        let blob = BlobContent {
            oid: commit_oid,
            path: "src/big_file.rs".to_string(),
            size: 30_000,
            is_binary: false,
            lines: lines.into(),
        };

        let mut view = BlobView::new(commit_oid, blob);
        // On initial construction, only initial chunk (128 lines) is highlighted
        assert_eq!(view.highlighted_lines_len(), 128);

        // Rendering viewport of 24 lines should not need to highlight much beyond 128
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        assert_eq!(view.highlighted_lines_len(), 128);

        // Scroll down to line 300
        view.set_cursor(300, 24);
        view.render(&mut buf, 80, 24).unwrap();
        // Highlighting has lazily advanced past line 300
        assert!(view.highlighted_lines_len() >= 300);
        assert!(view.highlighted_lines_len() < 1000);

        // Move to the very bottom
        view.move_to_bottom(24);
        view.render(&mut buf, 80, 24).unwrap();
        // Now all 1000 lines have been highlighted lazily
        assert_eq!(view.highlighted_lines_len(), 1000);
    }

    #[test]
    fn test_blob_view_budgeted_syntax_followup_render_converges() {
        use crate::view::View as _;

        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let lines: Vec<String> = (0..3000)
            .map(|i| format!("pub fn line_{i}() -> usize {{ {i} + 1 }}"))
            .collect();
        let blob = BlobContent {
            oid: commit_oid,
            path: "src/huge.rs".to_string(),
            size: 120_000,
            is_binary: false,
            lines: lines.into(),
        };

        let mut view = BlobView::new(commit_oid, blob);
        assert!(!view.needs_followup_render());

        // Jumping to the bottom asks for line 3000; one frame budget (1024 lines) cannot reach it.
        view.move_to_bottom(24);
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        assert!(
            view.needs_followup_render(),
            "jumping past one frame budget must schedule follow-up renders"
        );
        assert!(view.highlighted_lines_len() < 3000);

        // Drive follow-up frames until convergence (should take <= 4 frames).
        let mut frames = 1;
        while view.needs_followup_render() && frames < 10 {
            buf.clear();
            view.render(&mut buf, 80, 24).unwrap();
            frames += 1;
        }
        assert!(!view.needs_followup_render());
        assert_eq!(view.highlighted_lines_len(), 3000);
        assert!(
            frames <= 5,
            "expected convergence in <= 5 frames, took {frames}"
        );
    }

    #[test]
    fn test_blob_view_scroll_up_or_tiny_height_clears_pending_syntax_followup() {
        use crate::view::View as _;

        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let lines: Vec<String> = (0..3000)
            .map(|i| format!("pub fn line_{i}() -> usize {{ {i} + 1 }}"))
            .collect();
        let blob = BlobContent {
            oid: commit_oid,
            path: "src/huge.rs".to_string(),
            size: 120_000,
            is_binary: false,
            lines: lines.into(),
        };

        let mut view = BlobView::new(commit_oid, blob);
        let mut buf = Vec::new();

        // Jump to bottom -> Frame 1 stops at budget, leaving pending follow-up work
        view.move_to_bottom(24);
        view.render(&mut buf, 80, 24).unwrap();
        assert!(view.needs_followup_render());

        // Scroll back to top (already highlighted) -> must clear pending follow-up (no busy-spin)
        view.scroll_top();
        buf.clear();
        view.render(&mut buf, 80, 24).unwrap();
        assert!(
            !view.needs_followup_render(),
            "scrolling back into already-highlighted lines must clear pending follow-up work"
        );

        // Jump to bottom again, then shrink height to 2 (visible_height == 0) -> must clear pending
        view.move_to_bottom(24);
        buf.clear();
        view.render(&mut buf, 80, 24).unwrap();
        assert!(view.needs_followup_render());

        buf.clear();
        view.render(&mut buf, 80, 2).unwrap();
        assert!(
            !view.needs_followup_render(),
            "zero-body viewport must clear pending syntax follow-up work"
        );

        // move_down_by / move_up_by movement bounds
        view.scroll_top();
        view.move_down_by(15, 20);
        assert_eq!(view.cursor(), 15);
        view.move_up_by(5, 20);
        assert_eq!(view.cursor(), 10);
    }
}
