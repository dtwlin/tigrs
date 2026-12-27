// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive blame view for displaying per-line commit annotations and history navigation.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use crate::highlight::{INITIAL_HIGHLIGHT_LINES, LazySyntaxCache, MAX_HIGHLIGHT_LINES};
use std::io::Write;
use std::sync::Arc;
use tigrs_core::error::Result;
use tigrs_git::{BlameLine, BlameResult, BlobContent, ObjectId};

/// A saved state in the blame navigation history (for parent commit navigation).
#[derive(Debug, Clone)]
pub struct BlameHistoryEntry {
    /// Commit ID previously blamed.
    pub commit_oid: ObjectId,
    /// Path previously blamed.
    pub path: String,
    /// Cursor line index (0-indexed).
    pub cursor_line: usize,
    /// Scroll offset previously visible.
    pub scroll_offset: usize,
}

/// View displaying file annotations with line-by-line commit information.
#[derive(Debug)]
pub struct BlameView {
    /// Active commit ID being blamed (may advance ahead of `result` during parent navigation).
    commit_oid: ObjectId,
    /// Shared blame result payload.
    result: Arc<BlameResult>,
    /// Exact path of the file relative to repository root.
    path: String,
    /// Sanitized display path of the file relative to repository root (for terminal rendering only).
    display_path: String,
    /// Shared lazy, frame-budgeted syntax-span cache.
    syntax_cache: LazySyntaxCache,
    /// Active cursor line index and viewport scroll.
    nav: ViewportCursor,
    /// Horizontal scroll column offset.
    col_offset: usize,
    /// Whether background blame calculation is still running.
    is_loading: bool,
    /// Transient status message displayed in status bar.
    status_message: Option<String>,
    /// Navigation history stack for parent jumping (`,`) and jumping back.
    history: Vec<BlameHistoryEntry>,
    /// Test-only counter tracking how many full syntax-highlighting passes were executed.
    #[cfg(test)]
    highlight_passes: std::sync::atomic::AtomicUsize,
}

impl BlameView {
    /// Creates a `BlameView` directly from a finished `BlameResult` (or `Arc<BlameResult>`) using default display options.
    pub fn from_result(result: impl Into<Arc<BlameResult>>) -> Self {
        Self::from_result_with_options(result, &crate::options::ViewOptions::default())
    }

    /// Creates a `BlameView` directly from a finished `BlameResult` (or `Arc<BlameResult>`), highlighting once using `options`.
    pub fn from_result_with_options(
        result: impl Into<Arc<BlameResult>>,
        options: &crate::options::ViewOptions,
    ) -> Self {
        let result = result.into();
        let commit_oid = result.commit_id;
        let path = result.path.clone();
        let display_path = tigrs_core::ansi::strip_control_chars(&path).into_owned();
        let mut view = Self {
            commit_oid,
            result,
            path,
            display_path,
            syntax_cache: LazySyntaxCache::new(),
            nav: ViewportCursor::new(),
            col_offset: 0,
            is_loading: false,
            status_message: None,
            history: Vec::new(),
            #[cfg(test)]
            highlight_passes: std::sync::atomic::AtomicUsize::new(0),
        };
        view.refresh_highlighting(options);
        view
    }

    /// Creates an immediate placeholder `BlameView` from file `BlobContent` (or `Arc<BlobContent>`)
    /// while background blame computes, using default display options.
    pub fn from_blob(commit_oid: ObjectId, blob: impl Into<Arc<BlobContent>>) -> Self {
        let blob = blob.into();
        Self::from_blob_with_options(commit_oid, &blob, &crate::options::ViewOptions::default())
    }

    /// Creates an immediate placeholder `BlameView` from file `BlobContent`,
    /// highlighting once using `options`.
    pub fn from_blob_with_options(
        commit_oid: ObjectId,
        blob: &BlobContent,
        options: &crate::options::ViewOptions,
    ) -> Self {
        let is_binary = blob.is_binary;
        let path = blob.path.clone();
        let display_path = tigrs_core::ansi::strip_control_chars(&path).into_owned();
        let placeholder_lines: Vec<BlameLine> = blob
            .lines
            .iter()
            .enumerate()
            .map(|(idx, content)| BlameLine {
                line_number: idx + 1,
                commit_id: commit_oid,
                short_commit_id: Arc::from("........"),
                author: Arc::from("loading..."),
                author_date: Arc::from("....-..-.."),
                summary: Arc::from(""),
                content: content.to_string(),
                is_hunk_start: idx == 0,
                parent_commit_id: None,
                source_path: None,
                raw_source_path: None,
                source_line_number: idx + 1,
            })
            .collect();

        let result = Arc::new(BlameResult {
            commit_id: commit_oid,
            path: path.clone(),
            is_binary,
            lines: placeholder_lines,
        });
        let mut view = Self {
            commit_oid,
            result,
            path,
            display_path,
            syntax_cache: LazySyntaxCache::new(),
            nav: ViewportCursor::new(),
            col_offset: 0,
            is_loading: true,
            status_message: None,
            history: Vec::new(),
            #[cfg(test)]
            highlight_passes: std::sync::atomic::AtomicUsize::new(0),
        };
        view.refresh_highlighting(options);
        view
    }

    /// Applies computed blame results to the view using default display options.
    pub fn apply_blame_result(&mut self, result: impl Into<Arc<BlameResult>>) {
        self.apply_blame_result_with_options(result, &crate::options::ViewOptions::default());
    }

    /// Applies computed blame results to the view, highlighting once according to `options`.
    pub fn apply_blame_result_with_options(
        &mut self,
        result: impl Into<Arc<BlameResult>>,
        options: &crate::options::ViewOptions,
    ) {
        let result = result.into();
        if result.commit_id != self.commit_oid || result.path != self.path {
            return;
        }

        self.is_loading = false;
        self.result = result;

        if self.result.lines.is_empty() {
            self.nav.cursor = 0;
            self.nav.scroll_offset = 0;
        } else {
            let max_idx = self.result.lines.len().saturating_sub(1);
            self.nav.cursor = self.nav.cursor.min(max_idx);
            self.nav.scroll_offset = self.nav.scroll_offset.min(self.nav.cursor);
        }

        self.refresh_highlighting(options);
    }

    /// Clears the loading indicator (e.g. when a blame request fails or is cancelled).
    pub fn clear_loading(&mut self) {
        self.is_loading = false;
    }

    /// Rebuilds syntax highlighting for all visible lines when `syntax_highlighting` or `syntax_theme` changes.
    pub fn refresh_highlighting(&mut self, options: &crate::options::ViewOptions) {
        let total = self.result.lines.len();
        if options.syntax_highlighting
            && !self.result.is_binary
            && total > 0
            && total <= MAX_HIGHLIGHT_LINES
        {
            #[cfg(test)]
            self.highlight_passes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let initial = self.scroll_offset() + INITIAL_HIGHLIGHT_LINES;
        self.syntax_cache.refresh(
            &self.path,
            &options.syntax_theme,
            options.syntax_highlighting,
            self.result.is_binary,
            total,
            initial,
            |idx| self.result.lines[idx].content.as_str(),
        );
    }

    /// Ensures that syntax highlighting is computed toward `target_line` within the per-frame budget.
    pub fn ensure_highlighted(&self, target_line: usize) {
        self.syntax_cache
            .ensure_highlighted(target_line, self.result.lines.len(), |idx| {
                self.result.lines[idx].content.as_str()
            });
    }

    /// Returns the number of lines currently highlighted.
    #[must_use]
    pub fn highlighted_lines_len(&self) -> usize {
        self.syntax_cache.len()
    }

    #[cfg(test)]
    pub(crate) fn highlight_pass_count(&self) -> usize {
        self.highlight_passes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_highlight_pass_count(&self) {
        self.highlight_passes
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Returns the commit ID being blamed.
    pub fn commit_oid(&self) -> ObjectId {
        self.commit_oid
    }

    /// Returns the slice of blame lines.
    pub fn lines(&self) -> &[BlameLine] {
        &self.result.lines
    }

    /// Returns the file path being blamed.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns whether the view is still loading annotations in the background.
    pub fn is_loading(&self) -> bool {
        self.is_loading
    }

    /// Returns whether the file is binary.
    pub fn is_binary(&self) -> bool {
        self.result.is_binary
    }

    /// Returns total lines count.
    pub fn line_count(&self) -> usize {
        self.result.lines.len()
    }

    /// Returns active cursor index (0-indexed).
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Returns the currently selected `BlameLine`, if any.
    pub fn selected_line(&self) -> Option<&BlameLine> {
        self.result.lines.get(self.nav.cursor())
    }

    /// Returns the commit ID responsible for the currently selected line.
    pub fn current_commit_id(&self) -> Option<ObjectId> {
        self.selected_line().map(|l| l.commit_id)
    }

    /// Returns the parent commit ID responsible for the currently selected line.
    pub fn current_parent_commit_id(&self) -> Option<ObjectId> {
        self.selected_line().and_then(|l| l.parent_commit_id)
    }

    /// Sets a transient status message.
    pub fn set_status_message(&mut self, msg: String) {
        self.status_message = Some(msg);
    }

    /// Clears any transient status message.
    pub fn clear_status_message(&mut self) {
        self.status_message = None;
    }

    /// Pushes the current position onto the navigation history stack.
    pub fn push_history(&mut self) {
        self.history.push(BlameHistoryEntry {
            commit_oid: self.commit_oid,
            path: self.path.clone(),
            cursor_line: self.cursor(),
            scroll_offset: self.scroll_offset(),
        });
    }

    /// Pops the top history entry from the navigation history stack.
    pub fn pop_history(&mut self) -> Option<BlameHistoryEntry> {
        self.history.pop()
    }

    /// Returns a reference to the top history entry without popping it.
    pub fn peek_history(&self) -> Option<&BlameHistoryEntry> {
        self.history.last()
    }

    /// Sets cursor line index directly, clamping to valid line bounds.
    pub fn set_cursor(&mut self, cursor: usize, visible_height: usize) {
        self.nav
            .set_cursor(cursor, self.result.lines.len(), visible_height);
    }

    /// Returns true if there are prior entries in navigation history.
    pub fn has_history(&self) -> bool {
        !self.history.is_empty()
    }

    /// Prepares view to blame a new commit/path, recording history.
    pub fn navigate_to(&mut self, commit_oid: ObjectId, path: String, target_line: usize) {
        self.push_history();
        self.commit_oid = commit_oid;
        self.display_path = tigrs_core::ansi::strip_control_chars(&path).into_owned();
        self.path = path;
        self.nav = ViewportCursor::with_coordinates(target_line, target_line.saturating_sub(5));
        self.is_loading = true;
        self.clear_status_message();
    }

    /// Restores blame state to a previous history entry without pushing onto the history stack.
    pub fn navigate_back_to(
        &mut self,
        prev: BlameHistoryEntry,
        result: impl Into<Arc<BlameResult>>,
        visible_height: usize,
    ) {
        self.navigate_back_to_with_options(
            prev,
            result,
            &crate::options::ViewOptions::default(),
            visible_height,
        );
    }

    /// Restores blame state to a previous history entry, highlighting once according to `options`.
    pub fn navigate_back_to_with_options(
        &mut self,
        prev: BlameHistoryEntry,
        result: impl Into<Arc<BlameResult>>,
        options: &crate::options::ViewOptions,
        visible_height: usize,
    ) {
        self.commit_oid = prev.commit_oid;
        self.display_path = tigrs_core::ansi::strip_control_chars(&prev.path).into_owned();
        self.path = prev.path;
        self.clear_status_message();
        self.nav = ViewportCursor::with_coordinates(prev.cursor_line, prev.scroll_offset);
        self.apply_blame_result_with_options(result, options);
        self.set_cursor(prev.cursor_line, visible_height);
    }

    /// Moves cursor up by one line.
    pub fn move_up(&mut self) {
        self.clear_status_message();
        self.nav.move_up();
    }

    /// Moves cursor up by `n` lines and adjusts scroll.
    pub fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.clear_status_message();
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor down by one line.
    pub fn move_down(&mut self, visible_height: usize) {
        self.clear_status_message();
        self.nav.move_down(self.result.lines.len(), visible_height);
    }

    /// Moves cursor down by `n` lines and adjusts scroll.
    pub fn move_down_by(&mut self, n: usize, visible_height: usize) {
        self.clear_status_message();
        self.nav
            .move_down_by(n, self.result.lines.len(), visible_height);
    }

    /// Moves cursor up by one page.
    pub fn page_up(&mut self, visible_height: usize) {
        self.clear_status_message();
        self.nav.page_up(visible_height);
    }

    /// Moves cursor down by one page.
    pub fn page_down(&mut self, visible_height: usize) {
        self.clear_status_message();
        self.nav.page_down(self.result.lines.len(), visible_height);
    }

    /// Moves cursor to top of file.
    pub fn move_to_top(&mut self) {
        self.clear_status_message();
        self.nav.scroll_top();
    }

    /// Moves cursor to bottom of file.
    pub fn move_to_bottom(&mut self, visible_height: usize) {
        self.clear_status_message();
        self.nav
            .scroll_bottom(self.result.lines.len(), visible_height);
    }

    /// Returns the current vertical scroll offset.
    #[inline]
    #[must_use]
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset()
    }

    /// Scrolls the viewport down by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.clear_status_message();
        self.nav
            .scroll_line_down(n, self.result.lines.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.clear_status_message();
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Returns the current horizontal scroll column offset.
    #[inline]
    #[must_use]
    pub fn col_offset(&self) -> usize {
        self.col_offset
    }

    /// Scrolls the code column left by `n` columns.
    pub fn scroll_left(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_sub(n);
    }

    /// Scrolls the code column right by `n` columns.
    pub fn scroll_right(&mut self, n: usize) {
        self.col_offset = self.col_offset.saturating_add(n);
    }

    /// Resets horizontal scroll offset to column 0.
    pub fn scroll_first_col(&mut self) {
        self.col_offset = 0;
    }

    /// Renders the blame view to the terminal output writer using default options.
    pub fn render<W: Write>(&self, writer: &mut W, width: u16, height: u16) -> Result<()> {
        self.render_with_options(
            writer,
            width,
            height,
            &crate::options::ViewOptions::default(),
        )
    }

    /// Renders the blame view with specified display options.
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

        // 1. Header bar (Row 0)
        let cat = crate::i18n::catalog(ctx.options.locale());
        let total_lines = self.result.lines.len();
        let loading_str = if self.is_loading {
            cat.chrome.loading_suffix
        } else {
            ""
        };
        let title_raw = if self.result.is_binary {
            crate::i18n::fmt::fmt3(
                cat.views.blame_title_binary,
                &short_oid,
                &self.display_path,
                loading_str,
            )
        } else {
            let tmpl = crate::i18n::fmt::pick_plural(
                ctx.options.locale(),
                total_lines,
                cat.views.blame_title_lines_one,
                cat.views.blame_title_lines_many,
            );
            crate::i18n::fmt::fmt4(
                tmpl,
                &short_oid,
                &self.display_path,
                &total_lines.to_string(),
                loading_str,
            )
        };
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let base_style = ctx.base_style();

        // 2. Body rows (Row 1 .. height - 1)
        if visible_height == 0
            || self.result.is_binary
            || self.result.lines.is_empty()
            || !ctx.options.syntax_highlighting
        {
            self.syntax_cache.clear_pending();
        }
        if visible_height > 0 && self.result.is_binary {
            canvas.fill_row(1, base_style);
            let warn_style =
                ctx.semantic_style(ctx.palette.commit_id_fg, CellAttrs::empty(), false);
            canvas.put_str(0, 1, cat.views.blame_binary_notice, warn_style);
            for row_idx in 1..visible_height {
                let y = row_idx + 1;
                canvas.fill_row(y, base_style);
                canvas.put_char(0, y, '~', base_style);
            }
        } else if visible_height > 0 && self.result.lines.is_empty() {
            let msg = if self.is_loading {
                cat.views.blame_loading_empty
            } else {
                cat.views.blame_empty_file
            };
            canvas.fill_row(1, base_style);
            canvas.put_str(0, 1, msg, base_style);
            for row_idx in 1..visible_height {
                let y = row_idx + 1;
                canvas.fill_row(y, base_style);
                canvas.put_char(0, y, '~', base_style);
            }
        } else if visible_height > 0 {
            let gutter_w = total_lines.to_string().len().max(3);
            let sep = if ctx.is_ascii() { '|' } else { '│' };
            let meta_style = ctx.semantic_style(ctx.palette.author_fg, CellAttrs::empty(), false);
            let gutter_style = ctx.muted_style(false);
            let cursor_prefix_style = ctx.cursor_style().add_attrs(CellAttrs::BOLD);
            let profile = ctx.effective_profile();

            // Ensure highlighting up to visible viewport plus 32 lines lookahead (frame-budgeted)
            if ctx.options.syntax_highlighting {
                self.ensure_highlighted(self.scroll_offset() + visible_height + 32);
            }

            let mut num_buf = String::with_capacity(gutter_w + 4);
            self.syntax_cache.with_spans(|spans_by_line| {
                for row_idx in 0..visible_height {
                    let y = row_idx + 1;
                    let line_idx = self.scroll_offset() + row_idx;
                    canvas.fill_row(y, base_style);

                    if line_idx < self.result.lines.len() {
                        let line = &self.result.lines[line_idx];
                        let line_num = line.line_number;
                        let is_cursor = line_idx == self.cursor();
                        num_buf.clear();

                        let author_display = if self.is_loading {
                            cat.views.blame_loading_author
                        } else {
                            line.author.as_ref()
                        };
                        let col = if is_cursor {
                            let mut c = canvas.put_str_padded(
                                0,
                                y,
                                &line.short_commit_id,
                                8,
                                cursor_prefix_style,
                            );
                            c += canvas.put_char(c, y, ' ', cursor_prefix_style);
                            if w >= 65 {
                                c += canvas.put_str_padded(
                                    c,
                                    y,
                                    author_display,
                                    12,
                                    cursor_prefix_style,
                                );
                                c += canvas.put_char(c, y, ' ', cursor_prefix_style);
                                c += canvas.put_str_padded(
                                    c,
                                    y,
                                    &line.author_date,
                                    10,
                                    cursor_prefix_style,
                                );
                                c += canvas.put_char(c, y, ' ', cursor_prefix_style);
                            }
                            let _ = write!(num_buf, "{line_num:>gutter_w$} >");
                            c += canvas.put_str(c, y, &num_buf, cursor_prefix_style);
                            c + canvas.put_char(c, y, ' ', base_style)
                        } else {
                            let mut c =
                                canvas.put_str_padded(0, y, &line.short_commit_id, 8, meta_style);
                            if w >= 65 {
                                c += canvas.put_char(c, y, ' ', meta_style);
                                c += canvas.put_str_padded(c, y, author_display, 12, meta_style);
                                c += canvas.put_char(c, y, ' ', meta_style);
                                c += canvas.put_str_padded(c, y, &line.author_date, 10, meta_style);
                            }
                            c += canvas.put_char(c, y, ' ', base_style);
                            let _ = write!(num_buf, "{line_num:>gutter_w$} {sep}");
                            c += canvas.put_str(c, y, &num_buf, gutter_style);
                            c + canvas.put_char(c, y, ' ', base_style)
                        };

                        if col < w {
                            let line_spans = if ctx.options.syntax_highlighting {
                                spans_by_line.get(line_idx).map_or(&[][..], Vec::as_slice)
                            } else {
                                &[]
                            };
                            canvas.put_highlighted_str(
                                col,
                                y,
                                &line.content,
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
        let total = self.result.lines.len();
        let current = if total == 0 { 0 } else { self.cursor() + 1 };
        let pct = (current * 100).checked_div(total).unwrap_or(100);
        let cur_s = current.to_string();
        let tot_s = total.to_string();
        let pct_s = pct.to_string();

        let status_left = if let Some(msg) = &self.status_message {
            crate::i18n::fmt::fmt1(cat.views.blame_status_msg, msg)
        } else if self.result.is_binary {
            crate::i18n::fmt::fmt1(cat.views.blame_status_binary, &self.display_path)
        } else {
            let summary = self.selected_line().map_or("", |l| &l.summary);
            if !summary.is_empty() && w >= 80 {
                crate::i18n::fmt::fmt4(
                    cat.views.blame_status_summary,
                    &cur_s,
                    &tot_s,
                    &pct_s,
                    summary,
                )
            } else {
                crate::i18n::fmt::fmt4(
                    cat.views.blame_status_line,
                    &cur_s,
                    &tot_s,
                    &pct_s,
                    &self.display_path,
                )
            }
        };

        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for BlameView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Blame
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
        locale: tigrs_core::Locale,
    ) -> bool {
        self.lines().get(index).is_some_and(|l| {
            pat.is_match(&l.content)
                || pat.is_match(&l.author)
                || (self.is_loading()
                    && pat.is_match(crate::i18n::catalog(locale).views.blame_loading_author))
                || pat.is_match_oid(&l.commit_id)
        })
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        ctx.file = (self.path == self.display_path).then(|| self.path.clone());
        ctx.lineno = Some(self.cursor() + 1);
        if let Some(line) = self.selected_line() {
            ctx.text = Some(line.content.clone());
            ctx.file_old = if line.has_exact_display_source_path() {
                line.source_path.clone()
            } else {
                None
            };
            if line.source_line_number > 0 {
                ctx.lineno_old = Some(line.source_line_number);
            }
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

    fn cursor(&self) -> usize {
        self.cursor()
    }

    fn scroll_offset(&self) -> usize {
        self.scroll_offset()
    }

    fn is_row_selectable(&self, index: usize) -> bool {
        !self.is_binary() && index < self.line_count()
    }

    fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.set_cursor(pos, visible_height);
    }

    fn move_down_by(&mut self, n: usize, visible_height: usize) {
        self.move_down_by(n, visible_height);
    }

    fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.move_up_by(n, visible_height);
    }

    fn page_down(&mut self, visible_height: usize) {
        self.page_down(visible_height);
    }

    fn page_up(&mut self, visible_height: usize) {
        self.page_up(visible_height);
    }

    fn scroll_top(&mut self) {
        self.move_to_top();
    }

    fn scroll_bottom(&mut self, visible_height: usize) {
        self.move_to_bottom(visible_height);
    }

    fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.scroll_line_down(n, visible_height);
    }

    fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.scroll_line_up(n, visible_height);
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        self.current_commit_id()
    }

    fn selected_file_target(&self) -> Option<super::SelectedFileTarget> {
        let line = self
            .selected_line()
            .map(|l| l.line_number as u32)
            .or_else(|| Some((self.cursor() + 1) as u32));
        Some(super::SelectedFileTarget::File {
            path: self.path().to_string(),
            commit_id: Some(self.commit_oid()),
            blob_oid: None,
            line,
            is_submodule: false,
            is_deleted: false,
        })
    }

    fn has_content(&self) -> bool {
        self.line_count() > 0 || self.is_binary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_blame_result() -> BlameResult {
        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();

        BlameResult {
            commit_id: oid2,
            path: "test.rs".to_string(),
            is_binary: false,
            lines: vec![
                BlameLine {
                    line_number: 1,
                    commit_id: oid1,
                    short_commit_id: Arc::from("11111111"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-09-10"),
                    summary: Arc::from("Initial commit"),
                    content: "fn main() {".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 1,
                },
                BlameLine {
                    line_number: 2,
                    commit_id: oid2,
                    short_commit_id: Arc::from("22222222"),
                    author: Arc::from("Bob"),
                    author_date: Arc::from("2026-09-12"),
                    summary: Arc::from("Print greeting"),
                    content: "    println!(\"Hello\");".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: Some(oid1),
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 2,
                },
                BlameLine {
                    line_number: 3,
                    commit_id: oid1,
                    short_commit_id: Arc::from("11111111"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-09-10"),
                    summary: Arc::from("Initial commit"),
                    content: "}".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 2,
                },
            ],
        }
    }

    #[test]
    fn test_blame_view_navigation() {
        let res = dummy_blame_result();
        let mut view = BlameView::from_result(res);

        assert_eq!(view.cursor(), 0);
        assert_eq!(view.line_count(), 3);
        assert_eq!(
            view.current_commit_id().unwrap().to_hex().to_string(),
            "1111111111111111111111111111111111111111"
        );

        view.move_down(10);
        assert_eq!(view.cursor(), 1);
        assert_eq!(
            view.current_commit_id().unwrap().to_hex().to_string(),
            "2222222222222222222222222222222222222222"
        );
        assert!(view.current_parent_commit_id().is_some());

        view.move_up();
        assert_eq!(view.cursor(), 0);
        assert!(view.current_parent_commit_id().is_none());

        view.move_to_bottom(10);
        assert_eq!(view.cursor(), 2);

        view.move_to_top();
        assert_eq!(view.cursor(), 0);
    }

    #[test]
    fn test_blame_view_history_stack() {
        let res = dummy_blame_result();
        let mut view = BlameView::from_result(res);

        assert!(!view.has_history());
        view.move_down(10);

        let parent_oid = view.current_parent_commit_id().unwrap();
        view.navigate_to(parent_oid, "test.rs".to_string(), 1);

        assert!(view.has_history());
        assert_eq!(view.cursor(), 1);

        let prev = view.pop_history().unwrap();
        assert_eq!(prev.cursor_line, 1);
        assert!(!view.has_history());
    }

    #[test]
    fn test_blame_view_render_to_buffer() {
        let res = dummy_blame_result();
        let view = BlameView::from_result(res);

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 10).unwrap();

        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("[blame]"));
        assert!(output.contains("test.rs"));
        assert!(output.contains("11111111"));
        assert!(output.contains("Alice"));
    }

    #[test]
    fn test_blame_view_lazy_syntax_highlighting() {
        let commit_oid = ObjectId::from_hex(b"0011223344556677889900112233445566778899").unwrap();
        let lines: Vec<BlameLine> = (0..1000)
            .map(|i| BlameLine {
                line_number: i + 1,
                commit_id: commit_oid,
                short_commit_id: Arc::from("12345678"),
                author: Arc::from("Author"),
                author_date: Arc::from("2026-01-01"),
                summary: Arc::from("Commit"),
                content: format!("fn item_{i}() {{ let y = {i}; }}"),
                is_hunk_start: i % 10 == 0,
                parent_commit_id: None,
                source_path: None,
                raw_source_path: None,
                source_line_number: i + 1,
            })
            .collect();

        let res = BlameResult {
            commit_id: commit_oid,
            path: "src/big_blame.rs".to_string(),
            lines,
            is_binary: false,
        };

        let mut view = BlameView::from_result(res);
        // Initially, only the first 128 lines are highlighted
        assert_eq!(view.highlighted_lines_len(), 128);

        // Rendering top lines should not eagerly highlight all 1000
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        assert_eq!(view.highlighted_lines_len(), 128);

        // Moving to line 350
        view.set_cursor(350, 24);
        view.render(&mut buf, 80, 24).unwrap();
        assert!(view.highlighted_lines_len() >= 350);
        assert!(view.highlighted_lines_len() < 1000);

        // Move to bottom
        view.move_to_bottom(24);
        view.render(&mut buf, 80, 24).unwrap();
        assert_eq!(view.highlighted_lines_len(), 1000);
    }

    #[test]
    fn test_blame_view_from_blob_and_apply_blame_result() {
        let commit_oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let blob = BlobContent {
            oid: commit_oid,
            path: "file.rs".to_string(),
            size: 20,
            lines: vec!["line 1".to_string(), "line 2".to_string()].into(),
            is_binary: false,
        };

        let mut view = BlameView::from_blob(commit_oid, blob);
        assert!(view.is_loading());
        assert!(!view.is_binary());
        assert_eq!(view.lines().len(), 2);
        assert_eq!(&*view.lines()[0].author, "loading...");

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 10).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("loading..."));

        // Empty blob while loading renders "Loading blame annotations..."
        let empty_blob = BlobContent {
            oid: commit_oid,
            path: "empty.rs".to_string(),
            size: 0,
            lines: tigrs_core::LineBuffer::empty(),
            is_binary: false,
        };
        let empty_view = BlameView::from_blob(commit_oid, empty_blob);
        let mut empty_buf = Vec::new();
        empty_view.render(&mut empty_buf, 80, 10).unwrap();
        assert!(String::from_utf8_lossy(&empty_buf).contains("Loading blame annotations..."));

        // Applying with mismatched OID should be a no-op
        let other_oid = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        let res_mismatched = BlameResult {
            commit_id: other_oid,
            path: "file.rs".to_string(),
            lines: Vec::new(),
            is_binary: false,
        };
        view.apply_blame_result(res_mismatched);
        assert!(view.is_loading());

        // Applying matching result
        let res_matched = BlameResult {
            commit_id: commit_oid,
            path: "file.rs".to_string(),
            lines: vec![
                BlameLine {
                    line_number: 1,
                    commit_id: commit_oid,
                    short_commit_id: Arc::from("11111111"),
                    author: Arc::from("Tester"),
                    author_date: Arc::from("2026-09-14"),
                    summary: Arc::from("blamed"),
                    content: "line 1".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 1,
                },
                BlameLine {
                    line_number: 2,
                    commit_id: commit_oid,
                    short_commit_id: Arc::from("11111111"),
                    author: Arc::from("Tester"),
                    author_date: Arc::from("2026-09-14"),
                    summary: Arc::from("blamed"),
                    content: "line 2".to_string(),
                    is_hunk_start: false,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 2,
                },
            ],
            is_binary: false,
        };
        view.apply_blame_result(res_matched);
        assert!(!view.is_loading());
        assert_eq!(&*view.lines()[0].author, "Tester");
    }

    #[test]
    fn test_blame_view_paging_scrolling_and_status() {
        let res = dummy_blame_result();
        let mut view = BlameView::from_result(res);

        view.set_status_message("Custom status msg".to_string());
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 10).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("Custom status msg"));
        view.clear_status_message();

        view.page_down(2);
        assert_eq!(view.cursor(), 2);
        view.page_up(1);
        assert_eq!(view.cursor(), 1);

        view.scroll_line_down(1, 2);
        assert_eq!(view.scroll_offset(), 1);
        view.scroll_line_up(1, 2);
        assert_eq!(view.scroll_offset(), 0);

        // Binary blame rendering
        let bin_res = BlameResult {
            commit_id: ObjectId::null(gix::hash::Kind::Sha1),
            path: "data.bin".to_string(),
            lines: Vec::new(),
            is_binary: true,
        };
        let bin_view = BlameView::from_result(bin_res);
        assert!(bin_view.is_binary());
        let mut bin_buf = Vec::new();
        bin_view.render(&mut bin_buf, 80, 10).unwrap();
        assert!(String::from_utf8_lossy(&bin_buf).contains("Binary file"));

        // Empty file blame rendering
        let empty_res = BlameResult {
            commit_id: ObjectId::null(gix::hash::Kind::Sha1),
            path: "empty.txt".to_string(),
            lines: Vec::new(),
            is_binary: false,
        };
        let empty_view = BlameView::from_result(empty_res);
        let mut empty_buf = Vec::new();
        empty_view.render(&mut empty_buf, 80, 10).unwrap();
        assert!(String::from_utf8_lossy(&empty_buf).contains("Empty file"));
    }

    #[test]
    fn test_blame_view_respects_ascii_line_graphics() {
        let res = dummy_blame_result();
        let view = BlameView::from_result(res);
        let opts = crate::options::ViewOptions {
            line_graphics: crate::options::LineGraphics::Ascii,
            ..Default::default()
        };

        for width in [90u16, 50u16] {
            let mut buf = Vec::new();
            view.render_with_options(&mut buf, width, 10, &opts)
                .unwrap();
            let rendered = String::from_utf8_lossy(&buf);
            assert!(
                !rendered.contains('│'),
                "BlameView with line_graphics=Ascii (width={width}) must not emit Unicode '│'"
            );
            assert!(
                rendered.contains('|'),
                "BlameView with line_graphics=Ascii (width={width}) must emit ASCII '|' separator"
            );
        }
    }

    #[test]
    fn test_blame_view_populate_macro_context_navigate_back_and_view_nav() {
        use crate::view::View as _;

        let res = dummy_blame_result();
        let mut view = BlameView::from_result(res.clone());
        assert_eq!(view.nav().cursor(), 0);
        let total = view.line_count();
        view.nav_mut().move_down(total, 10);
        assert_eq!(view.nav().cursor(), 1);

        let mut mctx = tigrs_core::macro_ctx::MacroContext::default();
        view.populate_macro_context(&mut mctx);
        assert_eq!(mctx.file.as_deref(), Some("test.rs"));
        assert_eq!(mctx.lineno, Some(2));
        assert!(mctx.text.is_some());

        // navigate_back_to restores previous history entry cursor/scroll & result
        let parent_oid = ObjectId::from_bytes_or_panic(&[0x55; 20]);
        let mut prev_res = res;
        prev_res.commit_id = parent_oid;
        prev_res.path = "src/old.rs".to_string();
        let prev = BlameHistoryEntry {
            commit_oid: parent_oid,
            path: "src/old.rs".to_string(),
            cursor_line: 1,
            scroll_offset: 0,
        };
        view.navigate_back_to(prev, prev_res, 10);
        assert!(!view.is_loading());
        assert_eq!(view.commit_oid(), parent_oid);
        assert_eq!(view.path(), "src/old.rs");
        assert_eq!(view.cursor(), 1);
    }
}
