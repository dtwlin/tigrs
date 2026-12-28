// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Status view component rendering working tree status sections and items.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext, Style};
use std::io::Write;
use tigrs_core::error::Result;
use tigrs_git::{StatusItem, StatusReport, StatusSection};

/// Type classification for lines rendered in the status view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusRow {
    /// Section header indicating a status group and item count.
    Header {
        /// Working-tree status section (`Staged`, `Unstaged`, or `Untracked`).
        section: StatusSection,
        /// Number of items in this section.
        count: usize,
    },
    /// A single selectable status file entry.
    Item(StatusItem),
    /// An empty separator row.
    Empty,
    /// Message displayed when working tree is completely clean.
    CleanNotice,
}

/// Full-screen scrollable status view displaying staged, unstaged, and untracked files.
pub struct StatusView {
    /// Underlying status report.
    report: StatusReport,
    /// Flattened display rows including headers, items, and spacing.
    rows: Vec<StatusRow>,
    /// Index of the currently highlighted row and viewport scroll.
    nav: ViewportCursor,
    /// Whether untracked files are displayed (`show-untracked`).
    show_untracked: bool,
    /// Whether individual files inside untracked directories are expanded (`status-show-untracked-dirs`).
    status_show_untracked_dirs: bool,
    /// Repository-relative directory prefixes (ending with `'/'`) known to contain at least one
    /// tracked entry in the Git index, so `status-show-untracked-dirs = false` only collapses
    /// purely untracked directories (matching `git status --untracked-files=normal`).
    tracked_dirs: std::collections::HashSet<Vec<u8>>,
}

impl StatusView {
    /// Creates a new `StatusView` from a `StatusReport` with default display options.
    pub fn new(report: StatusReport) -> Self {
        Self::new_with_options(report, true, true)
    }

    /// Creates a new `StatusView` honoring `show_untracked` and `status_show_untracked_dirs`.
    pub fn new_with_options(
        report: StatusReport,
        show_untracked: bool,
        status_show_untracked_dirs: bool,
    ) -> Self {
        Self::new_with_options_and_tracked(
            report,
            show_untracked,
            status_show_untracked_dirs,
            std::collections::HashSet::new(),
        )
    }

    /// Creates a new `StatusView` honoring display options and index-tracked ancestor directories.
    pub fn new_with_options_and_tracked(
        report: StatusReport,
        show_untracked: bool,
        status_show_untracked_dirs: bool,
        tracked_dirs: std::collections::HashSet<Vec<u8>>,
    ) -> Self {
        let mut rows = Vec::new();
        build_status_rows_with_options(
            &report,
            show_untracked,
            status_show_untracked_dirs,
            &tracked_dirs,
            &mut rows,
        );

        // Find initial cursor: prefer the first item row if present, otherwise row 0.
        let initial_cursor = rows
            .iter()
            .position(|r| matches!(r, StatusRow::Item(_)))
            .unwrap_or(0);

        Self {
            report,
            rows,
            nav: ViewportCursor::with_coordinates(initial_cursor, 0),
            show_untracked,
            status_show_untracked_dirs,
            tracked_dirs,
        }
    }

    /// Updates the set of index-tracked ancestor directories used when collapsing untracked dirs.
    pub fn set_tracked_dirs(&mut self, tracked_dirs: std::collections::HashSet<Vec<u8>>) {
        if self.tracked_dirs == tracked_dirs {
            return;
        }
        self.tracked_dirs = tracked_dirs;
        if self.show_untracked && !self.status_show_untracked_dirs {
            let report = self.report.clone();
            self.refresh(report);
        }
    }

    /// Refreshes both the status report and index-tracked ancestor directories in one pass.
    pub fn refresh_with_tracked(
        &mut self,
        report: StatusReport,
        tracked_dirs: std::collections::HashSet<Vec<u8>>,
    ) {
        self.tracked_dirs = tracked_dirs;
        self.refresh(report);
    }

    /// Returns `true` when `item` is a synthetic collapsed untracked directory entry
    /// (emitted when `status-show-untracked-dirs` is disabled).
    #[must_use]
    pub fn is_collapsed_untracked_dir(item: &StatusItem) -> bool {
        item.section == StatusSection::Untracked && item.raw_path_bytes().ends_with(b"/")
    }

    /// Returns `true` when no visible status sections or items are shown under the
    /// active display options (either the working tree is clean or all items are hidden).
    #[must_use]
    pub fn is_visibly_empty(&self) -> bool {
        !self
            .rows
            .iter()
            .any(|r| matches!(r, StatusRow::Header { .. } | StatusRow::Item(_)))
    }

    /// Updates `show_untracked` and `status_show_untracked_dirs`, rebuilding display rows
    /// while preserving cursor position when either flag changes.
    pub fn set_display_options(
        &mut self,
        show_untracked: bool,
        status_show_untracked_dirs: bool,
    ) -> bool {
        if self.show_untracked == show_untracked
            && self.status_show_untracked_dirs == status_show_untracked_dirs
        {
            return false;
        }
        self.show_untracked = show_untracked;
        self.status_show_untracked_dirs = status_show_untracked_dirs;
        let report = self.report.clone();
        self.refresh(report);
        true
    }

    /// Returns a reference to the underlying `StatusReport`.
    pub fn report(&self) -> &StatusReport {
        &self.report
    }

    /// Refreshes the status report while preserving the currently selected `(section, path)` item if still present.
    pub fn refresh(&mut self, report: StatusReport) {
        self.refresh_with_height(report, 0);
    }

    /// Refreshes the status report while preserving the currently selected `(section, path)` item
    /// and keeping the cursor within `visible_height` when non-zero.
    pub fn refresh_with_height(&mut self, report: StatusReport, visible_height: usize) {
        let prev_selected = self
            .selected_item()
            .map(|item| (item.section, item.raw_path_bytes().to_vec()));
        let prev_header_section = prev_selected
            .is_none()
            .then(|| self.selected_section())
            .flatten();
        let prev_idx_in_section = prev_selected.as_ref().and_then(|(sec, raw_path)| {
            self.rows
                .iter()
                .filter_map(|r| match r {
                    StatusRow::Item(it) if it.section == *sec => Some(it.raw_path_bytes()),
                    _ => None,
                })
                .position(|p| p == raw_path.as_slice())
        });
        let old_cursor = self.nav.cursor();
        self.rows.clear();
        build_status_rows_with_options(
            &report,
            self.show_untracked,
            self.status_show_untracked_dirs,
            &self.tracked_dirs,
            &mut self.rows,
        );
        self.report = report;

        let exact_match = prev_selected.as_ref().and_then(|(sec, raw_path)| {
            self.rows.iter().position(|r| {
                matches!(
                    r,
                    StatusRow::Item(it)
                        if it.section == *sec && it.raw_path_bytes() == raw_path.as_slice()
                )
            })
        });
        let same_section_match = prev_selected.as_ref().and_then(|(sec, _)| {
            let sec_positions: Vec<usize> = self
                .rows
                .iter()
                .enumerate()
                .filter_map(|(i, r)| match r {
                    StatusRow::Item(it) if it.section == *sec => Some(i),
                    _ => None,
                })
                .collect();
            if sec_positions.is_empty() {
                None
            } else {
                let target_i = prev_idx_in_section
                    .unwrap_or(0)
                    .min(sec_positions.len() - 1);
                Some(sec_positions[target_i])
            }
        });
        let nearest_item_match = if prev_selected.is_some() && !self.rows.is_empty() {
            let clamped = old_cursor.min(self.rows.len() - 1);
            if matches!(self.rows.get(clamped), Some(StatusRow::Item(_))) {
                Some(clamped)
            } else {
                (1..self.rows.len()).find_map(|offset| {
                    let prev_idx = clamped
                        .checked_sub(offset)
                        .filter(|&i| matches!(self.rows.get(i), Some(StatusRow::Item(_))));
                    let next_idx = (clamped + offset < self.rows.len())
                        .then_some(clamped + offset)
                        .filter(|&i| matches!(self.rows.get(i), Some(StatusRow::Item(_))));
                    prev_idx.or(next_idx)
                })
            }
        } else {
            None
        };
        let header_section_match = prev_header_section.and_then(|sec| {
            self.rows
                .iter()
                .position(|r| matches!(r, StatusRow::Header { section, .. } if *section == sec))
        });
        let first_item_match = if prev_selected.is_none() && prev_header_section.is_none() {
            self.rows
                .iter()
                .position(|r| matches!(r, StatusRow::Item(_)))
        } else {
            None
        };
        let target_cursor = exact_match
            .or(same_section_match)
            .or(nearest_item_match)
            .or(header_section_match)
            .or(first_item_match)
            .unwrap_or(old_cursor);
        self.set_cursor(target_cursor, visible_height);
        if visible_height == 0 && self.nav.scroll_offset > self.nav.cursor {
            self.nav.scroll_offset = self.nav.cursor;
        }
    }

    /// Clamps and adjusts the vertical viewport scroll offset so the cursor stays visible
    /// within `visible_height` rows.
    pub fn adjust_scroll(&mut self, visible_height: usize) {
        let max_scroll = self.rows.len().saturating_sub(visible_height);
        if self.nav.scroll_offset > max_scroll {
            self.nav.scroll_offset = max_scroll;
        }
        self.nav.adjust_scroll(visible_height);
    }

    /// Returns the total number of display rows.
    pub fn line_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns the display row at `index`, if any.
    #[inline]
    pub(crate) fn row_at(&self, index: usize) -> Option<&StatusRow> {
        self.rows.get(index)
    }

    /// Returns the textual representation of a row at `idx` for search matching (English).
    pub fn row_text(&self, idx: usize) -> Option<String> {
        self.row_text_localized(idx, tigrs_core::Locale::En)
    }

    /// Returns the textual representation of a row at `idx` localized for `locale`.
    #[must_use]
    pub(crate) fn row_text_localized(
        &self,
        idx: usize,
        locale: tigrs_core::Locale,
    ) -> Option<String> {
        self.rows
            .get(idx)
            .map(|row| format_row_text_localized(row, locale))
    }

    /// Returns the current cursor row index.
    pub fn cursor_index(&self) -> usize {
        self.nav.cursor()
    }

    /// Returns a reference to the currently highlighted `StatusItem`, if any.
    pub fn selected_item(&self) -> Option<&StatusItem> {
        let cursor = self.nav.cursor();
        if cursor < self.rows.len() {
            match &self.rows[cursor] {
                StatusRow::Item(item) => Some(item),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Returns the `StatusSection` of the currently highlighted section header row, if any.
    pub fn selected_section(&self) -> Option<StatusSection> {
        let cursor = self.nav.cursor();
        if cursor < self.rows.len() {
            match &self.rows[cursor] {
                StatusRow::Header { section, .. } => Some(*section),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Moves the cursor onto the row matching `(section, os_path)` if present.
    pub fn select_item(
        &mut self,
        section: StatusSection,
        os_path: &std::ffi::OsStr,
        visible_height: usize,
    ) -> bool {
        if let Some(idx) = self.rows.iter().position(|row| {
            matches!(
                row,
                StatusRow::Item(it) if it.section == section && it.os_path() == os_path
            )
        }) {
            self.nav.cursor = idx;
            self.nav.adjust_scroll(visible_height);
            return true;
        }
        false
    }

    /// Moves cursor down by `n` lines, skipping empty separator rows.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        if self.rows.is_empty() {
            return;
        }
        let max_idx = self.rows.len().saturating_sub(1);
        let mut new_cursor = (self.nav.cursor() + n).min(max_idx);

        // Skip landing on an empty row if possible
        if matches!(self.rows.get(new_cursor), Some(StatusRow::Empty)) && new_cursor < max_idx {
            new_cursor += 1;
        }

        self.nav.cursor = new_cursor;
        self.nav.adjust_scroll(visible_height);
    }

    /// Moves cursor up by `n` lines, skipping empty separator rows.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        if self.rows.is_empty() {
            return;
        }
        let mut new_cursor = self.nav.cursor().saturating_sub(n);

        // Skip landing on an empty row if possible
        if matches!(self.rows.get(new_cursor), Some(StatusRow::Empty)) && new_cursor > 0 {
            new_cursor -= 1;
        }

        self.nav.cursor = new_cursor;
        self.nav.adjust_scroll(visible_height);
    }

    /// Scrolls down by half or full page.
    pub fn page_down(&mut self, visible_height: usize) {
        let step = visible_height.saturating_sub(2).max(1);
        self.move_down(step, visible_height);
    }

    /// Scrolls up by half or full page.
    pub fn page_up(&mut self, visible_height: usize) {
        let step = visible_height.saturating_sub(2).max(1);
        self.move_up(step, visible_height);
    }

    /// Jumps cursor to the very first item or row.
    pub fn home(&mut self) {
        let first_item = self
            .rows
            .iter()
            .position(|r| matches!(r, StatusRow::Item(_)))
            .unwrap_or(0);
        self.nav.cursor = first_item;
        self.nav.scroll_offset = 0;
    }

    /// Jumps cursor to the last selectable item.
    pub fn end(&mut self, visible_height: usize) {
        if self.rows.is_empty() {
            return;
        }
        let last = self
            .rows
            .iter()
            .rposition(|r| matches!(r, StatusRow::Item(_)))
            .unwrap_or_else(|| self.rows.len().saturating_sub(1));
        self.nav.cursor = last;
        self.nav.adjust_scroll(visible_height);
    }

    /// Sets cursor position directly, skipping empty separator rows and clamping to valid range.
    pub fn set_cursor(&mut self, cursor: usize, visible_height: usize) {
        if self.rows.is_empty() {
            self.nav.cursor = 0;
            self.nav.scroll_offset = 0;
            return;
        }
        let max_idx = self.rows.len().saturating_sub(1);
        let mut new_cursor = cursor.min(max_idx);
        if matches!(self.rows.get(new_cursor), Some(StatusRow::Empty)) {
            if new_cursor < max_idx {
                new_cursor += 1;
            } else {
                new_cursor = new_cursor.saturating_sub(1);
            }
        }
        self.nav.cursor = new_cursor;
        if visible_height > 0 {
            let max_scroll = self.rows.len().saturating_sub(visible_height);
            if self.nav.scroll_offset > max_scroll {
                self.nav.scroll_offset = max_scroll;
            }
        }
        self.nav.adjust_scroll(visible_height);
    }

    /// Returns the current vertical scroll offset.
    #[inline]
    #[must_use]
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset()
    }

    /// Scrolls the viewport down by `n` lines, keeping the cursor within the viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        if self.rows.is_empty() || visible_height == 0 {
            return;
        }
        let max_scroll = self.rows.len().saturating_sub(visible_height);
        self.nav.scroll_offset = (self.nav.scroll_offset + n).min(max_scroll);
        if self.nav.cursor < self.nav.scroll_offset {
            self.nav.cursor = self.nav.scroll_offset;
            if matches!(self.rows.get(self.nav.cursor), Some(StatusRow::Empty))
                && self.nav.cursor + 1 < self.rows.len()
            {
                self.nav.cursor += 1;
            }
            self.nav.adjust_scroll(visible_height);
        }
    }

    /// Scrolls the viewport up by `n` lines, keeping the cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_offset = self.nav.scroll_offset.saturating_sub(n);
        if visible_height > 0 && self.nav.cursor >= self.nav.scroll_offset + visible_height {
            self.nav.cursor = (self.nav.scroll_offset + visible_height).saturating_sub(1);
            if matches!(self.rows.get(self.nav.cursor), Some(StatusRow::Empty))
                && self.nav.cursor > 0
            {
                self.nav.cursor -= 1;
            }
            self.nav.adjust_scroll(visible_height);
        }
    }

    /// Renders the complete status view to the terminal using default options.
    pub fn render<W: Write>(&self, writer: &mut W, width: u16, height: u16) -> Result<()> {
        self.render_with_options(
            writer,
            width,
            height,
            &crate::options::ViewOptions::default(),
        )
    }

    /// Renders the complete status view with specified display options.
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
        let w = canvas.width();
        let h = canvas.height();
        if w == 0 || h == 0 {
            return;
        }

        let visible_height = h.saturating_sub(2);

        // 1. Title bar (Row 0)
        let locale = ctx.options.locale();
        let cat = crate::i18n::catalog(locale);
        let branch_clean = if self.report.branch.is_empty() {
            std::borrow::Cow::Borrowed("HEAD")
        } else {
            tigrs_core::ansi::strip_control_chars(&self.report.branch)
        };
        let total = if self.show_untracked {
            self.report.total_count()
        } else {
            self.report.staged.len() + self.report.unstaged.len() + self.report.unmerged.len()
        };
        let title_tpl = crate::i18n::fmt::pick_plural(
            locale,
            total,
            cat.views.status_title_one,
            cat.views.status_title_many,
        );
        let title_raw =
            crate::i18n::fmt::fmt2(title_tpl, branch_clean.as_ref(), &total.to_string());
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        // 2. Viewport body (Rows 1 .. height - 1)
        let label_col_w = cat.views.status_label_col_width();
        let base_style = ctx.base_style();
        for row_idx in 0..visible_height {
            let y = row_idx + 1;
            let line_idx = self.nav.scroll_offset + row_idx;

            if line_idx < self.rows.len() {
                let row = &self.rows[line_idx];
                let is_cursor = line_idx == self.nav.cursor;
                let (text, style) = format_row(row, ctx, is_cursor, label_col_w);
                if is_cursor {
                    canvas.fill_row(y, style);
                    canvas.put_str(0, y, &text, style);
                } else {
                    canvas.fill_row(y, base_style);
                    canvas.put_str(0, y, &text, style);
                }
            } else {
                canvas.fill_row(y, base_style);
                canvas.put_char(0, y, '~', base_style);
            }
        }

        // 3. Status bar (Row height - 1)
        if h >= 2 {
            let row_total = self.rows.len();
            let current = if row_total == 0 {
                0
            } else {
                self.nav.cursor + 1
            };
            let pct = (current * 100).checked_div(row_total).unwrap_or(100);
            let cur_s = current.to_string();
            let tot_s = row_total.to_string();
            let pct_s = pct.to_string();

            let status_left = if let Some(item) = self.selected_item() {
                let action_hint = match item.section {
                    StatusSection::Staged => cat.views.status_hint_staged,
                    StatusSection::Unstaged => cat.views.status_hint_unstaged,
                    StatusSection::Untracked => cat.views.status_hint_untracked,
                    StatusSection::Unmerged => cat.views.status_hint_unmerged,
                };
                let clean_path = tigrs_core::ansi::strip_control_chars(&item.path);
                let label = cat.views.status_item_label(item.status_code);
                crate::i18n::fmt::fmt6(
                    cat.views.status_bar_selected,
                    &cur_s,
                    &tot_s,
                    &pct_s,
                    label,
                    clean_path.as_ref(),
                    action_hint,
                )
            } else {
                crate::i18n::fmt::fmt3(cat.views.status_bar_plain, &cur_s, &tot_s, &pct_s)
            };

            super::chrome::render_status_bar(canvas, ctx, &status_left, None);
        }
    }
}

/// Converts a [`StatusReport`] into an ordered sequence of display rows.
fn build_status_rows_with_options(
    report: &StatusReport,
    show_untracked: bool,
    status_show_untracked_dirs: bool,
    tracked_dirs: &std::collections::HashSet<Vec<u8>>,
    rows: &mut Vec<StatusRow>,
) {
    if report.is_empty() {
        rows.push(StatusRow::CleanNotice);
        return;
    }

    let mut has_previous_section = false;

    // 1. Changes to be committed (Staged)
    if !report.staged.is_empty() {
        rows.push(StatusRow::Header {
            section: StatusSection::Staged,
            count: report.staged.len(),
        });
        for item in &report.staged {
            rows.push(StatusRow::Item(item.clone()));
        }
        has_previous_section = true;
    }

    // 2. Unmerged paths (Conflicts)
    if !report.unmerged.is_empty() {
        if has_previous_section {
            rows.push(StatusRow::Empty);
        }
        rows.push(StatusRow::Header {
            section: StatusSection::Unmerged,
            count: report.unmerged.len(),
        });
        for item in &report.unmerged {
            rows.push(StatusRow::Item(item.clone()));
        }
        has_previous_section = true;
    }

    // 3. Changes not staged for commit (Unstaged)
    if !report.unstaged.is_empty() {
        if has_previous_section {
            rows.push(StatusRow::Empty);
        }
        rows.push(StatusRow::Header {
            section: StatusSection::Unstaged,
            count: report.unstaged.len(),
        });
        for item in &report.unstaged {
            rows.push(StatusRow::Item(item.clone()));
        }
        has_previous_section = true;
    }

    // 4. Untracked files
    if show_untracked && !report.untracked.is_empty() {
        if has_previous_section {
            rows.push(StatusRow::Empty);
        }
        if status_show_untracked_dirs {
            rows.push(StatusRow::Header {
                section: StatusSection::Untracked,
                count: report.untracked.len(),
            });
            for item in &report.untracked {
                rows.push(StatusRow::Item(item.clone()));
            }
        } else {
            // Union index-tracked ancestor dirs with any ancestor directories of tracked
            // status items (staged/unstaged/unmerged) so tracked directories are never
            // falsely collapsed even in standalone `StatusView::new_with_options` usage.
            let mut effective_tracked = tracked_dirs.clone();
            for item in report
                .staged
                .iter()
                .chain(report.unstaged.iter())
                .chain(report.unmerged.iter())
            {
                let raw = item.raw_path_bytes();
                for (idx, &b) in raw.iter().enumerate() {
                    if b == b'/' {
                        effective_tracked.insert(raw[..=idx].to_vec());
                    }
                }
            }

            let mut seen_dirs: std::collections::HashSet<Vec<u8>> =
                std::collections::HashSet::new();
            let mut collapsed: Vec<StatusItem> = Vec::with_capacity(report.untracked.len());
            for item in &report.untracked {
                let raw = item.raw_path_bytes();
                // Find the outermost ancestor directory that contains zero tracked entries
                // (exact `git status --untracked-files=normal` collapsing rule).
                let outermost_untracked_dir = raw
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, &b)| (b == b'/').then_some(&raw[..=idx]))
                    .find(|prefix| !effective_tracked.contains(*prefix));
                if let Some(dir_prefix) = outermost_untracked_dir {
                    if seen_dirs.insert(dir_prefix.to_vec()) {
                        collapsed.push(StatusItem::from_raw_bytes(
                            '?',
                            StatusSection::Untracked,
                            dir_prefix.to_vec(),
                            None,
                        ));
                    }
                } else {
                    collapsed.push(item.clone());
                }
            }
            rows.push(StatusRow::Header {
                section: StatusSection::Untracked,
                count: collapsed.len(),
            });
            for item in collapsed {
                rows.push(StatusRow::Item(item));
            }
        }
        has_previous_section = true;
    }

    if !has_previous_section {
        rows.push(StatusRow::CleanNotice);
    }
}

/// Formats the plain display text of a [`StatusRow`] for `locale` with a precomputed label column width.
fn format_row_text_with_width(
    row: &StatusRow,
    locale: tigrs_core::Locale,
    label_col_w: usize,
) -> String {
    let cat = crate::i18n::catalog(locale);
    match row {
        StatusRow::Header { section, count } => {
            format!("{}: ({count})", cat.views.status_section_title(*section))
        }
        StatusRow::Item(item) => {
            let clean_path = tigrs_core::ansi::strip_control_chars(&item.path);
            let label = cat.views.status_item_label(item.status_code);
            let padded_label = tigrs_core::ansi::pad_display_width(label, label_col_w);
            if let Some(ref old) = item.old_path {
                let clean_old = tigrs_core::ansi::strip_control_chars(old);
                format!("    {padded_label} {clean_old} -> {clean_path}")
            } else {
                format!("    {padded_label} {clean_path}")
            }
        }
        StatusRow::Empty => String::new(),
        StatusRow::CleanNotice => cat.views.status_clean_notice.to_string(),
    }
}

/// Formats the plain display text of a [`StatusRow`] for `locale` (used by tests and search).
fn format_row_text_localized(row: &StatusRow, locale: tigrs_core::Locale) -> String {
    let label_col_w = crate::i18n::catalog(locale).views.status_label_col_width();
    format_row_text_with_width(row, locale, label_col_w)
}

/// Formats a [`StatusRow`] into display text and semantic [`Style`].
fn format_row(
    row: &StatusRow,
    ctx: &RenderContext<'_>,
    is_cursor: bool,
    label_col_w: usize,
) -> (String, Style) {
    let p = ctx.palette;
    let text = format_row_text_with_width(row, ctx.options.locale(), label_col_w);
    let style = match row {
        StatusRow::Header { section, .. } => {
            if is_cursor {
                ctx.cursor_style().add_attrs(CellAttrs::BOLD)
            } else {
                match section {
                    StatusSection::Staged => {
                        ctx.semantic_style(p.status_staged_fg, CellAttrs::BOLD, false)
                    }
                    StatusSection::Unstaged => {
                        ctx.semantic_style(p.status_unstaged_fg, CellAttrs::BOLD, false)
                    }
                    StatusSection::Untracked => {
                        ctx.semantic_style(p.status_untracked_fg, CellAttrs::BOLD, false)
                    }
                    StatusSection::Unmerged => {
                        let mut st = p.status_section_header;
                        st.bg = st.bg.or(p.canvas_bg);
                        if ctx.options.no_color {
                            Style::attrs_only(CellAttrs::BOLD)
                        } else {
                            st
                        }
                    }
                }
            }
        }
        StatusRow::Item(item) => {
            let fg = match item.section {
                StatusSection::Staged => p.status_staged_fg,
                StatusSection::Unstaged => p.status_unstaged_fg,
                StatusSection::Untracked => p.status_untracked_fg,
                StatusSection::Unmerged => p.commit_id_fg,
            };
            ctx.semantic_style(fg, CellAttrs::empty(), is_cursor)
        }
        StatusRow::Empty => ctx.row_style(is_cursor),
        StatusRow::CleanNotice => {
            ctx.semantic_style(p.status_staged_fg, CellAttrs::empty(), is_cursor)
        }
    };
    (text, style)
}

impl super::View for StatusView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Status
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

    fn is_row_selectable(&self, index: usize) -> bool {
        matches!(
            self.rows.get(index),
            Some(StatusRow::Header { .. } | StatusRow::Item(_))
        )
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        locale: tigrs_core::Locale,
    ) -> bool {
        self.row_text_localized(index, locale)
            .is_some_and(|text| pat.is_match(&text))
            || (locale != tigrs_core::Locale::En
                && self
                    .row_text_localized(index, tigrs_core::Locale::En)
                    .is_some_and(|text| pat.is_match(&text)))
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        if let Some(item) = self.selected_item() {
            let file_exact = item.raw_path_bytes() == item.path.as_bytes()
                && tigrs_core::ansi::strip_control_chars(&item.path) == item.path.as_str();
            ctx.file = file_exact.then(|| item.path.clone());
            ctx.file_old = match (&item.old_path, &item.raw_old_path) {
                (Some(old), Some(raw_old)) => (raw_old.as_slice() == old.as_bytes()
                    && tigrs_core::ansi::strip_control_chars(old) == old.as_str())
                .then(|| old.clone()),
                (Some(old), None) => (tigrs_core::ansi::strip_control_chars(old) == old.as_str())
                    .then(|| old.clone()),
                (None, Some(raw_old)) => std::str::from_utf8(raw_old)
                    .ok()
                    .filter(|s| tigrs_core::ansi::strip_control_chars(s) == *s)
                    .map(str::to_owned),
                (None, None)
                    if item.section != StatusSection::Untracked && item.status_code != 'A' =>
                {
                    ctx.file.clone()
                }
                (None, None) => None,
            };
        }
        ctx.text = self.row_text(self.cursor_index());
    }

    fn cursor(&self) -> usize {
        self.cursor_index()
    }

    fn scroll_offset(&self) -> usize {
        self.scroll_offset()
    }

    fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.set_cursor(pos, visible_height);
    }

    fn move_down_by(&mut self, n: usize, visible_height: usize) {
        self.move_down(n, visible_height);
    }

    fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.move_up(n, visible_height);
    }

    fn page_down(&mut self, visible_height: usize) {
        self.page_down(visible_height);
    }

    fn page_up(&mut self, visible_height: usize) {
        self.page_up(visible_height);
    }

    fn scroll_top(&mut self) {
        self.home();
    }

    fn scroll_bottom(&mut self, visible_height: usize) {
        self.end(visible_height);
    }

    fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.scroll_line_down(n, visible_height);
    }

    fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.scroll_line_up(n, visible_height);
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        None
    }

    fn selected_file_target(&self) -> Option<super::SelectedFileTarget> {
        let item = self.selected_item()?;
        if Self::is_collapsed_untracked_dir(item) {
            return None;
        }
        let path = std::str::from_utf8(item.raw_path_bytes()).ok()?.to_string();
        Some(super::SelectedFileTarget::File {
            path,
            commit_id: None,
            blob_oid: None,
            line: None,
            is_submodule: false,
            is_deleted: item.status_code == 'D',
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ViewOptions;

    fn sample_report() -> StatusReport {
        StatusReport {
            staged: vec![StatusItem::new(
                'M',
                StatusSection::Staged,
                "src/main.rs",
                None,
            )],
            unstaged: vec![StatusItem::new(
                'D',
                StatusSection::Unstaged,
                "README.md",
                None,
            )],
            untracked: vec![StatusItem::new(
                '?',
                StatusSection::Untracked,
                "scratch.txt",
                None,
            )],
            unmerged: Vec::new(),
            branch: "feature".to_string(),
            head_commit: None,
        }
    }

    #[test]
    fn test_status_view_initial_cursor_and_selection() {
        let view = StatusView::new(sample_report());
        // Initial cursor should point to first item (index 1, below header at 0)
        assert_eq!(view.cursor_index(), 1);
        let selected = view.selected_item().expect("selected item");
        assert_eq!(selected.path, "src/main.rs");
        assert_eq!(selected.section, StatusSection::Staged);
    }

    #[test]
    fn test_status_view_navigation_skips_empty() {
        let mut view = StatusView::new(sample_report());
        // row 0: Header (staged)
        // row 1: Item (src/main.rs)
        // row 2: Empty
        // row 3: Header (unstaged)
        // row 4: Item (README.md)
        // row 5: Empty
        // row 6: Header (untracked)
        // row 7: Item (scratch.txt)

        assert_eq!(view.cursor_index(), 1);
        view.move_down(1, 10);
        // Should land on row 3 (Header unstaged), skipping row 2 (Empty)
        assert_eq!(view.cursor_index(), 3);

        view.move_down(1, 10);
        assert_eq!(view.cursor_index(), 4);
        assert_eq!(view.selected_item().unwrap().path, "README.md");

        view.home();
        assert_eq!(view.cursor_index(), 1);

        view.end(10);
        assert_eq!(view.cursor_index(), 7);
        assert_eq!(view.selected_item().unwrap().path, "scratch.txt");
    }

    #[test]
    fn test_status_view_clean_working_tree() {
        let clean = StatusReport::default();
        let view = StatusView::new(clean);
        assert_eq!(view.line_count(), 1);
        assert_eq!(view.selected_item(), None);
    }

    #[test]
    fn test_status_view_render_buffer() {
        let view = StatusView::new(sample_report());
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).expect("render");
        let rendered = String::from_utf8_lossy(&buf);
        assert!(rendered.contains("[status] feature - 3 changes"));
        assert!(rendered.contains("Changes to be committed"));
        assert!(rendered.contains("src/main.rs"));
        assert!(rendered.contains("README.md"));
        assert!(rendered.contains("scratch.txt"));
    }

    #[test]
    fn test_status_view_paging_and_set_cursor() {
        let mut view = StatusView::new(sample_report());
        // row 0: Header (staged)
        // row 1: Item (src/main.rs)
        // row 2: Empty
        // row 3: Header (unstaged)
        // row 4: Item (README.md)
        // row 5: Empty
        // row 6: Header (untracked)
        // row 7: Item (scratch.txt)

        assert_eq!(view.cursor_index(), 1);

        view.page_down(4);
        assert_eq!(view.cursor_index(), 3);

        view.page_up(4);
        assert_eq!(view.cursor_index(), 1);

        // Setting cursor on empty row 2 should advance to 3
        view.set_cursor(2, 10);
        assert_eq!(view.cursor_index(), 3);

        // Setting cursor out of bounds should clamp to 7
        view.set_cursor(999, 10);
        assert_eq!(view.cursor_index(), 7);
    }

    #[test]
    fn test_status_view_scroll_line_viewport() {
        let mut view = StatusView::new(sample_report());

        view.scroll_line_down(3, 4);
        assert_eq!(view.scroll_offset(), 3);
        assert!(view.cursor_index() >= 3);

        view.scroll_line_up(2, 4);
        assert_eq!(view.scroll_offset(), 1);

        view.scroll_line_up(50, 4);
        assert_eq!(view.scroll_offset(), 0);

        // Zero visible height
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);
    }

    #[test]
    fn test_status_view_row_text_search() {
        let view = StatusView::new(sample_report());
        assert!(
            view.row_text(0)
                .unwrap()
                .contains("Changes to be committed")
        );
        assert!(view.row_text(1).unwrap().contains("src/main.rs"));
        assert!(view.row_text(2).unwrap().is_empty());
        assert!(view.row_text(4).unwrap().contains("README.md"));
        assert!(view.row_text(999).is_none());

        let clean_view = StatusView::new(StatusReport::default());
        assert!(
            clean_view
                .row_text(0)
                .unwrap()
                .contains("working tree clean")
        );
    }

    #[test]
    fn test_status_view_unmerged_rename_and_options() {
        let report = StatusReport {
            staged: vec![StatusItem::new(
                'R',
                StatusSection::Staged,
                "renamed_dest.rs",
                Some("renamed_src.rs".to_string()),
            )],
            unstaged: vec![],
            untracked: vec![StatusItem::new(
                '?',
                StatusSection::Untracked,
                "untracked.txt",
                None,
            )],
            unmerged: vec![StatusItem::new(
                'U',
                StatusSection::Unmerged,
                "conflict.txt",
                None,
            )],
            branch: "main".to_string(),
            head_commit: None,
        };

        let mut view = StatusView::new(report);
        let opts = ViewOptions {
            line_number: true,
            ..Default::default()
        };
        let mut buf = Vec::new();
        view.render_with_options(&mut buf, 100, 24, &opts)
            .expect("render");
        let rendered = String::from_utf8_lossy(&buf);
        assert!(rendered.contains("renamed_src.rs -> renamed_dest.rs"));
        assert!(rendered.contains("Unmerged paths"));
        assert!(rendered.contains("conflict.txt"));

        // Test page_down to bottom and page_up to top
        view.page_down(20);
        assert_eq!(view.cursor_index(), view.line_count() - 1);
        view.page_up(20);
        assert_eq!(view.cursor_index(), 0);

        // Test scroll_line_down past cursor
        view.scroll_line_down(10, 5);
        assert!(view.scroll_offset() > 0);

        // Test empty render dimension
        let mut empty_buf = Vec::new();
        assert!(view.render(&mut empty_buf, 0, 0).is_ok());
    }

    #[test]
    fn test_status_view_refresh_preserves_cursor_across_staged_and_unmerged_items() {
        let mut view = StatusView::new(sample_report());
        // Move cursor to unstaged README.md (row 4)
        view.set_cursor(4, 10);
        assert_eq!(view.selected_item().unwrap().path, "README.md");
        assert_eq!(
            view.selected_item().unwrap().section,
            StatusSection::Unstaged
        );

        // Refresh with additional staged items and an unmerged item; cursor must track README.md in Unstaged
        let updated = StatusReport {
            staged: vec![
                StatusItem::new('M', StatusSection::Staged, "src/a.rs", None),
                StatusItem::new('A', StatusSection::Staged, "src/b.rs", None),
                StatusItem::new('M', StatusSection::Staged, "src/main.rs", None),
            ],
            unstaged: vec![
                StatusItem::new('M', StatusSection::Unstaged, "Cargo.toml", None),
                StatusItem::new('M', StatusSection::Unstaged, "README.md", None),
            ],
            untracked: vec![],
            unmerged: vec![StatusItem::new(
                'U',
                StatusSection::Unmerged,
                "src/conflict.rs",
                None,
            )],
            branch: "feature".to_string(),
            head_commit: None,
        };
        view.refresh(updated);
        let sel = view.selected_item().expect("selected item after refresh");
        assert_eq!(sel.path, "README.md");
        assert_eq!(sel.section, StatusSection::Unstaged);

        // Now move to unmerged item (row 6: after 4 staged rows, 1 empty row, 1 unmerged header) and refresh when README.md is staged
        view.set_cursor(6, 10);
        assert_eq!(
            view.selected_item().unwrap().section,
            StatusSection::Unmerged
        );
        assert_eq!(view.selected_item().unwrap().path, "src/conflict.rs");

        let updated2 = StatusReport {
            staged: vec![
                StatusItem::new('A', StatusSection::Staged, "src/new_a.rs", None),
                StatusItem::new('A', StatusSection::Staged, "src/new_b.rs", None),
                StatusItem::new('M', StatusSection::Staged, "src/main.rs", None),
                StatusItem::new('M', StatusSection::Staged, "README.md", None),
            ],
            unstaged: vec![StatusItem::new(
                'M',
                StatusSection::Unstaged,
                "Cargo.toml",
                None,
            )],
            untracked: vec![],
            unmerged: vec![StatusItem::new(
                'U',
                StatusSection::Unmerged,
                "src/conflict.rs",
                None,
            )],
            branch: "feature".to_string(),
            head_commit: None,
        };
        view.refresh(updated2);
        let sel2 = view
            .selected_item()
            .expect("selected unmerged item after second refresh");
        assert_eq!(sel2.section, StatusSection::Unmerged);
        assert_eq!(sel2.path, "src/conflict.rs");
    }

    #[test]
    fn test_status_view_tracked_dirs_scroll_up_set_cursor_and_view_nav() {
        use crate::view::View as _;

        let report = StatusReport {
            staged: (0..6)
                .map(|i| StatusItem::new('M', StatusSection::Staged, format!("src/f{i}.rs"), None))
                .collect(),
            unstaged: vec![],
            untracked: vec![
                StatusItem::new('?', StatusSection::Untracked, "newdir/a.txt", None),
                StatusItem::new('?', StatusSection::Untracked, "newdir/b.txt", None),
                StatusItem::new('?', StatusSection::Untracked, "tracked/c.txt", None),
            ],
            unmerged: vec![],
            branch: "main".to_string(),
            head_commit: None,
        };
        let mut view = StatusView::new_with_options(report, true, false);
        let mut tracked = std::collections::HashSet::new();
        tracked.insert(b"tracked/".to_vec());
        view.set_tracked_dirs(tracked);
        // Untracked dir "newdir" collapses to "newdir/", while "tracked/c.txt" stays uncollapsed
        let paths: Vec<&str> = view
            .rows
            .iter()
            .filter_map(|r| match r {
                StatusRow::Item(item) => Some(item.path.as_str()),
                _ => None,
            })
            .collect();
        assert!(paths.contains(&"newdir/"), "paths: {paths:?}");
        assert!(paths.contains(&"tracked/c.txt"), "paths: {paths:?}");

        // View::nav / nav_mut and scroll_line_up clamping cursor into visible viewport
        assert!(view.nav().cursor() < view.line_count());
        view.set_cursor(view.line_count() - 1, 4);
        assert!(view.cursor() > 4);
        view.scroll_line_up(10, 4);
        assert!(view.cursor() <= view.scroll_offset() + 3);
        let _ = view.nav_mut();

        // Empty status report set_cursor stays 0 safely
        let mut empty = StatusView::new(StatusReport::default());
        empty.set_cursor(5, 10);
        assert_eq!(empty.cursor(), 0);
    }

    #[test]
    fn test_round1_d4_d25_refresh_with_height_and_empty_row_scroll_visibility() {
        // D4: Refreshing/toggling untracked-dir collapse with a short viewport keeps cursor
        // inside `[scroll_offset, scroll_offset + visible_height)`.
        let report = StatusReport {
            staged: vec![],
            unstaged: vec![],
            untracked: (0..12)
                .map(|i| {
                    StatusItem::new(
                        '?',
                        StatusSection::Untracked,
                        format!("dir/f{i:02}.txt"),
                        None,
                    )
                })
                .collect(),
            unmerged: vec![],
            branch: "main".to_string(),
            head_commit: None,
        };
        let mut view = StatusView::new_with_options(report.clone(), true, true);
        view.set_cursor(10, 4);
        assert!(view.cursor_index() >= 4);
        // Collapsing shrinks rows dramatically (to 2 rows: header + dir/), scroll must clamp.
        view.set_display_options(true, false);
        view.adjust_scroll(4);
        assert!(view.cursor_index() >= view.scroll_offset());
        assert!(view.cursor_index() < view.scroll_offset() + 4);
        // Refreshing with expanded untracked files at cursor near bottom keeps cursor visible.
        view.set_display_options(true, true);
        view.refresh_with_height(report, 4);
        assert!(view.cursor_index() >= view.scroll_offset());
        assert!(view.cursor_index() < view.scroll_offset() + 4);

        // D25: At `visible_height == 1`, scrolling across `StatusRow::Empty` must keep cursor
        // inside `[scroll_offset, scroll_offset + 1)`.
        let mut small = StatusView::new(sample_report());
        // Row 2 is StatusRow::Empty (between Staged item at 1 and Unstaged header at 3).
        small.scroll_line_down(2, 1);
        assert_eq!(
            small.cursor_index(),
            small.scroll_offset(),
            "scroll_line_down across Empty row at visible_height=1 must keep cursor in viewport"
        );
        small.scroll_line_up(1, 1);
        assert_eq!(
            small.cursor_index(),
            small.scroll_offset(),
            "scroll_line_up across Empty row at visible_height=1 must keep cursor in viewport"
        );
    }

    #[test]
    fn test_status_view_empty_rows_unmerged_no_color_select_and_macro_old_paths() {
        use crate::canvas::{Canvas, GraphemeTable, RenderContext, ScreenGrid};
        use crate::view::View as _;
        use tigrs_core::macro_ctx::MacroContext;

        type MacroOldPathCase<'a> = (
            Option<&'a str>,
            Option<Vec<u8>>,
            StatusSection,
            char,
            Option<&'a str>,
        );

        // Empty-rows defensive guards and zero-size render.
        let mut empty = StatusView::new(sample_report());
        empty.rows.clear();
        assert!(empty.selected_item().is_none());
        assert!(empty.selected_section().is_none());
        assert!(!empty.select_item(StatusSection::Staged, std::ffi::OsStr::new("missing.rs"), 5));
        empty.move_down(1, 5);
        empty.move_up(1, 5);
        empty.scroll_bottom(5);
        empty.set_cursor(3, 5);
        assert_eq!(empty.cursor(), 0);

        let opts_nc = ViewOptions {
            no_color: true,
            ..Default::default()
        };
        let caps = crate::term_cap::TerminalCapabilities::default();
        let pal = opts_nc.ui_palette();
        let dt = opts_nc.diff_theme(&caps);
        let ctx_nc = RenderContext {
            options: &opts_nc,
            palette: &pal,
            diff_theme: &dt,
            caps: &caps,
            is_active_pane: true,
        };
        let mut g0 = ScreenGrid::new(0, 0);
        let mut gt = GraphemeTable::new();
        {
            let mut c0 = Canvas::new(&mut g0, &mut gt);
            empty.render_to_canvas(&mut c0, &ctx_nc);
        }
        let mut g1 = ScreenGrid::new(40, 6);
        {
            let mut c1 = Canvas::new(&mut g1, &mut gt);
            empty.render_to_canvas(&mut c1, &ctx_nc);
        }

        // `set_cursor` on trailing `Empty` row steps backward; `is_row_selectable` matches contract.
        let mut view = StatusView::new(sample_report());
        assert!(view.is_row_selectable(0)); // Header
        assert!(view.is_row_selectable(1)); // Item
        assert!(!view.is_row_selectable(2)); // Empty spacer
        assert!(!view.is_row_selectable(999));
        view.rows.push(StatusRow::Empty);
        let last = view.rows.len() - 1;
        view.set_cursor(last, 10);
        assert_eq!(view.cursor(), last - 1);

        // Unmerged item + `no_color` status/row rendering.
        let mut report = StatusReport {
            staged: vec![],
            unstaged: vec![],
            untracked: vec![StatusItem::new(
                '?',
                StatusSection::Untracked,
                "new.txt",
                None,
            )],
            unmerged: vec![StatusItem::new(
                'U',
                StatusSection::Unmerged,
                "conf.rs",
                None,
            )],
            branch: "main".to_string(),
            head_commit: None,
        };
        let mut uv = StatusView::new(report.clone());
        assert!(uv.select_item(StatusSection::Unmerged, std::ffi::OsStr::new("conf.rs"), 10));
        let mut g2 = ScreenGrid::new(60, 8);
        {
            let mut c2 = Canvas::new(&mut g2, &mut gt);
            uv.render_to_canvas(&mut c2, &ctx_nc);
        }

        // `populate_macro_context` covering all `(old_path, raw_old_path)` arms.
        let cases: Vec<MacroOldPathCase<'_>> = vec![
            (
                Some("a.rs"),
                Some(b"a.rs".to_vec()),
                StatusSection::Staged,
                'R',
                Some("a.rs"),
            ),
            (
                Some("a.rs"),
                Some(b"b.rs".to_vec()),
                StatusSection::Staged,
                'R',
                None,
            ),
            (Some("a\x1brs"), None, StatusSection::Staged, 'R', None),
            (
                Some("old.rs"),
                None,
                StatusSection::Staged,
                'R',
                Some("old.rs"),
            ),
            (
                None,
                Some(b"raw.rs".to_vec()),
                StatusSection::Staged,
                'R',
                Some("raw.rs"),
            ),
            (None, Some(vec![0xff]), StatusSection::Staged, 'R', None),
            (None, None, StatusSection::Untracked, '?', None),
        ];
        for (old_path, raw_old_path, section, code, expected) in cases {
            let item = StatusItem {
                path: "cur.rs".to_string(),
                raw_path: b"cur.rs".to_vec(),
                status_code: code,
                section,
                old_path: old_path.map(str::to_string),
                raw_old_path,
            };
            report.staged.clear();
            report.untracked.clear();
            report.unmerged.clear();
            if section == StatusSection::Untracked {
                report.untracked.push(item);
            } else {
                report.staged.push(item);
            }
            let mut sv = StatusView::new(report.clone());
            assert!(sv.select_item(section, std::ffi::OsStr::new("cur.rs"), 10));
            let mut ctx = MacroContext::default();
            sv.populate_macro_context(&mut ctx);
            assert_eq!(ctx.file_old.as_deref(), expected);
        }
    }
}
