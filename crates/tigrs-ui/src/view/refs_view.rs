// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! References (`refs`) view displaying local branches, remote branches, tags, and stashes.

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use std::io::Write;
use tigrs_core::error::Result;
use tigrs_git::{RefEntry, RefKind};

/// Interactive references view component.
#[derive(Debug)]
pub struct RefsView {
    refs: Vec<RefEntry>,
    nav: ViewportCursor,
}

impl RefsView {
    /// Creates a new `RefsView` from a list of references.
    pub fn new(refs: Vec<RefEntry>) -> Self {
        Self {
            refs,
            nav: ViewportCursor::new(),
        }
    }

    /// Total number of references.
    pub fn line_count(&self) -> usize {
        self.refs.len()
    }

    /// Returns the currently selected reference, if any.
    pub fn selected_ref(&self) -> Option<&RefEntry> {
        self.refs.get(self.nav.cursor())
    }

    /// Returns the reference at display row `index`, if any.
    #[inline]
    pub(crate) fn entry_at(&self, index: usize) -> Option<&RefEntry> {
        self.refs.get(index)
    }

    /// Selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Moves cursor down.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        if self.refs.is_empty() {
            return;
        }
        let max_idx = self.refs.len().saturating_sub(1);
        self.nav.cursor = (self.nav.cursor + n).min(max_idx);
        self.nav.adjust_scroll(visible_height);
    }

    /// Moves cursor up.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.cursor = self.nav.cursor.saturating_sub(n);
        self.nav.adjust_scroll(visible_height);
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.refs.len(), visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Sets cursor position.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.refs.len(), visible_height);
    }

    /// Returns searchable text for a given row index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        let r = self.refs.get(idx)?;
        Some(format!(
            "{} {} {} {}",
            r.name, r.commit_id, r.summary, r.author_name
        ))
    }

    /// Scrolls to top.
    pub fn scroll_top(&mut self) {
        self.nav.scroll_top();
    }

    /// Scrolls to bottom.
    pub fn scroll_bottom(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.refs.len(), visible_height);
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
            .scroll_line_down(n, self.refs.len(), visible_height);
    }

    /// Scrolls the viewport up by `n` lines, keeping cursor within the viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Renders the references view into the writer.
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
        let total = self.refs.len();
        let title_tpl = crate::i18n::fmt::pick_plural(
            locale,
            total,
            cat.views.refs_title_one,
            cat.views.refs_title_many,
        );
        let title_raw = crate::i18n::fmt::fmt1(title_tpl, &total.to_string());
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        let content_height = height.saturating_sub(2);
        let start = self.scroll_offset();
        let end = (start + content_height).min(total);

        if self.refs.is_empty() {
            super::chrome::render_empty_placeholder(
                canvas,
                ctx,
                content_height,
                cat.views.refs_empty,
            );
        } else {
            let mut badge_buf = String::with_capacity(32);
            let base_style = ctx.base_style();

            for row_idx in 0..content_height {
                let y = row_idx + 1;
                let item_idx = start + row_idx;

                if item_idx < end {
                    let r = &self.refs[item_idx];
                    let is_selected = item_idx == self.cursor();
                    let row_style = ctx.row_style(is_selected);
                    canvas.fill_row(y, row_style);

                    badge_buf.clear();
                    match r.kind {
                        RefKind::LocalBranch | RefKind::RemoteBranch => {
                            let _ = write!(badge_buf, "[{}]", r.name);
                        }
                        RefKind::Tag => {
                            let _ = write!(badge_buf, "<{}>", r.name);
                        }
                        RefKind::Stash => {
                            badge_buf.push_str("{stash}");
                        }
                        RefKind::Other => {
                            let _ = write!(badge_buf, "({})", r.name);
                        }
                    }

                    let fg = match r.kind {
                        RefKind::LocalBranch => ctx.palette.ref_branch_fg,
                        RefKind::RemoteBranch => ctx.palette.ref_remote_fg,
                        RefKind::Tag => ctx.palette.ref_tag_fg,
                        RefKind::Stash => ctx.palette.ref_stash_fg,
                        RefKind::Other => ctx.palette.ref_head_fg,
                    };
                    let badge_style = ctx.semantic_style(fg, CellAttrs::empty(), is_selected);
                    let badge_max = 23.min(width);
                    let badge_target = 24.min(width);
                    let written = canvas.put_str_max(0, y, &badge_buf, badge_max, badge_style);
                    if written < badge_target {
                        canvas.fill_rect(written, y, badge_target - written, 1, ' ', badge_style);
                    }
                    let mut col = badge_target;

                    if col < width {
                        let short_oid = r.commit_id.to_hex_with_len(7);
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
                        col += canvas.put_str_padded(col, y, &r.author_name, 16, row_style);
                    }
                    if col < width {
                        col += canvas.put_char(col, y, ' ', row_style);
                    }
                    if col < width {
                        canvas.put_str(col, y, &r.summary, row_style);
                    }
                } else {
                    canvas.fill_row(y, base_style);
                }
            }
        }

        let (current, pct) = super::chrome::format_position_pct(self.cursor(), total);
        let status_left = crate::i18n::fmt::fmt3(
            cat.views.refs_status,
            &current.to_string(),
            &total.to_string(),
            &pct.to_string(),
        );
        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }
}

impl super::View for RefsView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Refs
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

    fn move_down_by(&mut self, n: usize, visible_height: usize) {
        self.move_down(n, visible_height);
    }

    fn move_up_by(&mut self, n: usize, visible_height: usize) {
        self.move_up(n, visible_height);
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        self.selected_ref().map(|entry| entry.commit_id)
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        // Clear HEAD-derived defaults so RefsView bindings target the highlighted ref,
        // never silently operating on the currently checked-out HEAD branch.
        ctx.branch = None;
        ctx.tag = None;
        ctx.remote = None;
        ctx.refname = None;
        ctx.stash = None;
        if let Some(entry) = self.selected_ref() {
            ctx.refname = Some(entry.full_name.clone());
            match entry.kind {
                tigrs_git::RefKind::LocalBranch => {
                    ctx.branch = Some(entry.name.clone());
                }
                tigrs_git::RefKind::RemoteBranch => {
                    ctx.branch = Some(entry.name.clone());
                    if let Some((remote, _)) = entry.name.split_once('/') {
                        ctx.remote = Some(remote.to_string());
                    }
                }
                tigrs_git::RefKind::Tag => {
                    ctx.tag = Some(entry.name.clone());
                }
                tigrs_git::RefKind::Stash => {
                    let stash_ref = if entry.name == "stash" {
                        "stash@{0}".to_string()
                    } else {
                        entry.name.clone()
                    };
                    ctx.stash = Some(stash_ref);
                }
                tigrs_git::RefKind::Other => {}
            }
            ctx.text = Some(entry.name.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tigrs_git::ObjectId;

    fn sample_refs() -> Vec<RefEntry> {
        vec![
            RefEntry {
                name: "main".to_string(),
                full_name: "refs/heads/main".to_string(),
                kind: RefKind::LocalBranch,
                commit_id: ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap(),
                summary: "Initial commit".to_string(),
                author_name: "Alice".to_string(),
                author_time_secs: 1_700_000_000,
            },
            RefEntry {
                name: "v1.0".to_string(),
                full_name: "refs/tags/v1.0".to_string(),
                kind: RefKind::Tag,
                commit_id: ObjectId::from_hex(b"abcdef0123456789abcdef0123456789abcdef01").unwrap(),
                summary: "Release 1.0".to_string(),
                author_name: "Bob".to_string(),
                author_time_secs: 1_700_001_000,
            },
        ]
    }

    #[test]
    fn test_refs_view_navigation_and_render() {
        let refs = sample_refs();
        let mut view = RefsView::new(refs);
        assert_eq!(view.line_count(), 2);
        assert_eq!(view.cursor(), 0);
        assert_eq!(view.selected_ref().unwrap().name, "main");

        view.move_down(1, 10);
        assert_eq!(view.cursor(), 1);
        assert_eq!(view.selected_ref().unwrap().name, "v1.0");

        // Bounds check
        view.move_down(10, 10);
        assert_eq!(view.cursor(), 1);

        view.move_up(1, 10);
        assert_eq!(view.cursor(), 0);

        view.scroll_bottom(10);
        assert_eq!(view.cursor(), 1);

        view.scroll_top();
        assert_eq!(view.cursor(), 0);

        assert!(view.row_text(0).unwrap().contains("main"));
        assert!(view.row_text(1).unwrap().contains("v1.0"));

        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("[main]"));
    }

    #[test]
    fn test_refs_view_empty_state() {
        let mut view = RefsView::new(Vec::new());
        assert_eq!(view.line_count(), 0);
        assert_eq!(view.cursor(), 0);
        assert!(view.selected_ref().is_none());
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
        assert!(output.contains("No references found"));
    }

    #[test]
    fn test_refs_view_badge_kinds() {
        let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
        let entries = vec![
            RefEntry {
                name: "origin/feat".to_string(),
                full_name: "refs/remotes/origin/feat".to_string(),
                kind: RefKind::RemoteBranch,
                commit_id: oid,
                summary: "Remote commit".to_string(),
                author_name: "Charlie".to_string(),
                author_time_secs: 1_700_000_000,
            },
            RefEntry {
                name: "stash@{0}".to_string(),
                full_name: "refs/stash".to_string(),
                kind: RefKind::Stash,
                commit_id: oid,
                summary: "WIP on main".to_string(),
                author_name: "Dave".to_string(),
                author_time_secs: 1_700_000_000,
            },
        ];
        let view = RefsView::new(entries);
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 24).unwrap();
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("[origin/feat]"));
        assert!(output.contains("{stash}"));
    }

    #[test]
    fn test_refs_view_paging_and_set_cursor() {
        let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
        let entries: Vec<RefEntry> = (0..15)
            .map(|i| RefEntry {
                name: format!("branch_{i}"),
                full_name: format!("refs/heads/branch_{i}"),
                kind: RefKind::LocalBranch,
                commit_id: oid,
                summary: format!("Summary {i}"),
                author_name: "Author".to_string(),
                author_time_secs: 1_700_000_000 + i64::from(i),
            })
            .collect();
        let mut view = RefsView::new(entries);
        assert_eq!(view.line_count(), 15);

        view.page_down(5);
        assert_eq!(view.cursor(), 5);

        view.page_down(5);
        assert_eq!(view.cursor(), 10);

        view.page_up(4);
        assert_eq!(view.cursor(), 6);

        view.set_cursor(12, 5);
        assert_eq!(view.cursor(), 12);
        assert_eq!(view.selected_ref().unwrap().name, "branch_12");

        view.set_cursor(999, 5);
        assert_eq!(view.cursor(), 14);
    }

    #[test]
    fn test_refs_view_scroll_line_viewport() {
        let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
        let entries: Vec<RefEntry> = (0..20)
            .map(|i| RefEntry {
                name: format!("tag_{i}"),
                full_name: format!("refs/tags/tag_{i}"),
                kind: RefKind::Tag,
                commit_id: oid,
                summary: format!("Release {i}"),
                author_name: "Author".to_string(),
                author_time_secs: 1_700_000_000 + i64::from(i),
            })
            .collect();
        let mut view = RefsView::new(entries);

        view.scroll_line_down(5, 10);
        assert_eq!(view.scroll_offset(), 5);
        assert_eq!(view.cursor(), 5);

        view.scroll_line_up(3, 10);
        assert_eq!(view.scroll_offset(), 2);

        view.scroll_line_up(50, 10);
        assert_eq!(view.scroll_offset(), 0);

        // Zero visible height
        view.scroll_line_down(1, 0);
        view.scroll_line_up(1, 0);
    }

    #[test]
    fn test_refs_view_zero_visible_height_and_narrow_render() {
        let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
        let entries = vec![RefEntry {
            name: "feature/super-long-branch-name-with-many-words".to_string(),
            full_name: "refs/heads/feature/super-long-branch-name-with-many-words".to_string(),
            kind: RefKind::LocalBranch,
            commit_id: oid,
            summary: "Extremely long commit summary on branch ".repeat(5),
            author_name: "Developer".to_string(),
            author_time_secs: 1_700_000_000,
        }];
        let mut view = RefsView::new(entries);

        view.move_down(1, 0);
        view.move_up(1, 0);

        let mut buf = Vec::new();
        view.render(&mut buf, 25, 6).expect("render narrow refs");
        assert!(!buf.is_empty());

        let mut term = crate::headless::HeadlessTerminal::new(25, 6);
        view.render(&mut term, 25, 6).unwrap();
        assert!(
            term.line_text(1).starts_with("[feature/super-long-br"),
            "Long branch badge should truncate cleanly to 23 cols without wrapping: {:?}",
            term.line_text(1)
        );
        assert_eq!(
            term.line_text(2).trim(),
            "",
            "Row 1 must not wrap into row 2 on narrow terminals"
        );
    }

    #[test]
    fn test_round23_ui_p0_2_refs_view_populates_stash_zero_and_clears_stale_stash() {
        let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
        let view = RefsView::new(vec![
            RefEntry {
                name: "stash".to_string(),
                full_name: "refs/stash".to_string(),
                kind: RefKind::Stash,
                commit_id: oid,
                summary: "WIP on main".to_string(),
                author_name: "Alice".to_string(),
                author_time_secs: 1_700_000_000,
            },
            RefEntry {
                name: "main".to_string(),
                full_name: "refs/heads/main".to_string(),
                kind: RefKind::LocalBranch,
                commit_id: oid,
                summary: "Initial".to_string(),
                author_name: "Alice".to_string(),
                author_time_secs: 1_700_000_000,
            },
        ]);

        let mut ctx = tigrs_core::macro_ctx::MacroContext {
            stash: Some("stale".to_string()),
            ..Default::default()
        };
        crate::view::View::populate_macro_context(&view, &mut ctx);
        assert_eq!(ctx.stash.as_deref(), Some("stash@{0}"));

        let mut branch_view = view;
        branch_view.move_down(1, 10);
        crate::view::View::populate_macro_context(&branch_view, &mut ctx);
        assert_eq!(
            ctx.stash, None,
            "non-stash selection in RefsView must clear stale ctx.stash"
        );
    }
}
