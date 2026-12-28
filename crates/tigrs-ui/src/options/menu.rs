// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive Options & Config drawer (`o` / `:options`) state, categories, and rendering.

use std::borrow::Cow;

use super::{OptionId, ViewOptions};
use crate::canvas::{
    display_width_graphemes, truncate_graphemes_tail_to_width, truncate_graphemes_to_width,
};
use crate::i18n::{
    catalog,
    fmt::{fmt1, fmt2},
};
use crate::view::cursor::ViewportCursor;
use tigrs_core::{LineGraphics, Locale, LocaleSource};

/// Category tab grouping options in the interactive Options & Config drawer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OptionCategory {
    /// UI theme, syntax theme, split orientation, box graphics, mouse, and read-only lock (`1 Theme & UI`).
    Appearance,
    /// Diff layout, header style, sticky header, word-diff, moved code, whitespace, and line numbers (`2 Diff & Code`).
    Diff,
    /// Revision graph, commit order, ref badges, spotlight, push status, and commit columns (`3 History & Graph`).
    History,
    /// Uncommitted changes, untracked files, path/revision filters, and file columns (`4 Files & Filters`).
    Files,
}

impl OptionCategory {
    /// Returns the short display label for this category tab.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Theme & UI",
            Self::Diff => "Diff & Code",
            Self::History => "History & Graph",
            Self::Files => "Files & Filters",
        }
    }
}

/// Activation effect of an entry in the interactive option toggle menu.
///
/// Menu entries are resolved to a strongly-typed action at compile time rather
/// than to an option name string that has to be re-parsed on every activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MenuAction {
    /// Cycle the given option through its next value.
    Toggle(OptionId),
    /// Cycle the given option backward through its previous value.
    Prev(OptionId),
    /// Adjust the number of diff context lines by the given delta.
    DiffContext(i8),
    /// Reset diff context lines back to its built-in default value (`3`).
    ResetDiffContext,
    /// Reset a single option to its built-in default value.
    Reset(OptionId),
    /// Reset all options to their built-in default values.
    ResetAll,
}

/// Descriptor for one item in the interactive option toggle menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToggleMenuItem {
    /// Descriptive human-readable label used for search matching.
    pub label: &'static str,
    /// Action performed when this entry is activated.
    pub action: MenuAction,
}

/// Compile-time helper that builds a [`ToggleMenuItem`] directly from an [`OptionId`]'s
/// [`OptionDescriptor`](super::OptionDescriptor) in [`OPTIONS_REGISTRY`](super::OPTIONS_REGISTRY).
const fn menu_toggle(id: OptionId) -> ToggleMenuItem {
    let desc = id.descriptor();
    let Some(label) = desc.menu_label else {
        panic!("OptionId has no menu_label in OPTIONS_REGISTRY");
    };
    ToggleMenuItem {
        label,
        action: MenuAction::Toggle(id),
    }
}

/// All 46 interactive options in the Options & Config drawer, ordered by category
/// with dependent options placed directly under the option they depend on:
/// 1. `Appearance` (`Theme & UI`, 9 items)
/// 2. `Diff` (`Diff & Code`, 13 items)
/// 3. `History` (`History & Graph`, 17 items)
/// 4. `Files` (`Files & Filters`, 7 items)
pub static TOGGLE_MENU_ITEMS: &[ToggleMenuItem] = &[
    // 1. Theme & UI (9)
    menu_toggle(OptionId::UiTheme),
    menu_toggle(OptionId::SyntaxTheme),
    menu_toggle(OptionId::SyntaxHighlighting),
    menu_toggle(OptionId::Language),
    menu_toggle(OptionId::VerticalSplit),
    menu_toggle(OptionId::LineGraphics),
    menu_toggle(OptionId::Mouse),
    menu_toggle(OptionId::MouseScroll),
    menu_toggle(OptionId::ReadOnly),
    // 2. Diff & Code (13)
    menu_toggle(OptionId::DiffLayout),
    menu_toggle(OptionId::DiffPresentation),
    menu_toggle(OptionId::DiffHints),
    menu_toggle(OptionId::DiffStickyHeader),
    menu_toggle(OptionId::WordDiff),
    menu_toggle(OptionId::WordDiffPairing),
    menu_toggle(OptionId::ColorMoved),
    ToggleMenuItem {
        label: "diff context",
        action: MenuAction::DiffContext(1),
    },
    menu_toggle(OptionId::IgnoreSpace),
    menu_toggle(OptionId::WrapLines),
    menu_toggle(OptionId::LineNumber),
    menu_toggle(OptionId::DiffCollapseGenerated),
    menu_toggle(OptionId::DiffIndicator),
    // 3. History & Graph (17)
    menu_toggle(OptionId::CommitTitleGraph),
    menu_toggle(OptionId::CommitOrder),
    menu_toggle(OptionId::CommitTitleRefs),
    menu_toggle(OptionId::Date),
    menu_toggle(OptionId::MainDateHeat),
    menu_toggle(OptionId::Author),
    menu_toggle(OptionId::MainAuthorColor),
    menu_toggle(OptionId::Id),
    menu_toggle(OptionId::MainUniquePrefix),
    menu_toggle(OptionId::MainSpotlight),
    menu_toggle(OptionId::MainSpotlightDimOthers),
    menu_toggle(OptionId::MainPushStatus),
    menu_toggle(OptionId::MainSubjectRules),
    menu_toggle(OptionId::MainDimMerges),
    menu_toggle(OptionId::MainDimUnreachable),
    menu_toggle(OptionId::CommitTitleOverflow),
    menu_toggle(OptionId::Committer),
    // 4. Files & Filters (7)
    menu_toggle(OptionId::ShowChanges),
    menu_toggle(OptionId::ShowUntracked),
    menu_toggle(OptionId::StatusShowUntrackedDirs),
    menu_toggle(OptionId::FileFilter),
    menu_toggle(OptionId::RevFilter),
    menu_toggle(OptionId::FileName),
    menu_toggle(OptionId::FileSize),
];

/// Active sub-mode inside the Options & Config drawer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OptionMenuMode {
    /// Normal browsing and option editing.
    #[default]
    Browse,
    /// Typing a `/` search query across all options.
    Search,
    /// Waiting for `y` / `n` confirmation before resetting all options (`R`).
    ConfirmResetAll,
}

/// Zero-based half-open horizontal cell span (`start..end`) inside a rendered drawer row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct ColSpan {
    /// Inclusive start column.
    pub start: u16,
    /// Exclusive end column.
    pub end: u16,
}

impl ColSpan {
    /// Returns `true` if `col` falls inside `[start, end)`.
    #[inline]
    #[must_use]
    pub(crate) const fn contains(self, col: u16) -> bool {
        col >= self.start && col < self.end
    }
}

/// Clickable category tab hit region recorded during Options drawer painting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DrawerTabHit {
    /// 1-based category tab index (`1..=5`).
    pub tab: u8,
    /// Painted horizontal cell span.
    pub span: ColSpan,
}

/// Clickable visible option row regions recorded during Options drawer painting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DrawerRowHit {
    /// Zero-based terminal row index.
    pub y: u16,
    /// Index into [`TOGGLE_MENU_ITEMS`].
    pub item_idx: usize,
    /// Label column span (cursor/marker + option title).
    pub label_span: ColSpan,
    /// Visible decrement arrow span (`< ` / `◀ `) on the selected row, if it fit.
    pub left_arrow: Option<ColSpan>,
    /// Visible value text span (excluding trailing row padding), if it fit.
    pub value_span: Option<ColSpan>,
    /// Visible increment arrow span (` >` / ` ▶`) on the selected row, if it fit.
    pub right_arrow: Option<ColSpan>,
}

/// Painted scrollbar geometry recorded during Options drawer painting when the list overflows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DrawerScrollbarHit {
    /// Zero-based terminal column of the scrollbar.
    pub col: u16,
    /// Zero-based terminal row where the track begins.
    pub start_y: u16,
    /// Number of vertical cells in the track (`list_rows`).
    pub height: u16,
    /// Thumb offset relative to `start_y`.
    pub thumb_start: u16,
    /// Thumb height in rows.
    pub thumb_size: u16,
    /// Total filtered visible option count.
    pub total_items: usize,
    /// First visible filtered item index (`scroll_top`).
    pub scroll_top: usize,
}

/// Typed clickable footer controls recorded only when rendered completely and unclipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DrawerFooterControl {
    /// Enter `/` search mode.
    Search,
    /// Save modified options minimally (`PromptResult::SaveConfig { path: None, minimal: true }`).
    Save,
    /// Reset only the currently selected option.
    Reset,
    /// Close the Options drawer without saving.
    Close,
    /// Finish search typing and return to filtered Browse mode.
    Done,
    /// Clear the active search filter and return to Browse mode.
    Clear,
    /// Explicit positive confirmation target for `ConfirmResetAll` (`y`).
    ConfirmResetYes,
    /// Explicit negative cancellation target for `ConfirmResetAll` (`n`).
    ConfirmResetNo,
}

/// Clickable footer control span recorded during Options drawer painting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DrawerFooterControlHit {
    /// Semantic control action.
    pub control: DrawerFooterControl,
    /// Painted horizontal cell span of the complete control.
    pub span: ColSpan,
}

/// Complete hit-testing geometry recorded while painting the interactive Options drawer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DrawerLayout {
    /// Top terminal row of the drawer.
    pub start_y: u16,
    /// Total terminal rows occupied by the drawer (`1` in compact fallback).
    pub height: u16,
    /// Total terminal width of the drawer.
    pub width: u16,
    /// `true` when rendered as the single-line fallback (`width < 30 || height < 8`).
    pub is_compact_fallback: bool,
    /// Drawer sub-mode painted in this frame.
    pub mode: OptionMenuMode,
    /// Whether a one-shot notice replaced the footer controls.
    pub has_notice: bool,
    /// Whether a non-empty search filter was active.
    pub has_filter: bool,
    /// Active category tab painted in this frame (`None` = All).
    pub category: Option<OptionCategory>,
    /// Vertical scroll offset painted in this frame.
    pub scroll_top: usize,
    /// Row holding either the category tabs or the search strip (`None` in compact fallback).
    pub tab_row_y: Option<u16>,
    /// Visible category tab spans.
    pub tabs: Vec<DrawerTabHit>,
    /// Clickable search input bar span when the search strip is displayed.
    pub search_bar_span: Option<ColSpan>,
    /// First terminal row of the visible option list.
    pub list_start_y: u16,
    /// Number of visible list rows.
    pub list_rows: u16,
    /// Visible option rows in top-to-bottom order.
    pub rows: Vec<DrawerRowHit>,
    /// Scrollbar geometry when `visible.len() > list_rows`.
    pub scrollbar: Option<DrawerScrollbarHit>,
    /// Terminal row holding footer controls or confirmation prompt.
    pub footer_y: u16,
    /// Complete, unclipped clickable footer controls.
    pub footer_controls: Vec<DrawerFooterControlHit>,
    /// Selected option index displayed in compact single-line fallback mode.
    pub compact_item_idx: Option<usize>,
    /// Displayed unclipped value span in compact single-line fallback mode.
    pub compact_value_span: Option<ColSpan>,
}

/// State of an active interactive Options & Config drawer (`o` / `:options`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionMenuState {
    /// Index of currently highlighted item in `TOGGLE_MENU_ITEMS`.
    pub selected: usize,
    /// Optional category filter tab (`None` = show all options).
    pub category: Option<OptionCategory>,
    /// Active interaction sub-mode (browse, search typing, or reset-all confirmation).
    pub mode: OptionMenuMode,
    /// Live search query entered via `/` inside the menu (`""` when unfiltered).
    pub filter_query: String,
    /// Frozen startup display locale used for localized panel labels and `/` search matching.
    pub locale: Locale,
    /// One-shot notice shown on the last line after save or reset, cleared on the next keypress.
    pub notice: Option<String>,
    /// Scrollable viewport state tracking cursor position and vertical scroll offset.
    cursor: ViewportCursor,
    /// Visible option row count stamped by the host before dispatching key events.
    viewport_rows: usize,
}

impl Default for OptionMenuState {
    fn default() -> Self {
        Self::new()
    }
}

impl OptionMenuState {
    /// Number of non-list chrome rows in the drawer: title, tabs/search, description, keys/notice.
    pub const CHROME_ROWS: usize = 4;
    /// Minimum terminal width for the full drawer layout (below this, 1-line fallback is used).
    pub const MIN_DRAWER_WIDTH: usize = 30;
    /// Minimum terminal height for the full drawer layout (below this, 1-line fallback is used).
    pub const MIN_TERMINAL_HEIGHT: usize = 8;

    /// Computes the fixed drawer height for a terminal with `terminal_height` rows
    /// (60% of terminal rows, clamped to `6..=24`).
    #[must_use]
    pub const fn drawer_max_rows(terminal_height: usize) -> usize {
        let raw = terminal_height.saturating_mul(3) / 5;
        if raw < 6 {
            6
        } else if raw > 24 {
            24
        } else {
            raw
        }
    }

    /// Computes the number of visible option list rows for a terminal of `(width, terminal_height)`.
    #[must_use]
    pub const fn drawer_list_rows(width: usize, terminal_height: usize) -> usize {
        if width < Self::MIN_DRAWER_WIDTH || terminal_height < Self::MIN_TERMINAL_HEIGHT {
            return 1;
        }
        let rows = Self::drawer_max_rows(terminal_height).saturating_sub(Self::CHROME_ROWS);
        if rows < 1 { 1 } else { rows }
    }

    /// Creates a new option menu initialized in the `All` tab at the first item.
    #[must_use]
    pub fn new() -> Self {
        Self {
            selected: 0,
            category: None,
            mode: OptionMenuMode::Browse,
            filter_query: String::new(),
            locale: Locale::En,
            notice: None,
            cursor: ViewportCursor::new(),
            viewport_rows: 10,
        }
    }

    /// Creates a context-aware option menu pre-selected on the category tab matching `view`.
    #[must_use]
    pub fn for_view(view: Option<crate::app::layout::ViewKind>) -> Self {
        Self::for_view_with_locale(view, Locale::En)
    }

    /// Creates a context-aware option menu pre-selected on the category tab matching `view`,
    /// using `locale` for display and search.
    #[must_use]
    pub fn for_view_with_locale(
        view: Option<crate::app::layout::ViewKind>,
        locale: Locale,
    ) -> Self {
        use crate::app::layout::ViewKind;
        let category = match view {
            Some(ViewKind::Diff | ViewKind::Blob | ViewKind::Blame) => Some(OptionCategory::Diff),
            Some(
                ViewKind::Main
                | ViewKind::Log
                | ViewKind::Refs
                | ViewKind::Reflog
                | ViewKind::Stash,
            ) => Some(OptionCategory::History),
            Some(ViewKind::Status | ViewKind::Tree | ViewKind::Grep) => Some(OptionCategory::Files),
            Some(ViewKind::Help | ViewKind::Pager) => Some(OptionCategory::Appearance),
            None => None,
        };
        let mut state = Self {
            selected: 0,
            category,
            mode: OptionMenuMode::Browse,
            filter_query: String::new(),
            locale,
            notice: None,
            cursor: ViewportCursor::new(),
            viewport_rows: 10,
        };
        state.sync_selection_to_visible();
        state
    }

    /// Updates the cached visible list row count used by paging and scroll tracking.
    pub fn set_viewport_rows(&mut self, rows: usize) {
        let clamped = rows.max(1);
        if clamped != self.viewport_rows {
            self.viewport_rows = clamped;
            self.sync_selection_to_visible();
        }
    }

    /// Returns the category of a `ToggleMenuItem` at `idx`.
    #[must_use]
    pub fn item_category(idx: usize) -> OptionCategory {
        match TOGGLE_MENU_ITEMS.get(idx).map(|it| it.action) {
            Some(MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id)) => {
                id.descriptor().category
            }
            Some(MenuAction::DiffContext(_) | MenuAction::ResetDiffContext) => OptionCategory::Diff,
            _ => OptionCategory::Files,
        }
    }

    /// Returns `Some(true)` if the option's title, canonical name, or alias matches `query_lower`,
    /// `Some(false)` if only its description matches, or `None` if it does not match.
    fn item_match_tier_for_locale(idx: usize, query_lower: &str, locale: Locale) -> Option<bool> {
        let item = TOGGLE_MENU_ITEMS.get(idx)?;
        let loc_title = Self::item_human_title_localized(item.action, locale).to_lowercase();
        let en_title = Self::item_human_title(item.action).to_ascii_lowercase();
        if loc_title.contains(query_lower)
            || en_title.contains(query_lower)
            || item.label.to_ascii_lowercase().contains(query_lower)
        {
            return Some(true);
        }
        match item.action {
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                let d = id.descriptor();
                if d.canonical_name.to_ascii_lowercase().contains(query_lower)
                    || d.aliases
                        .iter()
                        .any(|a| a.to_ascii_lowercase().contains(query_lower))
                {
                    return Some(true);
                }
                let loc_desc = Self::item_description_localized(item.action, locale).to_lowercase();
                if loc_desc.contains(query_lower)
                    || d.description.to_ascii_lowercase().contains(query_lower)
                {
                    return Some(false);
                }
            }
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                if "diff-context".contains(query_lower) || "diff_context".contains(query_lower) {
                    return Some(true);
                }
                let loc_desc = Self::item_description_localized(item.action, locale).to_lowercase();
                if loc_desc.contains(query_lower)
                    || catalog(Locale::En)
                        .options
                        .diff_context_desc
                        .to_ascii_lowercase()
                        .contains(query_lower)
                {
                    return Some(false);
                }
            }
            MenuAction::ResetAll => {
                if "reset-all".contains(query_lower) {
                    return Some(true);
                }
                let loc_desc = Self::item_description_localized(item.action, locale).to_lowercase();
                if loc_desc.contains(query_lower)
                    || catalog(Locale::En)
                        .options
                        .reset_all_desc
                        .to_ascii_lowercase()
                        .contains(query_lower)
                {
                    return Some(false);
                }
            }
        }
        None
    }

    /// Returns the indices in `TOGGLE_MENU_ITEMS` visible under the active `/` search query or category tab.
    #[must_use]
    pub fn visible_indices(&self) -> Vec<usize> {
        self.visible_indices_for_locale(self.locale)
    }

    fn visible_indices_for_locale(&self, locale: Locale) -> Vec<usize> {
        let q = self.filter_query.trim();
        if !q.is_empty() {
            let q_lower = q.to_lowercase();
            let mut title_hits = Vec::new();
            let mut desc_hits = Vec::new();
            for i in 0..TOGGLE_MENU_ITEMS.len() {
                match Self::item_match_tier_for_locale(i, &q_lower, locale) {
                    Some(true) => title_hits.push(i),
                    Some(false) => desc_hits.push(i),
                    None => {}
                }
            }
            title_hits.extend(desc_hits);
            return title_hits;
        }
        (0..TOGGLE_MENU_ITEMS.len())
            .filter(|&i| match self.category {
                None => true,
                Some(cat) => Self::item_category(i) == cat,
            })
            .collect()
    }

    /// Ensures `self.selected` and `self.cursor` point to a currently visible item if any exist.
    pub fn sync_selection_to_visible(&mut self) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            self.cursor.reset();
            return;
        }
        let pos = if let Some(p) = visible.iter().position(|&i| i == self.selected) {
            p
        } else {
            self.selected = visible[0];
            0
        };
        self.cursor
            .set_cursor(pos, visible.len(), self.viewport_rows);
    }

    /// Switches to a category tab (`1` = Theme & UI, `2` = Diff & Code, `3` = History & Graph, `4` = Files & Filters, `5` = All).
    pub fn set_category_tab(&mut self, tab: u8) {
        self.mode = OptionMenuMode::Browse;
        self.filter_query.clear();
        self.cursor.reset();
        self.category = match tab {
            1 => Some(OptionCategory::Appearance),
            2 => Some(OptionCategory::Diff),
            3 => Some(OptionCategory::History),
            4 => Some(OptionCategory::Files),
            _ => None,
        };
        self.sync_selection_to_visible();
    }

    /// Cycles forward to the next category tab (`Tab`).
    pub fn next_category_tab(&mut self) {
        let next_tab = match self.category {
            Some(OptionCategory::Appearance) => 2,
            Some(OptionCategory::Diff) => 3,
            Some(OptionCategory::History) => 4,
            Some(OptionCategory::Files) => 5,
            None => 1,
        };
        self.set_category_tab(next_tab);
    }

    /// Cycles backward to the previous category tab (`Shift-Tab` / `BackTab`).
    pub fn prev_category_tab(&mut self) {
        let prev_tab = match self.category {
            Some(OptionCategory::Appearance) => 5,
            Some(OptionCategory::Diff) => 1,
            Some(OptionCategory::History) => 2,
            Some(OptionCategory::Files) => 3,
            None => 4,
        };
        self.set_category_tab(prev_tab);
    }

    /// Jumps to the first visible option in the current tab or filter (`g` / `Home`).
    pub fn first(&mut self) {
        let visible = self.visible_indices();
        if let Some(&first) = visible.first() {
            self.selected = first;
            self.cursor.set_cursor(0, visible.len(), self.viewport_rows);
        }
    }

    /// Jumps to the last visible option in the current tab or filter (`G` / `End`).
    pub fn last(&mut self) {
        let visible = self.visible_indices();
        if let Some(&last) = visible.last() {
            self.selected = last;
            self.cursor
                .set_cursor(visible.len() - 1, visible.len(), self.viewport_rows);
        }
    }

    /// Moves selection up by `step` visible items, clamping at the top (`PgUp` / `Ctrl-U`).
    pub fn page_up(&mut self, step: usize) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        let next_pos = pos.saturating_sub(step.max(1));
        self.cursor
            .set_cursor(next_pos, visible.len(), self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Moves selection down by `step` visible items, clamping at the bottom (`PgDn` / `Ctrl-D`).
    pub fn page_down(&mut self, step: usize) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        let next_pos = pos.saturating_add(step.max(1)).min(visible.len() - 1);
        self.cursor
            .set_cursor(next_pos, visible.len(), self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Pages up by the current drawer viewport height (`PgUp` / `Ctrl-U`).
    pub fn page_up_viewport(&mut self) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        self.cursor
            .set_cursor(pos, visible.len(), self.viewport_rows);
        self.cursor.page_up(self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Pages down by the current drawer viewport height (`PgDn` / `Ctrl-D`).
    pub fn page_down_viewport(&mut self) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        self.cursor
            .set_cursor(pos, visible.len(), self.viewport_rows);
        self.cursor.page_down(visible.len(), self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Selects `item_idx` if it is currently visible under the active tab/filter.
    ///
    /// Returns `true` if the selected item or cursor changed.
    pub(crate) fn select_visible_item(&mut self, item_idx: usize) -> bool {
        let visible = self.visible_indices();
        let Some(pos) = visible.iter().position(|&i| i == item_idx) else {
            return false;
        };
        let changed = self.selected != item_idx || self.cursor.cursor() != pos;
        self.selected = item_idx;
        self.cursor
            .set_cursor(pos, visible.len(), self.viewport_rows);
        changed
    }

    /// Scrolls the visible option list by `delta` rows, clamping without wrapping and
    /// keeping the highlighted item and description aligned inside the viewport.
    ///
    /// Returns `true` if the scroll offset or selection actually changed.
    pub(crate) fn scroll_clamped(&mut self, delta: isize, list_rows: usize) -> bool {
        let rows = list_rows.max(1);
        self.viewport_rows = rows;
        let visible = self.visible_indices();
        if visible.is_empty() || delta == 0 {
            return false;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        self.cursor.set_cursor(pos, visible.len(), rows);
        let before = (self.cursor.scroll_offset(), self.selected);
        if delta > 0 {
            self.cursor
                .scroll_line_down(delta.unsigned_abs(), visible.len(), rows);
        } else {
            self.cursor.scroll_line_up(delta.unsigned_abs(), rows);
        }
        self.selected = visible[self.cursor.cursor()];
        (self.cursor.scroll_offset(), self.selected) != before
    }

    /// Computes the effective clamped scroll offset for `list_rows` and `locale`, matching
    /// [`Self::render_panel_rows`] so mouse hit validation detects stale scroll offsets.
    #[must_use]
    pub(crate) fn effective_scroll_top(&self, list_rows: usize, locale: Locale) -> usize {
        let visible = self.visible_indices_for_locale(locale);
        if visible.is_empty() {
            return 0;
        }
        let rows = list_rows.max(1);
        let sel_pos = visible
            .iter()
            .position(|&idx| idx == self.selected)
            .unwrap_or(0);
        let max_scroll = visible.len().saturating_sub(rows);
        let mut scroll_top = self.cursor.scroll_offset().min(max_scroll);
        if sel_pos < scroll_top {
            scroll_top = sel_pos;
        } else if sel_pos >= scroll_top + rows {
            scroll_top = (sel_pos + 1 - rows).min(max_scroll);
        }
        scroll_top
    }

    /// Sets the list's top visible index directly (for scrollbar thumb dragging),
    /// clamping to valid bounds and keeping the highlighted item inside the viewport.
    ///
    /// Returns `true` if the scroll offset or selection actually changed.
    pub(crate) fn set_scroll_top(&mut self, scroll_top: usize, list_rows: usize) -> bool {
        let rows = list_rows.max(1);
        self.viewport_rows = rows;
        let visible = self.visible_indices();
        if visible.is_empty() {
            return false;
        }
        let pos = visible
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0);
        self.cursor.set_cursor(pos, visible.len(), rows);
        let before = (self.cursor.scroll_offset(), self.selected);
        let max_scroll = visible.len().saturating_sub(rows);
        let clamped_top = scroll_top.min(max_scroll);
        self.cursor.scroll_offset = clamped_top;
        if self.cursor.cursor < clamped_top {
            self.cursor.cursor = clamped_top;
        } else if self.cursor.cursor >= clamped_top + rows {
            self.cursor.cursor = (clamped_top + rows)
                .saturating_sub(1)
                .min(visible.len() - 1);
        }
        self.selected = visible[self.cursor.cursor];
        (self.cursor.scroll_offset(), self.selected) != before
    }

    /// Moves selection to the previous visible menu item, wrapping around.
    pub fn prev(&mut self) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let prev_pos = if let Some(pos) = visible.iter().position(|&i| i == self.selected) {
            if pos == 0 { visible.len() - 1 } else { pos - 1 }
        } else {
            0
        };
        self.cursor
            .set_cursor(prev_pos, visible.len(), self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Moves selection to the next visible menu item, wrapping around.
    pub fn next(&mut self) {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }
        let next_pos = if let Some(pos) = visible.iter().position(|&i| i == self.selected) {
            (pos + 1) % visible.len()
        } else {
            0
        };
        self.cursor
            .set_cursor(next_pos, visible.len(), self.viewport_rows);
        self.selected = visible[self.cursor.cursor()];
    }

    /// Returns the reverse (`Prev`) action for the currently highlighted item.
    #[must_use]
    pub fn current_prev_action(&self) -> MenuAction {
        match self.current_item().action {
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                MenuAction::Prev(id)
            }
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                MenuAction::DiffContext(-1)
            }
            MenuAction::ResetAll => MenuAction::ResetAll,
        }
    }

    /// Returns the `Reset` action for the currently highlighted item.
    #[must_use]
    pub fn current_reset_action(&self) -> Option<MenuAction> {
        match self.current_item().action {
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                Some(MenuAction::Reset(id))
            }
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                Some(MenuAction::ResetDiffContext)
            }
            MenuAction::ResetAll => None,
        }
    }

    /// Returns the currently selected menu item.
    #[must_use]
    pub fn current_item(&self) -> &'static ToggleMenuItem {
        &TOGGLE_MENU_ITEMS[self.selected.min(TOGGLE_MENU_ITEMS.len().saturating_sub(1))]
    }

    /// Formats the compact 1-line fallback status line for tiny terminals (`height < 8 || width < 30`)
    /// without live option values.
    #[must_use]
    pub fn render_line(&self, width: usize) -> String {
        self.render_line_inner(width, self.locale, None)
    }

    /// Formats the compact 1-line fallback status line for tiny terminals (`height < 8 || width < 30`),
    /// showing `name: value (X of Y)`, the search query, the `y/n` reset question, or the save notice.
    #[must_use]
    pub fn render_line_with_options(&self, width: usize, current: &ViewOptions) -> String {
        self.render_line_inner(width, current.locale(), Some(current))
    }

    fn render_line_inner(
        &self,
        width: usize,
        locale: Locale,
        current: Option<&ViewOptions>,
    ) -> String {
        let cat = catalog(locale);
        let glyphs = PanelGlyphs::for_graphics(
            current.map_or(LineGraphics::Utf8, |opts| opts.line_graphics),
        );

        if self.mode == OptionMenuMode::ConfirmResetAll {
            let prompt = format_confirm_line(cat.options.confirm_reset_all, width, glyphs.ellipsis);
            return pad_or_truncate(&prompt, width, glyphs.ellipsis);
        }

        if let Some(ref notice) = self.notice {
            return pad_or_truncate(notice, width, glyphs.ellipsis);
        }

        let visible = self.visible_indices_for_locale(locale);
        if self.mode == OptionMenuMode::Search || visible.is_empty() {
            let cursor = if self.mode == OptionMenuMode::Search {
                glyphs.search_cursor
            } else {
                ""
            };
            let suffix = format!("{cursor} ({})", visible.len());
            let line = format_search_line("/", &self.filter_query, &suffix, width, glyphs.ellipsis);
            return pad_or_truncate(&line, width, glyphs.ellipsis);
        }

        let sel_pos = visible
            .iter()
            .position(|&idx| idx == self.selected)
            .unwrap_or(0);
        let item = &TOGGLE_MENU_ITEMS[visible[sel_pos]];
        let title = Self::item_human_title_localized(item.action, locale);
        let left = match current {
            Some(opts) => format!(
                "{title}: {}",
                opts.option_display_value(item.action, locale)
            ),
            None => title.to_string(),
        };
        let right = fmt2(
            cat.chrome.of_total_parens,
            &(sel_pos + 1).to_string(),
            &visible.len().to_string(),
        );

        let left_w = display_width_graphemes(&left);
        let right_w = display_width_graphemes(&right);
        if left_w + 1 + right_w > width {
            return pad_or_truncate(&left, width, glyphs.ellipsis);
        }
        let padding = width.saturating_sub(left_w + right_w);
        format!("{left}{}{right}", " ".repeat(padding))
    }

    /// Returns a clear, Title-Case human label for a menu action.
    #[must_use]
    pub const fn item_human_title(action: MenuAction) -> &'static str {
        Self::item_human_title_localized(action, Locale::En)
    }

    /// Returns the localized human label for a menu action.
    #[must_use]
    pub(crate) const fn item_human_title_localized(
        action: MenuAction,
        locale: Locale,
    ) -> &'static str {
        let cat = catalog(locale);
        match action {
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                cat.options.entries.get(id).title
            }
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                cat.options.diff_context_title
            }
            MenuAction::ResetAll => cat.options.reset_all_title,
        }
    }

    /// Returns the localized description string for a menu action.
    #[must_use]
    pub(crate) const fn item_description_localized(
        action: MenuAction,
        locale: Locale,
    ) -> &'static str {
        let cat = catalog(locale);
        match action {
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                cat.options.entries.get(id).desc
            }
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                cat.options.diff_context_desc
            }
            MenuAction::ResetAll => cat.options.reset_all_desc,
        }
    }

    /// Returns the count of menu items belonging to `cat` (`None` = all items).
    #[must_use]
    pub fn category_count(cat: Option<OptionCategory>) -> usize {
        match cat {
            None => TOGGLE_MENU_ITEMS.len(),
            Some(c) => (0..TOGGLE_MENU_ITEMS.len())
                .filter(|&i| Self::item_category(i) == c)
                .count(),
        }
    }

    /// Returns the exact row height of the interactive Options & Config drawer
    /// for a given `max_rows` budget using `self.locale`.
    #[must_use]
    pub fn panel_height(&self, width: usize, max_rows: usize) -> usize {
        self.panel_height_for_locale(width, max_rows, self.locale)
    }

    /// Returns the exact row height of the interactive Options & Config drawer
    /// for a given `max_rows` budget. Height stays constant across every tab and search query.
    #[must_use]
    pub fn panel_height_for_locale(&self, width: usize, max_rows: usize, _locale: Locale) -> usize {
        if width < Self::MIN_DRAWER_WIDTH || max_rows < Self::CHROME_ROWS + 1 {
            return 1;
        }
        max_rows
    }

    /// Builds the combined Language notice (session override and/or pending restart).
    pub(crate) fn language_notice(
        current: &ViewOptions,
        cat: &crate::i18n::Catalog,
    ) -> Option<String> {
        let locale = current.locale();
        let override_hint = match current.active_locale_source() {
            LocaleSource::Cli => Some(fmt1(
                cat.options.lang_session_override_cli,
                locale.native_name(),
            )),
            LocaleSource::Env => Some(fmt1(
                cat.options.lang_session_override_env,
                locale.native_name(),
            )),
            LocaleSource::Config => None,
        };
        let pending_restart = current.has_pending_language_change();
        match (override_hint, pending_restart) {
            (Some(ov), true) => Some(format!("{ov}; {}", cat.options.lang_restart_hint)),
            (Some(ov), false) => Some(ov),
            (None, true) => Some(cat.options.lang_restart_hint.to_string()),
            (None, false) => None,
        }
    }

    /// Renders the Options & Config drawer directly onto `canvas`
    /// starting at row `start_y` (occupying [`Self::panel_height`] rows).
    pub fn render_panel_to_canvas(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        start_y: usize,
        current: &ViewOptions,
        saved_baseline: &ViewOptions,
        max_rows: usize,
    ) {
        self.render_panel_to_canvas_with_disk(
            canvas,
            start_y,
            current,
            current,
            saved_baseline,
            max_rows,
        );
    }

    /// Renders the Options & Config drawer, comparing unsaved markers against `disk_current`
    /// (so ephemeral CLI overrides such as `--read-only` do not display false unsaved markers)
    /// while rendering live `current` values.
    #[allow(clippy::too_many_arguments)]
    pub fn render_panel_to_canvas_with_disk(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        start_y: usize,
        current: &ViewOptions,
        disk_current: &ViewOptions,
        saved_baseline: &ViewOptions,
        max_rows: usize,
    ) {
        let _ = self.render_panel_to_canvas_with_disk_recording(
            canvas,
            start_y,
            current,
            disk_current,
            saved_baseline,
            max_rows,
        );
    }

    /// Renders the Options & Config drawer (or its single-line compact fallback) while
    /// recording exact painted hit-test geometry in [`DrawerLayout`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_panel_to_canvas_with_disk_recording(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        start_y: usize,
        current: &ViewOptions,
        disk_current: &ViewOptions,
        saved_baseline: &ViewOptions,
        max_rows: usize,
    ) -> DrawerLayout {
        let width = canvas.width();
        let palette = current.ui_palette();
        let locale = current.locale();
        let cat = catalog(locale);
        let glyphs = PanelGlyphs::for_graphics(current.line_graphics);

        if width < Self::MIN_DRAWER_WIDTH || max_rows < Self::CHROME_ROWS + 1 {
            return self.render_compact_line_to_canvas_recording(
                canvas, start_y, current, cat, &palette, &glyphs,
            );
        }

        let styles = PanelStyles::resolve(current.no_color, &palette);
        let visible = self.visible_indices_for_locale(locale);
        let list_rows = max_rows.saturating_sub(Self::CHROME_ROWS).max(1);
        let sel_pos = visible
            .iter()
            .position(|&idx| idx == self.selected)
            .unwrap_or(0);
        let effective_selected = visible.get(sel_pos).copied();

        let mut layout = DrawerLayout {
            start_y: u16::try_from(start_y).unwrap_or(u16::MAX),
            height: u16::try_from(max_rows).unwrap_or(u16::MAX),
            width: u16::try_from(width).unwrap_or(u16::MAX),
            is_compact_fallback: false,
            mode: self.mode.clone(),
            has_notice: self.notice.is_some(),
            has_filter: !self.filter_query.trim().is_empty(),
            category: self.category,
            scroll_top: self.cursor.scroll_offset(),
            tab_row_y: Some(u16::try_from(start_y + 1).unwrap_or(u16::MAX)),
            tabs: Vec::with_capacity(5),
            search_bar_span: None,
            list_start_y: u16::try_from(start_y + 2).unwrap_or(u16::MAX),
            list_rows: u16::try_from(list_rows).unwrap_or(u16::MAX),
            rows: Vec::with_capacity(list_rows),
            scrollbar: None,
            footer_y: u16::try_from(start_y + 3 + list_rows).unwrap_or(u16::MAX),
            footer_controls: Vec::new(),
            compact_item_idx: None,
            compact_value_span: None,
        };

        Self::render_panel_header(
            canvas,
            start_y,
            cat,
            &styles,
            &glyphs,
            disk_current,
            saved_baseline,
        );
        self.render_panel_tabs_or_search(canvas, start_y + 1, cat, &styles, &glyphs, &mut layout);
        self.render_panel_rows(
            canvas,
            start_y + 2,
            list_rows,
            cat,
            &styles,
            &glyphs,
            &visible,
            sel_pos,
            effective_selected,
            current,
            disk_current,
            saved_baseline,
            &mut layout,
        );
        Self::render_panel_description(
            canvas,
            start_y + 2 + list_rows,
            cat,
            &styles,
            &glyphs,
            effective_selected,
            current,
        );
        self.render_panel_footer(
            canvas,
            start_y + 3 + list_rows,
            cat,
            &styles,
            &glyphs,
            &mut layout,
        );
        layout
    }

    fn render_compact_line_to_canvas_recording(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        start_y: usize,
        current: &ViewOptions,
        cat: &crate::i18n::Catalog,
        palette: &crate::ui_theme::UiPalette,
        glyphs: &PanelGlyphs,
    ) -> DrawerLayout {
        use crate::canvas::{CellAttrs, Style};

        let width = canvas.width();
        let locale = current.locale();
        let st = if current.no_color {
            Style::attrs_only(CellAttrs::REVERSE)
        } else {
            palette.status_bar
        };
        canvas.fill_row(start_y, st);

        let mut layout = DrawerLayout {
            start_y: u16::try_from(start_y).unwrap_or(u16::MAX),
            height: 1,
            width: u16::try_from(width).unwrap_or(u16::MAX),
            is_compact_fallback: true,
            mode: self.mode.clone(),
            has_notice: self.notice.is_some(),
            has_filter: !self.filter_query.trim().is_empty(),
            category: self.category,
            scroll_top: self.cursor.scroll_offset(),
            tab_row_y: None,
            tabs: Vec::new(),
            search_bar_span: None,
            list_start_y: u16::try_from(start_y).unwrap_or(u16::MAX),
            list_rows: 1,
            rows: Vec::new(),
            scrollbar: None,
            footer_y: u16::try_from(start_y).unwrap_or(u16::MAX),
            footer_controls: Vec::new(),
            compact_item_idx: None,
            compact_value_span: None,
        };

        if self.mode == OptionMenuMode::ConfirmResetAll {
            paint_confirm_line_recording(
                canvas,
                0,
                start_y,
                width,
                cat.options.confirm_reset_all,
                glyphs.ellipsis,
                st,
                &mut layout.footer_controls,
            );
            return layout;
        }

        if let Some(ref notice) = self.notice {
            let shown = truncate_with_ellipsis(notice, width, glyphs.ellipsis);
            canvas.put_str(0, start_y, &shown, st);
            return layout;
        }

        let visible = self.visible_indices_for_locale(locale);
        if self.mode == OptionMenuMode::Search || visible.is_empty() {
            let line = self.render_line_with_options(width, current);
            canvas.put_str(0, start_y, &line, st);
            return layout;
        }

        let sel_pos = visible
            .iter()
            .position(|&idx| idx == self.selected)
            .unwrap_or(0);
        let item_idx = visible[sel_pos];
        let item = &TOGGLE_MENU_ITEMS[item_idx];
        let title = Self::item_human_title_localized(item.action, locale);
        let val_raw = current.option_display_value(item.action, locale);
        let prefix = format!("{title}: ");
        let left = format!("{prefix}{val_raw}");
        let right = fmt2(
            cat.chrome.of_total_parens,
            &(sel_pos + 1).to_string(),
            &visible.len().to_string(),
        );
        let left_w = display_width_graphemes(&left);
        let right_w = display_width_graphemes(&right);

        layout.compact_item_idx = Some(item_idx);
        if left_w <= width {
            let prefix_w = canvas.put_str(0, start_y, &prefix, st);
            let val_w = canvas.put_str(prefix_w, start_y, &val_raw, st);
            if val_w > 0 {
                layout.compact_value_span = Some(ColSpan {
                    start: u16::try_from(prefix_w).unwrap_or(u16::MAX),
                    end: u16::try_from(prefix_w + val_w).unwrap_or(u16::MAX),
                });
            }
            if left_w + 1 + right_w <= width {
                canvas.put_str(width - right_w, start_y, &right, st);
            }
        } else {
            // Left text had to be truncated: display it faithfully and refuse value clicks
            // because the displayed value is clipped or hidden.
            let shown = truncate_with_ellipsis(&left, width, glyphs.ellipsis);
            canvas.put_str(0, start_y, &shown, st);
        }

        layout
    }

    #[allow(clippy::too_many_arguments)]
    fn render_panel_header(
        canvas: &mut crate::canvas::Canvas<'_>,
        y: usize,
        cat: &crate::i18n::Catalog,
        styles: &PanelStyles,
        glyphs: &PanelGlyphs,
        disk_current: &ViewOptions,
        saved_baseline: &ViewOptions,
    ) {
        let width = canvas.width();
        canvas.fill_row(y, styles.header);
        let hcol = canvas.put_str(0, y, cat.options.panel_title, styles.header);

        let unsaved_count = disk_current.count_modified_from(saved_baseline);
        if unsaved_count > 0 {
            let badge_text = fmt1(cat.options.badge_unsaved, &unsaved_count.to_string());
            let badge = format!(" {} {} ", glyphs.unsaved, badge_text);
            let badge_w = display_width_graphemes(&badge);
            if hcol + badge_w <= width {
                canvas.put_str(width - badge_w, y, &badge, styles.header);
            }
        }
    }

    fn render_panel_tabs_or_search(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        y: usize,
        cat: &crate::i18n::Catalog,
        styles: &PanelStyles,
        glyphs: &PanelGlyphs,
        layout: &mut DrawerLayout,
    ) {
        let width = canvas.width();
        canvas.fill_row(y, styles.tab_bar);

        let is_searching =
            self.mode == OptionMenuMode::Search || !self.filter_query.trim().is_empty();
        if is_searching {
            let shown = if self.mode == OptionMenuMode::Search {
                format_search_line(
                    " /",
                    &self.filter_query,
                    glyphs.search_cursor,
                    width,
                    glyphs.ellipsis,
                )
            } else {
                let field = format!(" /{}", self.filter_query);
                truncate_with_ellipsis(&field, width, glyphs.ellipsis).into_owned()
            };
            canvas.put_str(0, y, &shown, styles.tab_bar);
            layout.search_bar_span = Some(ColSpan {
                start: 0,
                end: u16::try_from(width).unwrap_or(u16::MAX),
            });
            return;
        }

        let tab_specs = [
            (
                Some(OptionCategory::Appearance),
                1u8,
                cat.options.category_label(OptionCategory::Appearance),
            ),
            (
                Some(OptionCategory::Diff),
                2u8,
                cat.options.category_label(OptionCategory::Diff),
            ),
            (
                Some(OptionCategory::History),
                3u8,
                cat.options.category_label(OptionCategory::History),
            ),
            (
                Some(OptionCategory::Files),
                4u8,
                cat.options.category_label(OptionCategory::Files),
            ),
            (None, 5u8, cat.options.cat_all),
        ];

        let full_labels: [String; 5] =
            std::array::from_fn(|i| format!(" {} {} ", tab_specs[i].1, tab_specs[i].2));
        let full_w: usize = full_labels.iter().map(|s| display_width_graphemes(s)).sum();

        let mut col = 0usize;
        if full_w <= width {
            for (i, &(cat_opt, num, _)) in tab_specs.iter().enumerate() {
                let st = if self.category == cat_opt {
                    styles.tab_active
                } else {
                    styles.tab_bar
                };
                let start = col;
                col += canvas.put_str(col, y, &full_labels[i], st);
                if col > start {
                    layout.tabs.push(DrawerTabHit {
                        tab: num,
                        span: ColSpan {
                            start: u16::try_from(start).unwrap_or(u16::MAX),
                            end: u16::try_from(col).unwrap_or(u16::MAX),
                        },
                    });
                }
            }
        } else {
            // Narrow fallback: shrink inactive tabs to their digit, keep active tab's label.
            let inactive_total: usize = tab_specs
                .iter()
                .filter(|&&(cat_opt, _, _)| self.category != cat_opt)
                .count()
                * 3; // " N "
            let active_budget = width.saturating_sub(inactive_total).max(3);
            for (i, &(cat_opt, num, _)) in tab_specs.iter().enumerate() {
                if col >= width {
                    break;
                }
                let start = col;
                if self.category == cat_opt {
                    let shown = truncate_with_ellipsis(
                        &full_labels[i],
                        active_budget.min(width - col),
                        glyphs.ellipsis,
                    );
                    col += canvas.put_str(col, y, &shown, styles.tab_active);
                } else {
                    let short = format!(" {num} ");
                    col += canvas.put_str_max(col, y, &short, width - col, styles.tab_bar);
                }
                if col > start {
                    layout.tabs.push(DrawerTabHit {
                        tab: num,
                        span: ColSpan {
                            start: u16::try_from(start).unwrap_or(u16::MAX),
                            end: u16::try_from(col).unwrap_or(u16::MAX),
                        },
                    });
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_panel_rows(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        list_start_y: usize,
        list_rows: usize,
        cat: &crate::i18n::Catalog,
        styles: &PanelStyles,
        glyphs: &PanelGlyphs,
        visible: &[usize],
        sel_pos: usize,
        effective_selected: Option<usize>,
        current: &ViewOptions,
        disk_current: &ViewOptions,
        saved_baseline: &ViewOptions,
        layout: &mut DrawerLayout,
    ) {
        use crate::canvas::CellAttrs;

        let width = canvas.width();
        let locale = current.locale();

        if visible.is_empty() {
            for row_i in 0..list_rows {
                canvas.fill_row(list_start_y + row_i, styles.row_normal);
            }
            let empty_msg = format!("   {}", fmt1(cat.options.filter_empty, &self.filter_query));
            let shown = truncate_with_ellipsis(&empty_msg, width, glyphs.ellipsis);
            canvas.put_str(
                0,
                list_start_y,
                &shown,
                styles.row_normal.add_attrs(CellAttrs::DIM),
            );
            return;
        }

        let max_scroll = visible.len().saturating_sub(list_rows);
        let mut scroll_top = self.cursor.scroll_offset().min(max_scroll);
        if sel_pos < scroll_top {
            scroll_top = sel_pos;
        } else if sel_pos >= scroll_top + list_rows {
            scroll_top = (sel_pos + 1 - list_rows).min(max_scroll);
        }
        layout.scroll_top = scroll_top;

        let total_vis = visible.len().max(1);
        let thumb_size = ((list_rows * list_rows) / total_vis).clamp(1, list_rows);
        let thumb_start = (scroll_top * list_rows.saturating_sub(thumb_size))
            .checked_div(max_scroll)
            .unwrap_or(0);

        let usable_w = width.saturating_sub(1);
        if total_vis > list_rows {
            layout.scrollbar = Some(DrawerScrollbarHit {
                col: u16::try_from(usable_w).unwrap_or(u16::MAX),
                start_y: u16::try_from(list_start_y).unwrap_or(u16::MAX),
                height: u16::try_from(list_rows).unwrap_or(u16::MAX),
                thumb_start: u16::try_from(thumb_start).unwrap_or(u16::MAX),
                thumb_size: u16::try_from(thumb_size).unwrap_or(u16::MAX),
                total_items: visible.len(),
                scroll_top,
            });
        }

        let name_col_w = if width >= 56 {
            26
        } else {
            (usable_w.saturating_sub(6) * 55 / 100).clamp(10, 26)
        };

        for row_i in 0..list_rows {
            let y = list_start_y + row_i;
            let Some(&item_idx) = visible.get(scroll_top + row_i) else {
                canvas.fill_row(y, styles.row_normal);
                continue;
            };
            let item = &TOGGLE_MENU_ITEMS[item_idx];
            let is_selected = Some(item_idx) == effective_selected;
            let is_unsaved = disk_current.option_differs_from(saved_baseline, item.action);

            let base = if is_selected {
                styles.row_selected
            } else {
                styles.row_normal
            };
            canvas.fill_row(y, base);

            // Columns 0..5: cursor + unsaved marker
            let mut col = if is_selected {
                let mut c = canvas.put_char(0, y, ' ', base);
                c += canvas.put_char(c, y, glyphs.cursor, base);
                c += canvas.put_char(c, y, ' ', base);
                c += canvas.put_char(c, y, if is_unsaved { glyphs.unsaved } else { ' ' }, base);
                c + canvas.put_char(c, y, ' ', base)
            } else {
                let mut c = canvas.put_str(0, y, "   ", base);
                if is_unsaved {
                    c += canvas.put_char(c, y, glyphs.unsaved, styles.row_unsaved);
                } else {
                    c += canvas.put_char(c, y, ' ', base);
                }
                c + canvas.put_char(c, y, ' ', base)
            };

            // Name column
            let human_title = Self::item_human_title_localized(item.action, locale);
            let title_style = if is_selected {
                base
            } else if is_unsaved {
                styles.row_unsaved
            } else {
                base
            };
            let title_budget = name_col_w.min(usable_w.saturating_sub(col));
            let title_disp = truncate_with_ellipsis(human_title, title_budget, glyphs.ellipsis);
            col += canvas.put_str_padded(col, y, &title_disp, title_budget, title_style);
            let label_span = ColSpan {
                start: 0,
                end: u16::try_from(col).unwrap_or(u16::MAX),
            };

            // Value column (2-col arrow slot reserved on every row so values never shift sideways)
            let val_avail = usable_w.saturating_sub(col);
            let val_raw = current.option_display_value(item.action, locale);
            let mut left_arrow = None;
            let mut value_span = None;
            let mut right_arrow = None;
            if is_selected {
                if val_avail >= 5 {
                    let val_disp = truncate_with_ellipsis(&val_raw, val_avail - 4, glyphs.ellipsis);
                    let l_start = col;
                    let l_w = canvas.put_str_max(
                        col,
                        y,
                        glyphs.arrow_left,
                        usable_w.saturating_sub(col),
                        base,
                    );
                    col += l_w;
                    if l_w > 0 {
                        left_arrow = Some(ColSpan {
                            start: u16::try_from(l_start).unwrap_or(u16::MAX),
                            end: u16::try_from(col).unwrap_or(u16::MAX),
                        });
                    }
                    let v_start = col;
                    let v_w =
                        canvas.put_str_max(col, y, &val_disp, usable_w.saturating_sub(col), base);
                    col += v_w;
                    if v_w > 0 {
                        value_span = Some(ColSpan {
                            start: u16::try_from(v_start).unwrap_or(u16::MAX),
                            end: u16::try_from(col).unwrap_or(u16::MAX),
                        });
                    }
                    let r_start = col;
                    let r_w = canvas.put_str_max(
                        col,
                        y,
                        glyphs.arrow_right,
                        usable_w.saturating_sub(col),
                        base,
                    );
                    if r_w > 0 {
                        right_arrow = Some(ColSpan {
                            start: u16::try_from(r_start).unwrap_or(u16::MAX),
                            end: u16::try_from(r_start + r_w).unwrap_or(u16::MAX),
                        });
                    }
                } else if val_avail > 0 {
                    let val_disp = truncate_with_ellipsis(&val_raw, val_avail, glyphs.ellipsis);
                    let v_start = col;
                    let v_w =
                        canvas.put_str_max(col, y, &val_disp, usable_w.saturating_sub(col), base);
                    if v_w > 0 {
                        value_span = Some(ColSpan {
                            start: u16::try_from(v_start).unwrap_or(u16::MAX),
                            end: u16::try_from(v_start + v_w).unwrap_or(u16::MAX),
                        });
                    }
                }
            } else if val_avail > 2 {
                col += canvas.put_str_max(col, y, "  ", usable_w.saturating_sub(col), base);
                let val_disp = truncate_with_ellipsis(&val_raw, val_avail - 2, glyphs.ellipsis);
                let v_start = col;
                let v_w = canvas.put_str_max(col, y, &val_disp, usable_w.saturating_sub(col), base);
                if v_w > 0 {
                    value_span = Some(ColSpan {
                        start: u16::try_from(v_start).unwrap_or(u16::MAX),
                        end: u16::try_from(v_start + v_w).unwrap_or(u16::MAX),
                    });
                }
            } else if val_avail > 0 {
                let val_disp = truncate_with_ellipsis(&val_raw, val_avail, glyphs.ellipsis);
                let v_start = col;
                let v_w = canvas.put_str_max(col, y, &val_disp, usable_w.saturating_sub(col), base);
                if v_w > 0 {
                    value_span = Some(ColSpan {
                        start: u16::try_from(v_start).unwrap_or(u16::MAX),
                        end: u16::try_from(v_start + v_w).unwrap_or(u16::MAX),
                    });
                }
            }

            layout.rows.push(DrawerRowHit {
                y: u16::try_from(y).unwrap_or(u16::MAX),
                item_idx,
                label_span,
                left_arrow,
                value_span,
                right_arrow,
            });

            // Scrollbar in final column when list overflows
            if total_vis > list_rows {
                let scroll_ch = if row_i >= thumb_start && row_i < thumb_start + thumb_size {
                    glyphs.scroll_thumb
                } else {
                    glyphs.scroll_track
                };
                let scroll_style = if is_selected {
                    base
                } else {
                    base.add_attrs(CellAttrs::DIM)
                };
                canvas.put_char(usable_w, y, scroll_ch, scroll_style);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_panel_description(
        canvas: &mut crate::canvas::Canvas<'_>,
        y: usize,
        cat: &crate::i18n::Catalog,
        styles: &PanelStyles,
        glyphs: &PanelGlyphs,
        effective_selected: Option<usize>,
        current: &ViewOptions,
    ) {
        let width = canvas.width();
        canvas.fill_row(y, styles.desc_bar);
        let Some(item_idx) = effective_selected else {
            return;
        };
        let item = &TOGGLE_MENU_ITEMS[item_idx];
        let desc: Cow<'static, str> = if item.action == MenuAction::Toggle(OptionId::Language) {
            Self::language_notice(current, cat).map_or_else(
                || Cow::Borrowed(cat.options.entries.language.desc),
                Cow::Owned,
            )
        } else {
            Cow::Borrowed(Self::item_description_localized(
                item.action,
                current.locale(),
            ))
        };
        let avail = width.saturating_sub(1);
        let shown = truncate_with_ellipsis(desc.as_ref(), avail, glyphs.ellipsis);
        canvas.put_str(1, y, &shown, styles.desc_bar);
    }

    fn render_panel_footer(
        &self,
        canvas: &mut crate::canvas::Canvas<'_>,
        y: usize,
        cat: &crate::i18n::Catalog,
        styles: &PanelStyles,
        glyphs: &PanelGlyphs,
        layout: &mut DrawerLayout,
    ) {
        let width = canvas.width();
        let avail = width.saturating_sub(1);

        if self.mode == OptionMenuMode::ConfirmResetAll {
            canvas.fill_row(y, styles.notice_bar);
            paint_confirm_line_recording(
                canvas,
                1,
                y,
                avail,
                cat.options.confirm_reset_all,
                glyphs.ellipsis,
                styles.notice_bar,
                &mut layout.footer_controls,
            );
            return;
        }

        if let Some(ref notice) = self.notice {
            canvas.fill_row(y, styles.notice_bar);
            let shown = truncate_with_ellipsis(notice, avail, glyphs.ellipsis);
            canvas.put_str(1, y, &shown, styles.notice_bar);
            return;
        }

        canvas.fill_row(y, styles.footer);
        let (segments, sep) = if self.mode == OptionMenuMode::Search {
            Self::search_footer_segments(cat, glyphs, avail)
        } else {
            Self::browse_footer_segments(cat, glyphs, avail)
        };

        let mut col = 1usize;
        let max_col = 1 + avail;
        let sep_w = display_width_graphemes(sep);
        let joined_w: usize = segments
            .iter()
            .enumerate()
            .map(|(idx, (_, text))| display_width_graphemes(text) + if idx > 0 { sep_w } else { 0 })
            .sum();

        if joined_w <= avail {
            for (idx, (ctrl, text)) in segments.iter().enumerate() {
                if idx > 0 {
                    col += canvas.put_str(col, y, sep, styles.footer);
                }
                let start = col;
                col += canvas.put_str(col, y, text, styles.footer);
                if let Some(control) = *ctrl
                    && col > start
                {
                    layout.footer_controls.push(DrawerFooterControlHit {
                        control,
                        span: ColSpan {
                            start: u16::try_from(start).unwrap_or(u16::MAX),
                            end: u16::try_from(col).unwrap_or(u16::MAX),
                        },
                    });
                }
            }
        } else {
            // Line overflows `avail`: paint exact truncated line with ellipsis, and record ONLY
            // controls that appeared completely before truncation.
            let full_line = segments
                .iter()
                .map(|(_, text)| text.as_str())
                .collect::<Vec<_>>()
                .join(sep);
            let shown = truncate_with_ellipsis(&full_line, avail, glyphs.ellipsis);
            canvas.put_str(1, y, &shown, styles.footer);
            let ew = display_width_graphemes(glyphs.ellipsis);
            let unclipped_end = 1 + avail.saturating_sub(ew);
            for (idx, (ctrl, text)) in segments.iter().enumerate() {
                if idx > 0 {
                    col += sep_w;
                }
                let item_w = display_width_graphemes(text);
                let start = col;
                let end = col + item_w;
                if let Some(control) = *ctrl
                    && end <= unclipped_end
                    && end <= max_col
                    && end > start
                {
                    layout.footer_controls.push(DrawerFooterControlHit {
                        control,
                        span: ColSpan {
                            start: u16::try_from(start).unwrap_or(u16::MAX),
                            end: u16::try_from(end).unwrap_or(u16::MAX),
                        },
                    });
                }
                col = end;
            }
        }
    }

    fn browse_footer_segments(
        cat: &crate::i18n::Catalog,
        glyphs: &PanelGlyphs,
        max_w: usize,
    ) -> (Vec<(Option<DrawerFooterControl>, String)>, &'static str) {
        const SUBSETS: &[&[usize]] = &[
            &[0, 1, 2, 3, 4, 5],
            &[0, 1, 2, 3, 5],
            &[0, 1, 3, 5],
            &[1, 3, 5],
            &[3, 5],
        ];
        let all_pairs = [
            (None, glyphs.key_move, cat.options.hint_move),
            (None, glyphs.key_change, cat.options.hint_change),
            (
                Some(DrawerFooterControl::Search),
                "/",
                cat.options.hint_search,
            ),
            (Some(DrawerFooterControl::Save), "p", cat.options.hint_save),
            (
                Some(DrawerFooterControl::Reset),
                "r",
                cat.options.hint_reset,
            ),
            (
                Some(DrawerFooterControl::Close),
                "q",
                cat.options.hint_close,
            ),
        ];
        for &subset in SUBSETS {
            let segs: Vec<(Option<DrawerFooterControl>, String)> = subset
                .iter()
                .map(|&i| {
                    (
                        all_pairs[i].0,
                        format!("{} {}", all_pairs[i].1, all_pairs[i].2),
                    )
                })
                .collect();
            let total_w: usize = segs
                .iter()
                .enumerate()
                .map(|(idx, (_, s))| display_width_graphemes(s) + if idx > 0 { 3 } else { 0 })
                .sum();
            if total_w <= max_w {
                return (segs, "   ");
            }
        }
        (
            vec![
                (
                    Some(DrawerFooterControl::Save),
                    format!("p {}", cat.options.hint_save),
                ),
                (
                    Some(DrawerFooterControl::Close),
                    format!("q {}", cat.options.hint_close),
                ),
            ],
            "  ",
        )
    }

    fn search_footer_segments(
        cat: &crate::i18n::Catalog,
        glyphs: &PanelGlyphs,
        max_w: usize,
    ) -> (Vec<(Option<DrawerFooterControl>, String)>, &'static str) {
        let full = vec![
            (
                None,
                format!("{} {}", glyphs.key_move, cat.options.hint_move),
            ),
            (
                Some(DrawerFooterControl::Done),
                format!("Enter {}", cat.options.hint_done),
            ),
            (
                Some(DrawerFooterControl::Clear),
                format!("Esc {}", cat.options.hint_clear_search),
            ),
        ];
        let full_w: usize = full
            .iter()
            .enumerate()
            .map(|(idx, (_, s))| display_width_graphemes(s) + if idx > 0 { 3 } else { 0 })
            .sum();
        if full_w <= max_w {
            return (full, "   ");
        }
        (full.into_iter().skip(1).collect(), "   ")
    }

    /// Formats the normal browsing key line from `(key, localized_verb)` pairs, dropping
    /// lower-priority pairs only on narrow widths so `save` and `close` remain visible.
    #[cfg(test)]
    pub(crate) fn format_browse_key_line(
        cat: &crate::i18n::Catalog,
        glyphs: &PanelGlyphs,
        max_w: usize,
    ) -> String {
        // Priority order of subsets from fullest to most compact.
        const SUBSETS: &[&[usize]] = &[
            &[0, 1, 2, 3, 4, 5],
            &[0, 1, 2, 3, 5],
            &[0, 1, 3, 5],
            &[1, 3, 5],
            &[3, 5],
        ];
        let all_pairs = [
            (glyphs.key_move, cat.options.hint_move),
            (glyphs.key_change, cat.options.hint_change),
            ("/", cat.options.hint_search),
            ("p", cat.options.hint_save),
            ("r", cat.options.hint_reset),
            ("q", cat.options.hint_close),
        ];
        for &subset in SUBSETS {
            let joined = subset
                .iter()
                .map(|&i| format!("{} {}", all_pairs[i].0, all_pairs[i].1))
                .collect::<Vec<_>>()
                .join("   ");
            if display_width_graphemes(&joined) <= max_w {
                return joined;
            }
        }
        format!("p {}  q {}", cat.options.hint_save, cat.options.hint_close)
    }

    /// Formats the search-typing key line from `(key, localized_verb)` pairs.
    #[cfg(test)]
    pub(crate) fn format_search_key_line(
        cat: &crate::i18n::Catalog,
        glyphs: &PanelGlyphs,
        max_w: usize,
    ) -> String {
        let full = format!(
            "{} {}   Enter {}   Esc {}",
            glyphs.key_move,
            cat.options.hint_move,
            cat.options.hint_done,
            cat.options.hint_clear_search
        );
        if display_width_graphemes(&full) <= max_w {
            return full;
        }
        format!(
            "Enter {}   Esc {}",
            cat.options.hint_done, cat.options.hint_clear_search
        )
    }

    /// Renders the interactive Options & Config drawer to formatted ANSI lines
    /// via [`Self::render_panel_to_canvas`].
    #[must_use]
    pub fn render_panel_lines(
        &self,
        current: &ViewOptions,
        saved_baseline: &ViewOptions,
        width: usize,
        max_rows: usize,
    ) -> Vec<String> {
        self.render_panel_lines_with_disk(current, current, saved_baseline, width, max_rows)
    }

    /// Renders the interactive Options & Config drawer to formatted ANSI lines
    /// via [`Self::render_panel_to_canvas_with_disk`].
    #[must_use]
    pub fn render_panel_lines_with_disk(
        &self,
        current: &ViewOptions,
        disk_current: &ViewOptions,
        saved_baseline: &ViewOptions,
        width: usize,
        max_rows: usize,
    ) -> Vec<String> {
        let total_rows = self.panel_height_for_locale(width, max_rows, current.locale());
        let mut grid = crate::canvas::ScreenGrid::new(width, total_rows);
        let mut graphemes = crate::canvas::GraphemeTable::new();
        {
            let mut canvas = crate::canvas::Canvas::new(&mut grid, &mut graphemes);
            self.render_panel_to_canvas_with_disk(
                &mut canvas,
                0,
                current,
                disk_current,
                saved_baseline,
                max_rows,
            );
        }
        let mut out = Vec::with_capacity(total_rows);
        let mut spool = Vec::with_capacity(width * 2 + 32);
        for y in 0..total_rows {
            spool.clear();
            if let Some(row) = grid.row(y) {
                crate::canvas::write_row_to_spool(row, &graphemes, y + 1, &mut spool);
            }
            out.push(String::from_utf8_lossy(&spool).into_owned());
        }
        out
    }
}

/// Truncates `text` to at most `max_w` display columns along extended grapheme
/// cluster boundaries, appending `ellipsis` when clipped.
fn truncate_with_ellipsis<'a>(text: &'a str, max_w: usize, ellipsis: &str) -> Cow<'a, str> {
    if display_width_graphemes(text) <= max_w {
        return Cow::Borrowed(text);
    }
    let ew = display_width_graphemes(ellipsis);
    if max_w <= ew {
        return Cow::Borrowed(truncate_graphemes_to_width(text, max_w));
    }
    let prefix = truncate_graphemes_to_width(text, max_w - ew);
    Cow::Owned(format!("{prefix}{ellipsis}"))
}

/// Paints a confirmation prompt within `max_w` columns starting at `(start_col, y)`,
/// recording explicit separate hit spans for `"y"` and `"n"` ONLY when the trailing
/// `" (y/n)"` suffix fits completely without clipping.
#[allow(clippy::too_many_arguments)]
fn paint_confirm_line_recording(
    canvas: &mut crate::canvas::Canvas<'_>,
    start_col: usize,
    y: usize,
    max_w: usize,
    prompt: &str,
    ellipsis: &str,
    style: crate::canvas::Style,
    controls: &mut Vec<DrawerFooterControlHit>,
) {
    const SUFFIX: &str = " (y/n)";
    if let Some(stem) = prompt.strip_suffix(SUFFIX) {
        let prompt_w = display_width_graphemes(prompt);
        let ew = display_width_graphemes(ellipsis);
        let sw = display_width_graphemes(SUFFIX);
        let mut col = start_col;
        if prompt_w <= max_w {
            col += canvas.put_str(col, y, stem, style);
        } else if ew + sw <= max_w {
            let stem_budget = max_w - ew - sw;
            let prefix = truncate_graphemes_to_width(stem, stem_budget).trim_end();
            col += canvas.put_str(col, y, prefix, style);
            col += canvas.put_str(col, y, ellipsis, style);
        } else {
            let shown = truncate_with_ellipsis(prompt, max_w, ellipsis);
            canvas.put_str(start_col, y, &shown, style);
            return;
        }

        col += canvas.put_str(col, y, " (", style);
        let y_start = col;
        let y_w = canvas.put_str(col, y, "y", style);
        col += y_w;
        col += canvas.put_str(col, y, "/", style);
        let n_start = col;
        let n_w = canvas.put_str(col, y, "n", style);
        col += n_w;
        let _ = canvas.put_str(col, y, ")", style);
        if y_w > 0 && n_w > 0 {
            controls.push(DrawerFooterControlHit {
                control: DrawerFooterControl::ConfirmResetYes,
                span: ColSpan {
                    start: u16::try_from(y_start).unwrap_or(u16::MAX),
                    end: u16::try_from(y_start + y_w).unwrap_or(u16::MAX),
                },
            });
            controls.push(DrawerFooterControlHit {
                control: DrawerFooterControl::ConfirmResetNo,
                span: ColSpan {
                    start: u16::try_from(n_start).unwrap_or(u16::MAX),
                    end: u16::try_from(n_start + n_w).unwrap_or(u16::MAX),
                },
            });
        }
        return;
    }

    let shown = format_confirm_line(prompt, max_w, ellipsis);
    canvas.put_str(start_col, y, &shown, style);
}

/// Formats a confirmation prompt within `max_w` display columns, preserving a trailing
/// `" (y/n)"` suffix whenever space allows so narrow terminals never clip the action keys.
fn format_confirm_line(prompt: &str, max_w: usize, ellipsis: &str) -> String {
    const SUFFIX: &str = " (y/n)";
    if display_width_graphemes(prompt) <= max_w {
        return prompt.to_string();
    }
    if let Some(stem) = prompt.strip_suffix(SUFFIX) {
        let ew = display_width_graphemes(ellipsis);
        let sw = display_width_graphemes(SUFFIX);
        if ew + sw <= max_w {
            let stem_budget = max_w - ew - sw;
            let prefix = truncate_graphemes_to_width(stem, stem_budget).trim_end();
            return format!("{prefix}{ellipsis}{SUFFIX}");
        }
    }
    truncate_with_ellipsis(prompt, max_w, ellipsis).into_owned()
}

/// Formats an actively edited search line (`prefix + query + suffix`), scrolling the query
/// horizontally from the left when it exceeds `max_w` so the trailing cursor stays visible.
fn format_search_line(
    prefix: &str,
    query: &str,
    suffix: &str,
    max_w: usize,
    ellipsis: &str,
) -> String {
    let full = format!("{prefix}{query}{suffix}");
    if display_width_graphemes(&full) <= max_w {
        return full;
    }
    let prefix_w = display_width_graphemes(prefix);
    let suffix_w = display_width_graphemes(suffix);
    let ew = display_width_graphemes(ellipsis);
    if prefix_w + ew + suffix_w >= max_w {
        return truncate_with_ellipsis(&full, max_w, ellipsis).into_owned();
    }
    let query_budget = max_w - prefix_w - ew - suffix_w;
    let tail = truncate_graphemes_tail_to_width(query, query_budget);
    format!("{prefix}{ellipsis}{tail}{suffix}")
}

fn pad_or_truncate(text: &str, width: usize, ellipsis: &str) -> String {
    let shown = truncate_with_ellipsis(text, width, ellipsis);
    let w = display_width_graphemes(&shown);
    if w >= width {
        shown.into_owned()
    } else {
        format!("{shown}{}", " ".repeat(width - w))
    }
}

/// Chrome glyphs for the Options & Config drawer (Unicode vs ASCII fallback).
pub(crate) struct PanelGlyphs {
    pub cursor: char,
    pub unsaved: char,
    pub arrow_left: &'static str,
    pub arrow_right: &'static str,
    pub scroll_thumb: char,
    pub scroll_track: char,
    pub search_cursor: &'static str,
    pub ellipsis: &'static str,
    pub key_move: &'static str,
    pub key_change: &'static str,
}

impl PanelGlyphs {
    pub(crate) const fn for_graphics(graphics: LineGraphics) -> Self {
        match graphics {
            LineGraphics::Ascii => Self {
                cursor: '>',
                unsaved: '*',
                arrow_left: "< ",
                arrow_right: " >",
                scroll_thumb: '#',
                scroll_track: '|',
                search_cursor: "_",
                ellipsis: "...",
                key_move: "j/k",
                key_change: "h/l",
            },
            LineGraphics::Utf8 => Self {
                cursor: '▸',
                unsaved: '●',
                arrow_left: "◀ ",
                arrow_right: " ▶",
                scroll_thumb: '┃',
                scroll_track: '│',
                search_cursor: "█",
                ellipsis: "…",
                key_move: "↑↓",
                key_change: "←→",
            },
        }
    }
}

/// Resolved semantic styles for rendering the interactive Options & Config drawer.
struct PanelStyles {
    header: crate::canvas::Style,
    tab_bar: crate::canvas::Style,
    tab_active: crate::canvas::Style,
    row_selected: crate::canvas::Style,
    row_normal: crate::canvas::Style,
    row_unsaved: crate::canvas::Style,
    desc_bar: crate::canvas::Style,
    footer: crate::canvas::Style,
    notice_bar: crate::canvas::Style,
}

impl PanelStyles {
    fn resolve(no_color: bool, palette: &crate::ui_theme::UiPalette) -> Self {
        use crate::canvas::{CellAttrs, Color, Style};

        let row_normal = if no_color {
            Style::default()
        } else {
            palette.drawer_row_normal
        };
        let is_default_theme = palette.id == tigrs_core::config_enums::UiThemeId::Default;
        let calm_band = if no_color || is_default_theme {
            row_normal
        } else {
            palette.drawer_bar
        };

        Self {
            header: if no_color {
                Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
            } else {
                palette.drawer_header
            },
            tab_bar: calm_band,
            tab_active: if no_color {
                Style::attrs_only(CellAttrs::BOLD | CellAttrs::UNDERLINE)
            } else if is_default_theme {
                Style::fg_bg(Color::Black, Color::Cyan, CellAttrs::BOLD)
            } else {
                palette.drawer_row_selected.add_attrs(CellAttrs::UNDERLINE)
            },
            row_selected: if no_color {
                Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
            } else {
                palette.drawer_row_selected
            },
            row_normal,
            row_unsaved: if no_color {
                Style::attrs_only(CellAttrs::BOLD)
            } else {
                palette.drawer_row_unsaved.add_attrs(CellAttrs::BOLD)
            },
            desc_bar: calm_band,
            footer: if no_color {
                Style::attrs_only(CellAttrs::REVERSE)
            } else if is_default_theme {
                palette.drawer_footer
            } else {
                calm_band
            },
            notice_bar: if no_color || is_default_theme {
                Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
            } else {
                palette.drawer_footer
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::layout::ViewKind;
    use crate::options::ViewOptions;

    #[test]
    fn test_option_menu_state_navigation_and_category_filtering() {
        let mut menu = OptionMenuState::new();
        assert_eq!(menu.category, None);
        let all_len = menu.visible_indices().len();
        assert_eq!(
            all_len, 46,
            "All 46 options must be present in TOGGLE_MENU_ITEMS"
        );

        menu.next();
        assert_eq!(menu.selected, 1);
        menu.prev();
        assert_eq!(menu.selected, 0);

        // Jump to last ('G') and first ('g')
        menu.last();
        assert_eq!(menu.selected, 45);
        menu.first();
        assert_eq!(menu.selected, 0);

        // Cycle category tabs forward: None -> 1:Appearance -> 2:Diff -> 3:History -> 4:Files -> 5:All
        menu.next_category_tab();
        assert_eq!(menu.category, Some(OptionCategory::Appearance));
        assert_eq!(menu.visible_indices().len(), 9);

        // Direct category selection (2 = Diff & Code)
        menu.set_category_tab(2);
        assert_eq!(menu.category, Some(OptionCategory::Diff));
        let diff_indices = menu.visible_indices();
        assert_eq!(diff_indices.len(), 13);
        assert!(
            diff_indices
                .iter()
                .any(|&i| TOGGLE_MENU_ITEMS[i].action
                    == MenuAction::Toggle(OptionId::DiffStickyHeader)),
            "Diff category must include diff-sticky-header"
        );
        assert!(
            diff_indices
                .iter()
                .any(|&i| TOGGLE_MENU_ITEMS[i].action == MenuAction::Toggle(OptionId::DiffHints)),
            "Diff category must include diff-hints"
        );
        assert!(
            diff_indices.iter().any(|&i| TOGGLE_MENU_ITEMS[i].action
                == MenuAction::Toggle(OptionId::DiffCollapseGenerated)),
            "Diff category must include diff-collapse-generated"
        );

        // Verify the 5 dependent options sit directly under their parent.
        let pos_of = |id: OptionId| {
            TOGGLE_MENU_ITEMS
                .iter()
                .position(|it| it.action == MenuAction::Toggle(id))
                .expect("option present")
        };
        assert_eq!(
            pos_of(OptionId::DiffHints),
            pos_of(OptionId::DiffPresentation) + 1
        );
        assert_eq!(
            pos_of(OptionId::WordDiffPairing),
            pos_of(OptionId::WordDiff) + 1
        );
        assert_eq!(pos_of(OptionId::MainDateHeat), pos_of(OptionId::Date) + 1);
        assert_eq!(
            pos_of(OptionId::MainAuthorColor),
            pos_of(OptionId::Author) + 1
        );
        assert_eq!(pos_of(OptionId::MainUniquePrefix), pos_of(OptionId::Id) + 1);

        // Context-aware opening per active view
        let diff_menu = OptionMenuState::for_view(Some(ViewKind::Diff));
        assert_eq!(diff_menu.category, Some(OptionCategory::Diff));
        let main_menu = OptionMenuState::for_view(Some(ViewKind::Main));
        assert_eq!(main_menu.category, Some(OptionCategory::History));
        let status_menu = OptionMenuState::for_view(Some(ViewKind::Status));
        assert_eq!(status_menu.category, Some(OptionCategory::Files));
        let help_menu = OptionMenuState::for_view(Some(ViewKind::Help));
        assert_eq!(help_menu.category, Some(OptionCategory::Appearance));

        // Inline '/' search filtering across all 45 options
        menu.filter_query = "wrap".to_string();
        menu.sync_selection_to_visible();
        let filtered = menu.visible_indices();
        assert!(
            filtered
                .iter()
                .any(|&i| TOGGLE_MENU_ITEMS[i].action == MenuAction::Toggle(OptionId::WrapLines)),
            "Search filter 'wrap' must match wrap-lines"
        );
    }

    #[test]
    fn test_render_panel_lines_shows_minimal_layout_description_and_unsaved_state() {
        let mut menu = OptionMenuState::new();
        menu.set_category_tab(2); // 2 Diff & Code

        let baseline = ViewOptions::default();
        let mut current = baseline.clone();
        current.diff_sticky_header = false; // 1 unsaved change vs baseline

        let lines = menu.render_panel_lines(&current, &baseline, 80, 14);
        assert_eq!(lines.len(), 14);
        let mut term = crate::headless::HeadlessTerminal::new(80, lines.len() as u16);
        for line in &lines {
            use std::io::Write as _;
            term.write_all(line.as_bytes()).unwrap();
        }
        let joined = term.screen_text();

        assert!(
            joined.contains("Options & Config") && joined.contains("● 1 unsaved"),
            "Header must show title and unsaved count, got:\n{joined}"
        );
        assert!(
            joined.contains(" 2 Diff & Code "),
            "Tab bar must show active tab cleanly, got:\n{joined}"
        );
        assert!(
            joined.contains("◀ unified ▶"),
            "Focused option must show plain value with arrows, got:\n{joined}"
        );
        assert!(
            joined.contains("Off") && joined.contains("On"),
            "Booleans must render as plain On/Off words, got:\n{joined}"
        );
        assert!(
            !joined.contains("TOML:") && !joined.contains(":set ") && !joined.contains("● ON"),
            "Removed chrome (:set, TOML, boolean pills) must not appear, got:\n{joined}"
        );
        // Active tab highlight in Default theme
        let (tab_x, tab_y) = term.find_text(" 2 Diff & Code ").unwrap();
        let tab_cell = term.cell(tab_x + 1, tab_y).unwrap();
        assert_eq!(tab_cell.fg, Some(crate::canvas::Color::Black));
        assert_eq!(tab_cell.bg, Some(crate::canvas::Color::Cyan));
        assert!(tab_cell.attrs.contains(crate::canvas::CellAttrs::BOLD));
        // Full description line and key hint line at the bottom
        let desc_line = term.line_text(12);
        assert!(
            desc_line.contains("Compare old and new files in unified or side-by-side panes"),
            "Description line must hold full description: {desc_line:?}"
        );
        let key_line = term.line_text(13);
        assert!(
            key_line.contains("p save") && key_line.contains("q close"),
            "Key line must show save and close at 80 cols: {key_line:?}"
        );
    }

    #[test]
    fn test_option_menu_fixed_height_high_contrast_theme_and_ascii_markers() {
        let mut menu = OptionMenuState::new();
        let baseline = ViewOptions::default();

        // Same height on every tab, with 1 search match, and with 0 matches.
        for tab in 1..=5 {
            menu.set_category_tab(tab);
            assert_eq!(menu.panel_height(80, 14), 14);
            assert_eq!(menu.panel_height(120, 24), 24);
        }
        menu.filter_query = "wrap-lines".to_string();
        assert_eq!(menu.visible_indices().len(), 1);
        assert_eq!(menu.panel_height(80, 14), 14);
        menu.filter_query = "zzz_no_match".to_string();
        assert_eq!(menu.visible_indices().len(), 0);
        assert_eq!(menu.panel_height(80, 14), 14);

        // high-contrast-light is not truncated at 80 cols.
        menu.set_category_tab(1);
        let hc_opts = ViewOptions {
            ui_theme: tigrs_core::UiThemeId::HighContrastLight,
            ..ViewOptions::default()
        };
        let lines = menu.render_panel_lines(&hc_opts, &baseline, 80, 14);
        let mut term = crate::headless::HeadlessTerminal::new(80, 14);
        for line in &lines {
            use std::io::Write as _;
            term.write_all(line.as_bytes()).unwrap();
        }
        assert!(
            term.screen_text().contains("◀ high-contrast-light ▶"),
            "high-contrast-light must fit uncut at 80 cols:\n{}",
            term.screen_text()
        );

        // With line_graphics = ascii, every chrome marker, arrow, cursor, and scrollbar cell is ASCII.
        menu.set_category_tab(3); // History (17 items -> scrollbar visible in 10 list rows)
        let ascii_opts = ViewOptions {
            line_graphics: LineGraphics::Ascii,
            commit_id: true, // unsaved change -> '*' marker in header & row
            ..ViewOptions::default()
        };
        let ascii_lines = menu.render_panel_lines(&ascii_opts, &baseline, 80, 14);
        let mut aterm = crate::headless::HeadlessTerminal::new(80, 14);
        for line in &ascii_lines {
            use std::io::Write as _;
            aterm.write_all(line.as_bytes()).unwrap();
        }
        let text = aterm.screen_text();
        assert!(text.contains("* 2 unsaved"), "ASCII header marker:\n{text}");
        assert!(text.contains(">   Revision Graph"), "ASCII cursor:\n{text}");
        assert!(text.contains("< v2 >"), "ASCII focus arrows:\n{text}");
        assert!(
            aterm.line_text(13).contains("j/k move") && aterm.line_text(13).contains("h/l change"),
            "ASCII key line must use j/k and h/l: {:?}",
            aterm.line_text(13)
        );
        // Check entire English ASCII drawer is pure ASCII.
        for y in 0..14 {
            let line = aterm.line_text(y);
            assert!(
                line.is_ascii(),
                "ASCII mode EN drawer row {y} contained non-ASCII char: {line:?}"
            );
        }
        // Check chrome marker & scrollbar cells in ASCII mode across all 8 locales.
        for &loc in Locale::ALL {
            let mut loc_menu = OptionMenuState::for_view_with_locale(Some(ViewKind::Main), loc);
            let loc_opts = ViewOptions {
                line_graphics: LineGraphics::Ascii,
                commit_id: true,
                ..ViewOptions::default()
            }
            .with_locale_context(tigrs_core::LocaleContext::uniform(loc));
            let loc_lines = loc_menu.render_panel_lines(&loc_opts, &baseline, 80, 14);
            let mut lterm = crate::headless::HeadlessTerminal::new(80, 14);
            for line in &loc_lines {
                use std::io::Write as _;
                lterm.write_all(line.as_bytes()).unwrap();
            }
            for y in 2..12 {
                for x in [0, 1, 2, 3, 4, 79] {
                    let ch = lterm.cell(x, y).unwrap().ch;
                    assert!(
                        ch.is_ascii(),
                        "locale {loc} ASCII mode chrome cell ({x},{y}) non-ASCII: {ch:?}"
                    );
                }
            }
            let key_row = lterm.line_text(13);
            assert!(
                key_row.contains("j/k ") && key_row.contains("h/l "),
                "locale {loc} ASCII key row missing j/k or h/l: {key_row:?}"
            );
            // Also verify search cursor is '_' in ASCII mode.
            loc_menu.mode = OptionMenuMode::Search;
            loc_menu.filter_query = "date".to_string();
            let search_lines = loc_menu.render_panel_lines(&loc_opts, &baseline, 80, 14);
            let mut sterm = crate::headless::HeadlessTerminal::new(80, 14);
            for line in &search_lines {
                use std::io::Write as _;
                sterm.write_all(line.as_bytes()).unwrap();
            }
            assert!(
                sterm.line_text(1).contains("/date_"),
                "locale {loc} ASCII search field missing '_' cursor: {:?}",
                sterm.line_text(1)
            );
        }
    }

    #[test]
    fn test_option_menu_dual_language_search_and_compact_fallback() {
        // Chinese locale: `/` search matches localized title, localized desc, English title,
        // canonical name, alias, and diff-context.
        let mut zh_menu = OptionMenuState::for_view_with_locale(Some(ViewKind::Main), Locale::ZhCn);
        for (query, expected_action) in [
            ("语言", MenuAction::Toggle(OptionId::Language)),
            ("重启", MenuAction::Toggle(OptionId::Language)),
            ("Language", MenuAction::Toggle(OptionId::Language)),
            ("language", MenuAction::Toggle(OptionId::Language)),
            ("ro", MenuAction::Toggle(OptionId::ReadOnly)),
            ("diff-context", MenuAction::DiffContext(1)),
            ("diff_context", MenuAction::DiffContext(1)),
            ("hunk", MenuAction::DiffContext(1)),
            (
                "surrounding unchanged context lines",
                MenuAction::DiffContext(1),
            ),
        ] {
            zh_menu.filter_query = query.to_string();
            let vis = zh_menu.visible_indices();
            assert!(
                vis.iter()
                    .any(|&i| TOGGLE_MENU_ITEMS[i].action == expected_action),
                "zh-CN query {query:?} failed to match {expected_action:?}"
            );
        }

        // German & Japanese localized title matching
        for (loc, query, expected) in [
            (
                Locale::De,
                "Sprache",
                MenuAction::Toggle(OptionId::Language),
            ),
            (Locale::Ja, "言語", MenuAction::Toggle(OptionId::Language)),
            (
                Locale::De,
                "Schreibschutz",
                MenuAction::Toggle(OptionId::ReadOnly),
            ),
        ] {
            let mut m = OptionMenuState::for_view_with_locale(Some(ViewKind::Main), loc);
            m.filter_query = query.to_string();
            let vis = m.visible_indices();
            assert!(
                vis.iter().any(|&i| TOGGLE_MENU_ITEMS[i].action == expected),
                "locale {loc:?} query {query:?} failed to match {expected:?}"
            );
        }

        // Compact 1-line fallback renders localized `name: value (X of Y)`, confirm, and notice.
        let mut fr_menu = OptionMenuState::for_view_with_locale(Some(ViewKind::Main), Locale::Fr);
        let fr_opts = ViewOptions::default()
            .with_locale_context(tigrs_core::LocaleContext::uniform(Locale::Fr));
        let compact = fr_menu.render_line_with_options(60, &fr_opts);
        assert!(
            compact.contains(": v2") && compact.contains("(1 sur 17)"),
            "French compact render_line_with_options unexpected: {compact:?}"
        );
        fr_menu.notice = Some("Saved!".to_string());
        assert!(
            fr_menu
                .render_line_with_options(60, &fr_opts)
                .contains("Saved!")
        );
        fr_menu.mode = OptionMenuMode::ConfirmResetAll;
        assert!(
            fr_menu
                .render_line_with_options(60, &fr_opts)
                .contains("(y/n)")
        );
    }

    #[test]
    fn test_round1_all_themes_and_custom_status_color_preserve_drawer_contrast() {
        for &theme in tigrs_core::UiThemeId::ALL {
            let mut opts = ViewOptions {
                ui_theme: theme,
                ..ViewOptions::default()
            };
            let palette = opts.ui_palette();
            if theme != tigrs_core::UiThemeId::Default {
                assert!(
                    palette.drawer_bar.fg.is_some() && palette.drawer_bar.bg.is_some(),
                    "Named theme {theme:?} must define explicit fg/bg on drawer_bar"
                );
            }
            let styles = PanelStyles::resolve(false, &palette);
            assert_ne!(
                styles.tab_active, styles.tab_bar,
                "Theme {theme:?}: active tab must visually differ from tab bar"
            );
            assert_ne!(
                styles.desc_bar, styles.row_selected,
                "Theme {theme:?}: description bar must differ from focused row"
            );
            assert_ne!(
                styles.footer, styles.row_selected,
                "Theme {theme:?}: footer bar must differ from focused row"
            );

            // User `[colors].status` overrides must NOT bleed into drawer chrome.
            opts.colors.insert(
                "status".to_string(),
                tigrs_core::ColorSpec::String("black yellow reverse".to_string()),
            );
            let custom_palette = opts.ui_palette();
            let custom_styles = PanelStyles::resolve(false, &custom_palette);
            assert_ne!(
                custom_styles.tab_active, custom_styles.tab_bar,
                "Theme {theme:?} with custom [colors].status: active tab must remain distinct"
            );
            assert_eq!(
                custom_styles.tab_bar, styles.tab_bar,
                "Theme {theme:?}: [colors].status must not mutate drawer tab_bar"
            );
            assert_eq!(
                custom_styles.desc_bar, styles.desc_bar,
                "Theme {theme:?}: [colors].status must not mutate drawer desc_bar"
            );
        }

        // NO_COLOR mode keeps active tab distinct from tab bar and notice distinct from normal row.
        let nc = PanelStyles::resolve(true, &ViewOptions::default().ui_palette());
        assert_ne!(nc.tab_active, nc.tab_bar);
        assert_ne!(nc.row_selected, nc.row_normal);
    }

    #[test]
    fn test_round1_compact_line_browse_after_search_and_empty_filter() {
        let mut menu = OptionMenuState::new();
        let mut opts = ViewOptions::default();

        // Active Search mode displays `/date... (N)`
        menu.mode = OptionMenuMode::Search;
        menu.filter_query = "date".to_string();
        menu.sync_selection_to_visible();
        let vis = menu.visible_indices();
        let total = vis.len();
        assert!(total >= 2, "expected at least 2 date matches, got {total}");
        let search_line = menu.render_line_with_options(60, &opts);
        assert!(
            search_line.contains("/date") && search_line.contains(&format!("({total})")),
            "Search mode compact line should show query and match count: {search_line:?}"
        );

        // Leaving Search to Browse must display selected option + value + (pos of total).
        menu.mode = OptionMenuMode::Browse;
        let browse_1 = menu.render_line_with_options(60, &opts);
        assert!(
            browse_1.contains("Commit Date: relative")
                && browse_1.contains(&format!("(1 of {total})")),
            "Browse mode compact line after search must show item, value, and filtered position: {browse_1:?}"
        );

        // Toggling updates live value on the compact line.
        opts.toggle_date();
        let browse_toggled = menu.render_line_with_options(60, &opts);
        assert!(
            browse_toggled.contains("Commit Date: short")
                && browse_toggled.contains(&format!("(1 of {total})")),
            "Browse mode compact line must reflect toggled value: {browse_toggled:?}"
        );

        // Advancing selection moves to `(2 of total)`.
        menu.next();
        let browse_2 = menu.render_line_with_options(60, &opts);
        assert!(
            browse_2.contains(&format!("(2 of {total})")),
            "Second filtered item must display (2 of {total}): {browse_2:?}"
        );

        // Empty filter in Browse still shows `/query (0)`.
        menu.filter_query = "zzz_no_match".to_string();
        let empty_line = menu.render_line_with_options(60, &opts);
        assert!(
            empty_line.contains("/zzz_no_match (0)"),
            "Empty filtered compact line must show zero matches: {empty_line:?}"
        );
    }

    #[test]
    fn test_round1_grapheme_truncation_search_scroll_scrollbar_cap_and_bounds() {
        // 1. Grapheme-safe truncation never splits ZWJ emoji, flags, VS16, or tabs and never
        //    exceeds `max_w` under `display_width_graphemes`.
        for sample in [
            "a👨‍👩‍👧‍👦b🇺🇸c⚠\u{FE0F}d\te",
            "🇺🇸🇺🇸🇺🇸",
            "👨‍👩‍👧‍👦👨‍👩‍👧‍👦",
            "⚠\u{FE0F}Warning\tline",
        ] {
            for max_w in 0..=16 {
                for ellipsis in ["…", "..."] {
                    let trunc = truncate_with_ellipsis(sample, max_w, ellipsis);
                    assert!(
                        display_width_graphemes(&trunc) <= max_w,
                        "truncate_with_ellipsis({sample:?}, {max_w}, {ellipsis:?}) => {trunc:?} exceeded width"
                    );
                }
            }
        }

        // 2. Long active search query scrolls from the left so the trailing cursor stays visible.
        let long_q = "abcdefghijklmnopqrstuvwxyz0123456789";
        let scrolled = format_search_line("/", long_q, "█ (0)", 20, "…");
        assert!(
            display_width_graphemes(&scrolled) <= 20,
            "Scrolled search line exceeded 20 cols: {scrolled:?}"
        );
        assert!(
            scrolled.starts_with("/…") && scrolled.ends_with("█ (0)"),
            "Scrolled search line must keep prefix, ellipsis, tail, and cursor visible: {scrolled:?}"
        );

        // 3. Value column never overwrites the scrollbar column even at minimum drawer width (30).
        let mut menu = OptionMenuState::new();
        menu.set_category_tab(5); // All (45 items -> scrollbar always shown)
        let baseline = ViewOptions::default();
        let hc_opts = ViewOptions {
            ui_theme: tigrs_core::UiThemeId::HighContrastLight,
            ..ViewOptions::default()
        };
        let lines = menu.render_panel_lines(&hc_opts, &baseline, 30, 10);
        let mut term = crate::headless::HeadlessTerminal::new(30, 10);
        for line in &lines {
            use std::io::Write as _;
            term.write_all(line.as_bytes()).unwrap();
        }
        for y in 2..8 {
            let ch = term.cell(29, y).unwrap().ch;
            assert!(
                ch == '┃' || ch == '│',
                "Row {y} rightmost scrollbar column overwritten by value: {ch:?}"
            );
        }

        // 4. Out-of-bounds `selected` and `page_down(usize::MAX)` never panic, and
        //    `render_panel_rows` + `render_panel_description` stay in sync when `selected`
        //    is outside `visible`.
        menu.selected = usize::MAX;
        menu.page_down(usize::MAX);
        assert!(menu.selected < TOGGLE_MENU_ITEMS.len());

        let mut desync_menu = OptionMenuState::new();
        desync_menu.selected = 0; // UI Color Theme
        desync_menu.filter_query = "language".to_string(); // Only Language is visible (index 1)
        let lines_sync = desync_menu.render_panel_lines(&baseline, &baseline, 80, 10);
        let mut sterm = crate::headless::HeadlessTerminal::new(80, 10);
        for line in &lines_sync {
            use std::io::Write as _;
            sterm.write_all(line.as_bytes()).unwrap();
        }
        assert!(
            sterm.line_text(2).contains("▸") && sterm.line_text(2).contains("Language"),
            "First visible row must be focused when selected is outside visible: {:?}",
            sterm.line_text(2)
        );
        assert!(
            sterm.line_text(8).contains("UI display language"),
            "Description bar must match effective visible selection (Language), got: {:?}",
            sterm.line_text(8)
        );
    }

    #[test]
    fn test_round2_ansi256_ansi16_tab_distinction_narrow_confirm_resize_and_overflow() {
        use crate::term_cap::ColorProfile;

        // 1. Active tab stays visually distinct from inactive tabs across all 14 themes
        //    under TrueColor, Ansi256, and Ansi16 downsampling.
        for &theme in tigrs_core::UiThemeId::ALL {
            let palette = ViewOptions {
                ui_theme: theme,
                ..ViewOptions::default()
            }
            .ui_palette();
            let styles = PanelStyles::resolve(false, &palette);
            for profile in [
                ColorProfile::TrueColor,
                ColorProfile::Ansi256,
                ColorProfile::Ansi16,
            ] {
                let ds = |s: crate::canvas::Style| {
                    (
                        s.fg.map(|c| c.downsample(profile)),
                        s.bg.map(|c| c.downsample(profile)),
                        s.attrs,
                    )
                };
                let active_ds = ds(styles.tab_active);
                let bar_ds = ds(styles.tab_bar);
                assert_ne!(
                    active_ds, bar_ds,
                    "Theme {theme:?} under {profile:?}: active tab collapsed into tab_bar"
                );
                if active_ds.0 == bar_ds.0 && active_ds.1 == bar_ds.1 {
                    assert!(
                        active_ds.2.contains(crate::canvas::CellAttrs::UNDERLINE),
                        "Theme {theme:?} under {profile:?}: when fg/bg quantize identically, active tab must carry UNDERLINE"
                    );
                }
            }
        }

        // 2. ConfirmResetAll preserves "(y/n)" on narrow drawer widths (30..=55) and compact
        //    widths across all 8 locales in both UTF-8 and ASCII modes.
        for &loc in Locale::ALL {
            for graphics in [LineGraphics::Utf8, LineGraphics::Ascii] {
                let mut m = OptionMenuState::for_view_with_locale(None, loc);
                m.mode = OptionMenuMode::ConfirmResetAll;
                let opts = ViewOptions {
                    line_graphics: graphics,
                    ..ViewOptions::default()
                }
                .with_locale_context(tigrs_core::LocaleContext::uniform(loc));
                for width in [14, 24, 30, 40, 50] {
                    let compact = m.render_line_with_options(width, &opts);
                    assert!(
                        compact.contains("(y/n)"),
                        "Compact ConfirmResetAll ({loc}, {graphics:?}, w={width}) dropped (y/n): {compact:?}"
                    );
                    assert!(display_width_graphemes(&compact) <= width);
                }
                for width in [30, 40, 50] {
                    let lines = m.render_panel_lines(&opts, &opts, width, 10);
                    let mut term = crate::headless::HeadlessTerminal::new(width as u16, 10);
                    for line in &lines {
                        use std::io::Write as _;
                        term.write_all(line.as_bytes()).unwrap();
                    }
                    let footer = term.line_text(9);
                    assert!(
                        footer.contains("(y/n)"),
                        "Drawer ConfirmResetAll ({loc}, {graphics:?}, w={width}) dropped (y/n): {footer:?}"
                    );
                }
            }
        }

        // 3. Terminal shrink followed by `Up` does not jump the viewport upward by 1 row.
        let mut menu = OptionMenuState::new();
        menu.set_viewport_rows(20);
        for _ in 0..30 {
            menu.next();
        }
        assert_eq!(menu.selected, 30);
        assert_eq!(menu.cursor.scroll_offset(), 11);
        // Terminal shrinks to 4 list rows: visible window clamps to [27..31).
        menu.set_viewport_rows(4);
        assert_eq!(menu.cursor.scroll_offset(), 27);
        menu.prev();
        assert_eq!(menu.selected, 29);
        assert_eq!(
            menu.cursor.scroll_offset(),
            27,
            "First Up after terminal shrink must move inside [27..31) without jumping scroll_offset to 26"
        );

        // 4. `drawer_max_rows` never overflows on extreme heights.
        assert_eq!(OptionMenuState::drawer_max_rows(usize::MAX), 24);
        assert_eq!(OptionMenuState::drawer_max_rows(0), 6);
    }

    #[test]
    fn test_option_menu_tabs_paging_search_and_render_panel_to_canvas() {
        // Default and OptionCategory labels
        let mut menu = OptionMenuState::default();
        assert_eq!(menu.category, None);
        for cat in [
            OptionCategory::Appearance,
            OptionCategory::Diff,
            OptionCategory::History,
            OptionCategory::Files,
        ] {
            assert!(!cat.label().is_empty());
        }

        // Cycle category tabs forward and backward across all 5 tabs (All + 4 categories)
        let mut forward = Vec::new();
        for _ in 0..5 {
            menu.next_category_tab();
            forward.push(menu.category);
        }
        assert_eq!(
            forward,
            vec![
                Some(OptionCategory::Appearance),
                Some(OptionCategory::Diff),
                Some(OptionCategory::History),
                Some(OptionCategory::Files),
                None,
            ]
        );
        let mut backward = Vec::new();
        for _ in 0..5 {
            menu.prev_category_tab();
            backward.push(menu.category);
        }
        assert_eq!(
            backward,
            vec![
                Some(OptionCategory::Files),
                Some(OptionCategory::History),
                Some(OptionCategory::Diff),
                Some(OptionCategory::Appearance),
                None,
            ]
        );

        // Paging methods: page_down, page_up, page_down_viewport, page_up_viewport
        menu.set_viewport_rows(5);
        menu.first();
        assert_eq!(menu.selected, 0);
        menu.page_down(4);
        assert_eq!(menu.selected, 4);
        menu.page_up(2);
        assert_eq!(menu.selected, 2);
        menu.page_down_viewport();
        let after_pgdn = menu.selected;
        assert!(after_pgdn > 2);
        menu.page_up_viewport();
        assert!(menu.selected < after_pgdn);

        // Search matching "diff-context" exercises DiffContext branch in item_match_tier_for_locale
        menu.filter_query = "diff-context".to_string();
        menu.sync_selection_to_visible();
        assert!(matches!(
            menu.current_item().action,
            MenuAction::DiffContext(_)
        ));
        assert_eq!(menu.current_prev_action(), MenuAction::DiffContext(-1));
        assert_eq!(
            menu.current_reset_action(),
            Some(MenuAction::ResetDiffContext)
        );
        // Description-only tier match returns Some(false)
        menu.filter_query = "surrounding".to_string();
        assert!(!menu.visible_indices().is_empty());

        // Empty filter match does not panic on paging/navigation
        menu.filter_query = "zzzz_no_option_matches_this".to_string();
        menu.sync_selection_to_visible();
        menu.page_up(3);
        menu.page_down(3);
        menu.page_up_viewport();
        menu.page_down_viewport();
        menu.prev();
        menu.next();

        // Direct render_panel_to_canvas in both full-drawer and tiny-fallback modes
        menu.filter_query.clear();
        menu.sync_selection_to_visible();
        let opts = ViewOptions::default();
        let saved = ViewOptions {
            line_number: !opts.line_number,
            ..Default::default()
        };

        let mut grid = crate::canvas::ScreenGrid::new(80, 14);
        let mut table = crate::canvas::GraphemeTable::new();
        {
            let mut canvas = crate::canvas::Canvas::new(&mut grid, &mut table);
            menu.render_panel_to_canvas(&mut canvas, 0, &opts, &saved, 14);
        }
        let header: String = (0..80).map(|x| grid.cell(x, 0).unwrap().ch).collect();
        assert!(
            header.contains("Options"),
            "drawer title should render onto canvas: {header:?}"
        );

        // Tiny fallback path (width < MIN_DRAWER_WIDTH) renders 1-line bar without panic
        let mut tiny_grid = crate::canvas::ScreenGrid::new(20, 3);
        let mut tiny_table = crate::canvas::GraphemeTable::new();
        {
            let mut tiny_canvas = crate::canvas::Canvas::new(&mut tiny_grid, &mut tiny_table);
            menu.render_panel_to_canvas(&mut tiny_canvas, 0, &opts, &saved, 3);
        }
        assert_eq!(menu.panel_height(20, 3), 1);
    }

    #[test]
    fn test_option_menu_scroll_helpers_drawer_layout_and_confirm_recording() {
        use crate::canvas::{Canvas, GraphemeTable, ScreenGrid};
        use crate::options::OptionCategory;
        use tigrs_core::Locale;

        assert_eq!(OptionMenuState::drawer_list_rows(10, 4), 1);
        assert_eq!(
            OptionMenuState::category_count(None),
            TOGGLE_MENU_ITEMS.len()
        );
        assert_eq!(
            OptionMenuState::category_count(Some(OptionCategory::Appearance)),
            9
        );
        assert_eq!(OptionMenuState::item_category(999), OptionCategory::Files);
        assert!(
            !OptionMenuState::item_human_title_localized(MenuAction::ResetAll, Locale::En)
                .is_empty()
        );
        assert!(
            !OptionMenuState::item_description_localized(MenuAction::ResetAll, Locale::En)
                .is_empty()
        );

        let mut menu = OptionMenuState::new();
        assert!(!menu.select_visible_item(999));
        let cur_sel = menu.selected;
        assert!(!menu.select_visible_item(cur_sel));
        assert!(menu.select_visible_item(1));
        assert!(!menu.scroll_clamped(0, 5));

        // `effective_scroll_top` & `set_scroll_top` clamping when selection is above/below window.
        menu.cursor.scroll_offset = 10;
        menu.selected = 0;
        assert_eq!(menu.effective_scroll_top(4, Locale::En), 0);
        menu.cursor.scroll_offset = 0;
        menu.selected = 10;
        assert_eq!(menu.effective_scroll_top(4, Locale::En), 7);
        assert!(menu.set_scroll_top(0, 4));
        assert_eq!(menu.cursor.scroll_offset(), 0);
        assert!(menu.cursor.cursor() < 4);

        // Out-of-range `selected` resets cleanly in `prev` and `next`.
        menu.selected = 999;
        menu.prev();
        assert_eq!(menu.selected, 0);
        menu.selected = 999;
        menu.next();
        assert_eq!(menu.selected, 0);

        // Empty filter list paths.
        menu.filter_query = "zzzz-no-such-option".to_string();
        assert!(!menu.scroll_clamped(1, 5));
        assert_eq!(menu.effective_scroll_top(5, Locale::En), 0);
        assert!(!menu.set_scroll_top(0, 5));
        menu.filter_query.clear();

        let saved = ViewOptions::default();
        let opts_nc = ViewOptions {
            no_color: true,
            ..Default::default()
        };
        let cat = catalog(Locale::En);
        let glyphs = PanelGlyphs::for_graphics(LineGraphics::Utf8);
        let pal = opts_nc.ui_palette();
        let styles = PanelStyles::resolve(true, &pal);

        // Compact line truncation when `left_w + 1 + right_w > width`.
        assert!(!menu.render_line_with_options(8, &saved).is_empty());

        // `render_panel_to_canvas_with_disk_recording` compact fallback modes (`ConfirmResetAll`,
        // `notice`, `no_color`, clipped vs unclipped `compact_value_span`).
        let mut gt = GraphemeTable::new();
        let mut g_cmp = ScreenGrid::new(24, 3);
        menu.mode = OptionMenuMode::ConfirmResetAll;
        let l_conf = menu.render_panel_to_canvas_with_disk_recording(
            &mut Canvas::new(&mut g_cmp, &mut gt),
            0,
            &opts_nc,
            &opts_nc,
            &saved,
            3,
        );
        assert!(l_conf.is_compact_fallback);

        menu.mode = OptionMenuMode::Browse;
        menu.notice = Some("Saved minimal config".to_string());
        let l_notice = menu.render_panel_to_canvas_with_disk_recording(
            &mut Canvas::new(&mut g_cmp, &mut gt),
            0,
            &opts_nc,
            &opts_nc,
            &saved,
            3,
        );
        assert!(l_notice.has_notice);
        menu.notice = None;

        // `sel_pos < scroll_top` clamp in `render_panel_rows` + narrow full drawer.
        menu.cursor.scroll_offset = 12;
        menu.selected = 0;
        let mut g_narrow = ScreenGrid::new(30, 8);
        let l_narrow = menu.render_panel_to_canvas_with_disk_recording(
            &mut Canvas::new(&mut g_narrow, &mut gt),
            0,
            &saved,
            &saved,
            &saved,
            8,
        );
        assert!(!l_narrow.is_compact_fallback);
        assert_eq!(l_narrow.scroll_top, 0);

        // Direct narrow `render_panel_rows`, `render_panel_tabs_or_search`, and `render_panel_footer`
        // to cover `val_avail` in `1..=2`, tab clipping, and footer overflow hit-span filtering.
        let visible = menu.visible_indices();
        let mut layout = DrawerLayout {
            start_y: 0,
            height: 6,
            width: 18,
            is_compact_fallback: false,
            mode: OptionMenuMode::Browse,
            has_notice: false,
            has_filter: false,
            category: None,
            scroll_top: 0,
            tab_row_y: Some(0),
            tabs: Vec::new(),
            search_bar_span: None,
            list_start_y: 1,
            list_rows: 3,
            rows: Vec::new(),
            scrollbar: None,
            footer_y: 4,
            footer_controls: Vec::new(),
            compact_item_idx: None,
            compact_value_span: None,
        };
        let mut g_rows = ScreenGrid::new(18, 5);
        {
            let mut c = Canvas::new(&mut g_rows, &mut gt);
            menu.render_panel_tabs_or_search(&mut c, 0, cat, &styles, &glyphs, &mut layout);
            menu.render_panel_rows(
                &mut c,
                1,
                3,
                cat,
                &styles,
                &glyphs,
                &visible,
                0,
                Some(visible[0]),
                &opts_nc,
                &opts_nc,
                &saved,
                &mut layout,
            );
            assert!(layout.rows[0].left_arrow.is_none());
            assert!(layout.rows[0].value_span.is_some());
            assert!(layout.rows[1].value_span.is_some());
        }

        // Ultra-narrow footer overflow (only controls ending <= unclipped_end are recorded).
        let mut g_foot = ScreenGrid::new(10, 2);
        {
            let mut c = Canvas::new(&mut g_foot, &mut gt);
            menu.render_panel_footer(&mut c, 0, cat, &styles, &glyphs, &mut layout);
            menu.mode = OptionMenuMode::Search;
            layout.footer_controls.clear();
            menu.render_panel_footer(&mut c, 1, cat, &styles, &glyphs, &mut layout);
        }
        let mut g_tabs = ScreenGrid::new(6, 1);
        menu.mode = OptionMenuMode::Browse;
        menu.render_panel_tabs_or_search(
            &mut Canvas::new(&mut g_tabs, &mut gt),
            0,
            cat,
            &styles,
            &glyphs,
            &mut layout,
        );

        // `paint_confirm_line_recording`, `format_confirm_line`, `format_search_line`,
        // `format_browse_key_line`, `format_search_key_line`.
        let mut controls = Vec::new();
        let mut g_cf = ScreenGrid::new(20, 3);
        {
            let mut c = Canvas::new(&mut g_cf, &mut gt);
            paint_confirm_line_recording(
                &mut c,
                0,
                0,
                4,
                "Reset all options? (y/n)",
                glyphs.ellipsis,
                styles.footer,
                &mut controls,
            );
            assert!(controls.is_empty());
            paint_confirm_line_recording(
                &mut c,
                0,
                1,
                14,
                "Reset all options? (y/n)",
                glyphs.ellipsis,
                styles.footer,
                &mut controls,
            );
            assert_eq!(controls.len(), 2);
            controls.clear();
            paint_confirm_line_recording(
                &mut c,
                0,
                2,
                14,
                "Reset without suffix?",
                glyphs.ellipsis,
                styles.footer,
                &mut controls,
            );
            assert!(controls.is_empty());
        }
        assert!(!format_confirm_line("Reset without suffix?", 8, "…").is_empty());
        assert!(!format_search_line(" /", "abcdef", "█", 3, "…").is_empty());
        assert!(!OptionMenuState::format_browse_key_line(cat, &glyphs, 5).is_empty());
        assert!(!OptionMenuState::format_search_key_line(cat, &glyphs, 5).is_empty());
    }
}
