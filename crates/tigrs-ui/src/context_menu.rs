// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Right-click context menus and typed destructive-action confirmation overlays.
//!
//! Context menus are built once on open from the presented target snapshot, resolve
//! shortcut hints against the live [`crate::keymap::KeymapEngine`] (including
//! [`crate::keymap::KeymapScope::Stage`]), and revalidate both live UI selection and
//! bounded working-tree/index state before authorizing any Git mutation.

use crate::app::AppState;
use crate::app::actions::staging::{CheckedMutationOp, resolve_context_menu_staging_capabilities};
use crate::app::layout::ViewKind;
use crate::app::mouse::RowIdentity;
use crate::canvas::{
    Canvas, CellAttrs, Style, display_width_graphemes, truncate_graphemes_to_width,
};
use crate::editor::resolve_edit_target;
use crate::keymap::{Action, KeymapScope};
use crate::options::{OptionId, ViewOptions};
use crate::view::{ChangesKind, StatusRow, TreeRow, View};
use std::time::Instant;
use tigrs_core::LineGraphics;
use tigrs_core::cancel::CancellationToken;
use tigrs_git::{
    CommitDiff, DiffHunk, FileDiff, GitEngine, ObjectId, StatusItem, StatusSection,
    WorktreeFileState, WorktreeTargetFingerprint,
};

/// Minimum terminal dimensions required to present a readable context menu.
pub(crate) const MIN_CONTEXT_MENU_WIDTH: u16 = 16;
/// Minimum terminal height required to present a readable context menu.
pub(crate) const MIN_CONTEXT_MENU_HEIGHT: u16 = 4;

/// Stable identifier of one action entry inside a [`ContextMenuState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ContextMenuActionId {
    /// Primary drill-down / open (`Action::Enter`).
    OpenPrimary,
    /// Open `StatusView`.
    OpenStatus,
    /// Open `TreeView`.
    BrowseTree,
    /// Open `BlobView`.
    ViewBlob,
    /// Open `BlameView`.
    OpenBlame,
    /// Navigate to parent commit/directory (`Action::Parent`).
    Parent,
    /// Navigate back in blame history (`Action::Back`).
    Back,
    /// Jump to HEAD (`Action::GotoHead`).
    GotoHead,
    /// Cycle main spotlight filter (`OptionId::MainSpotlight`).
    CycleSpotlight,
    /// Toggle file fold in `DiffView`.
    ToggleFold,
    /// Expand diff hunk context lines.
    ExpandContext,
    /// Toggle diff layout (unified / side-by-side).
    ToggleDiffLayout,
    /// Toggle `DiffView` file details popover.
    FileDetails,
    /// Open in external editor (`Action::Edit`).
    Edit,
    /// Copy full non-null commit SHA to OSC 52 clipboard.
    CopySha,
    /// Copy exact representable path to OSC 52 clipboard.
    CopyPath,
    /// Copy current diff line / header via `Action::YankDiffText`.
    CopyLine,
    /// Stage or unstage file / hunk (`CheckedMutationOp`).
    PrimaryMutation,
    /// Stage or unstage selected diff line(s) (`CheckedMutationOp`).
    LineMutation,
    /// Discard file / hunk or delete untracked file (`CheckedDiscard`).
    DiscardMutation,
    /// Refresh current view (`Action::Refresh`).
    Refresh,
    /// Start search prompt (`Action::Search`).
    Search,
    /// Maximize or restore owned split (`Action::Maximize`).
    MaximizeRestore,
    /// Close active pane when closing will neither quit nor mislabel parent navigation.
    ClosePane,
    /// Open interactive Options & Config drawer (`Action::ToggleOptionMenu`).
    OpenOptions,
}

/// Typed action payload attached to a context-menu item (never arbitrary shell text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContextMenuPayload {
    /// Ordinary typed keymap action dispatched via [`crate::app::actions::execute_action`].
    AppAction(Action),
    /// Bounded OSC 52 clipboard copy (read-only; never reads worktree).
    CopyText {
        /// Exact UTF-8 text to queue for OSC 52 emission.
        text: String,
        /// Status-bar confirmation message.
        notice: String,
    },
    /// Non-destructive checked Git mutation (validated against live target and worktree/index).
    CheckedMutation(CheckedMutationOp),
    /// Destructive checked Git mutation (opens `ConfirmDiscard` -> revalidates -> executes once).
    CheckedDiscard(CheckedMutationOp),
}

/// Entry inside a [`ContextMenuState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContextMenuItem {
    /// Visual horizontal rule separating logical groups (skipped by navigation and clicks).
    Separator,
    /// Actionable or explicitly disabled menu item.
    Action {
        /// Stable identifier matching pressed item across repaints.
        id: ContextMenuActionId,
        /// Display label (sanitized, localized).
        label: String,
        /// Live verified shortcut hint from [`crate::keymap::KeymapEngine`], if bound.
        shortcut: Option<String>,
        /// Whether this entry can currently be activated.
        enabled: bool,
        /// Whether this entry permanently discards or deletes working-tree data.
        destructive: bool,
        /// Typed payload executed on activation.
        payload: Box<ContextMenuPayload>,
    },
}

impl ContextMenuItem {
    /// Returns `true` if this entry is an enabled action.
    #[inline]
    #[must_use]
    pub(crate) fn is_enabled_action(&self) -> bool {
        matches!(self, Self::Action { enabled: true, .. })
    }

    /// Returns `true` if this entry is a destructive action.
    #[inline]
    #[must_use]
    pub(crate) fn is_destructive(&self) -> bool {
        matches!(
            self,
            Self::Action {
                destructive: true,
                ..
            }
        )
    }
}

/// Semantic fingerprint of a displayed diff patch captured when a `DiffView` context menu opens,
/// ensuring mutations verify against the **reviewed** patch rather than silently adopting new disk bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReviewedDiffFingerprint {
    /// Exact reviewed `FileDiff` list for the targeted file(s).
    pub files: Vec<FileDiff>,
    /// Exact reviewed hunk when a hunk/line mutation was offered.
    pub selected_hunk: Option<DiffHunk>,
    /// Selected line indices when a line mutation was offered.
    pub selected_line_indices: Option<Vec<usize>>,
    /// Diff-load worktree/index fingerprint captured for untracked, binary, or empty-hunk/truncated diffs.
    pub worktree_fingerprint: Option<WorktreeTargetFingerprint>,
}

/// Returns `true` when a context menu must establish and verify an open-time
/// working-tree/index baseline before permitting staging or discard mutations.
#[must_use]
pub(crate) fn needs_open_time_baseline(
    pane_kind: ViewKind,
    status_item: Option<&StatusItem>,
    reviewed: Option<&ReviewedDiffFingerprint>,
) -> bool {
    pane_kind == ViewKind::Status
        || (pane_kind == ViewKind::Diff
            && (status_item.is_some_and(|s| s.section == StatusSection::Untracked)
                || reviewed.is_some_and(|r| {
                    r.files
                        .iter()
                        .any(|f| f.new_id.is_none() && (f.is_binary || f.hunks.is_empty()))
                })))
}

/// Returns the maximum number of context-menu rows that fit inside a terminal of height `term_height`,
/// matching [`render_context_menu_to_canvas`]'s popup geometry.
#[must_use]
pub(crate) fn max_visible_items_for_height(term_height: usize, item_count: usize) -> usize {
    let usable_h = if term_height > 3 {
        term_height - 1
    } else {
        term_height
    };
    item_count.min(usable_h.saturating_sub(2).max(1)).max(1)
}

/// Snapshot of the semantic target selected when the context menu opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContextMenuTargetSnapshot {
    /// Pane where the menu was opened.
    pub pane_kind: ViewKind,
    /// Owner pane if `pane_kind` is the secondary half of a split.
    pub owner_pane: Option<ViewKind>,
    /// Focus-independent pane content identity at open time.
    pub pane_identity: u64,
    /// Repository generation at open time (if repo-backed).
    pub source_generation: Option<u64>,
    /// Presented row identity (`None` for pane chrome right-clicks).
    pub row_identity: Option<RowIdentity>,
    /// `true` if opened on pane chrome (title/status bar) rather than a body row.
    pub is_chrome: bool,
    /// Selected commit OID at open time, if any.
    pub commit_id: Option<ObjectId>,
    /// Selected synthetic changes kind at open time, if any.
    pub changes_kind: Option<ChangesKind>,
    /// Selected [`StatusItem`] at open time (for Status items and Status-backed Diffs).
    pub status_item: Option<StatusItem>,
    /// `DiffView` primary document identity hash at open time.
    pub diff_doc_identity: Option<u64>,
    /// `DiffView` cursor row index at open time.
    pub diff_cursor: Option<usize>,
    /// `DiffView` row anchor hash at open time.
    pub diff_row_anchor: Option<u64>,
    /// Exact reviewed diff snapshot for Status-backed `DiffView` menus.
    pub reviewed_diff: Option<ReviewedDiffFingerprint>,
}

/// Bounded worktree/index baseline established when a Status-row context menu opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusBaselineSnapshot {
    /// Status item observed in live `load_status` at menu open.
    pub status_item: StatusItem,
    /// Exact working-tree and index fingerprint at menu open.
    pub fingerprint: WorktreeTargetFingerprint,
}

/// Preparation state of a Status-row context menu's open-time worktree/index baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StatusBaselineState {
    /// Not a Status-row mutation menu (no open-time baseline required).
    NotNeeded,
    /// Background preparation is running; Status writes are withheld until ready.
    Pending {
        /// Request ID matching the in-flight worker.
        request_id: u64,
    },
    /// Open-time baseline captured and ready for activation/confirmation revalidation.
    Ready(Box<StatusBaselineSnapshot>),
    /// Baseline capture failed (e.g. unreadable/oversized/missing file).
    Failed(String),
}

/// Explicit button inside [`ConfirmDiscardState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ConfirmButton {
    /// Default-focused Cancel button.
    Cancel,
    /// Explicit destructive Discard / Delete confirmation button.
    Confirm,
}

/// In-menu confirmation substate for destructive Discard / Delete actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmDiscardState {
    /// Exact pre-validated destructive operation.
    pub op: CheckedMutationOp,
    /// Scope header (`"Discard file"`, `"Discard hunk"`, or `"Delete untracked file"`).
    pub scope_title: String,
    /// Exact sanitized display path (must render completely without truncation).
    pub display_path: String,
    /// Optional hunk header range (e.g. `"@@ -10,4 +10,6 @@"`), rendered completely without truncation.
    pub hunk_range: Option<String>,
    /// Label for the explicit destructive button (`"Discard"` or `"Delete"`).
    pub confirm_label: String,
    /// Label for the default Cancel button (`"Cancel"`).
    pub cancel_label: String,
    /// Whether keyboard focus is currently on the destructive button (`false` = Cancel default).
    pub focused_confirm: bool,
    /// Exact working-tree + index fingerprint captured when preparing this confirmation.
    pub snapshot: WorktreeTargetFingerprint,
    /// Status item observed when preparing this confirmation.
    pub status_item: StatusItem,
    /// Terminal row of the Browse Discard item (confirmation button must not sit at the same row).
    pub browse_discard_row: Option<u16>,
    /// Hit-map revision stamped once `ConfirmDiscard` has been successfully presented.
    pub presented_at_rev: Option<u64>,
    /// Read timestamp of the initiating click that triggered Discard from Browse.
    pub initiating_click_at: Instant,
    /// Button currently pressed by a fresh post-presentation Left Down.
    pub pressed_button: Option<ConfirmButton>,
}

/// Active lifecycle phase of a [`ContextMenuState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContextMenuPhase {
    /// Normal menu browsing (`?1003h` hover tracking active).
    Browse,
    /// Asynchronously preparing exact target snapshot / worktree fingerprint before confirmation or execution.
    Preparing {
        /// Monotonic worker request ID.
        request_id: u64,
        /// Action currently being prepared.
        action_id: ContextMenuActionId,
        /// Whether preparation leads to `ConfirmDiscard` (`true`) or direct execution (`false`).
        is_destructive: bool,
        /// Read timestamp of the initiating click.
        initiating_click_at: Instant,
        /// Browse row of the clicked item (used to avoid placing Confirm under Discard).
        browse_item_row: Option<u16>,
    },
    /// Explicit typed confirmation overlay (`?1003h` hover tracking disabled).
    ConfirmDiscard(Box<ConfirmDiscardState>),
    /// Asynchronously revalidating live target + worktree/index before executing once.
    Validating {
        /// Monotonic worker request ID.
        request_id: u64,
        /// Armed operation awaiting worker verification.
        op: Box<CheckedMutationOp>,
    },
}

/// State of an active right-click context menu overlay.
///
/// Stored inside [`crate::prompt::ModalState::ContextMenu`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextMenuState {
    /// Unique monotonic menu instance ID rejecting late worker replies from closed menus.
    pub(crate) menu_id: u64,
    /// Active UI locale captured when the menu opened.
    pub(crate) locale: tigrs_core::Locale,
    /// Zero-based terminal cell `(col, row)` where the context menu was anchored.
    pub(crate) anchor: (u16, u16),
    /// Pane over which the menu was opened.
    pub(crate) pane_kind: ViewKind,
    /// Semantic target snapshot captured on open.
    pub(crate) target: ContextMenuTargetSnapshot,
    /// Optional concise sanitized title embedded in the top border badge when space allows.
    pub(crate) title: String,
    /// Ordered menu items and separators built once on open.
    pub(crate) items: Vec<ContextMenuItem>,
    /// Currently highlighted item index (for keyboard navigation; never initially destructive).
    pub(crate) selected: Option<usize>,
    /// Currently hovered enabled item index (in `Browse` phase).
    pub(crate) hovered: Option<usize>,
    /// First visible item index when scrolling a tall menu.
    pub(crate) first_visible: usize,
    /// Active lifecycle phase (`Browse`, `Preparing`, `ConfirmDiscard`, `Validating`).
    pub(crate) phase: ContextMenuPhase,
    /// Action ID armed by a fresh Left Down inside the menu (must match Left Up).
    pub(crate) pressed_item_id: Option<ContextMenuActionId>,
    /// Open-time worktree/index baseline for Status-row menus.
    pub(crate) status_baseline: StatusBaselineState,
}

impl ContextMenuState {
    /// Returns `true` when hover motion tracking (`?1003h`) should be enabled for this menu.
    #[must_use]
    pub(crate) const fn wants_hover_tracking(&self) -> bool {
        matches!(self.phase, ContextMenuPhase::Browse)
    }

    /// Returns the 0-based active highlight index (hovered item takes visual precedence while browsing).
    #[must_use]
    pub(crate) const fn active_highlight(&self) -> Option<usize> {
        match self.hovered {
            Some(idx) => Some(idx),
            None => self.selected,
        }
    }

    /// Updates pointer hover state during `Browse`, returning `true` if a paced repaint is needed.
    ///
    /// Hovering an enabled item updates both `hovered` and `selected` so moving the cursor onto a
    /// separator, disabled row, border, or outside the menu keeps the highlight on the last
    /// selected item instead of jumping back to the first item.
    pub(crate) fn update_hover(&mut self, new_hover: Option<usize>) -> bool {
        let target = new_hover.filter(|&idx| self.is_item_effectively_enabled(idx));
        if let Some(idx) = target {
            if self.hovered == Some(idx) && self.selected == Some(idx) {
                return false;
            }
            self.hovered = Some(idx);
            self.selected = Some(idx);
            true
        } else {
            if self.hovered.is_none() {
                return false;
            }
            let prev_hi = self.active_highlight();
            self.hovered = None;
            self.active_highlight() != prev_hi
        }
    }

    /// Returns the index of the first enabled non-destructive item, or `None` if none exists.
    #[must_use]
    pub(crate) fn first_safe_enabled_index(&self) -> Option<usize> {
        self.items
            .iter()
            .position(|it| it.is_enabled_action() && !it.is_destructive())
    }

    /// Returns whether a given item index is effectively enabled right now
    /// (withholding Status writes until `status_baseline` is `Ready`).
    #[must_use]
    pub(crate) fn is_item_effectively_enabled(&self, idx: usize) -> bool {
        let Some(ContextMenuItem::Action {
            enabled, payload, ..
        }) = self.items.get(idx)
        else {
            return false;
        };
        if !*enabled {
            return false;
        }
        if matches!(
            payload.as_ref(),
            ContextMenuPayload::CheckedMutation(_) | ContextMenuPayload::CheckedDiscard(_)
        ) && matches!(
            self.status_baseline,
            StatusBaselineState::Pending { .. } | StatusBaselineState::Failed(_)
        ) {
            return false;
        }
        true
    }

    /// Moves keyboard selection to the next enabled item, skipping separators and disabled items.
    pub(crate) fn select_next(&mut self, max_visible: usize) -> bool {
        let len = self.items.len();
        if len == 0 {
            return false;
        }
        let start = self.active_highlight();
        for offset in 1..=len {
            let idx = match start {
                Some(s) => (s + offset) % len,
                None => offset - 1,
            };
            if self.is_item_effectively_enabled(idx) {
                self.selected = Some(idx);
                self.hovered = None;
                self.ensure_visible(idx, max_visible);
                return true;
            }
        }
        false
    }

    /// Moves keyboard selection to the previous enabled item, skipping separators and disabled items.
    pub(crate) fn select_prev(&mut self, max_visible: usize) -> bool {
        let len = self.items.len();
        if len == 0 {
            return false;
        }
        let start = self.active_highlight();
        for offset in 1..=len {
            let idx = match start {
                Some(s) => (s + len - (offset % len)) % len,
                None => len - offset,
            };
            if self.is_item_effectively_enabled(idx) {
                self.selected = Some(idx);
                self.hovered = None;
                self.ensure_visible(idx, max_visible);
                return true;
            }
        }
        false
    }

    /// Adjusts `first_visible` so `idx` stays inside the visible menu window.
    pub(crate) fn ensure_visible(&mut self, idx: usize, max_visible: usize) {
        let vis = max_visible.max(1);
        if idx < self.first_visible {
            self.first_visible = idx;
        } else if idx >= self.first_visible.saturating_add(vis) {
            self.first_visible = idx.saturating_add(1).saturating_sub(vis);
        }
    }

    /// Returns the numeric presentation phase tag matching [`ContextMenuLayout::phase_tag`].
    #[must_use]
    pub(crate) const fn phase_tag(&self) -> u8 {
        match self.phase {
            ContextMenuPhase::Browse => 0,
            ContextMenuPhase::Preparing { .. } => 1,
            ContextMenuPhase::ConfirmDiscard(_) => 2,
            ContextMenuPhase::Validating { .. } => 3,
        }
    }

    /// Returns the clamped first visible item index for a menu window of `max_visible` rows,
    /// scrolling forward if [`Self::active_highlight`] would otherwise fall below the window.
    #[must_use]
    pub(crate) fn effective_first_visible(&self, max_visible: usize) -> usize {
        let vis = max_visible.max(1);
        let max_top = self.items.len().saturating_sub(vis);
        let mut first_vis = self.first_visible.min(max_top);
        if let Some(idx) = self.active_highlight()
            && idx < self.items.len()
            && idx >= first_vis.saturating_add(vis)
        {
            first_vis = idx.saturating_add(1).saturating_sub(vis).min(max_top);
        }
        first_vis
    }

    /// Scrolls the menu window by `delta` rows (clamped, never wrapping).
    pub(crate) fn scroll_by(&mut self, delta: isize, max_visible: usize) -> bool {
        let vis = max_visible.max(1);
        if self.items.len() <= vis || delta == 0 {
            return false;
        }
        let max_top = self.items.len().saturating_sub(vis);
        let cur = self.effective_first_visible(vis);
        let next = if delta > 0 {
            cur.saturating_add(delta.unsigned_abs()).min(max_top)
        } else {
            cur.saturating_sub(delta.unsigned_abs())
        };
        if next == cur {
            self.first_visible = cur;
            return false;
        }
        self.first_visible = next;
        self.hovered = None;
        let visible_end = (self.first_visible + vis).min(self.items.len());
        if !self
            .selected
            .is_some_and(|idx| idx >= self.first_visible && idx < visible_end)
        {
            self.selected = (self.first_visible..visible_end).find(|&idx| {
                self.is_item_effectively_enabled(idx) && !self.items[idx].is_destructive()
            });
        }
        true
    }

    /// Formats a compact one-line status representation for [`crate::prompt::ModalState::render_line`].
    #[must_use]
    pub(crate) fn render_compact_line(&self, width: usize) -> String {
        let cm = &crate::i18n::catalog(self.locale).context_menu;
        let text = match &self.phase {
            ContextMenuPhase::Browse => {
                if self.title.is_empty() {
                    format!("{} (Esc)", cm.options)
                } else {
                    format!("{} (Esc)", self.title)
                }
            }
            ContextMenuPhase::Preparing { .. } | ContextMenuPhase::Validating { .. } => {
                cm.checking_target.to_string()
            }
            ContextMenuPhase::ConfirmDiscard(cfg) => {
                format!("{}: {} (Esc)", cfg.scope_title, cfg.display_path)
            }
        };
        truncate_graphemes_to_width(&text, width).to_string()
    }
}

/// Painted row entry recorded inside [`ContextMenuLayout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ContextMenuRowHit {
    /// Zero-based terminal row.
    pub y: u16,
    /// Index into [`ContextMenuState::items`].
    pub item_index: usize,
    /// Stable action ID.
    pub action_id: ContextMenuActionId,
    /// Whether the entry was painted as enabled.
    pub enabled: bool,
}

/// Rectangular cell bounds `(x, y, width, height)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct CellRect {
    /// Zero-based left column.
    pub x: u16,
    /// Zero-based top row.
    pub y: u16,
    /// Width in columns.
    pub width: u16,
    /// Height in rows.
    pub height: u16,
}

impl CellRect {
    /// Returns `true` if `(col, row)` falls inside this half-open rectangle.
    #[inline]
    #[must_use]
    pub(crate) const fn contains(self, col: u16, row: u16) -> bool {
        col >= self.x
            && col < self.x.saturating_add(self.width)
            && row >= self.y
            && row < self.y.saturating_add(self.height)
    }
}

/// Complete hit-testing geometry recorded while painting [`ContextMenuState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ContextMenuLayout {
    /// Unique menu instance ID this geometry belongs to.
    pub menu_id: u64,
    /// Outer menu box rectangle (inside = menu, outside = dismiss-only).
    pub rect: CellRect,
    /// Phase tag (`0 = Browse`, `1 = Preparing`, `2 = ConfirmDiscard`, `3 = Validating`).
    pub phase_tag: u8,
    /// First item index painted at the top of the Browse window.
    pub first_visible: usize,
    /// Maximum visible list rows inside the box.
    pub max_visible_rows: usize,
    /// Painted action rows inside the box (in `Browse` phase).
    pub rows: Vec<ContextMenuRowHit>,
    /// Explicit `[ Cancel ]` button bounds (in `ConfirmDiscard` phase).
    pub confirm_cancel_rect: Option<CellRect>,
    /// Explicit `[ Discard ]` / `[ Delete ]` button bounds (in `ConfirmDiscard` phase).
    pub confirm_discard_rect: Option<CellRect>,
    /// `true` if the `ConfirmDiscard` target could not fit unambiguously without truncation.
    pub confirm_overflowed: bool,
}

/// Formats a live key sequence from [`crate::keymap::KeymapEngine`] into a concise hint string.
fn resolve_shortcut_hint(app: &AppState, scope: KeymapScope, action: &Action) -> Option<String> {
    let seq = app
        .ui
        .keymap
        .keys_for_action_in_scope(scope, action)
        .into_iter()
        .next()?;
    let raw = seq.to_string();
    if raw == "<Enter>" {
        Some("Enter".to_string())
    } else if raw == "<Space>" {
        Some("Space".to_string())
    } else {
        Some(raw)
    }
}

/// Returns `true` when `Action::ViewClose` will safely close the current pane rather than
/// quitting the application or navigating up a Tree subdirectory.
#[must_use]
fn can_safely_close_pane(app: &AppState, pane_kind: ViewKind) -> bool {
    if app.views.stack_len() <= 1 {
        return false;
    }
    if pane_kind == ViewKind::Tree
        && app
            .views
            .tree()
            .is_some_and(|t| !t.current_path().is_empty())
    {
        return false;
    }
    true
}

/// Returns an exact representable UTF-8 path ONLY when it is valid UTF-8 and contains no
/// control characters (including `\n`, `\r`, `\t`, C0/C1, or `BiDi` overrides) so neither
/// `CopyPath` nor `ConfirmDiscard` can ever show a confusable lookalike filename.
#[must_use]
fn exact_copyable_path_from_os(path: &std::ffi::OsStr) -> Option<String> {
    let s = path.to_str()?;
    exact_copyable_path_str(s)
}

/// Returns an exact representable path from a UTF-8 `&str` only when no control/BiDi chars exist.
#[must_use]
fn exact_copyable_path_str(path: &str) -> Option<String> {
    if path.is_empty()
        || path.chars().any(char::is_control)
        || tigrs_core::ansi::strip_control_chars(path) != path
    {
        return None;
    }
    Some(path.to_string())
}

/// Returns an exact copyable path from a `FileDiff`, preferring raw un-sanitized OS bytes
/// (`raw_path`) when present so lossy UTF-8 or stripped control-char filenames are rejected.
#[must_use]
fn exact_copyable_file_diff_path(file: &FileDiff) -> Option<String> {
    if let Some(ref raw) = file.raw_path {
        let s = std::str::from_utf8(raw).ok()?;
        exact_copyable_path_str(s)
    } else {
        exact_copyable_path_str(&file.path)
    }
}

/// Computes a short sanitized single-line header for the context menu using ASCII separator
/// (`" - "`) to avoid East-Asian-Ambiguous glyph width drift on CJK terminals.
fn format_menu_title(pane_kind: ViewKind, detail: Option<&str>) -> String {
    let prefix = match pane_kind {
        ViewKind::Main => "[main]",
        ViewKind::Status => "[status]",
        ViewKind::Diff => "[diff]",
        ViewKind::Tree => "[tree]",
        ViewKind::Blame => "[blame]",
        ViewKind::Log => "[log]",
        ViewKind::Refs => "[refs]",
        ViewKind::Stash => "[stash]",
        ViewKind::Reflog => "[reflog]",
        ViewKind::Grep => "[grep]",
        ViewKind::Blob => "[blob]",
        ViewKind::Pager => "[pager]",
        ViewKind::Help => "[help]",
    };
    match detail {
        Some(d) if !d.is_empty() => {
            let clean = tigrs_core::ansi::strip_control_chars(d);
            let single_line: String = clean
                .chars()
                .map(|c| {
                    if matches!(c, '\n' | '\r' | '\t') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            format!("{prefix} - {single_line}")
        }
        _ => prefix.to_string(),
    }
}

/// Builds a [`ContextMenuState`] once when right-clicking on `pane_kind` (after the row has
/// already been focused/selected when clicking a body row).
///
/// Returns `None` if no menu items are applicable.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn build_context_menu(
    app: &AppState,
    pane_kind: ViewKind,
    anchor: (u16, u16),
    row_identity: Option<RowIdentity>,
    is_chrome: bool,
    is_fallback_diff: bool,
    pane_identity: u64,
    menu_id: u64,
) -> Option<ContextMenuState> {
    let scope = app.active_keymap_scope();
    let locale = app.config.options.locale();
    let cat = crate::i18n::catalog(locale);
    let cm = &cat.context_menu;
    let is_ro = app.is_read_only();
    let has_engine = app.engine.is_some();
    let owner_pane = app
        .split_views()
        .and_then(|(p, s)| (s == pane_kind).then_some(p));
    let source_generation = app.engine.as_ref().map(GitEngine::generation);

    let mut items: Vec<ContextMenuItem> = Vec::new();
    let push_action = |items: &mut Vec<ContextMenuItem>,
                       id: ContextMenuActionId,
                       label: &str,
                       hint_action: Option<&Action>,
                       enabled: bool,
                       destructive: bool,
                       payload: ContextMenuPayload| {
        let shortcut = hint_action.and_then(|a| resolve_shortcut_hint(app, scope, a));
        items.push(ContextMenuItem::Action {
            id,
            label: label.to_string(),
            shortcut,
            enabled,
            destructive,
            payload: Box::new(payload),
        });
    };
    let push_sep = |items: &mut Vec<ContextMenuItem>| {
        if !items.is_empty() && !matches!(items.last(), Some(ContextMenuItem::Separator)) {
            items.push(ContextMenuItem::Separator);
        }
    };

    let mut title_detail: Option<String> = None;
    let mut commit_id: Option<ObjectId> = None;
    let mut changes_kind: Option<ChangesKind> = None;
    let mut status_item_snap: Option<StatusItem> = None;
    let mut diff_doc_identity: Option<u64> = None;
    let mut diff_cursor: Option<usize> = None;
    let mut diff_row_anchor: Option<u64> = None;
    let mut reviewed_diff: Option<ReviewedDiffFingerprint> = None;

    if is_chrome {
        if has_engine && !matches!(pane_kind, ViewKind::Help | ViewKind::Pager) {
            push_action(
                &mut items,
                ContextMenuActionId::Refresh,
                cm.refresh,
                Some(&Action::Refresh),
                true,
                false,
                ContextMenuPayload::AppAction(Action::Refresh),
            );
        }
    } else {
        match pane_kind {
            ViewKind::Main => {
                let (sel_changes, sel_oid) = crate::app::dispatch::main_selection(app);
                commit_id = sel_oid;
                changes_kind = sel_changes;
                if let Some(oid) = sel_oid
                    && !oid.is_null()
                {
                    let full_sha = oid.to_string();
                    title_detail = Some(full_sha[..full_sha.len().min(8)].to_string());
                    push_action(
                        &mut items,
                        ContextMenuActionId::OpenPrimary,
                        cm.open_diff,
                        Some(&Action::Enter),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::Enter),
                    );
                    if has_engine {
                        push_action(
                            &mut items,
                            ContextMenuActionId::BrowseTree,
                            cm.browse_tree,
                            Some(&Action::OpenView(ViewKind::Tree)),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Tree)),
                        );
                    }
                    push_action(
                        &mut items,
                        ContextMenuActionId::CopySha,
                        cm.copy_sha,
                        None,
                        true,
                        false,
                        ContextMenuPayload::CopyText {
                            notice: crate::i18n::fmt::fmt1(
                                cm.copied_sha,
                                &full_sha[..full_sha.len().min(12)],
                            ),
                            text: full_sha,
                        },
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::CycleSpotlight,
                        cm.cycle_spotlight,
                        Some(&Action::ToggleOption(OptionId::MainSpotlight)),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::ToggleOption(
                            OptionId::MainSpotlight,
                        )),
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::GotoHead,
                        cm.goto_head,
                        Some(&Action::GotoHead),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::GotoHead),
                    );
                } else if let Some(kind) = sel_changes {
                    title_detail = Some(
                        match kind {
                            ChangesKind::Staged => cat.views.changes_staged,
                            ChangesKind::Unstaged => cat.views.changes_unstaged,
                            ChangesKind::Untracked => cat.views.changes_untracked,
                        }
                        .to_string(),
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::OpenPrimary,
                        cm.open_diff,
                        Some(&Action::Enter),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::Enter),
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::OpenStatus,
                        cm.open_status,
                        Some(&Action::OpenView(ViewKind::Status)),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Status)),
                    );
                    if has_engine {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Refresh,
                            cm.refresh,
                            Some(&Action::Refresh),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::Refresh),
                        );
                    }
                }
            }
            ViewKind::Status => {
                if let Some(status) = app.views.status() {
                    match status.row_at(status.cursor()) {
                        Some(StatusRow::Header { section, .. }) => {
                            title_detail = Some(
                                match section {
                                    StatusSection::Staged => cat.views.status_section_staged,
                                    StatusSection::Unstaged => cat.views.status_section_unstaged,
                                    StatusSection::Untracked => cat.views.status_section_untracked,
                                    StatusSection::Unmerged => cat.views.status_section_unmerged,
                                }
                                .to_string(),
                            );
                            push_action(
                                &mut items,
                                ContextMenuActionId::OpenPrimary,
                                cm.open_section,
                                Some(&Action::Enter),
                                true,
                                false,
                                ContextMenuPayload::AppAction(Action::Enter),
                            );
                            if has_engine {
                                push_action(
                                    &mut items,
                                    ContextMenuActionId::Refresh,
                                    cm.refresh,
                                    Some(&Action::Refresh),
                                    true,
                                    false,
                                    ContextMenuPayload::AppAction(Action::Refresh),
                                );
                            }
                        }
                        Some(StatusRow::Item(item)) => {
                            let item = item.clone();
                            status_item_snap = Some(item.clone());
                            title_detail = Some(format!(
                                "{} - {}",
                                match item.section {
                                    StatusSection::Staged => cat.diff.synthetic_staged_section,
                                    StatusSection::Unstaged => cat.diff.synthetic_unstaged_section,
                                    StatusSection::Untracked =>
                                        cat.diff.synthetic_untracked_section,
                                    StatusSection::Unmerged => cat.diff.synthetic_unmerged_section,
                                },
                                item.path
                            ));
                            let is_collapsed_dir =
                                crate::app::dispatch::untracked_dir_items(app, &item).is_some();
                            push_action(
                                &mut items,
                                ContextMenuActionId::OpenPrimary,
                                cm.open_diff,
                                Some(&Action::Enter),
                                true,
                                false,
                                ContextMenuPayload::AppAction(Action::Enter),
                            );
                            if !is_collapsed_dir {
                                let caps = resolve_context_menu_staging_capabilities(
                                    app,
                                    ViewKind::Status,
                                    false,
                                );
                                if let Some(primary_op) = caps.primary_toggle {
                                    let hint_act = primary_op.keymap_action();
                                    let lbl = primary_op.menu_label_localized(locale);
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::PrimaryMutation,
                                        lbl,
                                        Some(&hint_act),
                                        !is_ro,
                                        false,
                                        ContextMenuPayload::CheckedMutation(primary_op),
                                    );
                                }
                                if resolve_edit_target(app).is_ok() {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::Edit,
                                        cm.edit,
                                        Some(&Action::Edit),
                                        !is_ro,
                                        false,
                                        ContextMenuPayload::AppAction(Action::Edit),
                                    );
                                }
                                if let Some(exact) = exact_copyable_path_from_os(item.os_path()) {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::CopyPath,
                                        cm.copy_path,
                                        None,
                                        true,
                                        false,
                                        ContextMenuPayload::CopyText {
                                            notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                            text: exact,
                                        },
                                    );
                                }
                                if let Some(discard_op) = caps.discard {
                                    let hint_act = discard_op.keymap_action();
                                    let lbl = discard_op.menu_label_localized(locale);
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::DiscardMutation,
                                        lbl,
                                        Some(&hint_act),
                                        !is_ro,
                                        true,
                                        ContextMenuPayload::CheckedDiscard(discard_op),
                                    );
                                }
                            } else if let Some(exact) = exact_copyable_path_from_os(item.os_path())
                            {
                                push_action(
                                    &mut items,
                                    ContextMenuActionId::CopyPath,
                                    cm.copy_path,
                                    None,
                                    true,
                                    false,
                                    ContextMenuPayload::CopyText {
                                        notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                        text: exact,
                                    },
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            ViewKind::Diff => {
                if let Some(dv) = app.views.diff() {
                    diff_doc_identity = Some(dv.document_identity_hash());
                    diff_cursor = Some(dv.cursor());
                    diff_row_anchor = dv.row_anchor_hash(dv.cursor(), dv.is_in_fallback_mode());
                    status_item_snap = dv.status_item().cloned();
                    if let Some(ref si) = status_item_snap {
                        title_detail = Some(format!(
                            "{} - {}",
                            match si.section {
                                StatusSection::Staged => cat.diff.synthetic_staged_section,
                                StatusSection::Unstaged => cat.diff.synthetic_unstaged_section,
                                StatusSection::Untracked => cat.diff.synthetic_untracked_section,
                                StatusSection::Unmerged => cat.diff.synthetic_unmerged_section,
                            },
                            si.path
                        ));
                    } else if let Some((file, _)) = dv.selected_file_and_lineno() {
                        title_detail = Some(file.path.clone());
                    }

                    let caps = resolve_context_menu_staging_capabilities(
                        app,
                        ViewKind::Diff,
                        is_fallback_diff,
                    );
                    if status_item_snap.is_some()
                        && (caps.primary_toggle.is_some()
                            || caps.line_toggle.is_some()
                            || caps.discard.is_some())
                    {
                        reviewed_diff = Some(ReviewedDiffFingerprint {
                            files: dv.diff().files.clone(),
                            selected_hunk: dv.selected_hunk().map(|(_, h)| h.clone()),
                            selected_line_indices: dv.selected_lines().map(|(_, _, idx)| idx),
                            worktree_fingerprint: dv.reviewed_worktree_fingerprint().cloned(),
                        });
                    }

                    let has_code_sel = dv.has_code_selection();
                    if has_code_sel {
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopyLine,
                            cm.copy_selection,
                            Some(&Action::YankDiffText),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::YankDiffText),
                        );
                        push_sep(&mut items);
                    }

                    let stage_start = items.len();
                    if let Some(line_op) = caps.line_toggle {
                        let hint_act = line_op.keymap_action();
                        let lbl = line_op.menu_label_localized(locale);
                        push_action(
                            &mut items,
                            ContextMenuActionId::LineMutation,
                            lbl,
                            Some(&hint_act),
                            !is_ro,
                            false,
                            ContextMenuPayload::CheckedMutation(line_op),
                        );
                    }
                    if let Some(primary_op) = caps.primary_toggle {
                        let hint_act = primary_op.keymap_action();
                        let lbl = primary_op.menu_label_localized(locale);
                        push_action(
                            &mut items,
                            ContextMenuActionId::PrimaryMutation,
                            lbl,
                            Some(&hint_act),
                            !is_ro,
                            false,
                            ContextMenuPayload::CheckedMutation(primary_op),
                        );
                    }
                    if let Some(discard_op) = caps.discard {
                        let hint_act = discard_op.keymap_action();
                        let lbl = discard_op.menu_label_localized(locale);
                        push_action(
                            &mut items,
                            ContextMenuActionId::DiscardMutation,
                            lbl,
                            Some(&hint_act),
                            !is_ro,
                            true,
                            ContextMenuPayload::CheckedDiscard(discard_op),
                        );
                    }
                    if items.len() > stage_start {
                        push_sep(&mut items);
                    }

                    if !has_code_sel {
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopyLine,
                            cm.copy_line,
                            Some(&Action::YankDiffText),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::YankDiffText),
                        );
                    }
                    let copy_path = if let Some(ref si) = status_item_snap {
                        exact_copyable_path_from_os(si.os_path())
                    } else {
                        dv.selected_file_and_lineno()
                            .and_then(|(f, _)| exact_copyable_file_diff_path(f))
                    };
                    if let Some(exact) = copy_path {
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopyPath,
                            cm.copy_path,
                            None,
                            true,
                            false,
                            ContextMenuPayload::CopyText {
                                notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                text: exact,
                            },
                        );
                    }
                    push_action(
                        &mut items,
                        ContextMenuActionId::ToggleFold,
                        cm.fold_unfold,
                        Some(&Action::ToggleFileFold),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::ToggleFileFold),
                    );
                    if dv.selected_hunk().is_some() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::ExpandContext,
                            cm.expand_context,
                            Some(&Action::ExpandHunkContext),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::ExpandHunkContext),
                        );
                    }
                    push_action(
                        &mut items,
                        ContextMenuActionId::ToggleDiffLayout,
                        cm.change_layout,
                        Some(&Action::ToggleOption(OptionId::DiffLayout)),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::ToggleOption(OptionId::DiffLayout)),
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::FileDetails,
                        cm.file_details,
                        Some(&Action::ToggleDiffFileDetails),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::ToggleDiffFileDetails),
                    );
                    if has_engine && dv.selected_file_and_lineno().is_some() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::ViewBlob,
                            cm.view_blob,
                            Some(&Action::OpenView(ViewKind::Blob)),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Blob)),
                        );
                        let is_untracked = status_item_snap
                            .as_ref()
                            .is_some_and(|si| si.section == StatusSection::Untracked);
                        let is_deleted = dv
                            .selected_file_and_lineno()
                            .is_some_and(|(f, _)| f.status == tigrs_git::FileChangeStatus::Deleted);
                        if !is_untracked && !is_deleted {
                            push_action(
                                &mut items,
                                ContextMenuActionId::OpenBlame,
                                cm.blame,
                                Some(&Action::OpenView(ViewKind::Blame)),
                                true,
                                false,
                                ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Blame)),
                            );
                        }
                    }
                    if resolve_edit_target(app).is_ok() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Edit,
                            cm.edit,
                            Some(&Action::Edit),
                            !is_ro,
                            false,
                            ContextMenuPayload::AppAction(Action::Edit),
                        );
                    }
                }
            }
            ViewKind::Tree => {
                if let Some(tree) = app.views.tree() {
                    match tree.selected_row() {
                        Some(TreeRow::ParentDir) => {
                            title_detail = Some("..".to_string());
                            push_action(
                                &mut items,
                                ContextMenuActionId::OpenPrimary,
                                cm.parent_dir,
                                Some(&Action::Enter),
                                true,
                                false,
                                ContextMenuPayload::AppAction(Action::Enter),
                            );
                        }
                        Some(TreeRow::Entry(entry)) => {
                            title_detail = Some(entry.path.clone());
                            if entry.is_dir() {
                                push_action(
                                    &mut items,
                                    ContextMenuActionId::OpenPrimary,
                                    cm.open_directory,
                                    Some(&Action::Enter),
                                    true,
                                    false,
                                    ContextMenuPayload::AppAction(Action::Enter),
                                );
                                if !tree.current_path().is_empty() {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::Parent,
                                        cm.parent_dir,
                                        Some(&Action::Parent),
                                        true,
                                        false,
                                        ContextMenuPayload::AppAction(Action::Parent),
                                    );
                                }
                            } else if entry.kind == tigrs_git::TreeEntryKind::Commit {
                                push_action(
                                    &mut items,
                                    ContextMenuActionId::OpenPrimary,
                                    cm.open_submodule,
                                    Some(&Action::Enter),
                                    true,
                                    false,
                                    ContextMenuPayload::AppAction(Action::Enter),
                                );
                                if entry.has_exact_display_path()
                                    && let Some(exact) = exact_copyable_path_str(&entry.path)
                                {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::CopyPath,
                                        cm.copy_path,
                                        None,
                                        true,
                                        false,
                                        ContextMenuPayload::CopyText {
                                            notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                            text: exact,
                                        },
                                    );
                                }
                            } else {
                                push_action(
                                    &mut items,
                                    ContextMenuActionId::OpenPrimary,
                                    cm.open_blob,
                                    Some(&Action::Enter),
                                    true,
                                    false,
                                    ContextMenuPayload::AppAction(Action::Enter),
                                );
                                if entry.has_exact_display_path()
                                    && let Some(exact) = exact_copyable_path_str(&entry.path)
                                {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::CopyPath,
                                        cm.copy_path,
                                        None,
                                        true,
                                        false,
                                        ContextMenuPayload::CopyText {
                                            notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                            text: exact,
                                        },
                                    );
                                }
                                if has_engine {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::OpenBlame,
                                        cm.blame,
                                        Some(&Action::OpenView(ViewKind::Blame)),
                                        true,
                                        false,
                                        ContextMenuPayload::AppAction(Action::OpenView(
                                            ViewKind::Blame,
                                        )),
                                    );
                                }
                                if resolve_edit_target(app).is_ok() {
                                    push_action(
                                        &mut items,
                                        ContextMenuActionId::Edit,
                                        cm.edit,
                                        Some(&Action::Edit),
                                        !is_ro,
                                        false,
                                        ContextMenuPayload::AppAction(Action::Edit),
                                    );
                                }
                            }
                        }
                        None => {}
                    }
                }
            }
            ViewKind::Blame => {
                if let Some(blame) = app.views.blame() {
                    let sel_oid = blame.selected_commit_id();
                    commit_id = sel_oid;
                    title_detail = Some(blame.path().to_string());
                    if let Some(oid) = sel_oid
                        && !oid.is_null()
                    {
                        let full_sha = oid.to_string();
                        push_action(
                            &mut items,
                            ContextMenuActionId::OpenPrimary,
                            cm.open_commit_diff,
                            Some(&Action::Enter),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::Enter),
                        );
                        push_action(
                            &mut items,
                            ContextMenuActionId::Parent,
                            cm.parent_commit,
                            Some(&Action::Parent),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::Parent),
                        );
                        if blame.has_history() {
                            push_action(
                                &mut items,
                                ContextMenuActionId::Back,
                                cm.back,
                                Some(&Action::Back),
                                true,
                                false,
                                ContextMenuPayload::AppAction(Action::Back),
                            );
                        }
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopySha,
                            cm.copy_sha,
                            None,
                            true,
                            false,
                            ContextMenuPayload::CopyText {
                                notice: crate::i18n::fmt::fmt1(
                                    cm.copied_sha,
                                    &full_sha[..full_sha.len().min(12)],
                                ),
                                text: full_sha,
                            },
                        );
                    }
                    if has_engine {
                        push_action(
                            &mut items,
                            ContextMenuActionId::ViewBlob,
                            cm.view_blob,
                            Some(&Action::OpenView(ViewKind::Blob)),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Blob)),
                        );
                    }
                    if resolve_edit_target(app).is_ok() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Edit,
                            cm.edit_at_line,
                            Some(&Action::Edit),
                            !is_ro,
                            false,
                            ContextMenuPayload::AppAction(Action::Edit),
                        );
                    }
                }
            }
            ViewKind::Log | ViewKind::Refs | ViewKind::Reflog | ViewKind::Stash => {
                let sel_oid = app.view_ref(pane_kind).and_then(View::selected_commit_id);
                commit_id = sel_oid;
                if let Some(oid) = sel_oid
                    && !oid.is_null()
                {
                    let full_sha = oid.to_string();
                    title_detail = Some(full_sha[..full_sha.len().min(8)].to_string());
                    push_action(
                        &mut items,
                        ContextMenuActionId::OpenPrimary,
                        cm.open_diff,
                        Some(&Action::Enter),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::Enter),
                    );
                    push_action(
                        &mut items,
                        ContextMenuActionId::CopySha,
                        cm.copy_sha,
                        None,
                        true,
                        false,
                        ContextMenuPayload::CopyText {
                            notice: crate::i18n::fmt::fmt1(
                                cm.copied_sha,
                                &full_sha[..full_sha.len().min(12)],
                            ),
                            text: full_sha,
                        },
                    );
                }
                if has_engine {
                    push_action(
                        &mut items,
                        ContextMenuActionId::Refresh,
                        cm.refresh,
                        Some(&Action::Refresh),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::Refresh),
                    );
                }
            }
            ViewKind::Grep => {
                if let Some(m) = app.views.grep().and_then(|g| g.selected_match()) {
                    title_detail = Some(format!("{}:{}", m.path, m.line_num));
                    push_action(
                        &mut items,
                        ContextMenuActionId::OpenPrimary,
                        cm.open_in_blob,
                        Some(&Action::Enter),
                        true,
                        false,
                        ContextMenuPayload::AppAction(Action::Enter),
                    );
                    if m.has_exact_display_path()
                        && let Some(exact) = exact_copyable_path_str(&m.path)
                    {
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopyPath,
                            cm.copy_path,
                            None,
                            true,
                            false,
                            ContextMenuPayload::CopyText {
                                notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                text: exact,
                            },
                        );
                    }
                    if resolve_edit_target(app).is_ok() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Edit,
                            cm.edit_at_line,
                            Some(&Action::Edit),
                            !is_ro,
                            false,
                            ContextMenuPayload::AppAction(Action::Edit),
                        );
                    }
                    if has_engine {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Refresh,
                            cm.refresh,
                            Some(&Action::Refresh),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::Refresh),
                        );
                    }
                }
            }
            ViewKind::Blob => {
                if let Some(bv) = app.views.blob() {
                    title_detail = Some(bv.path().to_string());
                    if let Some(exact) = exact_copyable_path_str(bv.path()) {
                        push_action(
                            &mut items,
                            ContextMenuActionId::CopyPath,
                            cm.copy_path,
                            None,
                            true,
                            false,
                            ContextMenuPayload::CopyText {
                                notice: crate::i18n::fmt::fmt1(cm.copied_path, &exact),
                                text: exact,
                            },
                        );
                    }
                    if has_engine {
                        push_action(
                            &mut items,
                            ContextMenuActionId::OpenBlame,
                            cm.blame,
                            Some(&Action::OpenView(ViewKind::Blame)),
                            true,
                            false,
                            ContextMenuPayload::AppAction(Action::OpenView(ViewKind::Blame)),
                        );
                    }
                    if resolve_edit_target(app).is_ok() {
                        push_action(
                            &mut items,
                            ContextMenuActionId::Edit,
                            cm.edit,
                            Some(&Action::Edit),
                            !is_ro,
                            false,
                            ContextMenuPayload::AppAction(Action::Edit),
                        );
                    }
                }
            }
            ViewKind::Pager | ViewKind::Help => {
                push_action(
                    &mut items,
                    ContextMenuActionId::Search,
                    cm.search,
                    Some(&Action::Search),
                    true,
                    false,
                    ContextMenuPayload::AppAction(Action::Search),
                );
            }
        }
    }

    // Shared pane footer section (Maximize/Restore, Close pane, Options).
    push_sep(&mut items);
    if app.split_views().is_some() {
        let label = if app.views.is_maximized() {
            cm.restore_split
        } else {
            cm.maximize_pane
        };
        push_action(
            &mut items,
            ContextMenuActionId::MaximizeRestore,
            label,
            Some(&Action::Maximize),
            true,
            false,
            ContextMenuPayload::AppAction(Action::Maximize),
        );
    }
    if can_safely_close_pane(app, pane_kind) {
        push_action(
            &mut items,
            ContextMenuActionId::ClosePane,
            cm.close_pane,
            Some(&Action::ViewClose),
            true,
            false,
            ContextMenuPayload::AppAction(Action::ViewClose),
        );
    }
    push_action(
        &mut items,
        ContextMenuActionId::OpenOptions,
        cm.options,
        Some(&Action::Options),
        true,
        false,
        ContextMenuPayload::AppAction(Action::Options),
    );

    if items.is_empty() {
        return None;
    }

    let mut menu = ContextMenuState {
        menu_id,
        locale,
        anchor,
        pane_kind,
        target: ContextMenuTargetSnapshot {
            pane_kind,
            owner_pane,
            pane_identity,
            source_generation,
            row_identity,
            is_chrome,
            commit_id,
            changes_kind,
            status_item: status_item_snap,
            diff_doc_identity,
            diff_cursor,
            diff_row_anchor,
            reviewed_diff,
        },
        title: format_menu_title(pane_kind, title_detail.as_deref()),
        items,
        selected: None,
        hovered: None,
        first_visible: 0,
        phase: ContextMenuPhase::Browse,
        pressed_item_id: None,
        status_baseline: StatusBaselineState::NotNeeded,
    };
    menu.selected = menu.first_safe_enabled_index();
    Some(menu)
}

/// Captures a bounded open-time baseline for a Status-row context menu.
pub(crate) fn prepare_status_baseline_with_engine(
    engine: &GitEngine,
    expected_item: &StatusItem,
    locale: tigrs_core::Locale,
    cancel: &CancellationToken,
) -> Result<StatusBaselineSnapshot, String> {
    let cm = &crate::i18n::catalog(locale).context_menu;
    let report = engine
        .load_status(cancel)
        .map_err(|e| format!("Failed to check status: {e}"))?;
    let live_item = find_matching_status_item(&report, expected_item)
        .ok_or_else(|| cm.stale_selection.to_string())?;
    let fingerprint = engine
        .inspect_worktree_target_fingerprint_os(live_item.os_path(), live_item.os_old_path())
        .map_err(|e| format!("Cannot inspect file: {e}"))?;
    if matches!(fingerprint.primary.worktree, WorktreeFileState::Unsupported) {
        return Err("Target file is oversized or unsupported".to_string());
    }
    Ok(StatusBaselineSnapshot {
        status_item: live_item,
        fingerprint,
    })
}

/// Finds an exact matching [`StatusItem`] in a freshly scanned [`tigrs_git::StatusReport`].
fn find_matching_status_item(
    report: &tigrs_git::StatusReport,
    expected: &StatusItem,
) -> Option<StatusItem> {
    let list = match expected.section {
        StatusSection::Staged => &report.staged,
        StatusSection::Unstaged => &report.unstaged,
        StatusSection::Untracked => &report.untracked,
        StatusSection::Unmerged => &report.unmerged,
    };
    list.iter()
        .find(|it| {
            it.section == expected.section
                && it.status_code == expected.status_code
                && it.raw_path_bytes() == expected.raw_path_bytes()
                && it.os_old_path() == expected.os_old_path()
        })
        .cloned()
}

/// Verifies that a freshly computed live status diff still contains the exact reviewed
/// file/hunk/line patch from `reviewed` (never silently adopting modified worktree bytes).
fn verify_live_diff_matches_reviewed(
    live_diff: &CommitDiff,
    reviewed: &ReviewedDiffFingerprint,
    op: &CheckedMutationOp,
) -> bool {
    match op {
        CheckedMutationOp::StageHunk { file, hunk, .. }
        | CheckedMutationOp::UnstageHunk { file, hunk, .. }
        | CheckedMutationOp::DiscardHunk { file, hunk, .. } => {
            if reviewed.selected_hunk.as_ref() != Some(hunk) {
                return false;
            }
            live_diff.files.iter().any(|live_file| {
                live_file.path == file.path
                    && live_file.raw_path == file.raw_path
                    && live_file.raw_old_path == file.raw_old_path
                    && live_file.old_mode == file.old_mode
                    && live_file.new_mode == file.new_mode
                    && live_file.hunks.iter().any(|lh| lh == hunk)
            })
        }
        CheckedMutationOp::StageLines {
            file,
            hunk,
            line_indices,
            ..
        }
        | CheckedMutationOp::UnstageLines {
            file,
            hunk,
            line_indices,
            ..
        } => {
            if reviewed.selected_hunk.as_ref() != Some(hunk)
                || reviewed.selected_line_indices.as_ref() != Some(line_indices)
            {
                return false;
            }
            live_diff.files.iter().any(|live_file| {
                live_file.path == file.path
                    && live_file.raw_path == file.raw_path
                    && live_file.raw_old_path == file.raw_old_path
                    && live_file.old_mode == file.old_mode
                    && live_file.new_mode == file.new_mode
                    && live_file.hunks.iter().any(|lh| lh == hunk)
            })
        }
        CheckedMutationOp::StageFile { .. }
        | CheckedMutationOp::UnstageFile { .. }
        | CheckedMutationOp::DiscardFile { .. }
        | CheckedMutationOp::DeleteUntrackedFile { .. } => live_diff.files == reviewed.files,
    }
}

/// Prepared payload transitioning a destructive action into `ConfirmDiscard`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedConfirmDiscard {
    /// Exact pre-validated operation.
    pub op: CheckedMutationOp,
    /// Scope header.
    pub scope_title: String,
    /// Exact display path.
    pub display_path: String,
    /// Optional hunk range (`@@ -a,b +c,d @@`).
    pub hunk_range: Option<String>,
    /// Label for destructive button.
    pub confirm_label: String,
    /// Worktree + index fingerprint captured at preparation time.
    pub snapshot: WorktreeTargetFingerprint,
    /// Verified status item.
    pub status_item: StatusItem,
}

impl PreparedConfirmDiscard {
    /// Returns `true` if this unclipped confirmation overlay fits within `(width, height)`
    /// without truncating path/hunk text or placing the destructive button on `browse_discard_row`.
    #[must_use]
    pub(crate) fn fits_terminal(
        &self,
        width: u16,
        height: u16,
        anchor: (u16, u16),
        cancel_label: &str,
        browse_discard_row: Option<u16>,
    ) -> bool {
        compute_confirm_discard_geometry(
            usize::from(width),
            usize::from(height),
            anchor,
            &ConfirmDiscardSpec {
                scope_title: &self.scope_title,
                display_path: &self.display_path,
                hunk_range: self.hunk_range.as_deref(),
                cancel_label,
                confirm_label: &self.confirm_label,
                browse_discard_row,
            },
        )
        .is_some()
    }
}

/// Prepares and validates a destructive discard/delete target against live Git state,
/// returning a [`PreparedConfirmDiscard`] snapshot or a cancellation reason.
pub(crate) fn prepare_confirm_discard_with_engine(
    engine: &GitEngine,
    target: &ContextMenuTargetSnapshot,
    op: &CheckedMutationOp,
    status_baseline: &StatusBaselineState,
    locale: tigrs_core::Locale,
    cancel: &CancellationToken,
) -> Result<PreparedConfirmDiscard, String> {
    let cm = &crate::i18n::catalog(locale).context_menu;
    let stale = || cm.stale_selection.to_string();
    if engine.is_read_only() {
        return Err("Repository is in read-only mode".to_string());
    }
    let expected_item = op.status_item();
    let report = engine
        .load_status(cancel)
        .map_err(|e| format!("Failed to check status: {e}"))?;
    let live_item = find_matching_status_item(&report, expected_item).ok_or_else(stale)?;
    let live_fp = engine
        .inspect_worktree_target_fingerprint_os(live_item.os_path(), live_item.os_old_path())
        .map_err(|_| stale())?;
    if matches!(live_fp.primary.worktree, WorktreeFileState::Unsupported) {
        return Err(stale());
    }

    // Verify worktree kind still matches a supported discardable regular file.
    match op {
        CheckedMutationOp::DeleteUntrackedFile { .. } => {
            if !matches!(
                live_fp.primary.worktree,
                WorktreeFileState::RegularFile { .. }
            ) {
                return Err(stale());
            }
        }
        CheckedMutationOp::DiscardFile { .. } | CheckedMutationOp::DiscardHunk { .. } => {
            let index_ok = !live_fp.primary.index_entries.is_empty()
                && live_fp
                    .primary
                    .index_entries
                    .iter()
                    .all(|&(mode, _, stage)| {
                        stage == 0 && (mode == 0o100_644 || mode == 0o100_755)
                    });
            let wt_ok = match live_fp.primary.worktree {
                WorktreeFileState::RegularFile { .. } => true,
                WorktreeFileState::Missing => live_item.status_code == 'D',
                _ => false,
            };
            if !index_ok || !wt_ok {
                return Err(stale());
            }
        }
        _ => return Err(stale()),
    }

    // Status-row or unhashed DiffView menu: verify live worktree + index still match open-time baseline.
    if needs_open_time_baseline(
        target.pane_kind,
        target.status_item.as_ref(),
        target.reviewed_diff.as_ref(),
    ) {
        let StatusBaselineState::Ready(ref base) = *status_baseline else {
            return Err(stale());
        };
        if base.status_item != live_item || base.fingerprint != live_fp {
            return Err(stale());
        }
    }

    // DiffView menu: verify live diff still contains the exact reviewed hunk/file patch
    // (and that whole-file mutations still match the diff-load worktree fingerprint when captured).
    if target.pane_kind == ViewKind::Diff {
        let Some(ref reviewed) = target.reviewed_diff else {
            return Err(stale());
        };
        let is_whole_file_op = matches!(
            op,
            CheckedMutationOp::StageFile { .. }
                | CheckedMutationOp::UnstageFile { .. }
                | CheckedMutationOp::DiscardFile { .. }
                | CheckedMutationOp::DeleteUntrackedFile { .. }
        );
        if is_whole_file_op
            && let Some(ref reviewed_fp) = reviewed.worktree_fingerprint
            && reviewed_fp != &live_fp
        {
            return Err(stale());
        }
        let live_diff = engine
            .compute_status_item_diff_cancellable(&live_item, cancel)
            .map_err(|_| stale())?;
        if !verify_live_diff_matches_reviewed(&live_diff, reviewed, op) {
            return Err(stale());
        }
    }

    // Exact display path (must be clean UTF-8 without control characters so it is unambiguous).
    let display_path = exact_copyable_path_from_os(live_item.os_path()).ok_or_else(|| {
        "Cannot confirm discard: path contains non-displayable characters".to_string()
    })?;

    let (scope_title, hunk_range, confirm_label) = match op {
        CheckedMutationOp::DiscardFile { .. } => (
            cm.confirm_discard_file.to_string(),
            None,
            cm.btn_discard.to_string(),
        ),
        CheckedMutationOp::DiscardHunk { hunk, .. } => {
            let old_start =
                crate::diff::layout::canonical_hunk_range_start(hunk.old_start, hunk.old_len);
            let new_start =
                crate::diff::layout::canonical_hunk_range_start(hunk.new_start, hunk.new_len);
            (
                cm.confirm_discard_hunk.to_string(),
                Some(format!(
                    "@@ -{old_start},{} +{new_start},{} @@",
                    hunk.old_len, hunk.new_len
                )),
                cm.btn_discard.to_string(),
            )
        }
        CheckedMutationOp::DeleteUntrackedFile { .. } => (
            cm.confirm_delete_untracked.to_string(),
            None,
            cm.btn_delete.to_string(),
        ),
        _ => return Err(stale()),
    };

    Ok(PreparedConfirmDiscard {
        op: op.clone(),
        scope_title,
        display_path,
        hunk_range,
        confirm_label,
        snapshot: live_fp,
        status_item: live_item,
    })
}

/// Revalidates a non-destructive or confirmed destructive mutation against live Git state
/// immediately before executing the engine write.
pub(crate) fn validate_mutation_with_engine(
    engine: &GitEngine,
    target: &ContextMenuTargetSnapshot,
    op: &CheckedMutationOp,
    status_baseline: &StatusBaselineState,
    confirm_snapshot: Option<&WorktreeTargetFingerprint>,
    locale: tigrs_core::Locale,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let stale = || {
        crate::i18n::catalog(locale)
            .context_menu
            .stale_selection
            .to_string()
    };
    if engine.is_read_only() {
        return Err("Repository is in read-only mode".to_string());
    }
    let expected_item = op.status_item();
    let report = engine.load_status(cancel).map_err(|_| stale())?;
    let live_item = find_matching_status_item(&report, expected_item).ok_or_else(stale)?;
    let live_fp = engine
        .inspect_worktree_target_fingerprint_os(live_item.os_path(), live_item.os_old_path())
        .map_err(|_| stale())?;
    if matches!(live_fp.primary.worktree, WorktreeFileState::Unsupported) {
        return Err(stale());
    }

    if let Some(expected_fp) = confirm_snapshot
        && expected_fp != &live_fp
    {
        return Err(stale());
    }

    if needs_open_time_baseline(
        target.pane_kind,
        target.status_item.as_ref(),
        target.reviewed_diff.as_ref(),
    ) {
        let StatusBaselineState::Ready(ref base) = *status_baseline else {
            return Err(stale());
        };
        if base.status_item != live_item || base.fingerprint != live_fp {
            return Err(stale());
        }
    }

    if target.pane_kind == ViewKind::Diff {
        let Some(ref reviewed) = target.reviewed_diff else {
            return Err(stale());
        };
        let is_whole_file_op = matches!(
            op,
            CheckedMutationOp::StageFile { .. }
                | CheckedMutationOp::UnstageFile { .. }
                | CheckedMutationOp::DiscardFile { .. }
                | CheckedMutationOp::DeleteUntrackedFile { .. }
        );
        if is_whole_file_op
            && let Some(ref reviewed_fp) = reviewed.worktree_fingerprint
            && reviewed_fp != &live_fp
        {
            return Err(stale());
        }
        let live_diff = engine
            .compute_status_item_diff_cancellable(&live_item, cancel)
            .map_err(|_| stale())?;
        if !verify_live_diff_matches_reviewed(&live_diff, reviewed, op) {
            return Err(stale());
        }
    }

    Ok(())
}

/// Checks whether the live UI selection, pane identity, and document still match `target`.
#[must_use]
pub(crate) fn revalidate_live_ui_target(
    app: &AppState,
    target: &ContextMenuTargetSnapshot,
) -> bool {
    if app.active_view() != Some(target.pane_kind) {
        return false;
    }
    if target.owner_pane.is_some() {
        let live_owner = app
            .split_views()
            .and_then(|(p, s)| (s == target.pane_kind).then_some(p));
        if live_owner != target.owner_pane {
            return false;
        }
    }
    if crate::app::mouse::pane_identity_for_view(app, target.pane_kind) != target.pane_identity {
        return false;
    }
    if target.is_chrome {
        return true;
    }

    match target.pane_kind {
        ViewKind::Main => {
            let (ch, oid) = crate::app::dispatch::main_selection(app);
            oid == target.commit_id && ch == target.changes_kind
        }
        ViewKind::Status => {
            let Some(status) = app.views.status() else {
                return false;
            };
            match (&target.status_item, status.row_at(status.cursor())) {
                (Some(expected), Some(StatusRow::Item(live))) => {
                    live.section == expected.section
                        && live.status_code == expected.status_code
                        && live.raw_path_bytes() == expected.raw_path_bytes()
                        && live.os_old_path() == expected.os_old_path()
                }
                (None, Some(StatusRow::Header { section, .. })) => {
                    target.row_identity == Some(RowIdentity::StatusHeader(*section))
                }
                _ => false,
            }
        }
        ViewKind::Diff => {
            let Some(dv) = app.views.diff() else {
                return false;
            };
            if target.diff_doc_identity != Some(dv.document_identity_hash()) {
                return false;
            }
            if target.diff_cursor != Some(dv.cursor()) {
                return false;
            }
            if target.diff_row_anchor != dv.row_anchor_hash(dv.cursor(), dv.is_in_fallback_mode()) {
                return false;
            }
            match (&target.status_item, dv.status_item()) {
                (Some(expected), Some(live)) => {
                    live.section == expected.section
                        && live.status_code == expected.status_code
                        && live.raw_path_bytes() == expected.raw_path_bytes()
                        && live.os_old_path() == expected.os_old_path()
                }
                (None, None) => true,
                _ => false,
            }
        }
        ViewKind::Tree
        | ViewKind::Blame
        | ViewKind::Log
        | ViewKind::Refs
        | ViewKind::Reflog
        | ViewKind::Stash
        | ViewKind::Grep
        | ViewKind::Blob
        | ViewKind::Pager
        | ViewKind::Help => {
            if let Some(expected_row) = target.row_identity
                && let Some(cur) = app.view_ref(target.pane_kind).map(View::cursor)
            {
                return crate::app::mouse::live_row_identity(app, target.pane_kind, cur)
                    == expected_row;
            }
            true
        }
    }
}

/// Box-drawing characters for context menus (thick Unicode outer border + thin
/// internal divider, matching `srcscope`, with clean ASCII fallback).
struct BoxGlyphs {
    tl: char,
    tr: char,
    bl: char,
    br: char,
    h: char,
    v: char,
    sep_h: char,
    scroll_up: char,
    scroll_down: char,
}

impl BoxGlyphs {
    const fn for_graphics(graphics: LineGraphics) -> Self {
        match graphics {
            LineGraphics::Ascii => Self {
                tl: '+',
                tr: '+',
                bl: '+',
                br: '+',
                h: '-',
                v: '|',
                sep_h: '-',
                scroll_up: '^',
                scroll_down: 'v',
            },
            LineGraphics::Utf8 => Self {
                tl: '┏',
                tr: '┓',
                bl: '┗',
                br: '┛',
                h: '━',
                v: '┃',
                sep_h: '─',
                scroll_up: '▲',
                scroll_down: '▼',
            },
        }
    }
}

/// Resolved cell styles for the context menu and `ConfirmDiscard` overlays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ContextMenuStyles {
    /// Thick outer accent border over the popup surface.
    border: Style,
    /// Popup interior surface + normal text.
    normal: Style,
    /// Embedded top-border title badge.
    title: Style,
    /// Active / hovered row or focused confirmation button.
    selected: Style,
    /// Muted text: right-aligned shortcut hints on unselected rows, internal dividers,
    /// and disabled items.
    dim: Style,
    /// Enabled unselected destructive items and unfocused destructive confirmation button.
    destructive: Style,
}

impl ContextMenuStyles {
    fn resolve(options: &ViewOptions, palette: &crate::ui_theme::UiPalette) -> Self {
        if options.no_color {
            return Self {
                border: Style::attrs_only(CellAttrs::BOLD),
                normal: Style::default(),
                title: Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD),
                selected: Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD),
                dim: Style::attrs_only(CellAttrs::DIM),
                destructive: Style::default(),
            };
        }
        let normal = if matches!(palette.category, crate::ui_theme::ThemeCategory::Adaptive) {
            Style::default()
        } else {
            palette.drawer_row_normal
        };
        let border = Style {
            fg: Some(palette.split_separator_fg),
            bg: normal.bg,
            attrs: CellAttrs::BOLD,
        };
        let dim = Style {
            fg: palette.muted_style.fg,
            bg: normal.bg,
            attrs: palette.muted_style.attrs,
        };
        let destructive = Style {
            fg: palette.diff_del.fg,
            bg: normal.bg,
            attrs: CellAttrs::empty(),
        };
        Self {
            border,
            normal,
            title: palette.title_bar_active,
            selected: palette.drawer_row_selected,
            dim,
            destructive,
        }
    }
}

/// Inputs required to lay out a `ConfirmDiscard` overlay without truncating any safety text.
struct ConfirmDiscardSpec<'a> {
    scope_title: &'a str,
    display_path: &'a str,
    hunk_range: Option<&'a str>,
    cancel_label: &'a str,
    confirm_label: &'a str,
    browse_discard_row: Option<u16>,
}

/// Exact computed cell geometry for a `ConfirmDiscard` overlay.
struct ConfirmDiscardGeometry {
    box_x: usize,
    box_y: usize,
    box_w: usize,
    box_h: usize,
    cancel_x: usize,
    cancel_w: usize,
    confirm_x: usize,
    confirm_w: usize,
    btn_y: usize,
}

/// Single source of truth for `ConfirmDiscard` bounds checking and layout geometry,
/// ensuring [`PreparedConfirmDiscard::fits_terminal`] and [`render_confirm_discard_to_canvas`]
/// never diverge.
fn compute_confirm_discard_geometry(
    width: usize,
    height: usize,
    anchor: (u16, u16),
    spec: &ConfirmDiscardSpec<'_>,
) -> Option<ConfirmDiscardGeometry> {
    let path_w = display_width_graphemes(spec.display_path) + 2;
    let hunk_w = spec
        .hunk_range
        .map_or(0, |hr| display_width_graphemes(hr) + 2);
    let cancel_w = display_width_graphemes(spec.cancel_label) + 4;
    let confirm_w = display_width_graphemes(spec.confirm_label) + 4;
    let buttons_w = 1 + cancel_w + 2 + confirm_w + 1;
    // Embedded top-border badge `" <title> "` plus >=1 trailing horizontal border cell before `┓`.
    let title_w = display_width_graphemes(spec.scope_title) + 3;
    let required_inner_w = title_w.max(path_w).max(hunk_w).max(buttons_w);
    let box_w = required_inner_w + 2;
    // top border (with embedded title) + path + [hunk] + buttons + bottom border
    let box_h = 4 + usize::from(spec.hunk_range.is_some());

    if box_w > width || box_h > height {
        return None;
    }

    // Stay above the bottom status line when space permits without blocking anti-collision shift.
    let usable_h = if height > box_h + 1 {
        height - 1
    } else {
        height
    };
    let anchor_x = usize::from(anchor.0);
    let anchor_y = usize::from(anchor.1);
    let box_x = if anchor_x + box_w <= width {
        anchor_x
    } else {
        width.saturating_sub(box_w)
    };
    let mut box_y = if anchor_y + 1 + box_h <= usable_h {
        anchor_y + 1
    } else if anchor_y >= box_h {
        (anchor_y - box_h).min(usable_h.saturating_sub(box_h))
    } else {
        usable_h.saturating_sub(box_h)
    };

    // Never place the destructive confirmation button on the exact same row as the Browse Discard item.
    let btn_rel_y = box_h - 2;
    if let Some(discard_row) = spec.browse_discard_row
        && box_y + btn_rel_y == usize::from(discard_row)
    {
        if box_y + box_h < usable_h {
            box_y += 1;
        } else {
            box_y = box_y.saturating_sub(1);
        }
        if box_y + btn_rel_y == usize::from(discard_row) {
            return None;
        }
    }

    let cancel_x = box_x + 2;
    let confirm_x = cancel_x + cancel_w + 2;
    Some(ConfirmDiscardGeometry {
        box_x,
        box_y,
        box_w,
        box_h,
        cancel_x,
        cancel_w,
        confirm_x,
        confirm_w,
        btn_y: box_y + btn_rel_y,
    })
}

/// Paints the thick top border with an embedded `" <title> "` badge right after the top-left
/// corner and an optional right-aligned scroll-up indicator that never collides with the badge.
#[allow(clippy::too_many_arguments)]
fn draw_top_border_with_title(
    canvas: &mut Canvas<'_>,
    box_x: usize,
    box_y: usize,
    box_w: usize,
    title: &str,
    has_scroll_up: bool,
    glyphs: &BoxGlyphs,
    styles: &ContextMenuStyles,
) {
    if box_w < 2 {
        return;
    }
    canvas.put_char(box_x, box_y, glyphs.tl, styles.border);
    for dx in 1..box_w - 1 {
        canvas.put_char(box_x + dx, box_y, glyphs.h, styles.border);
    }
    canvas.put_char(box_x + box_w - 1, box_y, glyphs.tr, styles.border);

    let scroll_up_x = if has_scroll_up && box_w >= 4 {
        let x = if box_w >= 6 {
            box_x + box_w - 3
        } else {
            box_x + box_w - 2
        };
        canvas.put_char(x, box_y, glyphs.scroll_up, styles.border);
        Some(x)
    } else {
        None
    };

    if title.is_empty() {
        return;
    }
    let badge_start = box_x + 1;
    let badge_limit = match scroll_up_x {
        Some(sx) if sx > badge_start + 1 => sx - 1,
        Some(sx) => sx,
        None if box_w >= 6 => box_x + box_w - 2,
        None => box_x + box_w - 1,
    };
    let avail_badge_w = badge_limit.saturating_sub(badge_start);
    if avail_badge_w < 3 {
        return;
    }
    let max_text_w = avail_badge_w - 2;
    let shown = truncate_graphemes_to_width(title, max_text_w);
    if !shown.is_empty() {
        let mut col = badge_start;
        col += canvas.put_str_max(col, box_y, " ", 1, styles.title);
        col += canvas.put_str_max(col, box_y, shown, max_text_w, styles.title);
        canvas.put_str_max(col, box_y, " ", 1, styles.title);
    }
}

fn format_context_menu_item_label<'a>(
    label: &'a str,
    enabled: bool,
    eff_enabled: bool,
    ascii: bool,
) -> std::borrow::Cow<'a, str> {
    let base: std::borrow::Cow<'a, str> = if ascii && label.contains('…') {
        std::borrow::Cow::Owned(label.replace('…', "..."))
    } else {
        std::borrow::Cow::Borrowed(label)
    };
    if !eff_enabled && !enabled {
        std::borrow::Cow::Owned(format!("{base} (RO)"))
    } else {
        base
    }
}

/// Renders `menu` directly onto `canvas` and returns its exact [`ContextMenuLayout`].
#[allow(clippy::too_many_lines)]
pub(crate) fn render_context_menu_to_canvas(
    menu: &ContextMenuState,
    canvas: &mut Canvas<'_>,
    options: &ViewOptions,
    palette: &crate::ui_theme::UiPalette,
) -> ContextMenuLayout {
    let w = canvas.width();
    let h = canvas.height();
    let glyphs = BoxGlyphs::for_graphics(options.line_graphics);
    let styles = ContextMenuStyles::resolve(options, palette);

    if let ContextMenuPhase::ConfirmDiscard(ref cfg) = menu.phase {
        return render_confirm_discard_to_canvas(
            menu.menu_id,
            menu.anchor,
            cfg,
            canvas,
            &glyphs,
            &styles,
        );
    }

    let phase_tag = menu.phase_tag();

    if w < usize::from(MIN_CONTEXT_MENU_WIDTH) || h < usize::from(MIN_CONTEXT_MENU_HEIGHT) {
        return ContextMenuLayout {
            menu_id: menu.menu_id,
            phase_tag,
            ..ContextMenuLayout::default()
        };
    }

    // Reserve space for labels FIRST, then add shortcut column only when width allows.
    // Measure against the exact rendered label+suffix (`(RO)` for read-only).
    let ascii = options.line_graphics == LineGraphics::Ascii;

    let mut max_label_w = 0usize;
    let mut max_shortcut_w = 0usize;
    for (idx, item) in menu.items.iter().enumerate() {
        if let ContextMenuItem::Action {
            label,
            shortcut,
            enabled,
            ..
        } = item
        {
            let eff_enabled = menu.is_item_effectively_enabled(idx);
            let rendered_label =
                format_context_menu_item_label(label, *enabled, eff_enabled, ascii);
            max_label_w = max_label_w.max(display_width_graphemes(rendered_label.as_ref()));
            if eff_enabled && let Some(sc) = shortcut {
                max_shortcut_w = max_shortcut_w.max(display_width_graphemes(sc));
            }
        }
    }
    let header_w = display_width_graphemes(&menu.title);
    // Cap title-driven growth so deeply nested paths never stretch the popup across the screen.
    let header_inner_w = if header_w > 0 {
        header_w.min(36) + 3
    } else {
        0
    };
    let inner_with_shortcuts = if max_shortcut_w > 0 {
        1 + max_label_w + 2 + max_shortcut_w + 1
    } else {
        1 + max_label_w + 1
    };
    let desired_box_w = inner_with_shortcuts.max(header_inner_w).max(16) + 2;
    let box_w = desired_box_w.min(w);
    let inner_w = box_w.saturating_sub(2);
    let content_w = inner_w.saturating_sub(2);

    // Stay above the bottom status line when space permits (matching srcscope).
    let usable_h = if h > 3 { h - 1 } else { h };
    let avail_for_items = usable_h.saturating_sub(2).max(1);
    let visible_items = menu.items.len().min(avail_for_items);
    let box_h = visible_items + 2;

    // Flip left / up cleanly at terminal edges.
    let anchor_x = usize::from(menu.anchor.0);
    let anchor_y = usize::from(menu.anchor.1);
    let box_x = if anchor_x + box_w <= w {
        anchor_x
    } else {
        w.saturating_sub(box_w)
    };
    let box_y = if anchor_y + 1 + box_h <= usable_h {
        anchor_y + 1
    } else if anchor_y >= box_h {
        (anchor_y - box_h).min(usable_h.saturating_sub(box_h))
    } else {
        usable_h.saturating_sub(box_h)
    };

    let active_hi = menu.active_highlight();
    let first_vis = menu.effective_first_visible(visible_items);
    let has_scroll_up = first_vis > 0;
    let has_scroll_down = first_vis.saturating_add(visible_items) < menu.items.len();

    // Thick top border with embedded title badge and optional scroll-up cue.
    draw_top_border_with_title(
        canvas,
        box_x,
        box_y,
        box_w,
        &menu.title,
        has_scroll_up,
        &glyphs,
        &styles,
    );

    // Thick bottom border with optional right-aligned scroll-down cue.
    let bottom_y = box_y + box_h - 1;
    canvas.put_char(box_x, bottom_y, glyphs.bl, styles.border);
    for dx in 1..box_w.saturating_sub(1) {
        canvas.put_char(box_x + dx, bottom_y, glyphs.h, styles.border);
    }
    if has_scroll_down && box_w >= 4 {
        let scroll_down_x = if box_w >= 6 {
            box_x + box_w - 3
        } else {
            box_x + box_w - 2
        };
        canvas.put_char(scroll_down_x, bottom_y, glyphs.scroll_down, styles.border);
    }
    canvas.put_char(box_x + box_w - 1, bottom_y, glyphs.br, styles.border);

    let mut rows = Vec::with_capacity(visible_items);

    for rel in 0..visible_items {
        let item_idx = first_vis + rel;
        let y = box_y + 1 + rel;
        canvas.put_char(box_x, y, glyphs.v, styles.border);
        canvas.put_char(box_x + box_w - 1, y, glyphs.v, styles.border);

        match &menu.items[item_idx] {
            ContextMenuItem::Separator => {
                for dx in 1..box_w.saturating_sub(1) {
                    canvas.put_char(box_x + dx, y, glyphs.sep_h, styles.dim);
                }
            }
            ContextMenuItem::Action {
                id,
                label,
                shortcut,
                enabled,
                destructive,
                ..
            } => {
                let eff_enabled = menu.is_item_effectively_enabled(item_idx);
                let is_hi = eff_enabled && active_hi == Some(item_idx);
                let row_style = if !eff_enabled {
                    styles.dim
                } else if is_hi {
                    styles.selected
                } else if *destructive {
                    styles.destructive
                } else {
                    styles.normal
                };
                let shortcut_style = if is_hi { styles.selected } else { styles.dim };
                canvas.fill_rect(box_x + 1, y, inner_w, 1, ' ', row_style);

                let label_text =
                    format_context_menu_item_label(label, *enabled, eff_enabled, ascii);

                // Reserve label width first; draw right-aligned dimmed shortcut only when both fit.
                let label_w = display_width_graphemes(label_text.as_ref());
                let sc_str = if eff_enabled {
                    shortcut.as_deref()
                } else {
                    None
                };
                let sc_w = sc_str.map_or(0, display_width_graphemes);
                let show_shortcut = sc_w > 0 && label_w + 2 + sc_w <= content_w;
                let label_budget = if show_shortcut {
                    content_w.saturating_sub(sc_w + 2)
                } else {
                    content_w
                };
                let shown_label = truncate_graphemes_to_width(label_text.as_ref(), label_budget);
                canvas.put_str_max(box_x + 2, y, shown_label, label_budget, row_style);

                if show_shortcut && let Some(sc) = sc_str {
                    let sc_x = (box_x + box_w - 2).saturating_sub(sc_w);
                    canvas.put_str_max(sc_x, y, sc, sc_w, shortcut_style);
                }

                if phase_tag == 0 {
                    rows.push(ContextMenuRowHit {
                        y: u16::try_from(y).unwrap_or(u16::MAX),
                        item_index: item_idx,
                        action_id: *id,
                        enabled: eff_enabled,
                    });
                }
            }
        }
    }

    ContextMenuLayout {
        menu_id: menu.menu_id,
        rect: CellRect {
            x: u16::try_from(box_x).unwrap_or(u16::MAX),
            y: u16::try_from(box_y).unwrap_or(u16::MAX),
            width: u16::try_from(box_w).unwrap_or(u16::MAX),
            height: u16::try_from(box_h).unwrap_or(u16::MAX),
        },
        phase_tag,
        first_visible: first_vis,
        max_visible_rows: visible_items,
        rows,
        confirm_cancel_rect: None,
        confirm_discard_rect: None,
        confirm_overflowed: false,
    }
}

/// Renders the explicit typed `ConfirmDiscard` overlay, ensuring full unclipped target display
/// and ensuring the destructive button never sits on the original Browse Discard row.
fn render_confirm_discard_to_canvas(
    menu_id: u64,
    anchor: (u16, u16),
    cfg: &ConfirmDiscardState,
    canvas: &mut Canvas<'_>,
    glyphs: &BoxGlyphs,
    styles: &ContextMenuStyles,
) -> ContextMenuLayout {
    let w = canvas.width();
    let h = canvas.height();

    let Some(geom) = compute_confirm_discard_geometry(
        w,
        h,
        anchor,
        &ConfirmDiscardSpec {
            scope_title: &cfg.scope_title,
            display_path: &cfg.display_path,
            hunk_range: cfg.hunk_range.as_deref(),
            cancel_label: &cfg.cancel_label,
            confirm_label: &cfg.confirm_label,
            browse_discard_row: cfg.browse_discard_row,
        },
    ) else {
        // Refuse to present a truncated or ambiguous confirmation target!
        return ContextMenuLayout {
            menu_id,
            phase_tag: 2,
            confirm_overflowed: true,
            ..ContextMenuLayout::default()
        };
    };

    let path_line = format!(" {} ", cfg.display_path);
    let hunk_line = cfg.hunk_range.as_ref().map(|hr| format!(" {hr} "));
    let cancel_btn = format!("[ {} ]", cfg.cancel_label);
    let confirm_btn = format!("[ {} ]", cfg.confirm_label);
    let inner_w = geom.box_w - 2;

    // Thick top border with embedded unclipped scope title badge.
    draw_top_border_with_title(
        canvas,
        geom.box_x,
        geom.box_y,
        geom.box_w,
        &cfg.scope_title,
        false,
        glyphs,
        styles,
    );

    // Thick bottom border.
    let bottom_y = geom.box_y + geom.box_h - 1;
    canvas.put_char(geom.box_x, bottom_y, glyphs.bl, styles.border);
    for dx in 1..geom.box_w - 1 {
        canvas.put_char(geom.box_x + dx, bottom_y, glyphs.h, styles.border);
    }
    canvas.put_char(
        geom.box_x + geom.box_w - 1,
        bottom_y,
        glyphs.br,
        styles.border,
    );

    // Thick side walls + popup body fill.
    for dy in 1..geom.box_h - 1 {
        let y = geom.box_y + dy;
        canvas.put_char(geom.box_x, y, glyphs.v, styles.border);
        canvas.fill_rect(geom.box_x + 1, y, inner_w, 1, ' ', styles.normal);
        canvas.put_char(geom.box_x + geom.box_w - 1, y, glyphs.v, styles.border);
    }

    // Row 1: Full unclipped path.
    let mut cur_y = geom.box_y + 1;
    canvas.put_str_max(geom.box_x + 1, cur_y, &path_line, inner_w, styles.normal);

    // Optional row 2: Full unclipped hunk range.
    if let Some(ref hl) = hunk_line {
        cur_y += 1;
        canvas.put_str_max(geom.box_x + 1, cur_y, hl, inner_w, styles.normal);
    }

    // Button row: [ Cancel ]  [ Discard ]
    let cancel_style = if cfg.focused_confirm {
        styles.normal
    } else {
        styles.selected
    };
    let confirm_style = if cfg.focused_confirm {
        styles.selected
    } else {
        styles.destructive
    };
    canvas.put_str_max(
        geom.cancel_x,
        geom.btn_y,
        &cancel_btn,
        geom.cancel_w,
        cancel_style,
    );
    canvas.put_str_max(
        geom.confirm_x,
        geom.btn_y,
        &confirm_btn,
        geom.confirm_w,
        confirm_style,
    );

    ContextMenuLayout {
        menu_id,
        rect: CellRect {
            x: u16::try_from(geom.box_x).unwrap_or(u16::MAX),
            y: u16::try_from(geom.box_y).unwrap_or(u16::MAX),
            width: u16::try_from(geom.box_w).unwrap_or(u16::MAX),
            height: u16::try_from(geom.box_h).unwrap_or(u16::MAX),
        },
        phase_tag: 2,
        first_visible: 0,
        max_visible_rows: 0,
        rows: Vec::new(),
        confirm_cancel_rect: Some(CellRect {
            x: u16::try_from(geom.cancel_x).unwrap_or(u16::MAX),
            y: u16::try_from(geom.btn_y).unwrap_or(u16::MAX),
            width: u16::try_from(geom.cancel_w).unwrap_or(u16::MAX),
            height: 1,
        }),
        confirm_discard_rect: Some(CellRect {
            x: u16::try_from(geom.confirm_x).unwrap_or(u16::MAX),
            y: u16::try_from(geom.btn_y).unwrap_or(u16::MAX),
            width: u16::try_from(geom.confirm_w).unwrap_or(u16::MAX),
            height: 1,
        }),
        confirm_overflowed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_copyable_path_rejects_control_chars_and_bidi_overrides() {
        assert_eq!(
            exact_copyable_path_str("src/main.rs").as_deref(),
            Some("src/main.rs")
        );
        assert_eq!(
            exact_copyable_path_str("docs/日本語.md").as_deref(),
            Some("docs/日本語.md")
        );
        for unsafe_path in [
            "a\nb.txt",
            "a\rb.txt",
            "a\tb.txt",
            "a\x1b[31mb.txt",
            "a\u{202E}txt.rs",
        ] {
            assert!(
                exact_copyable_path_str(unsafe_path).is_none(),
                "path with control/BiDi char must be rejected: {unsafe_path:?}"
            );
            assert!(
                exact_copyable_path_from_os(std::ffi::OsStr::new(unsafe_path)).is_none(),
                "OsStr path with control/BiDi char must be rejected: {unsafe_path:?}"
            );
        }
    }

    #[test]
    fn test_format_menu_title_normalizes_tabs_newlines_and_ascii_separator() {
        let title = format_menu_title(ViewKind::Main, Some("foo\tbar\nbaz"));
        assert!(!title.contains('\t'));
        assert!(!title.contains('\n'));
        assert!(title.contains(" - "));
        assert!(!title.contains('·'));
    }

    fn dummy_target_snapshot() -> ContextMenuTargetSnapshot {
        ContextMenuTargetSnapshot {
            pane_kind: ViewKind::Status,
            owner_pane: None,
            pane_identity: 1,
            source_generation: None,
            row_identity: None,
            is_chrome: false,
            commit_id: None,
            changes_kind: None,
            status_item: None,
            diff_doc_identity: None,
            diff_cursor: None,
            diff_row_anchor: None,
            reviewed_diff: None,
        }
    }

    fn make_visual_test_menu(title: &str, items: Vec<ContextMenuItem>) -> ContextMenuState {
        ContextMenuState {
            menu_id: 1,
            anchor: (4, 2),
            pane_kind: ViewKind::Status,
            title: title.to_string(),
            locale: tigrs_core::Locale::En,
            target: dummy_target_snapshot(),
            items,
            selected: Some(0),
            hovered: None,
            first_visible: 0,
            phase: ContextMenuPhase::Browse,
            pressed_item_id: None,
            status_baseline: StatusBaselineState::NotNeeded,
        }
    }

    fn render_menu_grid(
        menu: &ContextMenuState,
        w: usize,
        h: usize,
        options: &ViewOptions,
        palette: &crate::ui_theme::UiPalette,
    ) -> (crate::canvas::ScreenGrid, ContextMenuLayout) {
        let mut grid = crate::canvas::ScreenGrid::new(w, h);
        let mut graphemes = crate::canvas::GraphemeTable::new();
        let mut canvas = Canvas::new(&mut grid, &mut graphemes);
        let layout = render_context_menu_to_canvas(menu, &mut canvas, options, palette);
        (grid, layout)
    }

    fn row_chars(grid: &crate::canvas::ScreenGrid, y: usize, x0: usize, width: usize) -> String {
        (x0..x0 + width)
            .map(|x| grid.cell(x, y).map_or(' ', |c| c.ch))
            .collect()
    }

    #[test]
    fn test_context_menu_srcscope_visuals_borders_embedded_title_dim_shortcuts_and_separators() {
        use crate::canvas::Color;
        use crate::ui_theme::UiPalette;
        use tigrs_core::config_enums::UiThemeId;

        let items = vec![
            ContextMenuItem::Action {
                id: ContextMenuActionId::OpenPrimary,
                label: "Open diff".to_string(),
                shortcut: Some("Enter".to_string()),
                enabled: true,
                destructive: false,
                payload: Box::new(ContextMenuPayload::AppAction(Action::Enter)),
            },
            ContextMenuItem::Action {
                id: ContextMenuActionId::PrimaryMutation,
                label: "Stage file".to_string(),
                shortcut: Some("s".to_string()),
                enabled: true,
                destructive: false,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusUpdate)),
            },
            ContextMenuItem::Separator,
            ContextMenuItem::Action {
                id: ContextMenuActionId::DiscardMutation,
                label: "Discard file…".to_string(),
                shortcut: Some("!".to_string()),
                enabled: true,
                destructive: true,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusRevert)),
            },
            ContextMenuItem::Action {
                id: ContextMenuActionId::DiscardMutation,
                label: "Delete file".to_string(),
                shortcut: Some("d".to_string()),
                enabled: false,
                destructive: true,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusRevert)),
            },
        ];

        // 1. Named theme (Tokyo Night): thick accent border, embedded title badge, elevated
        //    popup surface, thin dimmed separator, dimmed unselected shortcuts, red destructive.
        let menu = make_visual_test_menu("[status] - tracked.txt", items.clone());
        let opts = ViewOptions::default();
        let palette = UiPalette::for_theme(UiThemeId::TokyoNight);
        let (grid, layout) = render_menu_grid(&menu, 80, 24, &opts, &palette);

        let bx = usize::from(layout.rect.x);
        let by = usize::from(layout.rect.y);
        let bw = usize::from(layout.rect.width);
        let bh = usize::from(layout.rect.height);
        // Compact height: items + top border (embedded title) + bottom border.
        assert_eq!(bh, 7);
        assert_eq!(by, 3);

        // Thick outer border corners + embedded title pill.
        let top_row = row_chars(&grid, by, bx, bw);
        assert!(
            top_row.starts_with("┏ [status] - tracked.txt ━") && top_row.ends_with('┓'),
            "expected thick top border with embedded title badge, got: {top_row:?}"
        );
        let tl_cell = grid.cell(bx, by).unwrap();
        assert_eq!(tl_cell.fg, Some(palette.split_separator_fg));
        assert_eq!(tl_cell.bg, palette.drawer_row_normal.bg);
        assert_eq!(tl_cell.attrs, CellAttrs::BOLD);

        let title_cell = grid.cell(bx + 2, by).unwrap();
        assert_eq!(title_cell.fg, palette.title_bar_active.fg);
        assert_eq!(title_cell.bg, palette.title_bar_active.bg);
        assert_eq!(title_cell.attrs, palette.title_bar_active.attrs);

        let bot_row = row_chars(&grid, by + bh - 1, bx, bw);
        assert!(bot_row.starts_with('┗') && bot_row.ends_with('┛'));

        // Row 0 (selected): clean 1-space pad (no `>` prefix), selected style across label + shortcut.
        let r0 = row_chars(&grid, by + 1, bx, bw);
        assert!(
            r0.starts_with("┃ Open diff ") && r0.ends_with(" Enter ┃"),
            "selected row must have clean 1-space margins: {r0:?}"
        );
        assert_eq!(
            grid.cell(bx + 2, by + 1).unwrap().bg,
            palette.drawer_row_selected.bg
        );
        assert_eq!(
            grid.cell(bx + bw - 3, by + 1).unwrap().bg,
            palette.drawer_row_selected.bg
        );
        assert_eq!(
            grid.cell(bx + bw - 3, by + 1).unwrap().fg,
            palette.drawer_row_selected.fg
        );

        // Row 1 (unselected normal): normal label, dimmed right-aligned shortcut.
        let r1 = row_chars(&grid, by + 2, bx, bw);
        assert!(
            r1.starts_with("┃ Stage file ") && r1.ends_with(" s ┃"),
            "unselected row layout mismatch: {r1:?}"
        );
        assert_eq!(
            grid.cell(bx + 2, by + 2).unwrap().fg,
            palette.drawer_row_normal.fg
        );
        assert_eq!(
            grid.cell(bx + bw - 3, by + 2).unwrap().fg,
            palette.muted_style.fg
        );
        assert_eq!(
            grid.cell(bx + bw - 3, by + 2).unwrap().bg,
            palette.drawer_row_normal.bg
        );

        // Row 2 (separator): thin horizontal `─` in dim style framed by thick `┃` walls.
        let r2 = row_chars(&grid, by + 3, bx, bw);
        assert!(
            r2.starts_with("┃─") && r2.ends_with("─┃"),
            "separator must use thin rule inside thick walls: {r2:?}"
        );
        assert_eq!(
            grid.cell(bx + 1, by + 3).unwrap().fg,
            palette.muted_style.fg
        );
        assert_eq!(
            grid.cell(bx + 1, by + 3).unwrap().bg,
            palette.drawer_row_normal.bg
        );

        // Row 3 (unselected destructive): red fg on popup surface, dimmed shortcut.
        let r3 = row_chars(&grid, by + 4, bx, bw);
        assert!(r3.starts_with("┃ Discard file… ") && r3.ends_with(" ! ┃"));
        assert_eq!(grid.cell(bx + 2, by + 4).unwrap().fg, palette.diff_del.fg);
        assert_eq!(
            grid.cell(bx + 2, by + 4).unwrap().bg,
            palette.drawer_row_normal.bg
        );
        assert_eq!(
            grid.cell(bx + bw - 3, by + 4).unwrap().fg,
            palette.muted_style.fg
        );

        // Row 4 (disabled RO): clean 1-space pad (no `-` clutter), `(RO)` suffix, dimmed, no shortcut.
        let r4 = row_chars(&grid, by + 5, bx, bw);
        assert!(
            r4.starts_with("┃ Delete file (RO)") && !r4.ends_with(" d ┃"),
            "disabled RO row mismatch: {r4:?}"
        );
        assert_eq!(
            grid.cell(bx + 2, by + 5).unwrap().fg,
            palette.muted_style.fg
        );

        // 2. Adaptive (`Default`) theme preserves terminal-native transparent popup surface (`bg: None`).
        let adaptive = UiPalette::for_theme(UiThemeId::Default);
        let (adaptive_grid, adaptive_layout) = render_menu_grid(&menu, 80, 24, &opts, &adaptive);
        let abx = usize::from(adaptive_layout.rect.x);
        let aby = usize::from(adaptive_layout.rect.y);
        assert_eq!(adaptive_grid.cell(abx + 2, aby + 2).unwrap().bg, None);
        assert_eq!(adaptive_grid.cell(abx + 2, aby + 2).unwrap().fg, None);
        assert_eq!(adaptive_grid.cell(abx, aby).unwrap().fg, Some(Color::Cyan));
        assert_eq!(adaptive_grid.cell(abx, aby).unwrap().bg, None);
        assert_eq!(adaptive_grid.cell(abx, aby).unwrap().attrs, CellAttrs::BOLD);
        assert_eq!(
            adaptive_grid.cell(abx + 2, aby).unwrap().attrs,
            CellAttrs::REVERSE | CellAttrs::BOLD
        );
        assert_eq!(
            adaptive_grid.cell(abx + 2, aby + 4).unwrap().fg,
            Some(Color::Red)
        );

        // 3. `no_color` mode emits zero foreground/background colors while preserving visual hierarchy.
        let no_color_opts = ViewOptions {
            no_color: true,
            ..ViewOptions::default()
        };
        let (ncgrid, nclayout) = render_menu_grid(&menu, 80, 24, &no_color_opts, &palette);
        let nbx = usize::from(nclayout.rect.x);
        let nby = usize::from(nclayout.rect.y);
        let nbw = usize::from(nclayout.rect.width);
        let nbh = usize::from(nclayout.rect.height);
        for y in nby..nby + nbh {
            for x in nbx..nbx + nbw {
                let c = ncgrid.cell(x, y).unwrap();
                assert_eq!(c.fg, None, "no_color cell ({x},{y}) leaked fg");
                assert_eq!(c.bg, None, "no_color cell ({x},{y}) leaked bg");
            }
        }
        assert_eq!(ncgrid.cell(nbx, nby).unwrap().attrs, CellAttrs::BOLD);
        assert_eq!(
            ncgrid.cell(nbx + 2, nby).unwrap().attrs,
            CellAttrs::REVERSE | CellAttrs::BOLD
        );
        assert_eq!(ncgrid.cell(nbx + 1, nby + 3).unwrap().attrs, CellAttrs::DIM);

        // 4. High-contrast theme: selecting the destructive row uses `drawer_row_selected`
        //    (guaranteed WCAG AAA contrast, never red-on-yellow clash).
        let mut hc_menu = make_visual_test_menu("[status]", items.clone());
        hc_menu.selected = Some(3);
        let hc_dark = UiPalette::for_theme(UiThemeId::HighContrastDark);
        let (hcgrid, hclayout) = render_menu_grid(&hc_menu, 80, 24, &opts, &hc_dark);
        let hbx = usize::from(hclayout.rect.x);
        let hby = usize::from(hclayout.rect.y);
        assert_eq!(
            hcgrid.cell(hbx + 2, hby + 4).unwrap().fg,
            hc_dark.drawer_row_selected.fg
        );
        assert_eq!(
            hcgrid.cell(hbx + 2, hby + 4).unwrap().bg,
            hc_dark.drawer_row_selected.bg
        );

        // 5. ASCII fallback uses `+`, `-`, `|` and replaces Unicode ellipsis with `...`.
        let ascii_opts = ViewOptions {
            line_graphics: LineGraphics::Ascii,
            ..ViewOptions::default()
        };
        let (ascii_grid, ascii_layout) = render_menu_grid(&menu, 80, 24, &ascii_opts, &palette);
        let asx = usize::from(ascii_layout.rect.x);
        let asy = usize::from(ascii_layout.rect.y);
        let asw = usize::from(ascii_layout.rect.width);
        assert!(row_chars(&ascii_grid, asy, asx, asw).starts_with("+ [status] - tracked.txt -"));
        assert!(row_chars(&ascii_grid, asy + 3, asx, asw).starts_with("|--"));
        assert!(row_chars(&ascii_grid, asy + 4, asx, asw).contains("Discard file..."));
    }

    #[test]
    fn test_context_menu_update_hover_preserves_last_selection_on_leave_separator_and_disabled() {
        let items = vec![
            ContextMenuItem::Action {
                id: ContextMenuActionId::OpenPrimary,
                label: "Open diff".to_string(),
                shortcut: Some("Enter".to_string()),
                enabled: true,
                destructive: false,
                payload: Box::new(ContextMenuPayload::AppAction(Action::Enter)),
            },
            ContextMenuItem::Action {
                id: ContextMenuActionId::PrimaryMutation,
                label: "Stage file".to_string(),
                shortcut: Some("s".to_string()),
                enabled: true,
                destructive: false,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusUpdate)),
            },
            ContextMenuItem::Separator,
            ContextMenuItem::Action {
                id: ContextMenuActionId::DiscardMutation,
                label: "Discard file…".to_string(),
                shortcut: Some("!".to_string()),
                enabled: true,
                destructive: true,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusRevert)),
            },
            ContextMenuItem::Action {
                id: ContextMenuActionId::DiscardMutation,
                label: "Delete file".to_string(),
                shortcut: Some("d".to_string()),
                enabled: false,
                destructive: true,
                payload: Box::new(ContextMenuPayload::AppAction(Action::StatusRevert)),
            },
        ];
        let mut menu = make_visual_test_menu("[status]", items);
        assert_eq!(menu.active_highlight(), Some(0));

        // Hover item 1 -> updates both hovered and selected.
        assert!(menu.update_hover(Some(1)));
        assert_eq!(menu.hovered, Some(1));
        assert_eq!(menu.selected, Some(1));
        assert_eq!(menu.active_highlight(), Some(1));

        // Repeated hover on same item -> no repaint.
        assert!(!menu.update_hover(Some(1)));

        // Move off onto separator / outside (`None`) -> clears hovered, keeps selected on 1, no repaint.
        assert!(!menu.update_hover(None));
        assert_eq!(menu.hovered, None);
        assert_eq!(menu.selected, Some(1));
        assert_eq!(menu.active_highlight(), Some(1));

        // Hover over separator index or disabled item -> keeps selected on 1, no repaint.
        assert!(!menu.update_hover(Some(2)));
        assert!(!menu.update_hover(Some(4)));
        assert_eq!(menu.active_highlight(), Some(1));

        // Keyboard Down continues from last hovered item (1 -> 3, skipping separator 2).
        assert!(menu.select_next(10));
        assert_eq!(menu.active_highlight(), Some(3));
    }

    #[test]
    fn test_context_menu_scroll_cues_avoid_title_collision_and_stay_above_status_bar() {
        use crate::ui_theme::UiPalette;
        use tigrs_core::config_enums::UiThemeId;

        let items: Vec<ContextMenuItem> = (0..7)
            .map(|i| ContextMenuItem::Action {
                id: ContextMenuActionId::OpenPrimary,
                label: format!("Action item {i}"),
                shortcut: Some(format!("{i}")),
                enabled: true,
                destructive: false,
                payload: Box::new(ContextMenuPayload::AppAction(Action::Enter)),
            })
            .collect();
        let long_title =
            "[status] - crates/tigrs-ui/src/nested/deeply/very_long_file_name_for_menu.rs";
        let mut menu = make_visual_test_menu(long_title, items);
        let opts = ViewOptions::default();
        let palette = UiPalette::for_theme(UiThemeId::CatppuccinMocha);

        // On an 80x24 screen, long title must NOT bloat popup across the whole viewport.
        let (_, wide_layout) = render_menu_grid(&menu, 80, 24, &opts, &palette);
        assert!(
            wide_layout.rect.width <= 44,
            "long title should cap menu growth, got width={}",
            wide_layout.rect.width
        );

        // On a short 30x6 screen, popup stays strictly above row 5 (status bar) and shows `▼`.
        let (g0, l0) = render_menu_grid(&menu, 30, 6, &opts, &palette);
        assert!(
            l0.rect.y + l0.rect.height <= 5,
            "menu must stay above bottom status bar: {:?}",
            l0.rect
        );
        let bx = usize::from(l0.rect.x);
        let by = usize::from(l0.rect.y);
        let bw = usize::from(l0.rect.width);
        let bh = usize::from(l0.rect.height);
        assert_eq!(g0.cell(bx + bw - 3, by + bh - 1).unwrap().ch, '▼');
        assert_ne!(g0.cell(bx + bw - 3, by).unwrap().ch, '▲');

        // Scrolled down (`first_visible = 2`): `▲` on top right must NOT collide with title badge.
        menu.first_visible = 2;
        let (g2, l2) = render_menu_grid(&menu, 30, 6, &opts, &palette);
        let bx2 = usize::from(l2.rect.x);
        let by2 = usize::from(l2.rect.y);
        let bw2 = usize::from(l2.rect.width);
        assert_eq!(g2.cell(bx2 + bw2 - 3, by2).unwrap().ch, '▲');
        assert_eq!(g2.cell(bx2 + bw2 - 4, by2).unwrap().ch, '━');
        assert_eq!(
            g2.cell(bx2 + bw2 - 4, by2).unwrap().bg,
            palette.drawer_row_normal.bg,
            "gap cell before ▲ must remain border style, not title badge"
        );
        assert_eq!(g2.cell(bx2 + bw2 - 2, by2).unwrap().ch, '━');
        assert_eq!(g2.cell(bx2 + bw2 - 1, by2).unwrap().ch, '┓');
    }

    #[test]
    fn test_confirm_discard_embedded_title_thick_border_and_fits_terminal_exact_parity() {
        use crate::ui_theme::UiPalette;
        use tigrs_core::config_enums::UiThemeId;

        let item = StatusItem::new('M', StatusSection::Unstaged, "src/lib.rs", None);
        let fp = WorktreeTargetFingerprint {
            primary: tigrs_git::WorktreeEntryFingerprint {
                worktree: WorktreeFileState::Missing,
                index_entries: Vec::new(),
            },
            old: None,
        };
        let prepared = PreparedConfirmDiscard {
            op: CheckedMutationOp::DiscardFile {
                status_item: item.clone(),
                from_diff: false,
            },
            scope_title: "Discard file".to_string(),
            display_path: "src/lib.rs".to_string(),
            hunk_range: Some("@@ -10,4 +10,6 @@".to_string()),
            confirm_label: "Discard".to_string(),
            snapshot: fp.clone(),
            status_item: item.clone(),
        };

        let make_confirm_menu = |focused_confirm: bool, browse_row: Option<u16>| {
            let mut m = make_visual_test_menu("[status]", Vec::new());
            m.phase = ContextMenuPhase::ConfirmDiscard(Box::new(ConfirmDiscardState {
                op: prepared.op.clone(),
                scope_title: prepared.scope_title.clone(),
                display_path: prepared.display_path.clone(),
                hunk_range: prepared.hunk_range.clone(),
                confirm_label: prepared.confirm_label.clone(),
                cancel_label: "Cancel".to_string(),
                focused_confirm,
                snapshot: fp.clone(),
                status_item: item.clone(),
                browse_discard_row: browse_row,
                presented_at_rev: None,
                initiating_click_at: Instant::now(),
                pressed_button: None,
            }));
            m
        };

        let opts = ViewOptions::default();
        let palette = UiPalette::for_theme(UiThemeId::TokyoNight);

        // 1. Default focus (`Cancel`): embedded top-border title, unclipped path + hunk, red Discard.
        let m_cancel = make_confirm_menu(false, Some(3));
        let (grid, layout) = render_menu_grid(&m_cancel, 80, 24, &opts, &palette);
        assert!(!layout.confirm_overflowed);
        let bx = usize::from(layout.rect.x);
        let by = usize::from(layout.rect.y);
        let bw = usize::from(layout.rect.width);
        let bh = usize::from(layout.rect.height);
        assert_eq!(
            bh, 5,
            "hunk confirm height: top + path + hunk + buttons + bottom"
        );
        let top = row_chars(&grid, by, bx, bw);
        assert!(
            top.starts_with("┏ Discard file ━") && top.ends_with('┓'),
            "confirm top border must embed unclipped title badge: {top:?}"
        );
        let cancel_rect = layout.confirm_cancel_rect.unwrap();
        let discard_rect = layout.confirm_discard_rect.unwrap();
        assert_eq!(
            grid.cell(usize::from(cancel_rect.x), usize::from(cancel_rect.y))
                .unwrap()
                .bg,
            palette.drawer_row_selected.bg
        );
        assert_eq!(
            grid.cell(usize::from(discard_rect.x), usize::from(discard_rect.y))
                .unwrap()
                .fg,
            palette.diff_del.fg
        );

        // 2. Focused destructive button (`Discard`): high-contrast selected style on Discard.
        let m_confirm = make_confirm_menu(true, Some(3));
        let (grid2, layout2) = render_menu_grid(&m_confirm, 80, 24, &opts, &palette);
        let cancel_rect2 = layout2.confirm_cancel_rect.unwrap();
        let discard_rect2 = layout2.confirm_discard_rect.unwrap();
        assert_eq!(
            grid2
                .cell(usize::from(cancel_rect2.x), usize::from(cancel_rect2.y))
                .unwrap()
                .bg,
            palette.drawer_row_normal.bg
        );
        assert_eq!(
            grid2
                .cell(usize::from(discard_rect2.x), usize::from(discard_rect2.y))
                .unwrap()
                .bg,
            palette.drawer_row_selected.bg
        );

        // 3. Exact 1:1 parity sweep between `PreparedConfirmDiscard::fits_terminal` and
        //    `render_context_menu_to_canvas` across narrow/short dimensions and browse rows.
        for w in [16u16, 20, 26, 27, 28, 40] {
            for h in [3u16, 4, 5, 6, 7, 10] {
                for browse_row in [None, Some(0u16), Some(2), Some(3), Some(4), Some(6)] {
                    let expected_fits = prepared.fits_terminal(w, h, (4, 2), "Cancel", browse_row);
                    let cm = make_confirm_menu(false, browse_row);
                    let (_, l) =
                        render_menu_grid(&cm, usize::from(w), usize::from(h), &opts, &palette);
                    assert_eq!(
                        expected_fits, !l.confirm_overflowed,
                        "fits_terminal vs render mismatch at {w}x{h} browse_row={browse_row:?}"
                    );
                    if expected_fits && let Some(br) = browse_row {
                        assert_ne!(
                            l.confirm_discard_rect.unwrap().y,
                            br,
                            "destructive confirm button collided with browse_discard_row at {w}x{h}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_round2_b4_scroll_by_clears_hover_and_keeps_selection_visible_non_destructive() {
        let mut items = Vec::new();
        for i in 0..10 {
            items.push(ContextMenuItem::Action {
                id: ContextMenuActionId::CopyPath,
                label: format!("Item {i}"),
                shortcut: None,
                enabled: true,
                // Make item 4 destructive so scrolling to [4..8) must pick safe item 5, not 4.
                destructive: i == 4,
                payload: Box::new(ContextMenuPayload::CopyText {
                    text: "a.rs".to_string(),
                    notice: "Copied".to_string(),
                }),
            });
        }
        let target = ContextMenuTargetSnapshot {
            pane_kind: ViewKind::Status,
            owner_pane: None,
            pane_identity: 1,
            source_generation: None,
            row_identity: None,
            is_chrome: false,
            commit_id: None,
            changes_kind: None,
            status_item: None,
            diff_doc_identity: None,
            diff_cursor: None,
            diff_row_anchor: None,
            reviewed_diff: None,
        };
        let mut state = ContextMenuState {
            menu_id: 1,
            locale: tigrs_core::Locale::En,
            anchor: (0, 0),
            pane_kind: ViewKind::Status,
            target,
            title: "Menu".to_string(),
            items,
            selected: Some(0),
            hovered: Some(1),
            first_visible: 0,
            phase: ContextMenuPhase::Browse,
            pressed_item_id: None,
            status_baseline: StatusBaselineState::NotNeeded,
        };

        assert!(state.scroll_by(4, 4));
        assert_eq!(state.first_visible, 4);
        assert_eq!(state.hovered, None, "scroll_by must clear stale hover");
        assert_eq!(
            state.selected,
            Some(5),
            "scroll_by must move off-screen selection to first visible safe enabled item"
        );
    }

    fn init_ci_git_repo() -> tempfile::TempDir {
        use std::process::Command;

        let dir = tempfile::tempdir().expect("create tempdir");
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_COUNT", "0")
                .args(args)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed with {status}");
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(dir.path().join("a.txt"), "line1\n").unwrap();
        std::fs::write(dir.path().join("empty.txt"), "").unwrap();
        std::fs::write(dir.path().join("del.txt"), "gone\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.txt", dir.path().join("sym")).unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "initial"]);

        std::fs::write(dir.path().join("a.txt"), "line1\nline2\n").unwrap();
        std::fs::write(dir.path().join("empty.txt"), "hello\nworld\n").unwrap();
        std::fs::remove_file(dir.path().join("del.txt")).unwrap();
        #[cfg(unix)]
        {
            std::fs::remove_file(dir.path().join("sym")).unwrap();
            std::os::unix::fs::symlink("del.txt", dir.path().join("sym")).unwrap();
            std::os::unix::fs::symlink("a.txt", dir.path().join("u_sym")).unwrap();
        }
        dir
    }

    #[test]
    fn test_context_menu_state_rendering_and_build_across_all_views() {
        use crate::diff::paint::{DiffCodeSelection, DiffSelectionPoint, DiffSelectionSide};
        use crate::ui_theme::UiPalette;
        use crate::view::{
            BlameView, BlobView, DiffView, GrepMatch, GrepView, HelpView, LogView, MainView,
            PagerView, ReflogView, RefsView, StashView, StatusView, TreeView,
        };
        use std::sync::Arc;
        use tigrs_core::config_enums::UiThemeId;
        use tigrs_git::{
            BlameLine, BlameResult, BlobContent, CommitSummary, DiffLineKind, DiffSummaryStats,
            FileChangeStatus, HunkLine, RefEntry, RefKind, ReflogEntry, StashEntry, StatusReport,
            TreeEntry, TreeEntryKind, TreeListing, WorktreeEntryFingerprint,
        };

        let oid = |b: u8| ObjectId::from_bytes_or_panic(&[b; 20]);
        let null_oid = ObjectId::null(gix::hash::Kind::Sha1);
        let mk_commit = |b: u8| CommitSummary {
            id: oid(b),
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("init"),
        };

        // `max_visible_items_for_height`, `format_menu_title`, `needs_open_time_baseline`, `exact_copyable_file_diff_path`.
        assert_eq!(max_visible_items_for_height(2, 10), 1);
        assert_eq!(max_visible_items_for_height(3, 10), 1);
        assert_eq!(max_visible_items_for_height(10, 20), 7);
        for vk in [
            ViewKind::Main,
            ViewKind::Status,
            ViewKind::Diff,
            ViewKind::Tree,
            ViewKind::Blame,
            ViewKind::Log,
            ViewKind::Refs,
            ViewKind::Stash,
            ViewKind::Reflog,
            ViewKind::Grep,
            ViewKind::Blob,
            ViewKind::Pager,
            ViewKind::Help,
        ] {
            assert!(format_menu_title(vk, None).starts_with('['));
        }

        let untracked = StatusItem::new('?', StatusSection::Untracked, "u.txt", None);
        let unstaged = StatusItem::new('M', StatusSection::Unstaged, "a.txt", None);
        assert!(needs_open_time_baseline(ViewKind::Status, None, None));
        assert!(!needs_open_time_baseline(ViewKind::Main, None, None));
        assert!(needs_open_time_baseline(
            ViewKind::Diff,
            Some(&untracked),
            None
        ));
        let rev_bin = ReviewedDiffFingerprint {
            files: vec![FileDiff {
                path: "b.bin".to_string(),
                new_id: None,
                is_binary: true,
                ..Default::default()
            }],
            selected_hunk: None,
            selected_line_indices: None,
            worktree_fingerprint: None,
        };
        assert!(needs_open_time_baseline(
            ViewKind::Diff,
            Some(&unstaged),
            Some(&rev_bin)
        ));
        let rev_hashed = ReviewedDiffFingerprint {
            files: vec![FileDiff {
                path: "a.txt".to_string(),
                new_id: Some(oid(1)),
                is_binary: false,
                ..Default::default()
            }],
            selected_hunk: None,
            selected_line_indices: None,
            worktree_fingerprint: None,
        };
        assert!(!needs_open_time_baseline(
            ViewKind::Diff,
            Some(&unstaged),
            Some(&rev_hashed)
        ));

        assert_eq!(
            exact_copyable_file_diff_path(&FileDiff {
                path: "ok.rs".to_string(),
                raw_path: Some(Box::from(*b"ok.rs")),
                ..Default::default()
            })
            .as_deref(),
            Some("ok.rs")
        );
        assert!(
            exact_copyable_file_diff_path(&FileDiff {
                path: "bad.rs".to_string(),
                raw_path: Some(Box::from([0xff])),
                ..Default::default()
            })
            .is_none()
        );
        assert!(
            exact_copyable_file_diff_path(&FileDiff {
                path: "bad.rs".to_string(),
                raw_path: Some(Box::from(*b"a\nb.rs")),
                ..Default::default()
            })
            .is_none()
        );

        // Empty / all-disabled / baseline-gated `ContextMenuState` navigation, scroll, compact line.
        let mut empty_m = make_visual_test_menu("", Vec::new());
        empty_m.selected = None;
        assert_eq!(empty_m.first_safe_enabled_index(), None);
        assert!(!empty_m.select_next(5));
        assert!(!empty_m.select_prev(5));
        assert!(!empty_m.scroll_by(1, 5));
        assert!(empty_m.render_compact_line(30).contains("(Esc)"));

        let mut gated = make_visual_test_menu(
            "[status]",
            vec![
                ContextMenuItem::Action {
                    id: ContextMenuActionId::PrimaryMutation,
                    label: "Stage".to_string(),
                    shortcut: Some("s".to_string()),
                    enabled: true,
                    destructive: false,
                    payload: Box::new(ContextMenuPayload::CheckedMutation(
                        CheckedMutationOp::StageFile {
                            status_item: unstaged.clone(),
                            from_diff: false,
                        },
                    )),
                },
                ContextMenuItem::Action {
                    id: ContextMenuActionId::DiscardMutation,
                    label: "Discard…".to_string(),
                    shortcut: Some("!".to_string()),
                    enabled: true,
                    destructive: true,
                    payload: Box::new(ContextMenuPayload::CheckedDiscard(
                        CheckedMutationOp::DiscardFile {
                            status_item: unstaged.clone(),
                            from_diff: false,
                        },
                    )),
                },
            ],
        );
        gated.selected = None;
        assert_eq!(gated.first_safe_enabled_index(), Some(0));
        gated.status_baseline = StatusBaselineState::Pending { request_id: 1 };
        assert!(!gated.is_item_effectively_enabled(0));
        assert!(!gated.is_item_effectively_enabled(1));
        assert!(!gated.select_next(2));
        assert!(!gated.select_prev(2));
        gated.status_baseline = StatusBaselineState::NotNeeded;
        assert!(gated.select_next(1));
        assert_eq!(gated.selected, Some(0));
        gated.selected = None;
        assert!(gated.select_prev(1));
        assert_eq!(gated.selected, Some(1));
        assert_eq!(gated.effective_first_visible(1), 1);
        gated.first_visible = 1;
        gated.ensure_visible(0, 1);
        assert_eq!(gated.first_visible, 0);
        gated.ensure_visible(1, 1);
        assert_eq!(gated.first_visible, 1);
        assert!(!gated.scroll_by(0, 1));
        assert!(!gated.scroll_by(5, 1)); // already at max_top
        assert!(gated.scroll_by(-1, 1));
        assert_eq!(gated.first_visible, 0);
        // Scrolling down onto destructive-only item clears selection.
        assert!(gated.scroll_by(1, 1));
        assert_eq!(gated.selected, None);

        // Compact line for Preparing / Validating / ConfirmDiscard.
        assert!(gated.wants_hover_tracking());
        gated.phase = ContextMenuPhase::Preparing {
            request_id: 1,
            action_id: ContextMenuActionId::PrimaryMutation,
            is_destructive: false,
            initiating_click_at: Instant::now(),
            browse_item_row: None,
        };
        assert!(!gated.wants_hover_tracking());
        assert_eq!(gated.phase_tag(), 1);
        assert!(!gated.render_compact_line(30).is_empty());
        gated.phase = ContextMenuPhase::Validating {
            request_id: 2,
            op: Box::new(CheckedMutationOp::StageFile {
                status_item: unstaged.clone(),
                from_diff: false,
            }),
        };
        assert_eq!(gated.phase_tag(), 3);
        assert!(!gated.render_compact_line(30).is_empty());
        let fp = WorktreeTargetFingerprint {
            primary: WorktreeEntryFingerprint {
                worktree: WorktreeFileState::Missing,
                index_entries: Vec::new(),
            },
            old: None,
        };
        gated.phase = ContextMenuPhase::ConfirmDiscard(Box::new(ConfirmDiscardState {
            op: CheckedMutationOp::DiscardFile {
                status_item: unstaged.clone(),
                from_diff: false,
            },
            scope_title: "Discard file".to_string(),
            display_path: "a.txt".to_string(),
            hunk_range: None,
            confirm_label: "Discard".to_string(),
            cancel_label: "Cancel".to_string(),
            focused_confirm: false,
            snapshot: fp,
            status_item: unstaged.clone(),
            browse_discard_row: None,
            presented_at_rev: None,
            initiating_click_at: Instant::now(),
            pressed_button: None,
        }));
        assert!(gated.render_compact_line(40).contains("a.txt"));

        // Tiny canvas, empty title, `no_color`, `Adaptive`, `Ascii`, `draw_top_border_with_title` edge widths.
        let opts_ascii_nc = ViewOptions {
            no_color: true,
            line_graphics: LineGraphics::Ascii,
            ..Default::default()
        };
        let pal_adaptive = UiPalette::for_theme(UiThemeId::Default);
        let (_, tiny_l) = render_menu_grid(&empty_m, 10, 3, &opts_ascii_nc, &pal_adaptive);
        assert_eq!(tiny_l.rect, CellRect::default());
        let (_, empty_title_l) =
            render_menu_grid(&empty_m, 24, 8, &ViewOptions::default(), &pal_adaptive);
        assert_eq!(empty_title_l.rect.height, 2);

        let glyphs = BoxGlyphs::for_graphics(LineGraphics::Ascii);
        let styles = ContextMenuStyles::resolve(&opts_ascii_nc, &pal_adaptive);
        let mut g = crate::canvas::ScreenGrid::new(10, 3);
        let mut gt = crate::canvas::GraphemeTable::new();
        {
            let mut c = Canvas::new(&mut g, &mut gt);
            draw_top_border_with_title(&mut c, 0, 0, 1, "t", false, &glyphs, &styles);
            draw_top_border_with_title(&mut c, 0, 1, 4, "title", true, &glyphs, &styles);
            draw_top_border_with_title(&mut c, 0, 2, 6, "t", true, &glyphs, &styles);
        }
        assert!(
            compute_confirm_discard_geometry(
                40,
                10,
                (0, 20),
                &ConfirmDiscardSpec {
                    scope_title: "Discard",
                    display_path: "a.txt",
                    hunk_range: None,
                    cancel_label: "Cancel",
                    confirm_label: "Discard",
                    browse_discard_row: None,
                },
            )
            .is_some()
        );

        // `build_context_menu` across all 13 views + chrome + `<Space>` hint + close/maximize guards.
        let dir = init_ci_git_repo();
        let engine = GitEngine::open(Some(dir.path())).expect("open repo");
        let mut app = AppState {
            engine: Some(engine),
            ..AppState::default()
        };
        app.ui.keymap.bind_str("main", "<Space>", "enter").unwrap();

        let make_diff = |status: FileChangeStatus, path: &str, with_hunk: bool| CommitDiff {
            is_shallow: false,
            synthetic_kind: None,
            commit_id: oid(1),
            parent_ids: vec![oid(0)],
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            title: Arc::from("feat"),
            body: None,
            files: vec![FileDiff {
                path: path.to_string(),
                status,
                old_mode: Some(0o100_644),
                new_mode: Some(0o100_644),
                hunks: if with_hunk {
                    vec![DiffHunk {
                        old_start: 1,
                        old_len: 1,
                        new_start: 1,
                        new_len: 1,
                        lines: vec![HunkLine {
                            kind: DiffLineKind::Add,
                            content: "hello".to_string(),
                            no_newline_at_eof: false,
                        }],
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
                ..Default::default()
            }],
            stats: DiffSummaryStats::default(),
        };

        // Main + chrome
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![mk_commit(1)]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        assert!(!can_safely_close_pane(&app, ViewKind::Main));
        let m_main =
            build_context_menu(&app, ViewKind::Main, (0, 0), None, false, false, 1, 1).unwrap();
        assert!(m_main.items.iter().any(|it| matches!(
            it,
            ContextMenuItem::Action { shortcut: Some(s), .. } if s == "Space"
        )));
        let m_chrome =
            build_context_menu(&app, ViewKind::Main, (0, 0), None, true, false, 1, 2).unwrap();
        assert!(m_chrome.items.iter().any(|it| matches!(
            it,
            ContextMenuItem::Action {
                id: ContextMenuActionId::Refresh,
                ..
            }
        )));

        // Status headers for all 4 sections
        let report = StatusReport {
            branch: "main".to_string(),
            head_commit: Some(oid(1)),
            staged: vec![StatusItem::new('M', StatusSection::Staged, "s.rs", None)],
            unstaged: vec![StatusItem::new('M', StatusSection::Unstaged, "a.txt", None)],
            untracked: vec![StatusItem::new(
                '?',
                StatusSection::Untracked,
                "u.txt",
                None,
            )],
            unmerged: vec![StatusItem::new('U', StatusSection::Unmerged, "c.rs", None)],
        };
        let mut sv = StatusView::new(report);
        for idx in 0..sv.line_count() {
            if matches!(sv.row_at(idx), Some(StatusRow::Header { .. })) {
                sv.set_cursor(idx, 20);
                app.views.set_status(sv);
                app.views.focus_only(ViewKind::Status);
                let mh =
                    build_context_menu(&app, ViewKind::Status, (0, 0), None, false, false, 1, 3)
                        .unwrap();
                assert!(mh.items.iter().any(|it| matches!(
                    it,
                    ContextMenuItem::Action {
                        id: ContextMenuActionId::OpenPrimary,
                        ..
                    }
                )));
                sv = StatusView::new(StatusReport {
                    branch: "main".to_string(),
                    head_commit: Some(oid(1)),
                    staged: vec![StatusItem::new('M', StatusSection::Staged, "s.rs", None)],
                    unstaged: vec![StatusItem::new('M', StatusSection::Unstaged, "a.txt", None)],
                    untracked: vec![StatusItem::new(
                        '?',
                        StatusSection::Untracked,
                        "u.txt",
                        None,
                    )],
                    unmerged: vec![StatusItem::new('U', StatusSection::Unmerged, "c.rs", None)],
                });
            }
        }
        let _ = sv;

        // Diff with code selection, Deleted (no OpenBlame), Untracked/Unmerged/Staged status_item, maximized split.
        let mut dv_del = DiffView::new_status(
            make_diff(FileChangeStatus::Deleted, "del.txt", true),
            StatusItem::new('D', StatusSection::Unstaged, "del.txt", None),
        );
        dv_del.move_down(dv_del.line_count(), 20);
        let del_doc_id = dv_del.document_identity_hash();
        dv_del.set_code_selection(Some(DiffCodeSelection {
            doc_identity: del_doc_id,
            is_fallback: false,
            side: DiffSelectionSide::Unified,
            code_only: false,
            line_mode: true,
            anchor: DiffSelectionPoint {
                row: 0,
                char_start: 0,
                char_end: 1,
                past_eol: false,
            },
            active: DiffSelectionPoint {
                row: 0,
                char_start: 0,
                char_end: 1,
                past_eol: false,
            },
        }));
        app.views.focus_only(ViewKind::Main);
        app.views.open_diff(dv_del);
        app.views.set_maximized(true);
        assert!(can_safely_close_pane(&app, ViewKind::Diff));
        let m_diff =
            build_context_menu(&app, ViewKind::Diff, (0, 0), None, false, false, 1, 4).unwrap();
        assert!(!m_diff.items.iter().any(|it| matches!(
            it,
            ContextMenuItem::Action {
                id: ContextMenuActionId::OpenBlame,
                ..
            }
        )));
        for sec in [
            StatusSection::Staged,
            StatusSection::Untracked,
            StatusSection::Unmerged,
        ] {
            app.views.set_diff(DiffView::new_status(
                make_diff(FileChangeStatus::Modified, "a.txt", true),
                StatusItem::new('M', sec, "a.txt", None),
            ));
            assert!(
                build_context_menu(&app, ViewKind::Diff, (0, 0), None, false, false, 1, 5)
                    .is_some()
            );
        }

        // Tree: ParentDir, subdir dir, submodule Commit, blob; plus root dir & `can_safely_close_pane`.
        let sub_tree = TreeListing {
            commit_oid: oid(1),
            path: "sub".to_string(),
            parent_path: Some(String::new()),
            entries: vec![
                TreeEntry {
                    name: "dir".to_string(),
                    path: "sub/dir".to_string(),
                    raw_path: None,
                    kind: TreeEntryKind::Tree,
                    mode: 0o040_000,
                    oid: oid(2),
                    size: None,
                },
                TreeEntry {
                    name: "mod".to_string(),
                    path: "sub/mod".to_string(),
                    raw_path: None,
                    kind: TreeEntryKind::Commit,
                    mode: 0o160_000,
                    oid: oid(3),
                    size: None,
                },
                TreeEntry {
                    name: "f.rs".to_string(),
                    path: "sub/f.rs".to_string(),
                    raw_path: None,
                    kind: TreeEntryKind::Blob,
                    mode: 0o100_644,
                    oid: oid(4),
                    size: Some(10),
                },
            ],
        };
        let mut tv = TreeView::new(sub_tree);
        let t_len = tv.line_count();
        for idx in 0..t_len {
            tv.set_cursor(idx, 10);
            let snapshot_tv = TreeView::new(TreeListing {
                commit_oid: oid(1),
                path: "sub".to_string(),
                parent_path: Some(String::new()),
                entries: vec![
                    TreeEntry {
                        name: "dir".to_string(),
                        path: "sub/dir".to_string(),
                        raw_path: None,
                        kind: TreeEntryKind::Tree,
                        mode: 0o040_000,
                        oid: oid(2),
                        size: None,
                    },
                    TreeEntry {
                        name: "mod".to_string(),
                        path: "sub/mod".to_string(),
                        raw_path: None,
                        kind: TreeEntryKind::Commit,
                        mode: 0o160_000,
                        oid: oid(3),
                        size: None,
                    },
                    TreeEntry {
                        name: "f.rs".to_string(),
                        path: "sub/f.rs".to_string(),
                        raw_path: None,
                        kind: TreeEntryKind::Blob,
                        mode: 0o100_644,
                        oid: oid(4),
                        size: Some(10),
                    },
                ],
            });
            app.views.focus_only(ViewKind::Main);
            app.views.open_tree(tv);
            assert!(!can_safely_close_pane(&app, ViewKind::Tree));
            assert!(
                build_context_menu(&app, ViewKind::Tree, (0, 0), None, false, false, 1, 6)
                    .is_some()
            );
            tv = snapshot_tv;
        }
        let _ = tv;

        // Blame (with commit + history)
        let blame_res = BlameResult {
            commit_id: oid(1),
            path: "a.txt".to_string(),
            is_binary: false,
            lines: vec![
                BlameLine {
                    line_number: 1,
                    commit_id: oid(1),
                    short_commit_id: Arc::from("0101010"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-01-01"),
                    summary: Arc::from("init"),
                    content: "line1".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: Some(oid(2)),
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 1,
                },
                BlameLine {
                    line_number: 2,
                    commit_id: null_oid,
                    short_commit_id: Arc::from("0000000"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-01-01"),
                    summary: Arc::from("uncommitted"),
                    content: "line2".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 2,
                },
            ],
        };
        let mut blv = BlameView::from_result(blame_res);
        blv.navigate_to(oid(2), "a.txt".to_string(), 0);
        blv.set_cursor(0, 10);
        app.views.set_blame(blv);
        app.views.focus_only(ViewKind::Blame);
        let m_blame =
            build_context_menu(&app, ViewKind::Blame, (0, 0), None, false, false, 1, 7).unwrap();
        assert!(m_blame.items.iter().any(|it| matches!(
            it,
            ContextMenuItem::Action {
                id: ContextMenuActionId::Back,
                ..
            }
        )));

        // Log, Refs, Reflog, Stash, Grep, Blob (clean + control-char), Pager, Help (+ Help chrome).
        let mut lv = LogView::new("main");
        lv.append_commit_diff(&make_diff(FileChangeStatus::Modified, "a.txt", false), None);
        app.views.set_log(lv);
        app.views.focus_only(ViewKind::Log);
        assert!(
            build_context_menu(&app, ViewKind::Log, (0, 0), None, false, false, 1, 8).is_some()
        );

        app.views.set_refs(RefsView::new(vec![RefEntry {
            name: "main".to_string(),
            full_name: "refs/heads/main".to_string(),
            kind: RefKind::LocalBranch,
            commit_id: oid(1),
            author_time_secs: 1_700_000_000,
            author_name: "Alice".to_string(),
            summary: "init".to_string(),
        }]));
        app.views.focus_only(ViewKind::Refs);
        assert!(
            build_context_menu(&app, ViewKind::Refs, (0, 0), None, false, false, 1, 9).is_some()
        );

        app.views.set_reflog(ReflogView::new(
            "HEAD".to_string(),
            vec![ReflogEntry {
                index: 0,
                old_id: null_oid,
                new_id: oid(1),
                committer_name: "Alice".to_string(),
                time_secs: 1_700_000_000,
                message: "commit".to_string(),
            }],
        ));
        app.views.focus_only(ViewKind::Reflog);
        assert!(
            build_context_menu(&app, ViewKind::Reflog, (0, 0), None, false, false, 1, 10).is_some()
        );

        app.views.set_stash(StashView::new(vec![StashEntry {
            index: 0,
            commit_id: oid(1),
            time_secs: 1_700_000_000,
            summary: "wip".to_string(),
        }]));
        app.views.focus_only(ViewKind::Stash);
        assert!(
            build_context_menu(&app, ViewKind::Stash, (0, 0), None, false, false, 1, 11).is_some()
        );

        app.views.set_grep(GrepView::new(
            "line".to_string(),
            vec![GrepMatch {
                path: "a.txt".to_string(),
                raw_path: None,
                line_num: 1,
                content: "line1".to_string(),
            }],
        ));
        app.views.focus_only(ViewKind::Grep);
        assert!(
            build_context_menu(&app, ViewKind::Grep, (0, 0), None, false, false, 1, 12).is_some()
        );

        for bp in ["a.txt", "evil\nb.txt"] {
            app.views.set_blob(BlobView::new(
                oid(1),
                BlobContent {
                    oid: oid(2),
                    path: bp.to_string(),
                    size: 5,
                    is_binary: false,
                    lines: tigrs_core::LineBuffer::from(vec!["hello".to_string()]),
                },
            ));
            app.views.focus_only(ViewKind::Blob);
            let mb = build_context_menu(&app, ViewKind::Blob, (0, 0), None, false, false, 1, 13)
                .unwrap();
            let has_copy = mb.items.iter().any(|it| {
                matches!(
                    it,
                    ContextMenuItem::Action {
                        id: ContextMenuActionId::CopyPath,
                        ..
                    }
                )
            });
            assert_eq!(has_copy, bp == "a.txt");
        }

        app.views
            .set_pager(PagerView::new("stdin".to_string(), vec!["x".to_string()]));
        app.views.focus_only(ViewKind::Pager);
        assert!(
            build_context_menu(&app, ViewKind::Pager, (0, 0), None, false, false, 1, 14).is_some()
        );

        app.views.set_help(HelpView::new());
        app.views.focus_only(ViewKind::Help);
        let help_chrome_menu =
            build_context_menu(&app, ViewKind::Help, (0, 0), None, true, false, 1, 15).unwrap();
        assert!(!help_chrome_menu.items.iter().any(|it| matches!(
            it,
            ContextMenuItem::Action {
                id: ContextMenuActionId::Refresh,
                ..
            }
        )));
    }

    #[test]
    fn test_context_menu_revalidate_and_engine_mutation_guards_with_bug_regressions() {
        use crate::view::{DiffView, HelpView, MainView, StatusView};
        use std::sync::Arc;
        use tigrs_core::Locale;
        use tigrs_git::{
            CommitSummary, DiffLineKind, DiffSummaryStats, FileChangeStatus, HunkLine,
            StatusReport, WorktreeEntryFingerprint,
        };

        let dir = init_ci_git_repo();
        let engine = GitEngine::open(Some(dir.path())).expect("open repo");
        let (_src, tok) = CancellationToken::new();
        let stale = crate::i18n::catalog(Locale::En)
            .context_menu
            .stale_selection
            .to_string();

        let report = engine.load_status(&tok).expect("load_status");
        let a_item = report
            .unstaged
            .iter()
            .find(|i| i.path == "a.txt")
            .cloned()
            .expect("a.txt modified");
        let empty_item = report
            .unstaged
            .iter()
            .find(|i| i.path == "empty.txt")
            .cloned()
            .expect("empty.txt modified");
        let del_item = report
            .unstaged
            .iter()
            .find(|i| i.path == "del.txt")
            .cloned()
            .expect("del.txt deleted");

        // 1. `prepare_status_baseline_with_engine` missing vs valid.
        let missing_item = StatusItem::new('M', StatusSection::Unstaged, "nope.txt", None);
        assert_eq!(
            prepare_status_baseline_with_engine(&engine, &missing_item, Locale::En, &tok),
            Err(stale.clone())
        );
        let a_base = prepare_status_baseline_with_engine(&engine, &a_item, Locale::En, &tok)
            .expect("a.txt baseline");
        let del_base = prepare_status_baseline_with_engine(&engine, &del_item, Locale::En, &tok)
            .expect("del.txt baseline");

        let mut status_target = dummy_target_snapshot();
        status_target.pane_kind = ViewKind::Status;
        status_target.status_item = Some(a_item.clone());
        let discard_a = CheckedMutationOp::DiscardFile {
            status_item: a_item.clone(),
            from_diff: false,
        };
        let stage_a = CheckedMutationOp::StageFile {
            status_item: a_item.clone(),
            from_diff: false,
        };
        let wrong_fp = WorktreeTargetFingerprint {
            primary: WorktreeEntryFingerprint {
                worktree: WorktreeFileState::Missing,
                index_entries: Vec::new(),
            },
            old: None,
        };

        // 2. `prepare_confirm_discard_with_engine` guards.
        engine.set_read_only(true);
        assert!(
            prepare_confirm_discard_with_engine(
                &engine,
                &status_target,
                &discard_a,
                &StatusBaselineState::Ready(Box::new(a_base.clone())),
                Locale::En,
                &tok,
            )
            .unwrap_err()
            .contains("read-only")
        );
        assert!(
            validate_mutation_with_engine(
                &engine,
                &status_target,
                &stage_a,
                &StatusBaselineState::Ready(Box::new(a_base.clone())),
                None,
                Locale::En,
                &tok,
            )
            .unwrap_err()
            .contains("read-only")
        );
        engine.set_read_only(false);

        // Non-destructive op rejected by `prepare_confirm_discard_with_engine`.
        assert_eq!(
            prepare_confirm_discard_with_engine(
                &engine,
                &status_target,
                &stage_a,
                &StatusBaselineState::Ready(Box::new(a_base.clone())),
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );

        // Missing/Pending/Failed/mismatched baseline rejected.
        for bad_base in [
            StatusBaselineState::NotNeeded,
            StatusBaselineState::Pending { request_id: 1 },
            StatusBaselineState::Failed("err".to_string()),
            StatusBaselineState::Ready(Box::new(StatusBaselineSnapshot {
                status_item: a_item.clone(),
                fingerprint: wrong_fp.clone(),
            })),
        ] {
            assert_eq!(
                prepare_confirm_discard_with_engine(
                    &engine,
                    &status_target,
                    &discard_a,
                    &bad_base,
                    Locale::En,
                    &tok,
                ),
                Err(stale.clone())
            );
        }

        // Deleted tracked file (`'D'`, `WorktreeFileState::Missing`) is allowed for `DiscardFile`.
        let mut del_target = dummy_target_snapshot();
        del_target.pane_kind = ViewKind::Status;
        del_target.status_item = Some(del_item.clone());
        assert!(
            prepare_confirm_discard_with_engine(
                &engine,
                &del_target,
                &CheckedMutationOp::DiscardFile {
                    status_item: del_item,
                    from_diff: false,
                },
                &StatusBaselineState::Ready(Box::new(del_base)),
                Locale::En,
                &tok,
            )
            .is_ok()
        );

        // Tracked symlink (`0o120000`) and untracked symlink rejected.
        #[cfg(unix)]
        {
            if let Some(sym_item) = report.unstaged.iter().find(|i| i.path == "sym").cloned() {
                let mut t = dummy_target_snapshot();
                t.status_item = Some(sym_item.clone());
                assert_eq!(
                    prepare_confirm_discard_with_engine(
                        &engine,
                        &t,
                        &CheckedMutationOp::DiscardFile {
                            status_item: sym_item,
                            from_diff: false,
                        },
                        &StatusBaselineState::NotNeeded,
                        Locale::En,
                        &tok,
                    ),
                    Err(stale.clone())
                );
            }
            if let Some(usym_item) = report.untracked.iter().find(|i| i.path == "u_sym").cloned() {
                let mut t = dummy_target_snapshot();
                t.status_item = Some(usym_item.clone());
                assert_eq!(
                    prepare_confirm_discard_with_engine(
                        &engine,
                        &t,
                        &CheckedMutationOp::DeleteUntrackedFile {
                            status_item: usym_item,
                            from_diff: false,
                        },
                        &StatusBaselineState::NotNeeded,
                        Locale::En,
                        &tok,
                    ),
                    Err(stale.clone())
                );
            }
        }

        // DiffView `reviewed_diff == None` rejected by both prepare and validate.
        let mut diff_target_none = dummy_target_snapshot();
        diff_target_none.pane_kind = ViewKind::Diff;
        diff_target_none.status_item = Some(a_item.clone());
        assert_eq!(
            prepare_confirm_discard_with_engine(
                &engine,
                &diff_target_none,
                &discard_a,
                &StatusBaselineState::NotNeeded,
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );
        assert_eq!(
            validate_mutation_with_engine(
                &engine,
                &diff_target_none,
                &stage_a,
                &StatusBaselineState::NotNeeded,
                None,
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );

        // Bug 1 regression: zero-length hunk (`old_len == 0`) formats canonical `@@ -0,0 +1,2 @@`.
        let empty_diff = engine
            .compute_status_item_diff_cancellable(&empty_item, &tok)
            .expect("empty.txt diff");
        let empty_file = empty_diff.files[0].clone();
        let empty_hunk = empty_file.hunks[0].clone();
        assert_eq!(empty_hunk.old_len, 0);
        let mut empty_diff_target = dummy_target_snapshot();
        empty_diff_target.pane_kind = ViewKind::Diff;
        empty_diff_target.status_item = Some(empty_item.clone());
        empty_diff_target.reviewed_diff = Some(ReviewedDiffFingerprint {
            files: empty_diff.files.clone(),
            selected_hunk: Some(empty_hunk.clone()),
            selected_line_indices: None,
            worktree_fingerprint: None,
        });
        let prepared_zero = prepare_confirm_discard_with_engine(
            &engine,
            &empty_diff_target,
            &CheckedMutationOp::DiscardHunk {
                status_item: empty_item.clone(),
                file: empty_file.clone(),
                hunk: empty_hunk.clone(),
            },
            &StatusBaselineState::NotNeeded,
            Locale::En,
            &tok,
        )
        .expect("zero-len hunk discard prepares");
        assert_eq!(prepared_zero.hunk_range.as_deref(), Some("@@ -0,0 +1,2 @@"));

        // 3. `validate_mutation_with_engine` mismatches & success.
        assert_eq!(
            validate_mutation_with_engine(
                &engine,
                &status_target,
                &stage_a,
                &StatusBaselineState::Ready(Box::new(a_base.clone())),
                Some(&wrong_fp),
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );
        assert_eq!(
            validate_mutation_with_engine(
                &engine,
                &status_target,
                &stage_a,
                &StatusBaselineState::Pending { request_id: 9 },
                None,
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );
        let mut bad_rev_target = empty_diff_target.clone();
        bad_rev_target.reviewed_diff = Some(ReviewedDiffFingerprint {
            files: empty_diff.files.clone(),
            selected_hunk: None,
            selected_line_indices: None,
            worktree_fingerprint: Some(wrong_fp.clone()),
        });
        assert_eq!(
            validate_mutation_with_engine(
                &engine,
                &bad_rev_target,
                &CheckedMutationOp::StageFile {
                    status_item: empty_item.clone(),
                    from_diff: true,
                },
                &StatusBaselineState::NotNeeded,
                None,
                Locale::En,
                &tok,
            ),
            Err(stale.clone())
        );
        bad_rev_target.reviewed_diff = Some(ReviewedDiffFingerprint {
            files: vec![],
            selected_hunk: None,
            selected_line_indices: None,
            worktree_fingerprint: None,
        });
        assert_eq!(
            validate_mutation_with_engine(
                &engine,
                &bad_rev_target,
                &CheckedMutationOp::StageFile {
                    status_item: empty_item.clone(),
                    from_diff: true,
                },
                &StatusBaselineState::NotNeeded,
                None,
                Locale::En,
                &tok,
            ),
            Err(stale)
        );
        assert!(
            validate_mutation_with_engine(
                &engine,
                &status_target,
                &stage_a,
                &StatusBaselineState::Ready(Box::new(a_base)),
                None,
                Locale::En,
                &tok,
            )
            .is_ok()
        );

        // 4. `verify_live_diff_matches_reviewed` incl. Bug 2 regression (`raw_path` mismatch).
        let base_hunk = DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 1,
            new_len: 1,
            lines: vec![HunkLine {
                kind: DiffLineKind::Add,
                content: "x".to_string(),
                no_newline_at_eof: false,
            }],
            ..Default::default()
        };
        let mut f_reviewed = FileDiff {
            path: "same.txt".to_string(),
            raw_path: Some(Box::from(*b"same\x01.txt")),
            status: FileChangeStatus::Modified,
            hunks: vec![base_hunk.clone()],
            ..Default::default()
        };
        let mut f_live = f_reviewed.clone();
        f_live.raw_path = Some(Box::from(*b"same\x02.txt"));
        let mk_cd = |f: FileDiff| CommitDiff {
            is_shallow: false,
            synthetic_kind: None,
            commit_id: ObjectId::from_bytes_or_panic(&[0x77; 20]),
            parent_ids: vec![],
            author_name: Arc::from("Alice"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Alice"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
            title: Arc::from("t"),
            body: None,
            files: vec![f],
            stats: DiffSummaryStats::default(),
        };
        let rev = ReviewedDiffFingerprint {
            files: vec![f_reviewed.clone()],
            selected_hunk: Some(base_hunk.clone()),
            selected_line_indices: Some(vec![0]),
            worktree_fingerprint: None,
        };
        let hunk_op = CheckedMutationOp::StageHunk {
            status_item: a_item.clone(),
            file: f_reviewed.clone(),
            hunk: base_hunk.clone(),
        };
        let lines_op = CheckedMutationOp::StageLines {
            status_item: a_item.clone(),
            file: f_reviewed.clone(),
            hunk: base_hunk,
            line_indices: vec![0],
        };
        assert!(!verify_live_diff_matches_reviewed(
            &mk_cd(f_live.clone()),
            &rev,
            &hunk_op
        ));
        assert!(!verify_live_diff_matches_reviewed(
            &mk_cd(f_live.clone()),
            &rev,
            &lines_op
        ));
        assert!(!verify_live_diff_matches_reviewed(
            &mk_cd(f_live),
            &rev,
            &stage_a
        ));
        assert!(verify_live_diff_matches_reviewed(
            &mk_cd(f_reviewed.clone()),
            &rev,
            &hunk_op
        ));
        assert!(verify_live_diff_matches_reviewed(
            &mk_cd(f_reviewed.clone()),
            &rev,
            &lines_op
        ));
        let mut rev_bad_lines = rev.clone();
        rev_bad_lines.selected_line_indices = Some(vec![1]);
        assert!(!verify_live_diff_matches_reviewed(
            &mk_cd(f_reviewed.clone()),
            &rev_bad_lines,
            &lines_op
        ));
        let mut rev_bad_hunk = rev;
        rev_bad_hunk.selected_hunk = None;
        f_reviewed.path.clear();
        assert!(!verify_live_diff_matches_reviewed(
            &mk_cd(f_reviewed),
            &rev_bad_hunk,
            &hunk_op
        ));

        // 5. `revalidate_live_ui_target` mismatch & edge paths.
        let mut app = AppState::default();
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![CommitSummary {
            id: ObjectId::from_bytes_or_panic(&[0x11; 20]),
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("c1"),
        }]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        let main_pane_id = crate::app::mouse::pane_identity_for_view(&app, ViewKind::Main);
        let mut t = dummy_target_snapshot();
        t.pane_kind = ViewKind::Help;
        assert!(!revalidate_live_ui_target(&app, &t)); // active view mismatch
        t.pane_kind = ViewKind::Main;
        t.owner_pane = Some(ViewKind::Status);
        assert!(!revalidate_live_ui_target(&app, &t)); // owner_pane mismatch
        t.owner_pane = None;
        t.pane_identity = main_pane_id.wrapping_add(1);
        assert!(!revalidate_live_ui_target(&app, &t)); // pane_identity mismatch
        t.pane_identity = main_pane_id;
        t.is_chrome = true;
        assert!(revalidate_live_ui_target(&app, &t)); // chrome match
        t.is_chrome = false;
        assert!(!revalidate_live_ui_target(&app, &t)); // Main commit_id mismatch

        // Status header vs item cross-mismatch
        let sr = StatusReport {
            branch: "main".to_string(),
            head_commit: None,
            staged: vec![],
            unstaged: vec![a_item.clone()],
            untracked: vec![],
            unmerged: vec![],
        };
        let mut sv_check = StatusView::new(sr);
        sv_check.set_cursor(0, 10);
        app.views.set_status(sv_check);
        app.views.focus_only(ViewKind::Status);
        let status_pane_id = crate::app::mouse::pane_identity_for_view(&app, ViewKind::Status);
        let mut st = dummy_target_snapshot();
        st.pane_kind = ViewKind::Status;
        st.pane_identity = status_pane_id;
        st.row_identity = Some(RowIdentity::StatusHeader(StatusSection::Unstaged));
        assert!(revalidate_live_ui_target(&app, &st));
        st.status_item = Some(a_item.clone());
        assert!(!revalidate_live_ui_target(&app, &st)); // (Some, Header)

        // Diff doc_identity / cursor / anchor / status_item mismatches
        let dv = DiffView::new_status(empty_diff, empty_item);
        let diff_doc_id = dv.document_identity_hash();
        let d_anc = dv.row_anchor_hash(0, false);
        app.views.set_diff(dv);
        app.views.focus_only(ViewKind::Diff);
        let diff_pane_id = crate::app::mouse::pane_identity_for_view(&app, ViewKind::Diff);
        let mut dt = dummy_target_snapshot();
        dt.pane_kind = ViewKind::Diff;
        dt.pane_identity = diff_pane_id;
        dt.diff_doc_identity = Some(diff_doc_id.wrapping_add(1));
        assert!(!revalidate_live_ui_target(&app, &dt));
        dt.diff_doc_identity = Some(diff_doc_id);
        dt.diff_cursor = Some(99);
        assert!(!revalidate_live_ui_target(&app, &dt));
        dt.diff_cursor = Some(0);
        dt.diff_row_anchor = Some(d_anc.unwrap_or(0).wrapping_add(1));
        assert!(!revalidate_live_ui_target(&app, &dt));
        dt.diff_row_anchor = d_anc;
        dt.status_item = None;
        assert!(!revalidate_live_ui_target(&app, &dt)); // (None, Some)
        dt.status_item = Some(a_item);
        assert!(!revalidate_live_ui_target(&app, &dt)); // (Some, Some) path diff

        // Help view `row_identity` Some vs None
        app.views.set_help(HelpView::new());
        app.views.focus_only(ViewKind::Help);
        let help_pane_id = crate::app::mouse::pane_identity_for_view(&app, ViewKind::Help);
        let mut ht = dummy_target_snapshot();
        ht.pane_kind = ViewKind::Help;
        ht.pane_identity = help_pane_id;
        ht.row_identity = None;
        assert!(revalidate_live_ui_target(&app, &ht));
        ht.row_identity = Some(RowIdentity::StatusHeader(StatusSection::Staged));
        assert!(!revalidate_live_ui_target(&app, &ht));
    }
}
