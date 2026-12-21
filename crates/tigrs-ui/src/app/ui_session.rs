// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Transient interactive UI session state: keymap, history, status line, renderer, and handovers.

use super::Flow;
use super::render::TerminalRenderer;
use crate::keymap::{Action, Key, KeymapEngine, KeymapScope, RunCommand};
use crate::search::ActiveSearch;
use crate::tty::MouseCaptureMode;
use std::cell::RefCell;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use tigrs_core::history::HistoryManager;

/// Frame scheduling priority returned by input event dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Repaint {
    /// Event was ignored or produced no visible change; leave existing deadlines intact.
    #[default]
    None,
    /// Merge changed hover, drag guide, or wheel updates into the next frame budget.
    Paced,
    /// Present immediately on this loop iteration (clicks, keys, resize, modal open/close).
    Immediate,
}

/// Structured outcome of handling a single terminal [`crate::tty::input::InputPacket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EventOutcome {
    /// Whether the event loop should continue or exit.
    pub flow: Flow,
    /// Repaint scheduling requested by this event.
    pub repaint: Repaint,
    /// Whether this event represents deliberate user navigation (influencing the 60 ms
    /// revwalk absorption burst throttle). Passive hover, drags, inert presses, and
    /// at-boundary wheel events must leave this `false`.
    pub counts_as_navigation: bool,
}

impl EventOutcome {
    /// No-op outcome that requests no repaint and does not touch navigation throttles.
    pub(crate) const IGNORED: Self = Self {
        flow: Flow::Continue,
        repaint: Repaint::None,
        counts_as_navigation: false,
    };

    /// Standard keyboard/action outcome requesting an immediate repaint and counting as navigation.
    #[inline]
    pub(crate) const fn immediate_nav(flow: Flow) -> Self {
        Self {
            flow,
            repaint: Repaint::Immediate,
            counts_as_navigation: true,
        }
    }

    /// Immediate repaint without extending the 60 ms revwalk navigation throttle.
    #[inline]
    pub(crate) const fn immediate(flow: Flow) -> Self {
        Self {
            flow,
            repaint: Repaint::Immediate,
            counts_as_navigation: false,
        }
    }
}

/// Split orientation axis controlled by a pointer divider drag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SplitDragAxis {
    /// Side-by-side split separator (`x == primary.width`, resizes secondary width).
    Vertical,
    /// Stacked split lower pane title bar (`y == secondary.y`, resizes secondary height).
    Horizontal,
}

/// Active left-button split-divider press / drag gesture state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DividerDragState {
    /// Split orientation being resized.
    pub axis: SplitDragAxis,
    /// Primary pane view kind at gesture start.
    pub primary_kind: super::layout::ViewKind,
    /// Secondary pane view kind at gesture start.
    pub secondary_kind: super::layout::ViewKind,
    /// Terminal width at gesture start.
    pub term_width: u16,
    /// Terminal height at gesture start.
    pub term_height: u16,
    /// Pointer column where Left Down occurred.
    pub start_col: u16,
    /// Pointer row where Left Down occurred.
    pub start_row: u16,
    /// Read timestamp of the initiating Left Down (used for stacked title-bar double-click).
    pub pressed_at: Instant,
    /// Original split boundary coordinate (`primary.width` vertically, `secondary.y` horizontally).
    pub origin_divider_pos: u16,
    /// Effective [`tigrs_core::SplitSize`] before this drag (preserves `%` vs cells unit).
    pub initial_size: tigrs_core::SplitSize,
    /// Latest snapped candidate [`tigrs_core::SplitSize`].
    pub candidate_size: tigrs_core::SplitSize,
    /// Screen coordinate where the divider will actually land for `candidate_size`.
    pub guide_pos: u16,
    /// Secondary pane size in cells for `candidate_size`.
    pub guide_secondary_cells: u16,
    /// `true` once pointer motion moved off `origin_divider_pos` along `axis`
    /// (including out-and-back excursions detected via [`crate::tty::input::DragRunBounds`]).
    pub moved_axis: bool,
}

/// Active left-button code-selection drag gesture inside `DiffView`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiffSelectionDrag {
    /// On-screen pane rectangle of `DiffView` when the drag started.
    pub pane: super::layout::PaneLayout,
    /// Logical selection endpoints, locked side, and line/code mode flags.
    pub selection: crate::diff::paint::DiffCodeSelection,
    /// Terminal column of the initiating Left Down.
    pub start_col: u16,
    /// Terminal row of the initiating Left Down.
    pub start_row: u16,
    /// `true` once the drag moved off the starting cell and began highlighting code.
    pub moved: bool,
}

/// Active Options drawer scrollbar thumb drag gesture state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DrawerScrollbarDrag {
    /// Vertical offset inside the thumb where Left Down grabbed it.
    pub grab_offset: u16,
    /// Top terminal row of the scrollbar track.
    pub track_start_y: u16,
    /// Total track height in rows.
    pub track_height: u16,
    /// Thumb height in rows.
    pub thumb_size: u16,
    /// Total filtered visible option count at drag start.
    pub total_items: usize,
}

/// Last option-row left click tracked for 400 ms second-click suppression after activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LastOptionClick {
    /// Index into [`crate::options::TOGGLE_MENU_ITEMS`].
    pub item_idx: usize,
    /// Read timestamp of the initiating Left Down.
    pub pressed_at: Instant,
    /// Whether the matching Left Up was observed.
    pub released: bool,
    /// `true` if the click mutated/activated the option; `false` if it was select-only.
    pub activated: bool,
}

/// Session-scoped mouse interaction state owned by [`UiSession`].
#[derive(Debug, Default)]
pub(crate) struct MouseSessionState {
    /// Current capture/handover generation synced with [`crate::tty::input::InputGate`].
    pub capture_epoch: u64,
    /// Optional deadline for coalesced [`Repaint::Paced`] pointer redraws.
    pub pointer_repaint_deadline: Option<Instant>,
    /// Mode whose terminal transition failed (prevents retry spin until mode changes or resume).
    pub capture_failed_mode: Option<MouseCaptureMode>,
    /// Ephemeral session-only vertical split width override (never written to `config.toml`).
    pub session_split_width: Option<tigrs_core::SplitSize>,
    /// Ephemeral session-only horizontal split height override (never written to `config.toml`).
    pub session_split_height: Option<tigrs_core::SplitSize>,
    /// Pending first click tracked for 400 ms double-click pairing.
    pub last_left_click: Option<super::mouse::LastLeftClick>,
    /// Active split-divider press/drag gesture.
    pub divider_drag: Option<DividerDragState>,
    /// Active left-button code-selection drag gesture inside `DiffView`.
    pub diff_selection_drag: Option<DiffSelectionDrag>,
    /// Active Options drawer scrollbar thumb drag gesture.
    pub drawer_scrollbar_drag: Option<DrawerScrollbarDrag>,
    /// Pending option-row click tracked for second-click suppression.
    pub last_option_click: Option<LastOptionClick>,
    /// Monotonic context-menu instance counter (rejects late worker replies after close/reopen).
    pub next_context_menu_id: u64,
}

impl MouseSessionState {
    /// Cancels any transient pointer gesture (drag, scrollbar drag, pending click pairs)
    /// while preserving completed session-only split size overrides.
    pub(crate) fn cancel_gestures(&mut self) {
        self.last_left_click = None;
        self.divider_drag = None;
        self.diff_selection_drag = None;
        self.drawer_scrollbar_drag = None;
        self.last_option_click = None;
    }

    /// Resets transient pointer tracking on a mouse capture mode or epoch transition.
    pub(crate) fn on_capture_mode_changed(&mut self, new_epoch: u64) {
        self.capture_epoch = new_epoch;
        self.cancel_gestures();
    }
}

/// Timeout before an ambiguous keymap prefix resolves to its shorter matched action (~250 ms).
pub const KEY_AMBIGUOUS_TIMEOUT: Duration = Duration::from_millis(250);

/// Pending ambiguous keymap match awaiting either a longer chord or timeout expiry.
#[derive(Clone, Debug)]
pub struct PendingAmbiguous {
    /// Keymap scope active when this ambiguous prefix was matched.
    pub scope: KeymapScope,
    /// Action matched by the prefix of length `prefix_len`.
    pub action: Action,
    /// Number of keys in [`UiSession::pending_keys`] consumed by `action`.
    pub prefix_len: usize,
    /// Monotonic deadline after which `action` fires automatically.
    pub deadline: Instant,
}

/// Interactive UI session state separate from views, configuration, and async workers.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct UiSession {
    /// Keymap engine managing scope-aware keybindings.
    pub keymap: KeymapEngine,
    /// Pending key sequence currently being typed.
    pub pending_keys: Vec<Key>,
    /// Keymap scope active when [`Self::pending_keys`] began accumulating.
    pub pending_keys_scope: Option<KeymapScope>,
    /// Pending ambiguous keymap prefix waiting for a longer chord or [`KEY_AMBIGUOUS_TIMEOUT`].
    pub pending_ambiguous: Option<PendingAmbiguous>,
    /// Persistent command and search history manager.
    pub history: HistoryManager,
    /// Whether in-memory history has unsaved additions since the last load/save.
    pub(crate) history_dirty: bool,
    /// Last status message displayed on the bottom status bar.
    pub status_message: Option<String>,
    /// Active search state containing query pattern and direction.
    pub active_search: Option<ActiveSearch>,
    /// Stateful double-buffered terminal renderer (eliminating per-frame grid allocations).
    pub renderer: RefCell<TerminalRenderer>,
    /// Infallible atomic screen-invalidation flag that guarantees full-screen repaint
    /// even if `invalidate_screen()` is called while `renderer` is borrowed.
    pub screen_dirty: AtomicBool,
    /// Last terminal size observed by the event loop, used to resolve pane geometry.
    pub last_terminal_size: Option<(u16, u16)>,
    /// Pending external command requiring terminal handover execution.
    pub pending_handover: Option<(String, RunCommand)>,
    /// Pending external editor invocation requiring terminal handover execution.
    pub pending_editor: Option<crate::editor::EditorInvocation>,
    /// Exit `tigrs` immediately after `pending_editor` completes cleanly (`<:edit`).
    pub pending_exit_after_editor: bool,
    /// When `true` (while draining queued input bursts), `RefreshDiff`/`RefreshSyntax`
    /// set coalesced pending flags instead of rebuilding on every keystroke.
    pub defer_view_refresh: bool,
    /// Coalesced flag indicating `refresh_diff_view()` must run before rendering or non-option actions.
    pub pending_diff_refresh: bool,
    /// Coalesced flag indicating `BlobView`/`BlameView` syntax highlighting must refresh.
    pub pending_syntax_refresh: bool,
    /// Pending `Ctrl-Z` / `suspend` action requiring job-control stop on the UI thread.
    pub pending_suspend: bool,
    /// Queued UTF-8 clipboard payload awaiting emission as a bounded OSC 52 sequence
    /// (`\x1b]52;c;<base64>\x07`) on the next renderer flush.
    pub pending_clipboard_yank: RefCell<Option<String>>,
    /// Session-scoped mouse interaction, scheduling, and ephemeral split-override state.
    pub(crate) mouse: MouseSessionState,
}

impl UiSession {
    /// Clears any in-progress multi-key sequence and pending ambiguous chord timeout.
    pub fn clear_pending_keymap(&mut self) {
        self.pending_keys.clear();
        self.pending_keys_scope = None;
        self.pending_ambiguous = None;
    }
}
