// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Transient interactive UI session state: keymap, history, status line, renderer, and handovers.

use super::render::TerminalRenderer;
use crate::keymap::{Action, Key, KeymapEngine, KeymapScope, RunCommand};
use crate::search::ActiveSearch;
use std::cell::RefCell;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use tigrs_core::history::HistoryManager;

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
}

impl UiSession {
    /// Clears any in-progress multi-key sequence and pending ambiguous chord timeout.
    pub fn clear_pending_keymap(&mut self) {
        self.pending_keys.clear();
        self.pending_keys_scope = None;
        self.pending_ambiguous = None;
    }
}
