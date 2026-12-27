// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Main TUI application lifecycle, event loop, and render coordination.
//!
//! The loop multiplexes three independent sources - streamed commits, POSIX
//! signals and terminal input - over a single [`crossbeam_channel::select`].
//!
//! An earlier revision polled the terminal with a timeout and checked the other
//! sources around it. That serialised the sources: a commit batch arriving just
//! after the loop parked in `event::poll` was not drawn until the poll expired,
//! adding up to a full frame interval of latency per batch and roughly 33 ms to
//! time-to-first-frame. Blocking on all sources at once removes that coupling
//! and still leaves the process at 0% CPU while idle.

use crate::keymap::{Key, KeymapEngine, KeymapLookupResult, KeymapScope, RunFlags};
use crate::options::ViewOptions;
use crate::prompt::{ModalState, ParsedCommand, PromptKind, PromptResult};
use crate::search::SearchDirection;
use crate::signal::{SignalCoordinator, UiSignal};
use crate::tty::TtyController;
use crate::view::{
    BlameView, BlobView, ChangesKind, ChangesRow, DiffView, GrepView, HelpView, LogView, MainView,
    PagerView, ReflogView, RefsView, StashView, StatusView, TreeView, View,
};
use crossbeam_channel::{Receiver, Sender, bounded, select};
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tigrs_core::cancel::{CancellationSource, CancellationToken};
use tigrs_core::error::Result;
use tigrs_core::history::HistoryManager;
use tigrs_core::macro_ctx::MacroContext;
use tigrs_git::{CommitSummary, GitEngine, StatusItem};

/// Target frame duration when coalescing repaints during streaming (~60 FPS).
pub const FRAME_INTERVAL: Duration = Duration::from_millis(16);

/// Debounce window for asynchronous commit diff computation during navigation (~30 ms).
pub const DIFF_DEBOUNCE_INTERVAL: Duration = Duration::from_millis(30);

/// Debounce window for filesystem watcher events (~150 ms) to coalesce rapid bursts.
pub const WATCHER_DEBOUNCE_INTERVAL: Duration = Duration::from_millis(150);

/// Speculative prefetch interval before triggering background diff prefetch on idle (~50 ms).
pub const SPECULATIVE_PREFETCH_INTERVAL: Duration = Duration::from_millis(50);

/// Sleep used when nothing is pending. Long enough to be effectively idle; any
/// of the three sources wakes the loop immediately regardless.
const IDLE_WAIT: Duration = Duration::from_hours(1);

pub mod actions;
pub mod commands;
pub mod dispatch;
pub mod layout;
pub(crate) mod mouse;
pub mod render;
pub mod session_config;
pub mod tasks;
pub mod ui_session;
pub mod view_manager;

#[cfg(test)]
mod coverage_tests;
#[cfg(test)]
mod tests;

pub use actions::*;
pub use commands::execute_parsed_command;
pub use commands::*;
pub use dispatch::*;
pub use layout::*;
pub use render::*;
pub use session_config::*;
pub use tasks::*;
pub use ui_session::*;
pub(crate) use ui_session::{EventOutcome, Repaint};
pub use view_manager::*;

/// Application state holding active views, Git engine, modal overlays, session configuration,
/// background task coordination, and transient UI session state.
#[derive(Default)]
pub struct AppState {
    /// Owned manager for all 13 canonical views, view navigation stack, and split-window layout flags.
    pub views: ViewManager,
    /// Git engine for resolving commit diffs and status.
    pub engine: Option<GitEngine>,
    /// Active top-level modal overlay (text prompt, Options drawer, or confirmation bar).
    pub modal: Option<ModalState>,
    /// Session-scoped display options, terminal capabilities, config persistence, and editor settings.
    pub config: SessionConfig,
    /// Background worker slots, cancellation tokens, debounced targets, and bounded diff caches.
    pub tasks: TaskCoordinator,
    /// Transient interactive UI session state (keymap, history, status bar, renderer, handovers).
    pub ui: UiSession,
}

/// Status bar warning displayed when the user attempts a repository-modifying action in Read-Only Mode.
pub const READ_ONLY_WARNING_MSG: &str = "Read-only mode: repository modifications are disabled. Run ':set read-only = false' (or ':update-mode') to enable updates.";

impl AppState {
    /// Returns `true` when the application is currently in Read-Only Mode (`config.options.read_only == true`).
    #[inline]
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.config.options.read_only
    }

    /// Synchronizes the `GitEngine` atomic `read_only` flag with `self.config.options.read_only`.
    pub fn sync_read_only_state(&mut self) {
        if let Some(ref eng) = self.engine {
            eng.set_read_only(self.config.options.read_only);
        }
    }

    /// Synchronizes [`UiSession::history`]'s maximum entry limit with `self.config.options.history_size`.
    ///
    /// When transitioning from disabled (`0`) to enabled (`> 0`) on a fresh session with a
    /// bound history file, loads existing on-disk entries first so the next command submit
    /// appends rather than overwriting prior history.
    pub fn sync_history_size(&mut self) {
        let new_size = self.config.options.history_size;
        if new_size == 0 {
            self.ui.history.set_max_entries(0);
            self.ui.history_dirty = false;
            return;
        }
        let should_reload = self.ui.history.is_empty()
            && !self.ui.history_dirty
            && self.ui.history.path().is_some();
        self.ui.history.set_max_entries(new_size);
        if should_reload {
            let _ = self.ui.history.load();
        }
    }

    /// Binds [`UiSession::history`] to its persistent path (`$TIGRS_HISTORY` / `$XDG_DATA_HOME/tigrs/history`
    /// / `$HOME/.local/share/tigrs/history`) if not already bound, and loads existing entries.
    pub fn init_persistent_history(&mut self) {
        if self.ui.history.path().is_none()
            && let Some(path) = HistoryManager::default_history_path()
        {
            self.ui.history = HistoryManager::with_path(path, self.config.options.history_size);
        } else {
            self.ui
                .history
                .set_max_entries(self.config.options.history_size);
        }
        let _ = self.ui.history.load();
        self.ui.history_dirty = false;
    }

    /// Persists command/search history to disk if modified and repository is NOT in read-only mode.
    pub fn save_history_if_writable(&mut self) {
        if self.ui.history_dirty && !self.is_read_only() && self.config.options.history_size > 0 {
            if let Err(err) = self.ui.history.save() {
                self.ui.status_message = Some(format!("Failed to save history: {err}"));
            } else {
                self.ui.history_dirty = false;
            }
        }
    }

    /// Computes the horizontal scroll step (in columns) for `kind` from `config.options.horizontal_scroll`
    /// and the pane's current width (falling back to 80 columns when terminal dimensions are unknown).
    #[must_use]
    pub fn horizontal_scroll_step(&self, kind: ViewKind) -> usize {
        let pane_w = self
            .ui
            .last_terminal_size
            .and_then(|(w, h)| self.view_layout(w, h))
            .and_then(|layout| layout.pane_for(kind))
            .map_or(80usize, |p| usize::from(p.width));
        match self.config.options.horizontal_scroll {
            crate::options::HorizontalScrollStep::Columns(cols) => usize::from(cols).max(1),
            crate::options::HorizontalScrollStep::Percent(pct) => {
                (pane_w.saturating_mul(usize::from(pct)) / 100).max(1)
            }
        }
    }

    /// Checks whether the application is in Read-Only Mode. If so, sets the localized
    /// read-only warning on the status bar, invalidates the screen, and returns `true`
    /// (indicating the action must be blocked).
    pub fn check_read_only_blocked(&mut self, _action_desc: &str) -> bool {
        if self.is_read_only() {
            let cat = crate::i18n::catalog(self.config.options.locale());
            self.ui.status_message = Some(cat.notices.read_only_warning.to_string());
            self.invalidate_screen();
            true
        } else {
            false
        }
    }

    /// Returns the effective [`KeymapScope`] for the currently focused view.
    ///
    /// When [`ViewKind::Diff`] is displaying a working-tree staging diff (`status_item().is_some()`),
    /// resolves to [`KeymapScope::Stage`] so stage-specific bindings (`2`, `\`, and user `[keybindings.stage]`
    /// overrides) take effect automatically.
    #[must_use]
    pub fn active_keymap_scope(&self) -> KeymapScope {
        match self.active_view() {
            Some(ViewKind::Diff)
                if self.views.diff().is_some_and(|d| d.status_item().is_some()) =>
            {
                KeymapScope::Stage
            }
            Some(kind) => KeymapScope::from(kind),
            None => KeymapScope::Generic,
        }
    }

    /// Opens `diff_view`, cancels stale pending/in-flight diff & prefetch workers,
    /// applies `maximized`, and invalidates the screen.
    pub fn open_diff_view(&mut self, diff_view: DiffView, maximized: bool) {
        self.tasks.pending_diff_target = None;
        self.tasks.pending_diff_armed_gen = None;
        self.tasks.diff_task.cancel_in_flight();
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.views.open_diff(diff_view);
        self.views.set_maximized(maximized);
        self.reconcile_split_viewports();
        self.invalidate_screen();
    }

    /// Opens `blob_view`, cancels speculative prefetch and stale blob previews, applies `maximized`, and invalidates the screen.
    pub fn open_blob_view(&mut self, blob_view: BlobView, maximized: bool) {
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.tasks.blob_preview.cancel_and_clear(true);
        self.views.open_blob(blob_view);
        self.views.set_maximized(maximized);
        self.reconcile_split_viewports();
        self.invalidate_screen();
    }

    /// Returns `true` if `candidate` resolves inside the active repository's working tree,
    /// `.git` directory, or shared `common_dir` (for linked worktrees), even when `candidate`
    /// or its parent directories do not yet exist on disk or traverse dangling symlinks.
    /// Fails closed (`true`) if symlink or path resolution encounters a loop or unexpected I/O error.
    #[must_use]
    pub fn is_path_inside_repo(&self, candidate: &std::path::Path) -> bool {
        let Some(ref eng) = self.engine else {
            return false;
        };
        let work_dir = eng.work_dir();
        let git_dir = &eng.info().git_dir;
        let common_dir = &eng.info().common_dir;
        let work_canon = work_dir
            .canonicalize()
            .unwrap_or_else(|_| work_dir.to_path_buf());
        let git_canon = git_dir.canonicalize().unwrap_or_else(|_| git_dir.clone());
        let common_canon = common_dir
            .canonicalize()
            .unwrap_or_else(|_| common_dir.clone());

        let is_inside = |resolved: &std::path::Path| {
            resolved.starts_with(&work_canon)
                || resolved.starts_with(&git_canon)
                || resolved.starts_with(&common_canon)
        };

        let Some(cand_canon) = canonicalize_existing_prefix(candidate, &is_inside) else {
            return true;
        };
        if is_inside(&cand_canon) {
            return true;
        }
        if candidate.is_relative() {
            let Some(rel_to_work) =
                canonicalize_existing_prefix(&work_dir.join(candidate), &is_inside)
            else {
                return true;
            };
            if is_inside(&rel_to_work) {
                return true;
            }
        }
        false
    }

    /// Returns an immutable reference to the owned [`ViewManager`] component.
    #[inline]
    #[must_use]
    pub fn views(&self) -> &ViewManager {
        &self.views
    }

    /// Returns a mutable reference to the owned [`ViewManager`] component.
    #[inline]
    #[must_use]
    pub fn views_mut(&mut self) -> &mut ViewManager {
        &mut self.views
    }

    /// Returns the (primary, secondary) pair displayed in a split layout.
    #[inline]
    #[must_use]
    pub fn split_views(&self) -> Option<(ViewKind, ViewKind)> {
        self.views.split_views()
    }

    /// Returns the active view of `kind` as a polymorphic trait object.
    #[inline]
    #[must_use]
    pub fn view_ref(&self, kind: ViewKind) -> Option<&dyn View> {
        self.views.view_ref(kind)
    }

    /// Returns the active view of `kind` as a mutable polymorphic trait object.
    #[inline]
    #[must_use]
    pub fn view_mut(&mut self, kind: ViewKind) -> Option<&mut dyn View> {
        self.views.view_mut(kind)
    }

    /// Synchronizes cache capacities in `GitEngine` and `DiffDocumentCache` with `config.options.memory_profile`.
    pub fn sync_memory_profile(&mut self) {
        let profile = self.config.options.memory_profile;
        self.tasks
            .diff_document_cache
            .borrow_mut()
            .reconfigure(profile);
        if let Some(ref mut eng) = self.engine {
            eng.set_memory_profile(profile);
        }
    }

    /// Applies the view refresh side effect required after an option modification.
    pub fn apply_option_effect(&mut self, effect: crate::options::OptionEffect) {
        use crate::options::OptionEffect;
        self.sync_memory_profile();
        match effect {
            OptionEffect::None => {}
            OptionEffect::RefreshChanges => {
                if !self.config.options.status_show_untracked_dirs
                    && let (Some(eng), Some(untracked)) = (
                        self.engine.as_ref(),
                        self.views.status().map(|s| s.report().untracked.clone()),
                    )
                {
                    let tracked_dirs = eng.tracked_ancestor_dirs(&untracked);
                    if let Some(status) = self.views.status_mut() {
                        status.set_tracked_dirs(tracked_dirs);
                    }
                }
                let status_vis = self.visible_height_for(ViewKind::Status, 0);
                let status_changed = self.views.status_mut().is_some_and(|status| {
                    let changed = status.set_display_options(
                        self.config.options.show_untracked,
                        self.config.options.status_show_untracked_dirs,
                    );
                    if status_vis > 0 {
                        status.adjust_scroll(status_vis);
                    }
                    changed
                });
                let maximized_focused_diff =
                    self.views.is_maximized() && self.active_view() == Some(ViewKind::Diff);
                if status_changed
                    && !maximized_focused_diff
                    && self.split_views() == Some((ViewKind::Status, ViewKind::Diff))
                {
                    let _ = dispatch::sync_split_status_diff_if_open_force(self, true);
                }
                if status_changed {
                    crate::app::actions::view_switch::sync_split_file_blob_if_open(
                        self,
                        ViewKind::Status,
                    );
                }
                if self.apply_changes_rows()
                    && !maximized_focused_diff
                    && self.split_views() == Some((ViewKind::Main, ViewKind::Diff))
                {
                    dispatch::refresh_diff_for_main_selection_with_force(self, true);
                }
            }
            OptionEffect::RefreshDiff => {
                if self.ui.defer_view_refresh {
                    self.ui.pending_diff_refresh = true;
                } else {
                    self.refresh_diff_view();
                }
            }
            OptionEffect::RefreshSyntax => {
                self.invalidate_screen();
                if self.ui.defer_view_refresh {
                    self.ui.pending_diff_refresh = true;
                    self.ui.pending_syntax_refresh = true;
                } else {
                    self.refresh_diff_view();
                    if let Some(blob) = self.views.blob_mut() {
                        blob.refresh_highlighting(&self.config.options);
                    }
                    if let Some(blame) = self.views.blame_mut() {
                        blame.refresh_highlighting(&self.config.options);
                    }
                }
            }
            OptionEffect::ReloadHistory => {
                if self.ui.defer_view_refresh || self.tasks.async_history_reload {
                    self.tasks.pending_history_reload = true;
                } else {
                    self.reload_history_sync();
                }
            }
        }
    }

    /// Returns `true` when `kind` is currently visible as the active pane or either half of a split.
    #[must_use]
    pub fn is_view_visible(&self, kind: ViewKind) -> bool {
        self.active_view() == Some(kind)
            || self
                .split_views()
                .is_some_and(|(primary, secondary)| primary == kind || secondary == kind)
    }

    /// Returns `true` when `kind` is live on the view stack or pinned as the split base pane.
    #[must_use]
    pub fn is_view_on_stack(&self, kind: ViewKind) -> bool {
        self.views.stack_contains(kind) || self.views.split_base() == Some(kind)
    }

    /// Cancels in-flight history-bound diff and speculative prefetch tasks before resetting history views.
    fn cancel_in_flight_diff_and_prefetch(&mut self) {
        if matches!(
            self.split_views(),
            Some((ViewKind::Main | ViewKind::Log, ViewKind::Diff))
        ) {
            self.tasks.pending_diff_target = None;
            self.tasks.pending_diff_armed_gen = None;
            self.tasks.diff_task.cancel_in_flight();
        }
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
    }

    /// Resolves the active revwalk specification from `active_rev_args` (re-resolving symbolic
    /// refs like `HEAD` or branch names while preserving already-normalized repo-root-relative
    /// pathspecs) or `active_revwalk_spec`, applying the current `commit_order`.
    pub(crate) fn resolve_active_revwalk_spec(
        &self,
        engine: &GitEngine,
    ) -> tigrs_core::error::Result<tigrs_git::RevwalkSpec> {
        let mut spec = if let Some(ref parsed_args) = self.config.active_rev_args {
            let effective = tigrs_git::ParsedRevArgs {
                rev_tokens: if self.config.options.rev_filter {
                    parsed_args.rev_tokens.clone()
                } else {
                    Vec::new()
                },
                pathspecs: if self.config.options.file_filter {
                    parsed_args.pathspecs.clone()
                } else {
                    Vec::new()
                },
            };
            engine.resolve_parsed_rev_args(&effective)?
        } else {
            let mut spec = self.config.active_revwalk_spec.clone().unwrap_or_default();
            if !self.config.options.rev_filter {
                spec.included.clear();
                spec.excluded.clear();
                spec.display_title.clear();
            }
            if !self.config.options.file_filter {
                spec.pathspecs.clear();
            }
            spec
        };
        spec.order = self.config.options.commit_order;
        engine.resolve_spec_tips(spec)
    }

    /// Synchronously reloads open history views (`MainView`, `LogView`) using the current
    /// [`ViewOptions::commit_order`] and active revwalk specification.
    pub fn reload_history_sync(&mut self) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let resolved_spec = match self.resolve_active_revwalk_spec(&engine) {
            Ok(resolved) => resolved,
            Err(err) => {
                self.ui.status_message = Some(format!("History reload failed: {err}"));
                return;
            }
        };

        self.cancel_in_flight_diff_and_prefetch();
        self.tasks.log_task.cancel_in_flight();

        let prev_main_selection = dispatch::main_selection(self);
        let main_vis = self.ui.last_terminal_size.map_or(24, |(_, h)| {
            self.visible_height_for(ViewKind::Main, usize::from(h.saturating_sub(2)))
        });
        if let Some(main) = self.views.main_mut() {
            let new_title = if resolved_spec.display_title.is_empty() {
                engine
                    .current_branch()
                    .unwrap_or_else(|_| "HEAD".to_string())
            } else {
                resolved_spec.display_title.clone()
            };
            main.set_branch_name(&new_title);
            main.clear_for_reload();
            let (_src, token) = CancellationToken::new();
            if let Ok(iter) = engine.stream_commits_spec(resolved_spec.clone(), Some(100), token) {
                for batch in iter.flatten() {
                    main.append_commits(batch);
                }
            }
            let (head_oid, upstream_mb) = engine.head_and_upstream_merge_base();
            main.set_head_and_upstream(head_oid, upstream_mb);
            if let Ok(refs) = engine.list_refs() {
                main.set_ref_badges(&refs);
            }
            main.set_finished();
            match prev_main_selection {
                (Some(kind), _) => {
                    if let Some(idx) = main.changes().iter().position(|c| c.kind == kind) {
                        main.set_cursor(idx, main_vis);
                    }
                }
                (None, Some(oid)) => {
                    if let Some(row) = main.row_for_commit_id(&oid) {
                        main.set_cursor(row, main_vis);
                    }
                }
                (None, None) => {}
            }
        }

        if self.views.log().is_some() {
            if self.is_view_on_stack(ViewKind::Log) {
                self.rebuild_log_view_from_order(&engine, &resolved_spec);
            } else {
                self.views.clear_view(ViewKind::Log);
            }
        }

        let maximized_focused_diff =
            self.views.is_maximized() && self.active_view() == Some(ViewKind::Diff);
        if !maximized_focused_diff {
            match self.split_views() {
                Some((ViewKind::Main, ViewKind::Diff)) => {
                    dispatch::refresh_diff_for_main_selection_with_force(self, true);
                }
                Some((ViewKind::Log, ViewKind::Diff)) => {
                    dispatch::sync_split_commit_diff_if_open_force(self, ViewKind::Log, true);
                }
                Some((ViewKind::Log, ViewKind::Blob)) => {
                    actions::view_switch::sync_split_file_blob_if_open(self, ViewKind::Log);
                }
                _ => {}
            }
        }
    }

    /// Rebuilds the live `LogView` using `resolved_spec`, streaming asynchronously through
    /// `self.tasks.log_task` when background workers are enabled and preserving the view's title.
    pub(crate) fn rebuild_log_view_from_order(
        &mut self,
        engine: &GitEngine,
        resolved_spec: &tigrs_git::RevwalkSpec,
    ) {
        const MAX_LOG_VIEW_WINDOW: usize = 4096;

        let prev_log_commit = self.views.log().and_then(LogView::selected_commit_id);
        let prev_log_file = self
            .views
            .log()
            .and_then(|l| l.selected_file().map(|(p, _)| p.to_string()));
        self.tasks.log_task.cancel_in_flight();

        let branch = if resolved_spec.display_title.is_empty() {
            self.views.log().map_or_else(
                || {
                    engine
                        .current_branch()
                        .unwrap_or_else(|_| "HEAD".to_string())
                },
                |l| l.branch_name().to_string(),
            )
        } else {
            resolved_spec.display_title.clone()
        };

        if self.tasks.log_task.has_sender() {
            self.tasks.pending_reload_log_commit = prev_log_commit;
            self.tasks.pending_reload_log_file = prev_log_file;
            self.views.set_log(LogView::new_with_locale(
                branch,
                self.config.options.locale(),
            ));
            if let (req_id, token, Some(worker_tx)) = self.tasks.log_task.begin_request() {
                let eng = engine.clone();
                let spec = resolved_spec.clone();
                tigrs_core::global_compute_pool().spawn(move || {
                    let refs_by_commit = {
                        let refs_list = eng.list_refs().ok().unwrap_or_default();
                        let mut map: std::collections::HashMap<tigrs_git::ObjectId, Vec<String>> =
                            std::collections::HashMap::new();
                        for r in refs_list {
                            map.entry(r.commit_id).or_default().push(r.name);
                        }
                        map
                    };
                    let Ok(stream) = eng.stream_commits_spec(spec, Some(16), token.clone()) else {
                        if !token.is_cancelled() {
                            let _ = tigrs_core::send_or_yield(
                                &worker_tx,
                                LogWorkerResponse {
                                    request_id: req_id,
                                    diffs: Vec::new(),
                                    is_final: true,
                                },
                                &token,
                            );
                        }
                        return;
                    };
                    let mut total = 0usize;
                    let mut first_batch = true;
                    let mut batch = Vec::with_capacity(16);
                    'walk: for chunk_res in stream {
                        let Ok(commits) = chunk_res else { break 'walk };
                        for c in commits {
                            if token.is_cancelled() {
                                return;
                            }
                            if total >= MAX_LOG_VIEW_WINDOW {
                                break 'walk;
                            }
                            let ref_names = refs_by_commit.get(&c.id).cloned();
                            if let Ok(diff) = eng.compute_commit_diff_cancellable(c.id, &token) {
                                batch.push((diff, ref_names));
                                total += 1;
                                let flush_limit = if first_batch { 4 } else { 16 };
                                if batch.len() >= flush_limit {
                                    first_batch = false;
                                    let to_send = std::mem::take(&mut batch);
                                    if !tigrs_core::send_or_yield(
                                        &worker_tx,
                                        LogWorkerResponse {
                                            request_id: req_id,
                                            diffs: to_send,
                                            is_final: false,
                                        },
                                        &token,
                                    ) {
                                        return;
                                    }
                                }
                                if total >= MAX_LOG_VIEW_WINDOW {
                                    break 'walk;
                                }
                            }
                        }
                    }
                    if !token.is_cancelled() {
                        let _ = tigrs_core::send_or_yield(
                            &worker_tx,
                            LogWorkerResponse {
                                request_id: req_id,
                                diffs: batch,
                                is_final: true,
                            },
                            &token,
                        );
                    }
                });
            }
            return;
        }

        // Synchronous path (used in headless unit tests without background worker channels).
        self.tasks.clear_pending_reload_log();
        let mut log = LogView::new_with_locale(branch, self.config.options.locale());
        let commit_ids: Vec<tigrs_git::ObjectId> = if let Some(main) = self.views.main()
            && main.commit_count() > 0
        {
            main.commits()
                .iter()
                .take(MAX_LOG_VIEW_WINDOW)
                .map(|c| c.id)
                .collect()
        } else {
            let (_src, token) = CancellationToken::new();
            let mut ids = Vec::new();
            if let Ok(iter) = engine.stream_commits_spec(resolved_spec.clone(), Some(100), token) {
                'outer: for batch in iter.flatten() {
                    for c in batch {
                        ids.push(c.id);
                        if ids.len() >= MAX_LOG_VIEW_WINDOW {
                            break 'outer;
                        }
                    }
                }
            }
            ids
        };

        let refs_by_commit: std::collections::HashMap<tigrs_git::ObjectId, Vec<String>> =
            if let Some(main) = self.views.main()
                && !main.ref_names_by_commit().is_empty()
            {
                main.ref_names_by_commit()
            } else {
                let refs_list = engine.list_refs().ok().unwrap_or_default();
                let mut map: std::collections::HashMap<tigrs_git::ObjectId, Vec<String>> =
                    std::collections::HashMap::new();
                for r in refs_list {
                    map.entry(r.commit_id).or_default().push(r.name);
                }
                map
            };

        for &cid in &commit_ids {
            let ref_names = refs_by_commit.get(&cid).map(Vec::as_slice);
            if let Ok(diff) = engine.compute_commit_diff(cid) {
                log.append_commit_diff(&diff, ref_names);
            } else {
                log.append_commit_placeholder(cid, ref_names);
            }
        }
        if let Some(cid) = prev_log_commit {
            let log_vis = self.ui.last_terminal_size.map_or(24, |(w, h)| {
                self.visible_height_for(ViewKind::Log, self.active_view_visible_height(w, h))
            });
            let restored_file = prev_log_file
                .as_deref()
                .is_some_and(|path| log.jump_to_commit_file(&cid, path, log_vis));
            if !restored_file {
                let _ = log.jump_to_commit(&cid, log_vis);
            }
        }
        self.views.set_log(log);
    }

    /// Flushes any coalesced `RefreshDiff` or `RefreshSyntax` side effects accumulated
    /// during an input drain batch (`]` / `[` key-repeat bursts).
    pub fn flush_deferred_view_refresh(&mut self) {
        let do_diff = std::mem::take(&mut self.ui.pending_diff_refresh);
        let do_syntax = std::mem::take(&mut self.ui.pending_syntax_refresh);
        if do_diff {
            self.refresh_diff_view();
        }
        if do_syntax {
            if let Some(blob) = self.views.blob_mut() {
                blob.refresh_highlighting(&self.config.options);
            }
            if let Some(blame) = self.views.blame_mut() {
                blame.refresh_highlighting(&self.config.options);
            }
        }
        if !self.tasks.async_history_reload
            && std::mem::take(&mut self.tasks.pending_history_reload)
        {
            self.reload_history_sync();
        }
    }

    /// Returns the session-frozen UI [`tigrs_core::Locale`].
    #[inline]
    #[must_use]
    pub const fn locale(&self) -> tigrs_core::Locale {
        self.config.options.locale()
    }

    /// Returns the static UI translation catalog for [`Self::locale`].
    #[inline]
    #[must_use]
    pub(crate) const fn catalog(&self) -> &'static crate::i18n::Catalog {
        crate::i18n::catalog(self.locale())
    }

    /// Refreshes the open `StatusView` (if any) with `report` and updated index-tracked ancestor dirs.
    pub(crate) fn refresh_status_view(&mut self, report: tigrs_git::StatusReport) {
        if self.views.status().is_none() {
            return;
        }
        let tracked_dirs = self
            .engine
            .as_ref()
            .map(|e| e.tracked_ancestor_dirs(&report.untracked))
            .unwrap_or_default();
        let status_vis = self.visible_height_for(ViewKind::Status, 0);
        if let Some(status) = self.views.status_mut() {
            status.refresh_with_tracked(report, tracked_dirs);
            if status_vis > 0 {
                status.adjust_scroll(status_vis);
            }
        }
    }

    /// Returns a view of `self.config.options` whose `read_only`, `line_graphics`, `file_filter`,
    /// and `rev_filter` fields reflect the values that will be persisted to `config.toml`
    /// (isolating ephemeral CLI flags and terminal-capability downgrades until explicitly edited).
    #[must_use]
    pub fn effective_disk_options(&self) -> ViewOptions {
        let mut opts = self.config.options.clone();
        if self.config.cli_read_only_override.is_some()
            && !self.config.read_only_modified_in_session
            && let Some(persisted_ro) = self.config.persisted_read_only
        {
            opts.read_only = persisted_ro;
        }
        if self.config.cli_mouse_override.is_some()
            && !self.config.mouse_modified_in_session
            && let Some(persisted_mouse) = self.config.persisted_mouse
        {
            opts.mouse = persisted_mouse;
        }
        if !self.config.caps.supports_unicode_box
            && !self.config.line_graphics_modified_in_session
            && let Some(persisted_lg) = self.config.persisted_line_graphics
        {
            opts.line_graphics = persisted_lg;
        }
        if self.config.cli_file_filter_override.is_some()
            && !self.config.file_filter_modified_in_session
            && let Some(persisted_ff) = self.config.persisted_file_filter
        {
            opts.file_filter = persisted_ff;
        }
        if self.config.cli_rev_filter_override.is_some()
            && !self.config.rev_filter_modified_in_session
            && let Some(persisted_rf) = self.config.persisted_rev_filter
        {
            opts.rev_filter = persisted_rf;
        }
        opts
    }

    /// Applies detected terminal capabilities to runtime options while keeping any
    /// ephemeral `line_graphics = Ascii` downgrade isolated from `config.toml` persistence
    /// and `OptionMenu` unsaved/custom badges.
    pub fn apply_terminal_capabilities(&mut self, caps: crate::term_cap::TerminalCapabilities) {
        if !self.config.line_graphics_modified_in_session
            && self.config.persisted_line_graphics.is_none()
        {
            self.config.persisted_line_graphics = Some(self.config.options.line_graphics);
        }
        self.config.caps = caps;
        self.config.options =
            std::mem::take(&mut self.config.options).with_capabilities(&self.config.caps);
    }

    /// Applies an option menu entry activation, setting the status message and
    /// refreshing only the affected views.
    pub fn apply_menu_action(&mut self, action: crate::options::MenuAction) {
        use crate::options::{MenuAction, OptionEffect};

        let prev_order = self.config.options.commit_order;
        let prev_file_filter = self.config.options.file_filter;
        let prev_rev_filter = self.config.options.rev_filter;
        let prev_ro = self.config.options.read_only;
        let prev_mouse = self.config.options.mouse;
        let prev_lg = self.config.options.line_graphics;
        let prev_editor_ln = self.config.options.editor_line_number;
        let prev_viewport_sig = self.viewport_layout_signature();
        let (msg, effect) = self.config.options.apply_menu_action(action);
        if matches!(action, MenuAction::ResetAll) {
            self.config.options =
                std::mem::take(&mut self.config.options).with_capabilities(&self.config.caps);
            // ResetAll resets persisted `[general].line_graphics` to its built-in default (`utf-8`)
            // while preserving any live terminal-capability clamp in memory.
            self.config.persisted_line_graphics = Some(tigrs_core::LineGraphics::Utf8);
            self.config.line_graphics_modified_in_session = false;
            if let Some(ro_override) = self.config.cli_read_only_override {
                self.config.options.read_only = ro_override;
                // ResetAll intentionally resets persisted `[general].read_only` to its built-in
                // default (`false`) while preserving the active CLI session override in memory.
                self.config.persisted_read_only = Some(false);
                self.config.read_only_modified_in_session = false;
            }
            if let Some(mouse_override) = self.config.cli_mouse_override {
                self.config.options.mouse = mouse_override;
                // ResetAll proposes the built-in disk default (`true`) while keeping an explicit
                // CLI `--mouse` / `--no-mouse` override live in memory.
                self.config.persisted_mouse = Some(true);
                self.config.mouse_modified_in_session = false;
            }
            if let Some(ff_override) = self.config.cli_file_filter_override {
                self.config.options.file_filter = ff_override;
            }
            if let Some(rf_override) = self.config.cli_rev_filter_override {
                self.config.options.rev_filter = rf_override;
            }
            self.config.persisted_file_filter = Some(false);
            self.config.file_filter_modified_in_session = false;
            self.config.persisted_rev_filter = Some(false);
            self.config.rev_filter_modified_in_session = false;
            self.config.editor_line_number_disabled = false;
            self.ui.mouse.session_split_width = None;
            self.ui.mouse.session_split_height = None;
            self.reconcile_split_viewports();
        } else {
            if matches!(
                action,
                MenuAction::Toggle(crate::options::OptionId::ReadOnly)
                    | MenuAction::Prev(crate::options::OptionId::ReadOnly)
                    | MenuAction::Reset(crate::options::OptionId::ReadOnly)
            ) || self.config.options.read_only != prev_ro
            {
                self.config.read_only_modified_in_session = true;
            }
            if self.config.options.editor_line_number != prev_editor_ln
                && self.config.options.editor_line_number
            {
                self.config.editor_line_number_disabled = false;
            }
            if self.viewport_layout_signature() != prev_viewport_sig {
                self.reconcile_split_viewports();
            }
            if matches!(
                action,
                MenuAction::Toggle(crate::options::OptionId::Mouse)
                    | MenuAction::Prev(crate::options::OptionId::Mouse)
                    | MenuAction::Reset(crate::options::OptionId::Mouse)
            ) || self.config.options.mouse != prev_mouse
            {
                self.config.mouse_modified_in_session = true;
            }
            if matches!(
                action,
                MenuAction::Toggle(crate::options::OptionId::FileFilter)
                    | MenuAction::Prev(crate::options::OptionId::FileFilter)
                    | MenuAction::Reset(crate::options::OptionId::FileFilter)
            ) || self.config.options.file_filter != prev_file_filter
            {
                self.config.file_filter_modified_in_session = true;
            }
            if matches!(
                action,
                MenuAction::Toggle(crate::options::OptionId::RevFilter)
                    | MenuAction::Prev(crate::options::OptionId::RevFilter)
                    | MenuAction::Reset(crate::options::OptionId::RevFilter)
            ) || self.config.options.rev_filter != prev_rev_filter
            {
                self.config.rev_filter_modified_in_session = true;
            }
            if matches!(
                action,
                MenuAction::Reset(crate::options::OptionId::LineGraphics)
            ) && !self.config.caps.supports_unicode_box
            {
                self.config.options =
                    std::mem::take(&mut self.config.options).with_capabilities(&self.config.caps);
                self.config.persisted_line_graphics = Some(tigrs_core::LineGraphics::Utf8);
                self.config.line_graphics_modified_in_session = false;
            } else if matches!(
                action,
                MenuAction::Toggle(crate::options::OptionId::LineGraphics)
                    | MenuAction::Prev(crate::options::OptionId::LineGraphics)
                    | MenuAction::Reset(crate::options::OptionId::LineGraphics)
            ) || self.config.options.line_graphics != prev_lg
            {
                self.config.line_graphics_modified_in_session = true;
            }
        }
        self.sync_read_only_state();
        self.sync_history_size();
        if matches!(action, MenuAction::ResetAll) {
            self.apply_option_effect(crate::options::OptionEffect::RefreshChanges);
        }
        if matches!(
            action,
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id)
                if id.descriptor().invalidates_screen
        ) || matches!(action, MenuAction::ResetAll)
        {
            self.invalidate_screen();
        }
        self.ui.status_message = Some(msg);
        self.apply_option_effect(effect);
        if self.config.options.read_only != prev_ro
            && !self.config.options.diff_formatter.trim().is_empty()
            && effect != OptionEffect::RefreshDiff
        {
            self.refresh_diff_view();
        }
        let history_filter_changed = self.config.options.commit_order != prev_order
            || self.config.options.file_filter != prev_file_filter
            || self.config.options.rev_filter != prev_rev_filter;
        if history_filter_changed && effect != OptionEffect::ReloadHistory {
            self.apply_option_effect(OptionEffect::ReloadHistory);
        }
    }

    /// Saves the current runtime options to a TOML configuration file (`custom_path` or active `config.toml`),
    /// preserving `[keybindings]`, `[colors]`, and custom user sections.
    pub fn save_config_to_toml(&mut self, custom_path: Option<&str>, minimal: bool) {
        let resolved_path = if let Some(raw_p) = custom_path
            && !raw_p.trim().is_empty()
        {
            Some(tigrs_core::config::expand_tilde(raw_p.trim()))
        } else {
            self.config
                .config_file_path
                .clone()
                .or_else(tigrs_core::Config::default_config_path)
        };

        let Some(target_path) = resolved_path else {
            self.ui.status_message = Some(
                "Failed to save config: no target path specified and $HOME is unset".to_string(),
            );
            return;
        };

        if self.is_read_only() && self.is_path_inside_repo(&target_path) {
            let cat = crate::i18n::catalog(self.config.options.locale());
            self.ui.status_message = Some(cat.notices.read_only_warning.to_string());
            self.invalidate_screen();
            return;
        }

        let disk_opts = self.effective_disk_options();
        let mut cfg_to_save = self.config.loaded_config.clone();
        disk_opts.write_into_config(&mut cfg_to_save);
        match cfg_to_save.save_to_path(&tigrs_core::Config::default(), &target_path, minimal) {
            Ok(count) => {
                self.config.loaded_config = cfg_to_save;
                if self.config.read_only_modified_in_session {
                    self.config.persisted_read_only = Some(self.config.options.read_only);
                    self.config.read_only_modified_in_session = false;
                }
                if self.config.mouse_modified_in_session {
                    self.config.persisted_mouse = Some(self.config.options.mouse);
                    self.config.mouse_modified_in_session = false;
                }
                if self.config.line_graphics_modified_in_session {
                    self.config.persisted_line_graphics = Some(self.config.options.line_graphics);
                    self.config.line_graphics_modified_in_session = false;
                }
                if self.config.file_filter_modified_in_session {
                    self.config.persisted_file_filter = Some(self.config.options.file_filter);
                    self.config.file_filter_modified_in_session = false;
                }
                if self.config.rev_filter_modified_in_session {
                    self.config.persisted_rev_filter = Some(self.config.options.rev_filter);
                    self.config.rev_filter_modified_in_session = false;
                }
                self.config.saved_options_baseline = self.effective_disk_options();
                self.config.config_file_path = Some(target_path.clone());
                let locale = self.locale();
                let cat = self.catalog();
                let tpl = if minimal {
                    crate::i18n::fmt::pick_plural(
                        locale,
                        count,
                        cat.notices.saved_config_modified_one,
                        cat.notices.saved_config_modified_many,
                    )
                } else {
                    crate::i18n::fmt::pick_plural(
                        locale,
                        count,
                        cat.notices.saved_config_total_one,
                        cat.notices.saved_config_total_many,
                    )
                };
                let mut status = crate::i18n::fmt::fmt2(
                    tpl,
                    &count.to_string(),
                    &target_path.display().to_string(),
                );
                if self.config.options.has_pending_language_change() {
                    status.push_str(cat.notices.saved_config_restart_suffix);
                }
                self.ui.status_message = Some(status);
            }
            Err(err) => {
                self.ui.status_message = Some(format!("Failed to save config: {err}"));
            }
        }
    }

    /// Reloads runtime options and keybindings from the specified TOML file path (`:source <path>`).
    pub fn source_config_from_toml(&mut self, path_str: &str) {
        let target_path = tigrs_core::config::expand_tilde(path_str.trim());
        match tigrs_core::Config::load_from_file(&target_path) {
            Ok(cfg) => {
                let mut new_opts = ViewOptions::default()
                    .with_locale_context(self.config.options.locale_context());
                new_opts.apply_config(&cfg);
                let sourced_persisted_ro = cfg.general.read_only;
                let sourced_persisted_mouse = cfg.general.mouse;
                let sourced_persisted_lg = cfg.general.line_graphics;
                let sourced_file_filter = cfg.view.file_filter;
                let sourced_rev_filter = cfg.view.rev_filter;
                let mut source_warnings = cfg.startup_warnings.clone();
                new_opts = new_opts.with_capabilities(&self.config.caps);
                if let Some(ro_override) = self.config.cli_read_only_override {
                    new_opts.read_only = ro_override;
                }
                if let Some(mouse_override) = self.config.cli_mouse_override {
                    new_opts.mouse = mouse_override;
                }
                if let Some(ff_override) = self.config.cli_file_filter_override {
                    new_opts.file_filter = ff_override;
                }
                if let Some(rf_override) = self.config.cli_rev_filter_override {
                    new_opts.rev_filter = rf_override;
                }
                self.ui.keymap = crate::keymap::KeymapEngine::default();
                source_warnings.extend(self.ui.keymap.apply_config(&cfg.keybindings));
                if self.views.help().is_some() {
                    self.views.set_help(HelpView::from_keymap_with_locale(
                        &self.ui.keymap,
                        new_opts.locale(),
                    ));
                }
                let prev_order = self.config.options.commit_order;
                let prev_file_filter = self.config.options.file_filter;
                let prev_rev_filter = self.config.options.rev_filter;
                let mut baseline = new_opts.clone();
                baseline.read_only = sourced_persisted_ro;
                baseline.mouse = sourced_persisted_mouse;
                baseline.line_graphics = sourced_persisted_lg;
                baseline.file_filter = sourced_file_filter;
                baseline.rev_filter = sourced_rev_filter;
                self.config.options = new_opts;
                if self.config.options.editor_line_number {
                    self.config.editor_line_number_disabled = false;
                }
                self.config.saved_options_baseline = baseline;
                self.config.loaded_config = cfg;
                self.config.persisted_read_only = Some(sourced_persisted_ro);
                self.config.read_only_modified_in_session = false;
                self.config.persisted_mouse = Some(sourced_persisted_mouse);
                self.config.mouse_modified_in_session = false;
                self.config.persisted_line_graphics = Some(sourced_persisted_lg);
                self.config.line_graphics_modified_in_session = false;
                self.config.persisted_file_filter = Some(sourced_file_filter);
                self.config.file_filter_modified_in_session = false;
                self.config.persisted_rev_filter = Some(sourced_rev_filter);
                self.config.rev_filter_modified_in_session = false;
                self.config.config_file_path = Some(target_path.clone());
                self.ui.mouse.session_split_width = None;
                self.ui.mouse.session_split_height = None;
                self.reconcile_split_viewports();
                self.sync_read_only_state();
                self.sync_history_size();
                self.invalidate_screen();
                self.apply_option_effect(crate::options::OptionEffect::RefreshChanges);
                let cat = self.catalog();
                let mut status = crate::i18n::fmt::fmt1(
                    cat.notices.sourced_config,
                    &target_path.display().to_string(),
                );
                if self.config.options.has_pending_language_change() {
                    status.push_str(cat.notices.sourced_config_restart_suffix);
                }
                if let Some(first_warn) = source_warnings.first() {
                    let extra = source_warnings.len() - 1;
                    let warn_str = if extra == 0 {
                        crate::i18n::fmt::fmt1(cat.notices.config_warning_single, first_warn)
                    } else {
                        crate::i18n::fmt::fmt2(
                            cat.notices.config_warning_multi,
                            first_warn,
                            &extra.to_string(),
                        )
                    };
                    status.push_str(" — ");
                    status.push_str(&warn_str);
                }
                self.ui.status_message = Some(status);
                self.apply_option_effect(crate::options::OptionEffect::RefreshSyntax);
                if self.config.options.commit_order != prev_order
                    || self.config.options.file_filter != prev_file_filter
                    || self.config.options.rev_filter != prev_rev_filter
                {
                    self.apply_option_effect(crate::options::OptionEffect::ReloadHistory);
                }
            }
            Err(err) => {
                self.ui.status_message = Some(format!("Failed to source config: {err}"));
            }
        }
    }

    /// Toggles an option by name and sets the status message, refreshing only affected views.
    pub fn toggle_option(&mut self, name: &str) {
        let prev_ro = self.config.options.read_only;
        let prev_mouse = self.config.options.mouse;
        let prev_lg = self.config.options.line_graphics;
        let prev_file_filter = self.config.options.file_filter;
        let prev_rev_filter = self.config.options.rev_filter;
        let prev_viewport_sig = self.viewport_layout_signature();
        match self.config.options.toggle_by_name_with_effect(name) {
            Ok((msg, effect)) => {
                if self.config.options.read_only != prev_ro
                    || crate::options::targets_read_only(name)
                {
                    self.config.read_only_modified_in_session = true;
                }
                if self.config.options.mouse != prev_mouse || crate::options::targets_mouse(name) {
                    self.config.mouse_modified_in_session = true;
                }
                if self.config.options.line_graphics != prev_lg
                    || crate::options::targets_line_graphics(name)
                {
                    self.config.line_graphics_modified_in_session = true;
                }
                if self.config.options.file_filter != prev_file_filter
                    || crate::options::targets_file_filter(name)
                {
                    self.config.file_filter_modified_in_session = true;
                }
                if self.config.options.rev_filter != prev_rev_filter
                    || crate::options::targets_rev_filter(name)
                {
                    self.config.rev_filter_modified_in_session = true;
                }
                if matches!(
                    name.trim().to_ascii_lowercase().as_str(),
                    "editor-line-number" | "editor_line_number"
                ) && self.config.options.editor_line_number
                {
                    self.config.editor_line_number_disabled = false;
                }
                self.sync_read_only_state();
                self.sync_history_size();
                if self.viewport_layout_signature() != prev_viewport_sig {
                    self.reconcile_split_viewports();
                }
                self.invalidate_screen();
                self.ui.status_message = Some(msg);
                self.apply_option_effect(effect);
                if self.config.options.read_only != prev_ro
                    && !self.config.options.diff_formatter.trim().is_empty()
                    && effect != crate::options::OptionEffect::RefreshDiff
                {
                    self.refresh_diff_view();
                }
            }
            Err(err) => {
                self.ui.status_message = Some(err);
            }
        }
    }

    /// Returns the effective width (in columns) of the `DiffView` pane for a `(width, height)` terminal.
    #[must_use]
    pub(crate) fn diff_pane_width(&self, width: u16, height: u16) -> u16 {
        match self.view_layout(width, height) {
            Some(ViewLayout::Single(p)) => p.width,
            Some(ViewLayout::Split {
                primary, secondary, ..
            }) => {
                if primary.kind == ViewKind::Diff {
                    primary.width
                } else if secondary.kind == ViewKind::Diff {
                    secondary.width
                } else {
                    width
                }
            }
            None => width,
        }
    }

    /// Returns [`ViewOptions`] with `diff_layout` downgraded to [`crate::options::DiffLayout::Unified`]
    /// when `diff_layout == SideBySide` and the active diff pane is narrower than `side_by_side_min_width`.
    ///
    /// Keeping the primary [`crate::diff::DiffDocument`] aligned with the rendered layout guarantees
    /// cursor movement, scrolling, search, yank, and line-level staging (`1`) always match what is on screen.
    #[must_use]
    pub(crate) fn effective_diff_options(&self) -> ViewOptions {
        let mut opts = self.config.options.clone();
        if opts.diff_layout == crate::options::DiffLayout::SideBySide
            && let Some((w, h)) = self.ui.last_terminal_size
            && self.diff_pane_width(w, h) < opts.side_by_side_min_width
        {
            opts.diff_layout = crate::options::DiffLayout::Unified;
        }
        opts
    }

    /// Snapshot of options that alter split geometry or `DiffView`'s wrapped row heights
    /// without necessarily triggering `OptionEffect::RefreshDiff`.
    #[inline]
    #[must_use]
    pub(crate) const fn viewport_layout_signature(
        &self,
    ) -> (
        crate::options::VerticalSplitMode,
        bool,
        bool,
        crate::options::DiffIndicator,
        bool,
        u16,
    ) {
        (
            self.config.options.vertical_split,
            self.config.options.wrap_lines,
            self.config.options.line_number,
            self.config.options.diff_indicator,
            self.config.options.no_color,
            self.config.options.side_by_side_min_width,
        )
    }

    /// Reconciles diff layout and visible pane scroll viewports after a split dimension change.
    pub(crate) fn reconcile_split_viewports(&mut self) {
        let Some((w, h)) = self.ui.last_terminal_size else {
            return;
        };
        self.sync_diff_layout_for_viewport(w, h);
        if let Some(layout) = self.view_layout(w, h) {
            let panes: [Option<PaneLayout>; 2] = match layout {
                ViewLayout::Single(p) => [Some(p), None],
                ViewLayout::Split {
                    primary, secondary, ..
                } => [Some(primary), Some(secondary)],
            };
            for pane in panes.into_iter().flatten() {
                let vh = pane.visible_height();
                if pane.kind == ViewKind::Diff {
                    let diff_theme = self.config.options.diff_theme(&self.config.caps);
                    if let Some(dv) = self.views.diff_mut() {
                        let is_sbs = dv.is_side_by_side_document() && !dv.is_in_fallback_mode();
                        let wrap_key = crate::diff::paint::WrapLayoutKey::from_context(
                            is_sbs,
                            usize::from(pane.width),
                            &self.config.options,
                            &diff_theme,
                        );
                        dv.set_wrap_layout_hint(wrap_key);
                        dv.adjust_scroll(vh);
                    }
                } else if let Some(view) = self.view_mut(pane.kind)
                    && vh > 0
                {
                    let max_scroll = view.line_count().saturating_sub(vh);
                    let nav = view.nav_mut();
                    if nav.scroll_offset > max_scroll {
                        nav.scroll_offset = max_scroll;
                    }
                    nav.adjust_scroll(vh);
                }
            }
        }
    }

    /// Synchronizes an open `DiffView`'s primary document layout (`SideBySide` vs `Unified`)
    /// whenever the terminal viewport or split/maximize geometry crosses `side_by_side_min_width`.
    pub(crate) fn sync_diff_layout_for_viewport(&mut self, width: u16, height: u16) {
        self.ui.last_terminal_size = Some((width, height));
        if self.config.options.diff_layout != crate::options::DiffLayout::SideBySide {
            return;
        }
        let desired_sbs =
            self.diff_pane_width(width, height) >= self.config.options.side_by_side_min_width;
        let needs_rebuild = self.views.diff().is_some_and(|dv| {
            !dv.is_external_formatter() && dv.is_side_by_side_document() != desired_sbs
        });
        if needs_rebuild {
            let visible = self.visible_height_for(
                ViewKind::Diff,
                self.active_view_visible_height(width, height),
            );
            self.refresh_diff_view();
            if let Some(dv) = self.views.diff_mut() {
                dv.adjust_scroll(visible);
            }
        }
    }

    /// Returns the active [`crate::diff::DiffRenderKey`] for effective diff options and `self.config.caps`.
    #[inline]
    #[must_use]
    pub fn current_diff_render_key(&self) -> crate::diff::DiffRenderKey {
        let effective_opts = self.effective_diff_options();
        crate::diff::DiffRenderKey::from_options(&effective_opts, self.config.caps.color_profile)
    }

    /// Creates a new `DiffView` using current effective options, consulting `diff_document_cache` first
    /// to avoid repeating `syntect` highlighting and `word_diff` layout on visited/prefetched commits.
    pub fn create_diff_view(&self, diff: impl Into<Arc<tigrs_git::CommitDiff>>) -> DiffView {
        let diff_arc: Arc<tigrs_git::CommitDiff> = diff.into();
        let commit_id = diff_arc.commit_id;
        let effective_opts = self.effective_diff_options();
        let render_key = crate::diff::DiffRenderKey::from_options(
            &effective_opts,
            self.config.caps.color_profile,
        );

        let cacheable_commit = !diff_arc.is_shallow
            && !commit_id.is_null()
            && commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind());

        let source_gen = self.engine.as_ref().map(GitEngine::generation);
        if cacheable_commit
            && let Some((cached_doc, is_ext, cached_blobs)) = self
                .tasks
                .diff_document_cache
                .borrow_mut()
                .get_with_blobs(commit_id, &render_key)
        {
            let mut view = DiffView::from_arc_and_document_with_blobs(
                diff_arc,
                cached_doc,
                None,
                is_ext,
                &effective_opts,
                Arc::new(std::sync::Mutex::new((*cached_blobs).clone())),
            );
            view.set_source_generation(source_gen);
            view.set_caps(self.config.caps.clone());
            return view;
        }

        let is_worktree = diff_arc
            .synthetic_kind
            .as_ref()
            .is_some_and(tigrs_git::SyntheticDiffKind::is_worktree_backed);
        let (doc, is_ext, cached_blobs) =
            with_engine_diff_blob_source(self.engine.as_ref(), is_worktree, |source| {
                DiffView::build_documents_with_source(
                    &diff_arc,
                    &effective_opts,
                    &self.config.caps,
                    source,
                    true,
                )
            });
        let doc_arc = Arc::new(doc);

        if cacheable_commit {
            let blob_snapshot = Arc::new(
                cached_blobs
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_default(),
            );
            self.tasks
                .diff_document_cache
                .borrow_mut()
                .insert_with_blobs(
                    commit_id,
                    render_key,
                    Arc::clone(&doc_arc),
                    is_ext,
                    blob_snapshot,
                );
        }

        let mut view = DiffView::from_arc_and_document_with_blobs(
            diff_arc,
            doc_arc,
            None,
            is_ext,
            &effective_opts,
            cached_blobs,
        );
        view.set_source_generation(source_gen);
        view.set_caps(self.config.caps.clone());
        view
    }

    /// Creates a new status `DiffView` using current effective options and repository blob provider.
    pub fn create_status_diff_view(
        &self,
        diff: impl Into<Arc<tigrs_git::CommitDiff>>,
        item: StatusItem,
    ) -> DiffView {
        let diff_arc: Arc<tigrs_git::CommitDiff> = diff.into();
        let source_gen = self.engine.as_ref().map(GitEngine::generation);
        let effective_opts = self.effective_diff_options();
        let is_worktree = matches!(
            item.section,
            tigrs_git::StatusSection::Unstaged
                | tigrs_git::StatusSection::Untracked
                | tigrs_git::StatusSection::Unmerged
        );
        let mut reviewed_fp = None;
        let (doc, is_ext, cached_blobs) =
            with_engine_diff_blob_source(self.engine.as_ref(), is_worktree, |source| {
                if crate::view::diff_view::needs_reviewed_worktree_fingerprint(&diff_arc, &item) {
                    reviewed_fp = source.fingerprint_provider.and_then(|f| f(&item));
                }
                DiffView::build_documents_with_source(
                    &diff_arc,
                    &effective_opts,
                    &self.config.caps,
                    source,
                    false,
                )
            });
        let mut view = DiffView::from_arc_and_document_with_blobs(
            diff_arc,
            Arc::new(doc),
            Some(item),
            is_ext,
            &effective_opts,
            cached_blobs,
        );
        view.set_reviewed_worktree_fingerprint(reviewed_fp);
        view.set_source_generation(source_gen);
        view.set_caps(self.config.caps.clone());
        view
    }

    /// Installs `new_view` as the active `DiffView`, preserving cursor, scroll, manual folds,
    /// and per-hunk context expansions whenever the existing `DiffView` targets the same
    /// dynamic working-tree item (`StatusItem`) or synthetic section (`SyntheticDiffKind`).
    ///
    /// When the underlying `CommitDiff` is unchanged and layout mode matches (e.g., a
    /// `RepoWatcher` bounce echoing our own interactive hunk/line staging write), this
    /// bumps `source_generation` and item metadata in place without rebuilding the document.
    pub(crate) fn install_diff_preserving_same_target(
        &mut self,
        new_view: DiffView,
        visible_height: usize,
    ) {
        let same_status_item = self
            .views
            .diff()
            .and_then(DiffView::status_item)
            .is_some_and(|old| {
                new_view
                    .status_item()
                    .is_some_and(|new| old.section == new.section && old.os_path() == new.os_path())
            });
        let same_synthetic_section = !same_status_item
            && self.views.diff().is_some_and(|old| {
                old.status_item().is_none()
                    && new_view.status_item().is_none()
                    && old.diff().synthetic_kind.is_some()
                    && old.diff().synthetic_kind == new_view.diff().synthetic_kind
                    && old.untracked_dir_prefix() == new_view.untracked_dir_prefix()
            });

        if same_status_item || same_synthetic_section {
            let new_excludes_unmerged = new_view.excludes_unmerged();
            let identical_content = self.views.diff().is_some_and(|old| {
                old.diff() == new_view.diff()
                    && old.is_external_formatter() == new_view.is_external_formatter()
                    && old.document_arc().is_side_by_side == new_view.document_arc().is_side_by_side
            });
            if identical_content {
                if let Some(dv) = self.views.diff_mut() {
                    dv.set_source_generation(new_view.source_generation());
                    dv.set_excludes_unmerged(new_excludes_unmerged);
                    if same_status_item {
                        dv.set_status_item(new_view.status_item().cloned());
                        if let Some(fp) = new_view.reviewed_worktree_fingerprint() {
                            dv.set_reviewed_worktree_fingerprint(Some(fp.clone()));
                        }
                    }
                }
                return;
            }

            let new_gen = new_view.source_generation();
            let is_worktree = new_view.is_worktree_backed();
            let diff_arc = Arc::clone(new_view.diff_arc());
            let new_item = new_view.status_item().cloned();
            let new_reviewed_fp = new_view.reviewed_worktree_fingerprint().cloned();
            let effective_opts = self.effective_diff_options();
            let caps = &self.config.caps;
            let eng_ref = self.engine.as_ref();
            if let Some(dv) = self.views.diff_mut() {
                with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                    if let Some(item) = new_item {
                        dv.replace_status_diff_preserving_state_with_source(
                            diff_arc,
                            item,
                            &effective_opts,
                            caps,
                            source,
                            visible_height,
                        );
                    } else {
                        dv.replace_diff_preserving_state_with_source(
                            diff_arc,
                            &effective_opts,
                            caps,
                            source,
                            visible_height,
                        );
                    }
                });
                if let Some(fp) = new_reviewed_fp {
                    dv.set_reviewed_worktree_fingerprint(Some(fp));
                }
                dv.set_source_generation(new_gen);
                dv.set_excludes_unmerged(new_excludes_unmerged);
            }
            return;
        }

        self.views.set_diff(new_view);
    }

    /// Stores the latest worktree `StatusReport` and records the current engine generation
    /// so `Changes` section diffs know whether `changes_report` matches `engine.generation()`.
    pub(crate) fn set_changes_report(&mut self, report: tigrs_git::StatusReport) {
        self.tasks.changes_report = Some(report);
        self.tasks.changes_report_generation = self.engine.as_ref().map(GitEngine::generation);
    }

    /// Returns `true` when `changes_report` is not known to lag `generation` (e.g., outside a
    /// `RepoWatcher` debounce window where `generation` was already bumped).
    #[inline]
    pub(crate) fn is_changes_report_fresh(&self, generation: u64) -> bool {
        self.tasks
            .changes_report_generation
            .is_none_or(|g| g == generation)
    }

    /// Closes `DiffView` when another view exists on the navigation stack, or empties it in
    /// place when `DiffView` is the sole view on the stack (preventing an empty `view_stack`).
    pub(crate) fn close_or_empty_diff_view(&mut self, visible_height: usize) {
        if self.views.stack_len() > 1 || self.active_view() != Some(ViewKind::Diff) {
            if self.active_view() == Some(ViewKind::Diff) {
                self.pop_active_view();
            } else {
                self.clear_view(ViewKind::Diff);
            }
            return;
        }
        self.tasks.pending_diff_target = None;
        self.tasks.pending_diff_armed_gen = None;
        self.tasks.diff_task.cancel_in_flight();
        let cur_gen = self.engine.as_ref().map(GitEngine::generation);
        let is_worktree = self.views.diff().is_some_and(DiffView::is_worktree_backed);
        let effective_opts = self.effective_diff_options();
        let caps = &self.config.caps;
        let eng_ref = self.engine.as_ref();
        if let Some(dv) = self.views.diff_mut() {
            let mut empty_diff = dv.diff().clone();
            empty_diff.files.clear();
            empty_diff.stats = tigrs_git::DiffSummaryStats::default();
            with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                dv.replace_diff_preserving_state_with_source(
                    empty_diff,
                    &effective_opts,
                    caps,
                    source,
                    visible_height,
                );
            });
            dv.set_source_generation(cur_gen);
        }
    }

    /// Rebuilds the structured diff document in the current diff view (if any)
    /// using updated effective view options (e.g. diff-presentation, diff-layout, diff-context),
    /// reusing `diff_document_cache` in `< 20 µs` when toggling back to a previously rendered key.
    pub fn refresh_diff_view(&mut self) {
        self.tasks.changes_diff_cache.clear();
        self.tasks.diff_task.cancel_in_flight();
        self.tasks.cancels.cancel_prefetch();
        self.tasks.cancels.changes_warmup_cancel.cancel();
        if let Some((_, _, ref mut req_id)) = self.tasks.pending_diff_target {
            *req_id = self.tasks.diff_task.active_request_id;
        }
        let effective_opts = self.effective_diff_options();
        let render_key = crate::diff::DiffRenderKey::from_options(
            &effective_opts,
            self.config.caps.color_profile,
        );
        let diff_vis = self.ui.last_terminal_size.map_or(0, |(_, h)| {
            self.visible_height_for(ViewKind::Diff, usize::from(h.saturating_sub(2)))
        });
        let diff_width = self
            .ui
            .last_terminal_size
            .map(|(w, h)| self.diff_pane_width(w, h));
        let diff_theme = effective_opts.diff_theme(&self.config.caps);
        let apply_wrap_and_scroll = |dv: &mut DiffView| {
            if let Some(dw) = diff_width {
                let is_sbs = dv.is_side_by_side_document() && !dv.is_in_fallback_mode();
                dv.set_wrap_layout_hint(crate::diff::paint::WrapLayoutKey::from_context(
                    is_sbs,
                    usize::from(dw),
                    &effective_opts,
                    &diff_theme,
                ));
            }
            if diff_vis > 0 {
                dv.adjust_scroll(diff_vis);
            }
        };
        if let Some(diff_view) = self.views.diff_mut() {
            diff_view.set_caps(self.config.caps.clone());
            let is_worktree = diff_view.is_worktree_backed();
            let diff_arc = Arc::clone(diff_view.diff_arc());
            if diff_view.last_collapse_generated() != effective_opts.diff_collapse_generated {
                diff_view.sync_default_folds(&effective_opts);
            }
            if diff_view.has_custom_fold_or_hunk_state() {
                with_engine_diff_blob_source(self.engine.as_ref(), is_worktree, |source| {
                    diff_view.refresh_with_caps_and_source(
                        &effective_opts,
                        &self.config.caps,
                        source,
                    );
                });
                apply_wrap_and_scroll(diff_view);
                return;
            }

            let commit_id = diff_view.commit_id();
            let is_commit_diff = diff_view.status_item().is_none()
                && !diff_arc.is_shallow
                && !commit_id.is_null()
                && commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind());

            if is_commit_diff
                && let Some((cached_doc, is_ext, cached_blobs)) = self
                    .tasks
                    .diff_document_cache
                    .borrow_mut()
                    .get_with_blobs(commit_id, &render_key)
            {
                diff_view.sync_default_folds(&effective_opts);
                diff_view.refresh_with_document_and_blobs(
                    cached_doc,
                    is_ext,
                    Arc::new(std::sync::Mutex::new((*cached_blobs).clone())),
                );
                apply_wrap_and_scroll(diff_view);
                return;
            }

            let allow_external_formatter = diff_view.status_item().is_none();
            let (new_doc, is_ext, cached_blobs) =
                with_engine_diff_blob_source(self.engine.as_ref(), is_worktree, |source| {
                    DiffView::build_documents_with_source(
                        &diff_arc,
                        &effective_opts,
                        &self.config.caps,
                        source,
                        allow_external_formatter,
                    )
                });
            let doc_arc = Arc::new(new_doc);
            if is_commit_diff {
                let blob_snapshot = Arc::new(
                    cached_blobs
                        .lock()
                        .map(|guard| guard.clone())
                        .unwrap_or_default(),
                );
                self.tasks
                    .diff_document_cache
                    .borrow_mut()
                    .insert_with_blobs(
                        commit_id,
                        render_key,
                        Arc::clone(&doc_arc),
                        is_ext,
                        blob_snapshot,
                    );
            }
            diff_view.sync_default_folds(&effective_opts);
            diff_view.refresh_with_document_and_blobs(doc_arc, is_ext, cached_blobs);
            apply_wrap_and_scroll(diff_view);
        }
    }

    /// Rebuilds the main view's uncommitted-changes rows from the cached status
    /// report, honoring the current `show-changes` / `show-untracked` options.
    ///
    /// Returns `true` if the displayed rows actually changed.
    pub fn apply_changes_rows(&mut self) -> bool {
        let rows = self
            .tasks
            .changes_report
            .as_ref()
            .map_or_else(Vec::new, |report| {
                changes_rows_from_status(report, &self.config.options)
            });

        let pin_top = self.split_views() != Some((ViewKind::Main, ViewKind::Diff));
        let Some(main) = self.views.main_mut() else {
            return false;
        };
        main.refresh_now();
        if main.changes() == rows.as_slice() {
            return false;
        }
        main.set_changes_preserving_selection(rows, pin_top);
        true
    }

    /// Sets whether the active pane is maximized, reconciling split viewports and invalidating
    /// the screen so layout switches and scroll clamping take effect immediately.
    pub(crate) fn set_maximized(&mut self, maximized: bool) {
        self.views.set_maximized(maximized);
        self.reconcile_split_viewports();
        self.invalidate_screen();
    }

    /// Pushes a view kind onto the stack.
    pub fn push_view(&mut self, kind: ViewKind) {
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.views.push_view(kind);
        self.reconcile_split_viewports();
        self.invalidate_screen();
    }

    /// Cancels background tasks associated with a specific view kind when closed.
    pub fn cancel_for_view(&mut self, kind: ViewKind) {
        self.tasks.cancel_for_view(kind);
    }

    /// Cancels all active background tasks across all slots and cancel sources.
    pub fn cancel_all(&mut self) {
        self.tasks.cancel_all();
    }

    /// Pops the active view from the stack and clears its field.
    pub fn pop_active_view(&mut self) -> Option<ViewKind> {
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        let popped = self.views.pop_active_view();
        if let Some(p) = popped {
            self.cancel_for_view(p);
        }
        self.reconcile_split_viewports();
        self.invalidate_screen();
        popped
    }

    /// Computes the on-screen geometry of every currently displayed pane.
    ///
    /// Returns `None` when no view is active. The returned rectangles are the
    /// authoritative description of the frame: rendering draws into them and
    /// mouse events are routed by hit-testing against them.
    #[must_use]
    pub fn view_layout(&self, width: u16, height: u16) -> Option<ViewLayout> {
        let active = self.active_view()?;

        if !self.views.is_maximized()
            && self.views.stack_len() >= 2
            && let Some((primary, secondary)) = self.split_views()
        {
            let vertical = match self.config.options.vertical_split {
                crate::options::VerticalSplitMode::Vertical => true,
                crate::options::VerticalSplitMode::Horizontal => false,
                crate::options::VerticalSplitMode::Auto => width >= VSPLIT_AUTO_MIN_WIDTH,
            };
            let can_split = if vertical {
                width >= VSPLIT_MIN_WIDTH && height >= VSPLIT_MIN_HEIGHT
            } else {
                width >= HSPLIT_MIN_WIDTH && height >= HSPLIT_MIN_HEIGHT
            };
            if can_split {
                let (primary, secondary) = if vertical {
                    // One column is reserved between the panes for the separator.
                    let avail_w = width.saturating_sub(1);
                    let width_spec = self
                        .ui
                        .mouse
                        .session_split_width
                        .unwrap_or(self.config.options.split_view_width);
                    let right_w =
                        compute_split_secondary(avail_w, width_spec, VSPLIT_MIN_PANE_WIDTH);
                    let left_w = avail_w.saturating_sub(right_w);
                    (
                        PaneLayout {
                            kind: primary,
                            x: 0,
                            y: 0,
                            width: left_w,
                            height,
                        },
                        PaneLayout {
                            kind: secondary,
                            x: left_w.saturating_add(1),
                            y: 0,
                            width: right_w,
                            height,
                        },
                    )
                } else {
                    let height_spec = self
                        .ui
                        .mouse
                        .session_split_height
                        .unwrap_or(self.config.options.split_view_height);
                    let bottom_h =
                        compute_split_secondary(height, height_spec, HSPLIT_MIN_PANE_HEIGHT);
                    let top_h = height.saturating_sub(bottom_h);
                    (
                        PaneLayout {
                            kind: primary,
                            x: 0,
                            y: 0,
                            width,
                            height: top_h,
                        },
                        PaneLayout {
                            kind: secondary,
                            x: 0,
                            y: top_h,
                            width,
                            height: bottom_h,
                        },
                    )
                };
                return Some(ViewLayout::Split {
                    primary,
                    secondary,
                    vertical,
                });
            }
        }

        Some(ViewLayout::Single(PaneLayout {
            kind: active,
            x: 0,
            y: 0,
            width,
            height,
        }))
    }

    /// Discards the damage-tracking cache so the next paint emits every row.
    pub fn invalidate_screen(&self) {
        self.ui
            .screen_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut renderer) = self.ui.renderer.try_borrow_mut() {
            renderer.invalidate();
        }
    }

    /// Promotes the latest composed hit map after a successful terminal write/flush,
    /// returning the published structural hit revision.
    #[must_use]
    pub(crate) fn commit_presented_hits(&self) -> u64 {
        self.ui.renderer.borrow_mut().commit_pending_hits()
    }

    /// Invalidates all presented hit metadata (e.g. write/flush failure, zero size, handover).
    pub(crate) fn invalidate_presented_hits(&self) {
        if let Ok(mut renderer) = self.ui.renderer.try_borrow_mut() {
            renderer.invalidate_hits();
        }
    }

    /// Returns the visible content height (in rows) for the currently active view,
    /// accounting for dual split-window layouts in either orientation.
    #[must_use]
    pub fn active_view_visible_height(&self, width: u16, height: u16) -> usize {
        let fallback = (height as usize).saturating_sub(VIEW_CHROME_ROWS);
        let Some(active) = self.active_view() else {
            return fallback;
        };
        self.view_layout(width, height)
            .and_then(|layout| layout.pane_for(active))
            .map_or(fallback, |pane| pane.visible_height())
    }

    /// Returns the currently active view at the top of the stack.
    pub fn active_view(&self) -> Option<ViewKind> {
        self.views.active_view()
    }

    /// Returns whether the view of `kind` is currently instantiated.
    #[must_use]
    pub fn has_view(&self, kind: ViewKind) -> bool {
        self.views.has_view(kind)
    }

    /// Returns the *parent* of the active view: the view it was opened from.
    #[must_use]
    pub fn parent_view(&self) -> Option<ViewKind> {
        self.views.parent_view()
    }

    /// Returns the visible content height of `kind`'s pane, falling back to
    /// `fallback` when the view is not on screen or the terminal size is unknown.
    #[must_use]
    pub fn visible_height_for(&self, kind: ViewKind, fallback: usize) -> usize {
        self.ui
            .last_terminal_size
            .and_then(|(width, height)| self.view_layout(width, height))
            .and_then(|layout| layout.pane_for(kind))
            .map_or(fallback, |pane| pane.visible_height())
    }

    /// Returns the formatted pending key sequence (e.g. "g-") or empty string.
    pub fn pending_keys_str(&self) -> String {
        if self.ui.pending_keys.is_empty() {
            String::new()
        } else {
            let mut s = String::new();
            for k in &self.ui.pending_keys {
                s.push_str(&k.to_string());
            }
            s.push('-');
            s
        }
    }

    /// Extracts the current contextual variables for macro expansion, prioritizing
    /// the currently focused view (`active_view()`).
    pub fn macro_context(&self) -> MacroContext {
        let mut ctx = MacroContext::new();

        // 1. Commit & Head (prioritize active view first; never leak a stale buried
        //    commit when the active view explicitly owns commit selection and its
        //    current row has no commit, such as `MainView` on "Unstaged changes",
        //    `StatusView`, or a `StatusItem` `DiffView`).
        let active_kind = self.active_view();
        let active_owns_commit_selection = matches!(
            active_kind,
            Some(
                ViewKind::Main
                    | ViewKind::Log
                    | ViewKind::Diff
                    | ViewKind::Status
                    | ViewKind::Blame
                    | ViewKind::Refs
                    | ViewKind::Stash
                    | ViewKind::Reflog
                    | ViewKind::Tree
                    | ViewKind::Blob
            )
        );
        if let Some(id) = active_kind
            .and_then(|k| self.view_ref(k))
            .and_then(View::selected_commit_id)
        {
            ctx.commit = Some(id.to_string());
        } else if !active_owns_commit_selection {
            if let Some(id) = self.views.diff().and_then(View::selected_commit_id) {
                ctx.commit = Some(id.to_string());
            } else if let Some(c) = self.views.main().and_then(MainView::selected_commit) {
                ctx.commit = Some(c.id.to_string());
            } else if let Some(id) = self.views.blame().and_then(View::selected_commit_id) {
                ctx.commit = Some(id.to_string());
            }
        }

        if let Some(ref engine) = self.engine {
            if let Ok(head_id) = engine.head_commit_id() {
                ctx.head = Some(head_id.to_string());
            }
            if let Ok(branch) = engine.current_branch() {
                ctx.branch = Some(branch);
            }
            ctx.repo_git_dir = Some(engine.info().git_dir.display().to_string());
            ctx.repo_worktree = engine
                .info()
                .work_dir
                .as_ref()
                .map(|p| p.display().to_string());
            let prefix_parts: Vec<String> = engine
                .info()
                .prefix
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            if prefix_parts.is_empty() {
                ctx.repo_prefix = Some(String::new());
                ctx.repo_cdup = Some(String::new());
            } else {
                ctx.repo_prefix = Some(format!("{}/", prefix_parts.join("/")));
                ctx.repo_cdup = Some("../".repeat(prefix_parts.len()));
            }
            ctx.repo_head = engine.head_ref_name();
            ctx.repo_remote = engine.default_remote();
        }

        // 2. Blob
        if let Some(blob) = self.views.blob() {
            ctx.blob = Some(blob.blob_oid().to_string());
        }

        // 3. File, Directory, Line, Text & Ref/Stash context (prioritize active view via
        //    polymorphic View::populate_macro_context, falling back to open background
        //    views only if the active view doesn't supply its own file/ref context)
        let mut populated_from_active = false;
        if let Some(active_kind) = active_kind
            && let Some(v) = self.view_ref(active_kind)
        {
            if matches!(
                active_kind,
                ViewKind::Status
                    | ViewKind::Grep
                    | ViewKind::Tree
                    | ViewKind::Blame
                    | ViewKind::Blob
                    | ViewKind::Diff
                    | ViewKind::Refs
                    | ViewKind::Stash
                    | ViewKind::Log
            ) {
                v.populate_macro_context(&mut ctx);
                populated_from_active = true;
            } else if matches!(
                active_kind,
                ViewKind::Main | ViewKind::Pager | ViewKind::Reflog
            ) {
                v.populate_macro_context(&mut ctx);
            }
        }

        // Preserve split owner's ref/stash context when DiffView is focused in a
        // `Refs | Diff` or `Stash | Diff` split (keeping DiffView's `ctx.text`).
        if active_kind == Some(ViewKind::Diff) {
            let active_text = ctx.text.take();
            if let Some((ViewKind::Refs, ViewKind::Diff)) = self.split_views()
                && let Some(refs) = self.views.refs()
            {
                View::populate_macro_context(refs, &mut ctx);
            } else if let Some((ViewKind::Stash, ViewKind::Diff)) = self.split_views()
                && let Some(stash) = self.views.stash()
            {
                View::populate_macro_context(stash, &mut ctx);
            }
            if active_text.is_some() {
                ctx.text = active_text;
            }
        }

        if !populated_from_active {
            let active_text = ctx.text.take();
            for fallback_kind in [
                ViewKind::Diff,
                ViewKind::Status,
                ViewKind::Grep,
                ViewKind::Tree,
                ViewKind::Blame,
                ViewKind::Blob,
                ViewKind::Log,
            ] {
                if let Some(v) = self.view_ref(fallback_kind) {
                    v.populate_macro_context(&mut ctx);
                    break;
                }
            }
            if active_text.is_some() {
                ctx.text = active_text;
            }
        }

        ctx
    }

    /// Constructs a new `AppState` configured with `engine` and optional `config`
    /// using the deterministic English test locale.
    #[must_use]
    pub fn with_engine_and_config(
        engine: Option<GitEngine>,
        config: Option<&tigrs_core::Config>,
    ) -> Self {
        Self::with_engine_and_config_and_locale(
            engine,
            config,
            tigrs_core::LocaleContext::default(),
            &[],
        )
    }

    /// Constructs a new `AppState` with explicit session-frozen [`tigrs_core::LocaleContext`]
    /// and optional non-fatal startup warnings (for example invalid `TIGRS_LANG` or `general.language`).
    #[must_use]
    pub fn with_engine_and_config_and_locale(
        mut engine: Option<GitEngine>,
        config: Option<&tigrs_core::Config>,
        locale_ctx: tigrs_core::LocaleContext,
        extra_warnings: &[String],
    ) -> Self {
        let mut options = ViewOptions::default().with_locale_context(locale_ctx);
        let mut keymap = KeymapEngine::default();
        let mut warnings = Vec::new();
        let cli_read_only_override = config.and_then(|c| c.cli_read_only_override);
        let persisted_read_only =
            config.map(|c| c.persisted_read_only.unwrap_or(c.general.read_only));
        let cli_mouse_override = config.and_then(|c| c.cli_mouse_override);
        let persisted_mouse = config.map(|c| c.persisted_mouse.unwrap_or(c.general.mouse));
        if let Some(cfg) = config {
            options.apply_config(cfg);
            warnings.extend(cfg.startup_warnings.iter().cloned());
            warnings.extend(keymap.apply_config(&cfg.keybindings));
        }
        warnings.extend(extra_warnings.iter().cloned());
        if let Some(ro_override) = cli_read_only_override {
            options.read_only = ro_override;
        }
        if let Some(mouse_override) = cli_mouse_override {
            options.mouse = mouse_override;
        }
        if let Some(ref mut eng) = engine {
            let effective_ro = options.read_only || eng.is_read_only();
            options.read_only = effective_ro;
            eng.set_read_only(effective_ro);
            eng.set_memory_profile(options.memory_profile);
        }
        // A TUI cannot print to stderr without corrupting the screen, so bad
        // config is reported through the status line instead.
        let cat = crate::i18n::catalog(options.locale());
        let status_message = warnings.first().map(|first| {
            let extra = warnings.len() - 1;
            if extra == 0 {
                crate::i18n::fmt::fmt1(cat.notices.config_warning_single, first)
            } else {
                crate::i18n::fmt::fmt2(cat.notices.config_warning_multi, first, &extra.to_string())
            }
        });
        let persisted_line_graphics = Some(options.line_graphics);
        let persisted_file_filter = Some(options.file_filter);
        let persisted_rev_filter = Some(options.rev_filter);
        let mut saved_options_baseline = options.clone();
        if cli_read_only_override.is_some()
            && let Some(persisted_ro) = persisted_read_only
        {
            saved_options_baseline.read_only = persisted_ro;
        }
        if cli_mouse_override.is_some()
            && let Some(persisted_m) = persisted_mouse
        {
            saved_options_baseline.mouse = persisted_m;
        }
        let loaded_config = config.cloned().unwrap_or_default();
        let config_file_path = config
            .and_then(|c| c.loaded_path.clone())
            .or_else(tigrs_core::Config::default_config_path);
        let diff_document_cache = std::cell::RefCell::new(
            crate::diff::DiffDocumentCache::with_profile(options.memory_profile),
        );
        let history = HistoryManager::new(options.history_size);
        Self {
            views: ViewManager::default(),
            engine,
            modal: None,
            config: SessionConfig {
                options,
                saved_options_baseline,
                config_file_path,
                loaded_config,
                cli_read_only_override,
                persisted_read_only,
                read_only_modified_in_session: false,
                cli_mouse_override,
                persisted_mouse,
                mouse_modified_in_session: false,
                persisted_line_graphics,
                line_graphics_modified_in_session: false,
                cli_file_filter_override: None,
                persisted_file_filter,
                file_filter_modified_in_session: false,
                cli_rev_filter_override: None,
                persisted_rev_filter,
                rev_filter_modified_in_session: false,
                ..SessionConfig::default()
            },
            tasks: TaskCoordinator {
                diff_document_cache,
                ..TaskCoordinator::default()
            },
            ui: UiSession {
                keymap,
                history,
                status_message,
                ..UiSession::default()
            },
        }
    }
}

/// Invokes `f` with a [`crate::view::diff_view::DiffBlobSource`] supplying ODB blob lookups
/// and (when `is_worktree_backed` is `true`) per-file worktree lookups by relative path.
pub(crate) fn with_engine_diff_blob_source<R>(
    engine: Option<&GitEngine>,
    is_worktree_backed: bool,
    f: impl FnOnce(crate::view::diff_view::DiffBlobSource<'_>) -> R,
) -> R {
    if let Some(engine) = engine {
        let oid_provider = |oid: tigrs_git::ObjectId| -> Option<Arc<[Arc<str>]>> {
            engine
                .read_blob_raw_lines(oid)
                .ok()
                .filter(|lines| !lines.is_empty())
        };
        let worktree_provider = |path: &str| -> Option<Arc<[Arc<str>]>> {
            engine
                .read_worktree_raw_lines(path)
                .ok()
                .filter(|lines| !lines.is_empty())
        };
        let fingerprint_provider =
            |item: &StatusItem| -> Option<tigrs_git::WorktreeTargetFingerprint> {
                engine
                    .inspect_worktree_target_fingerprint_os(item.os_path(), item.os_old_path())
                    .ok()
            };
        let source = crate::view::diff_view::DiffBlobSource {
            oid_provider: Some(&oid_provider),
            worktree_provider: is_worktree_backed
                .then_some(&worktree_provider as crate::diff::layout::WorktreeLineProvider<'_>),
            fingerprint_provider: Some(&fingerprint_provider),
        };
        f(source)
    } else {
        f(crate::view::diff_view::DiffBlobSource::default())
    }
}

/// Canonicalizes the longest existing ancestor prefix of `path`, following dangling
/// symlinks up to 40 hops and appending any remaining non-existent path components.
/// Returns `None` if symlink/path resolution encounters a loop or unexpected I/O error,
/// or if any non-existent intermediate component pushed onto the canonicalized ancestor
/// satisfies `is_forbidden` (preventing `..` traversals from creating directories inside
/// a read-only repository before escaping back out).
fn canonicalize_existing_prefix(
    path: &std::path::Path,
    mut is_forbidden: impl FnMut(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    const MAX_PARENT_NORMALIZATIONS: usize = 64;

    let mut abs: std::path::PathBuf = std::path::absolute(path).ok()?.components().collect();
    let mut hops = 0usize;
    let mut parent_resets = 0usize;

    'outer: loop {
        let mut cur: &std::path::Path = &abs;
        let mut tail = Vec::new();
        loop {
            if let Ok(canon) = cur.canonicalize() {
                let mut result = canon;
                let mut tail_iter = tail.into_iter().rev();
                while let Some(comp) = tail_iter.next() {
                    match comp {
                        std::path::Component::Normal(c) => {
                            result.push(c);
                            if is_forbidden(&result) {
                                return None;
                            }
                        }
                        std::path::Component::ParentDir => {
                            let _ = result.pop();
                            for rest in tail_iter {
                                result.push(rest.as_os_str());
                            }
                            parent_resets += 1;
                            if parent_resets > MAX_PARENT_NORMALIZATIONS {
                                return None;
                            }
                            abs = result;
                            continue 'outer;
                        }
                        _ => {}
                    }
                }
                return Some(result);
            }

            match std::fs::read_link(cur) {
                Ok(target) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return None;
                    }
                    let mut next = if target.is_absolute() {
                        target
                    } else if let Some(parent) = cur.parent() {
                        let base = parent
                            .canonicalize()
                            .unwrap_or_else(|_| parent.to_path_buf());
                        base.join(target)
                    } else {
                        target
                    };
                    for comp in tail.into_iter().rev() {
                        next.push(comp.as_os_str());
                    }
                    abs = std::path::absolute(&next).ok()?.components().collect();
                    continue 'outer;
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                    ) => {}
                Err(_) => return None,
            }

            if let Some(parent) = cur.parent()
                && parent != cur
            {
                if let Some(comp) = cur.components().next_back() {
                    tail.push(comp);
                }
                cur = parent;
            } else {
                return None;
            }
        }
    }
}

/// Outcome of handling a single terminal event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Continue running the interactive event loop.
    Continue,
    /// Terminate the interactive event loop and exit cleanly.
    Quit,
}

/// Initial view opened when launching the interactive TUI via [`run_app`].
#[allow(clippy::large_enum_variant)]
pub enum InitialView {
    /// Main commit history view with streaming revwalk commits.
    Main {
        /// Initialized main view instance.
        view: MainView,
        /// Channel receiving streamed commit batches from the initial revwalk worker.
        commit_rx: Receiver<Vec<CommitSummary>>,
        /// Cancellation source for the initial revwalk worker, aborted if history reloads early.
        walk_cancel: Option<CancellationSource>,
    },
    /// Standalone commit or range diff view.
    Diff(DiffView),
    /// Working tree status view.
    Status(StatusView),
    /// Repository directory tree view.
    Tree(TreeView),
    /// Single file blob viewer.
    Blob(BlobView),
    /// File line-annotation blame view.
    Blame(BlameView),
    /// Branches, remotes, and tags view.
    Refs(RefsView),
    /// Stash entries list view.
    Stash(StashView),
    /// Reference log entries view.
    Reflog(ReflogView),
    /// Rich commit log with diffstats view.
    Log(LogView),
    /// Repository grep results view.
    Grep(GrepView),
    /// Keybinding quick-reference help view.
    Help(HelpView),
    /// Piped or command output pager view.
    Pager(PagerView),
}

/// Complete launch specification for running the interactive `tigrs` TUI via [`run_app`].
pub struct AppLaunchSpec<'a> {
    /// Initial view to display on startup.
    pub initial_view: InitialView,
    /// Cooperative application-wide cancellation source.
    pub cancel_source: &'a CancellationSource,
    /// Optional opened Git repository engine (`None` for stdin pager mode).
    pub engine: Option<GitEngine>,
    /// Optional loaded user configuration.
    pub config: Option<&'a tigrs_core::Config>,
    /// Optional active revision walk spec preserved across runtime `commit-order` changes.
    pub active_spec: Option<tigrs_git::RevwalkSpec>,
    /// Optional unresolved CLI revision tokens paired with normalized repo-root-relative
    /// pathspecs so `Action::Refresh` (`R`) and shell handover (`:!`) re-resolve symbolic refs
    /// like `HEAD` and branch names without double-prefixing or failing on deleted bare paths.
    pub active_rev_args: Option<tigrs_git::ParsedRevArgs>,
    /// Startup-frozen locale context resolved once from CLI/env/config.
    pub locale_ctx: tigrs_core::LocaleContext,
    /// Non-fatal startup warnings (e.g. invalid `TIGRS_LANG`) to show on the status bar.
    pub startup_warnings: &'a [String],
}

/// Runs the interactive `tigrs` TUI event loop from a unified [`AppLaunchSpec`].
pub fn run_app(spec: AppLaunchSpec<'_>) -> Result<()> {
    let mut app = AppState::with_engine_and_config_and_locale(
        spec.engine,
        spec.config,
        spec.locale_ctx,
        spec.startup_warnings,
    );
    let has_pathspecs = spec.active_rev_args.as_ref().map_or_else(
        || {
            spec.active_spec
                .as_ref()
                .is_some_and(|s| !s.pathspecs.is_empty())
        },
        |a| !a.pathspecs.is_empty(),
    );
    let has_revs = spec.active_rev_args.as_ref().map_or_else(
        || {
            spec.active_spec
                .as_ref()
                .is_some_and(|s| !s.included.is_empty() || !s.excluded.is_empty())
        },
        |a| !a.rev_tokens.is_empty(),
    );
    if has_pathspecs {
        app.config.cli_file_filter_override = Some(true);
        app.config.options.file_filter = true;
    }
    if has_revs {
        app.config.cli_rev_filter_override = Some(true);
        app.config.options.rev_filter = true;
    }
    app.config.active_revwalk_spec = spec.active_spec;
    app.config.active_rev_args = spec.active_rev_args;

    let never_rx = crossbeam_channel::never::<Vec<CommitSummary>>();
    let commit_rx = match spec.initial_view {
        InitialView::Main {
            view,
            commit_rx,
            walk_cancel,
        } => {
            app.tasks.history_reload_cancel = walk_cancel;
            app.views.open_main(view);
            commit_rx
        }
        InitialView::Diff(view) => {
            app.apply_terminal_capabilities(crate::term_cap::TerminalCapabilities::detect());
            app.views.open_diff(view);
            app.refresh_diff_view();
            never_rx
        }
        InitialView::Status(view) => {
            app.set_changes_report(view.report().clone());
            app.views.open_status(view);
            never_rx
        }
        InitialView::Tree(view) => {
            app.views.open_tree(view);
            never_rx
        }
        InitialView::Blob(view) => {
            app.views.open_blob(view);
            never_rx
        }
        InitialView::Blame(view) => {
            app.views.open_blame(view);
            never_rx
        }
        InitialView::Refs(view) => {
            app.views.open_refs(view);
            never_rx
        }
        InitialView::Stash(view) => {
            app.views.open_stash(view);
            never_rx
        }
        InitialView::Reflog(view) => {
            app.views.open_reflog(view);
            never_rx
        }
        InitialView::Log(view) => {
            app.views.open_log(view);
            never_rx
        }
        InitialView::Grep(view) => {
            app.views.open_grep(view);
            never_rx
        }
        InitialView::Help(view) => {
            app.views.open_help(view);
            never_rx
        }
        InitialView::Pager(view) => {
            app.views.open_pager(view);
            never_rx
        }
    };

    run_app_with_state(app, &commit_rx, spec.cancel_source)
}

/// The terminal-side collaborators the event loop needs when an event turns
/// into a child-process handover (`!` commands and `e`/`edit`).
struct TerminalContext<'a> {
    tty: &'a mut TtyController,
    input_reader: &'a crate::tty::input::PacketInputReader,
    signals: &'a SignalCoordinator,
}

/// Computes the desired terminal mouse capture mode for the current UI state.
fn desired_mouse_capture_mode(app: &AppState, tty_active: bool) -> crate::tty::MouseCaptureMode {
    if !tty_active || !app.config.options.mouse {
        return crate::tty::MouseCaptureMode::Off;
    }
    if let Some(ModalState::ContextMenu(ref menu)) = app.modal
        && menu.wants_hover_tracking()
    {
        return crate::tty::MouseCaptureMode::WithHover;
    }
    crate::tty::MouseCaptureMode::ButtonsAndDrag
}

/// Reconciles `TtyController` mouse reporting and `PacketInputReader`'s atomic gate.
///
/// Order invariants:
/// - Disabling capture updates the input gate (`Off` + bumped epoch) BEFORE writing disable
///   bytes so queued pointer events cannot slip in during teardown.
/// - Enabling or changing active modes writes + flushes BEFORE publishing the new mode to
///   the input gate; on failure, disables the gate, records the failed target to avoid
///   spinning, and surfaces one status notice without mutating the user's preference.
fn reconcile_mouse_capture(
    app: &mut AppState,
    tty: &mut TtyController,
    input_reader: &crate::tty::input::PacketInputReader,
    needs_render: &mut bool,
) {
    use crate::tty::{AppliedMouseCapture, MouseCaptureMode};

    let desired = desired_mouse_capture_mode(app, tty.is_active());
    if app.ui.mouse.capture_failed_mode == Some(desired) {
        return;
    }
    if tty.applied_mouse_mode() == AppliedMouseCapture::Known(desired) {
        app.ui.mouse.capture_failed_mode = None;
        let (gate_mode, gate_epoch) = input_reader.gate().snapshot_mode_epoch();
        if gate_mode != desired {
            let new_epoch = input_reader.gate().set_mode(desired);
            app.ui.mouse.on_capture_mode_changed(new_epoch);
        } else if app.ui.mouse.capture_epoch != gate_epoch {
            app.ui.mouse.capture_epoch = gate_epoch;
        }
        return;
    }

    if desired == MouseCaptureMode::Off {
        let new_epoch = input_reader.gate().set_mode(MouseCaptureMode::Off);
        app.ui.mouse.on_capture_mode_changed(new_epoch);
        match tty.set_mouse_mode(MouseCaptureMode::Off) {
            Ok(_) => {
                app.ui.mouse.capture_failed_mode = None;
            }
            Err(err) => {
                app.ui.mouse.capture_failed_mode = Some(desired);
                app.ui.status_message = Some(format!("Mouse capture update failed: {err}"));
                *needs_render = true;
            }
        }
    } else {
        match tty.set_mouse_mode(desired) {
            Ok(_) => {
                app.ui.mouse.capture_failed_mode = None;
                let new_epoch = input_reader.gate().set_mode(desired);
                app.ui.mouse.on_capture_mode_changed(new_epoch);
            }
            Err(err) => {
                let new_epoch = input_reader.gate().set_mode(MouseCaptureMode::Off);
                app.ui.mouse.on_capture_mode_changed(new_epoch);
                app.ui.mouse.capture_failed_mode = Some(desired);
                app.ui.status_message = Some(format!("Mouse capture update failed: {err}"));
                *needs_render = true;
            }
        }
    }
}

/// Synchronizes `input_reader`'s gate with `tty.applied_mouse_mode()` after suspend/handover resume.
fn sync_input_gate_after_resume(
    app: &mut AppState,
    tty: &TtyController,
    input_reader: &crate::tty::input::PacketInputReader,
) {
    use crate::tty::{AppliedMouseCapture, MouseCaptureMode};

    app.ui.mouse.capture_failed_mode = None;
    input_reader.gate().set_hit_revision(0);
    let mode = match tty.applied_mouse_mode() {
        AppliedMouseCapture::Known(m) => m,
        AppliedMouseCapture::Unknown => MouseCaptureMode::Off,
    };
    let new_epoch = input_reader.gate().set_mode(mode);
    app.ui.mouse.on_capture_mode_changed(new_epoch);
}

fn apply_post_action_side_effects(
    app: &mut AppState,
    term: &mut TerminalContext<'_>,
    cancel_source: &CancellationSource,
    (width, height): (&mut u16, &mut u16),
    needs_render: &mut bool,
) -> Flow {
    let tty = &mut *term.tty;
    let input_reader = term.input_reader;
    let signals = term.signals;

    reconcile_mouse_capture(app, tty, input_reader, needs_render);

    if app.ui.pending_suspend {
        app.ui.pending_suspend = false;
        let new_epoch = input_reader
            .gate()
            .set_mode(crate::tty::MouseCaptureMode::Off);
        input_reader.gate().set_hit_revision(0);
        app.invalidate_presented_hits();
        cancel_pointer_gestures_for_capture_change(app, new_epoch);
        signals.begin_handover();
        if let Err(err) = tty.suspend_for_job_control_with_control(input_reader) {
            if !tty.is_active() {
                signals.end_handover();
                cancel_source.cancel();
                return Flow::Quit;
            }
            app.ui.status_message = Some(format!("Suspend failed: {err}"));
        }
        after_handover(tty, signals, (width, height));
        app.ui.last_terminal_size = Some((*width, *height));
        app.reconcile_split_viewports();
        sync_input_gate_after_resume(app, tty, input_reader);
        reconcile_mouse_capture(app, tty, input_reader, needs_render);
        app.invalidate_screen();
        *needs_render = true;
    }

    if let Some((cmd_line, run_cmd)) = app.ui.pending_handover.take() {
        let mut shell_cmd = commands::build_shell_command(&cmd_line);
        if let Err(err) = commands::harden_external_command(app, &mut shell_cmd) {
            app.ui.status_message = Some(format!("Command blocked: {err}"));
            return Flow::Continue;
        }
        let new_epoch = input_reader
            .gate()
            .set_mode(crate::tty::MouseCaptureMode::Off);
        input_reader.gate().set_hit_revision(0);
        app.invalidate_presented_hits();
        app.tasks.blob_preview.cancel_and_clear(true);
        app.tasks.context_menu_task.cancel_and_invalidate();
        if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
            app.modal = None;
        }
        cancel_pointer_gestures_for_capture_change(app, new_epoch);
        signals.begin_handover();
        let handover_outcome = {
            match crate::tty::TtyHandoverGuard::enter_with_control(tty, Some(input_reader)) {
                Ok(mut guard) => {
                    let res = guard.execute_command(shell_cmd);
                    if res.is_ok() && run_cmd.flags.contains(RunFlags::EXIT) {
                        guard.disarm();
                        drop(guard);
                        signals.end_handover();
                        cancel_source.cancel();
                        return Flow::Quit;
                    }
                    let reclaim_res = guard.reclaim();
                    Ok((res, reclaim_res))
                }
                Err(err) => Err(err),
            }
        };
        let (res, reclaim_res) = match handover_outcome {
            Ok(pair) => pair,
            Err(err) => {
                let _ = tty.resume();
                if !tty.is_active() {
                    signals.end_handover();
                    cancel_source.cancel();
                    return Flow::Quit;
                }
                after_handover(tty, signals, (width, height));
                app.ui.last_terminal_size = Some((*width, *height));
                app.reconcile_split_viewports();
                sync_input_gate_after_resume(app, tty, input_reader);
                reconcile_mouse_capture(app, tty, input_reader, needs_render);
                app.ui.status_message = Some(format!("Handover error: {err}"));
                app.invalidate_screen();
                *needs_render = true;
                return Flow::Continue;
            }
        };
        if let Err(err) = reclaim_res
            && tty.is_active()
        {
            app.ui.status_message = Some(format!("Terminal resume failed: {err}"));
        }
        if !tty.is_active() {
            signals.end_handover();
            cancel_source.cancel();
            return Flow::Quit;
        }
        after_handover(tty, signals, (width, height));
        app.ui.last_terminal_size = Some((*width, *height));
        app.reconcile_split_viewports();
        sync_input_gate_after_resume(app, tty, input_reader);
        reconcile_mouse_capture(app, tty, input_reader, needs_render);

        if let Some(ref mut eng) = app.engine {
            let _ = eng.purge_caches();
        }
        app.tasks.changes_diff_cache.clear();
        app.tasks.status_item_diff_cache.clear();
        app.tasks.diff_document_cache.borrow_mut().clear();
        refresh_after_editor(app, (*width, *height));
        refresh_history_and_secondary_views_after_handover(app, (*width, *height));
        *needs_render = true;

        match res {
            Ok(status) => {
                if !status.success() {
                    app.ui.status_message = Some(format!("Command exited with {status}"));
                }
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Command error: {err}"));
            }
        }
    }

    if let Some(inv) = app.ui.pending_editor.take() {
        let exit_after_editor = std::mem::take(&mut app.ui.pending_exit_after_editor);
        if tty.is_piped() && app.active_view() == Some(ViewKind::Pager) && app.engine.is_none() {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.edit_piped_mode.to_string());
            return Flow::Continue;
        }

        let mut cmd = commands::build_shell_command(&inv.command_line);
        if let Err(err) = commands::harden_external_command(app, &mut cmd) {
            app.ui.status_message = Some(format!("Editor blocked: {err}"));
            *needs_render = true;
            return Flow::Continue;
        }

        let new_epoch = input_reader
            .gate()
            .set_mode(crate::tty::MouseCaptureMode::Off);
        input_reader.gate().set_hit_revision(0);
        app.invalidate_presented_hits();
        app.tasks.blob_preview.cancel_and_clear(true);
        app.tasks.context_menu_task.cancel_and_invalidate();
        if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
            app.modal = None;
        }
        cancel_pointer_gestures_for_capture_change(app, new_epoch);
        signals.begin_handover();
        let editor_outcome = {
            match crate::tty::TtyHandoverGuard::enter_with_control(tty, Some(input_reader)) {
                Ok(mut guard) => {
                    let res = guard.execute_command(cmd);
                    if res.is_ok() && exit_after_editor {
                        guard.disarm();
                        drop(guard);
                        signals.end_handover();
                        cancel_source.cancel();
                        return Flow::Quit;
                    }
                    let reclaim_res = guard.reclaim();
                    Ok((res, reclaim_res))
                }
                Err(err) => Err(err),
            }
        };
        let (res, reclaim_res) = match editor_outcome {
            Ok(pair) => pair,
            Err(err) => {
                let _ = tty.resume();
                if !tty.is_active() {
                    signals.end_handover();
                    cancel_source.cancel();
                    return Flow::Quit;
                }
                after_handover(tty, signals, (width, height));
                app.ui.last_terminal_size = Some((*width, *height));
                app.reconcile_split_viewports();
                sync_input_gate_after_resume(app, tty, input_reader);
                reconcile_mouse_capture(app, tty, input_reader, needs_render);
                app.ui.status_message = Some(format!("Handover error: {err}"));
                app.invalidate_screen();
                *needs_render = true;
                return Flow::Continue;
            }
        };
        if let Err(err) = reclaim_res
            && tty.is_active()
        {
            app.ui.status_message = Some(format!("Terminal resume failed: {err}"));
        }
        if !tty.is_active() {
            signals.end_handover();
            cancel_source.cancel();
            return Flow::Quit;
        }
        after_handover(tty, signals, (width, height));
        app.ui.last_terminal_size = Some((*width, *height));
        app.reconcile_split_viewports();
        sync_input_gate_after_resume(app, tty, input_reader);
        reconcile_mouse_capture(app, tty, input_reader, needs_render);

        refresh_after_editor(app, (*width, *height));
        *needs_render = true;

        match res {
            Ok(status) => {
                if !status.success() {
                    if inv.used_line_number {
                        app.config.editor_line_number_disabled = true;
                        let cat = crate::i18n::catalog(app.config.options.locale());
                        app.ui.status_message = Some(cat.notices.edit_lineno_disabled.to_string());
                    } else {
                        app.ui.status_message = Some(format!("Editor exited with {status}"));
                    }
                }
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Editor error: {err}"));
            }
        }
    }

    Flow::Continue
}

/// Applies scheduling flags returned by [`EventOutcome`] without disturbing unrelated owed work.
pub(crate) fn apply_event_outcome_scheduling(
    outcome: EventOutcome,
    now: Instant,
    last_render: Instant,
    last_input_at: &mut Option<Instant>,
    needs_render: &mut bool,
    pending_input_render: &mut bool,
    pointer_repaint_deadline: &mut Option<Instant>,
) {
    if outcome.counts_as_navigation {
        *last_input_at = Some(now);
    }
    match outcome.repaint {
        Repaint::None => {}
        Repaint::Paced => {
            if pointer_repaint_deadline.is_none() {
                let due = if now.saturating_duration_since(last_render) >= FRAME_INTERVAL {
                    now
                } else {
                    last_render + FRAME_INTERVAL
                };
                *pointer_repaint_deadline = Some(due);
            }
        }
        Repaint::Immediate => {
            *needs_render = true;
            *pending_input_render = true;
            *pointer_repaint_deadline = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_input_packet(
    packet: &crate::tty::input::InputPacket,
    app: &mut AppState,
    term: &mut TerminalContext<'_>,
    cancel_source: &CancellationSource,
    (width, height): (&mut u16, &mut u16),
    last_render: Instant,
    last_input_at: &mut Option<Instant>,
    needs_render: &mut bool,
    pending_input_render: &mut bool,
) -> Flow {
    if let crossterm::event::Event::Resize(rw, rh) = packet.event {
        *width = rw;
        *height = rh;
        term.input_reader.gate().set_hit_revision(0);
    }

    let outcome = handle_packet_with_dimensions(packet, app, *width, *height, true);
    if outcome.flow == Flow::Quit {
        cancel_source.cancel();
        return Flow::Quit;
    }

    apply_event_outcome_scheduling(
        outcome,
        Instant::now(),
        last_render,
        last_input_at,
        needs_render,
        pending_input_render,
        &mut app.ui.mouse.pointer_repaint_deadline,
    );

    apply_post_action_side_effects(app, term, cancel_source, (width, height), needs_render)
}

/// Re-synchronises the UI with the terminal after an interactive child process
/// handed the terminal back.
///
/// The child ran in tigrs' process group, so any Ctrl-C or Ctrl-Z the user
/// aimed at it was delivered to tigrs too and is still sitting in the signal
/// channel; replaying those would quit or suspend tigrs for no reason. The
/// terminal may also have been resized while the child owned the screen, and
/// the `SIGWINCH` that reported it is discarded along with the rest, so the
/// size is re-queried directly instead.
fn after_handover(
    tty: &TtyController,
    signals: &SignalCoordinator,
    (width, height): (&mut u16, &mut u16),
) {
    signals.end_handover();
    if let Ok((w, h)) = tty.size() {
        *width = w;
        *height = h;
    }
}
fn refresh_history_and_secondary_views_after_handover(
    app: &mut AppState,
    (width, height): (u16, u16),
) {
    let visible = app.active_view_visible_height(width, height);
    if app.views.main().is_some() || app.views.log().is_some() {
        if app.views.main().is_some() {
            app.tasks.pending_main_refs_reload = true;
        }
        if app.tasks.async_history_reload {
            app.tasks.pending_history_reload = true;
        } else {
            app.reload_history_sync();
        }
    }
    let Some(eng) = app.engine.clone() else {
        return;
    };
    let maximized_focused_diff =
        app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
    if app.views.refs().is_some()
        && let Ok(refs) = eng.list_refs()
    {
        let old_cur = app.views.refs().map_or(0, RefsView::cursor);
        let mut rv = RefsView::new(refs);
        rv.set_cursor(old_cur, app.visible_height_for(ViewKind::Refs, visible));
        app.views.set_refs(rv);
        if !maximized_focused_diff {
            dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Refs, true);
        }
    }
    if app.views.stash().is_some()
        && let Ok(stashes) = eng.list_stashes()
    {
        let old_cur = app.views.stash().map_or(0, StashView::cursor);
        let mut sv = StashView::new(stashes);
        sv.set_cursor(old_cur, app.visible_height_for(ViewKind::Stash, visible));
        app.views.set_stash(sv);
        if !maximized_focused_diff {
            dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Stash, true);
        }
    }
    if let Some((ref_name, old_cur)) = app
        .views
        .reflog()
        .map(|r| (r.ref_name().to_string(), r.cursor()))
        && let Ok(entries) = eng.read_reflog(&ref_name)
    {
        let mut rv = ReflogView::new(ref_name, entries);
        rv.set_cursor(old_cur, app.visible_height_for(ViewKind::Reflog, visible));
        app.views.set_reflog(rv);
        if !maximized_focused_diff {
            dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Reflog, true);
        }
    }
}

fn refresh_after_editor(app: &mut AppState, (width, height): (u16, u16)) {
    let visible = app.active_view_visible_height(width, height);
    let status_visible = app.visible_height_for(ViewKind::Status, visible);
    app.tasks.cancels.status_cancel.cancel();
    app.tasks.cancels.changes_warmup_cancel.cancel();
    app.tasks.refresh_task.cancel_in_flight();
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    app.tasks.diff_task.cancel_in_flight();
    if let Some(ref mut eng) = app.engine {
        let _ = eng.purge_worktree_caches();
    }

    let loaded_report = if let Some(ref eng) = app.engine
        && !eng.info().is_bare
    {
        let (_src, token) = CancellationToken::new();
        eng.load_status(&token).ok()
    } else {
        None
    };
    if let Some(ref report) = loaded_report {
        app.set_changes_report(report.clone());
        let _ = app.apply_changes_rows();
        // Always refresh `StatusView` BEFORE handling `DiffView` so popping a cleaned
        // `DiffView` reveals a freshly updated `StatusView` (never stale pre-edit rows).
        app.refresh_status_view(report.clone());
        if let Some(status) = app.views.status_mut() {
            let cur = status.cursor_index();
            status.set_cursor(cur, status_visible);
        }
        actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Status);
    }

    match app.active_view() {
        Some(ViewKind::Status) => {
            if loaded_report.is_some() {
                let _ = dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    loaded_report.as_ref(),
                    visible,
                );
            }
        }
        Some(ViewKind::Diff) => {
            if let Some(eng) = app.engine.clone() {
                let diff_info = app.views.diff().map(|d| {
                    (
                        d.status_item().cloned(),
                        d.diff().synthetic_kind.clone(),
                        d.is_worktree_backed(),
                    )
                });
                if let Some((Some(item), _, is_worktree)) = diff_info {
                    let updated_item = loaded_report.as_ref().and_then(|report| {
                        let section_items = match item.section {
                            tigrs_git::StatusSection::Staged => report.staged.as_slice(),
                            tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
                            tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
                            tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
                        };
                        section_items
                            .iter()
                            .find(|cand| cand.os_path() == item.os_path())
                            .cloned()
                    });
                    if let Some(updated_item) = updated_item {
                        if let Ok(diff_data) = eng.compute_status_item_diff(&updated_item) {
                            let cur_gen = eng.generation();
                            let effective_opts = app.effective_diff_options();
                            let caps = &app.config.caps;
                            let eng_ref = app.engine.as_ref();
                            if let Some(dv) = app.views.diff_mut() {
                                with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                                    dv.replace_status_diff_preserving_state_with_source(
                                        diff_data,
                                        updated_item,
                                        &effective_opts,
                                        caps,
                                        source,
                                        visible,
                                    );
                                });
                                dv.set_source_generation(Some(cur_gen));
                            }
                        }
                    } else if loaded_report.is_some() {
                        app.close_or_empty_diff_view(visible);
                    }
                } else if let Some((None, Some(kind), is_worktree)) = diff_info {
                    let section_opt = match kind {
                        tigrs_git::SyntheticDiffKind::StagedSection => {
                            Some(tigrs_git::StatusSection::Staged)
                        }
                        tigrs_git::SyntheticDiffKind::UnstagedSection => {
                            Some(tigrs_git::StatusSection::Unstaged)
                        }
                        tigrs_git::SyntheticDiffKind::UntrackedSection => {
                            Some(tigrs_git::StatusSection::Untracked)
                        }
                        tigrs_git::SyntheticDiffKind::UnmergedSection => {
                            Some(tigrs_git::StatusSection::Unmerged)
                        }
                        _ => None,
                    };
                    if let (Some(section), Some(report)) = (section_opt, loaded_report.as_ref()) {
                        let include_unmerged =
                            !app.views.diff().is_some_and(DiffView::excludes_unmerged);
                        let dir_prefix = app
                            .views
                            .diff()
                            .and_then(|d| d.untracked_dir_prefix().map(ToOwned::to_owned));
                        let (_src, token) = CancellationToken::new();
                        match dispatch::recompute_synthetic_section_diff(
                            &eng,
                            report,
                            section,
                            include_unmerged,
                            dir_prefix.as_deref(),
                            &token,
                        ) {
                            Ok(Some(new_diff)) => {
                                let cur_gen = eng.generation();
                                let effective_opts = app.effective_diff_options();
                                let caps = &app.config.caps;
                                let eng_ref = app.engine.as_ref();
                                if let Some(dv) = app.views.diff_mut() {
                                    with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                                        dv.replace_diff_preserving_state_with_source(
                                            new_diff,
                                            &effective_opts,
                                            caps,
                                            source,
                                            visible,
                                        );
                                    });
                                    dv.set_source_generation(Some(cur_gen));
                                }
                            }
                            Ok(None) => {
                                app.close_or_empty_diff_view(visible);
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        Some(ViewKind::Blame) => {
            let blame_info = app
                .views
                .blame()
                .map(|b| (b.commit_oid(), b.path().to_string()));
            if let (Some((commit_id, path)), Some(eng)) = (blame_info, &app.engine)
                && let Ok(res) = eng.blame_file(commit_id, &path)
                && let Some(blame) = app.views.blame_mut()
            {
                blame.apply_blame_result_with_options(res, &app.config.options);
                actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Blame);
            }
        }
        Some(ViewKind::Blob) => {
            let blob_info = app
                .views
                .blob()
                .map(|b| (b.commit_oid(), b.path().to_string(), b.cursor(), b.source()));
            if let (Some((commit_oid, path, cursor, source)), Some(eng)) = (blob_info, &app.engine)
                && let Ok(blob) = read_blob_for_source(eng, commit_oid, &path, source)
            {
                let mut bv = BlobView::new_with_options(commit_oid, blob, &app.config.options)
                    .with_source(source);
                bv.set_cursor(cursor, visible);
                app.views.set_blob(bv);
            }
        }
        _ => {}
    }

    if !matches!(app.active_view(), Some(ViewKind::Status | ViewKind::Diff))
        && loaded_report.is_some()
        && app.views.diff().is_some()
    {
        let diff_vis = app.visible_height_for(ViewKind::Diff, visible);
        let _ = dispatch::reconcile_open_diff_after_status_refresh(
            app,
            loaded_report.as_ref(),
            diff_vis,
        );
    }

    // Refresh any open `GrepView` (and its split `BlobView`) after editor or shell handover
    // so edited/removed lines and shifted line numbers stay up to date.
    if let Some(eng) = app.engine.clone()
        && let Some((pattern, old_cur, scope_to_prefix)) = app
            .views
            .grep()
            .map(|g| (g.pattern().to_string(), g.cursor(), g.is_scoped_to_prefix()))
    {
        let grep_res = if scope_to_prefix {
            eng.grep_in_prefix(&pattern)
        } else {
            eng.grep(&pattern)
        };
        if let Ok(matches) = grep_res {
            let mut gv = GrepView::new(pattern, matches).with_scope_to_prefix(scope_to_prefix);
            gv.set_cursor(old_cur, app.visible_height_for(ViewKind::Grep, visible));
            app.views.set_grep(gv);
            if !(app.views.is_maximized() && app.active_view() == Some(ViewKind::Blob)) {
                dispatch::sync_split_grep_blob_if_open_force(app, true);
            }
        }
    }

    // Reload any visible-in-split or buried worktree-backed `BlobView` as well
    // (when `BlobView` is active, it was already reloaded above; when `Status | Blob` is open,
    // `sync_split_file_blob_if_open` already refreshed or cleared it above).
    if app.active_view() != Some(ViewKind::Blob)
        && app.split_views() != Some((ViewKind::Status, ViewKind::Blob))
        && let Some(eng) = app.engine.clone()
        && let Some((commit_oid, path, cursor)) = app
            .views
            .blob()
            .filter(|b| b.is_worktree_backed())
            .map(|b| (b.commit_oid(), b.path().to_string(), b.cursor()))
        && let Ok(blob) = eng.read_worktree_blob(&path).map(Arc::new)
    {
        let mut bv = BlobView::new_with_options(commit_oid, blob, &app.config.options)
            .with_worktree_backed(true);
        bv.set_cursor(cursor, app.visible_height_for(ViewKind::Blob, visible));
        app.views.set_blob(bv);
    }
}

/// Reloads a [`BlobView`]'s payload from its recorded [`crate::view::BlobSource`].
pub(crate) fn read_blob_for_source(
    eng: &GitEngine,
    commit_oid: tigrs_git::ObjectId,
    path: &str,
    source: crate::view::BlobSource,
) -> Result<Arc<tigrs_git::BlobContent>> {
    match source {
        crate::view::BlobSource::Worktree => eng.read_worktree_blob(path).map(Arc::new),
        crate::view::BlobSource::IndexStaged => eng.read_index_blob(path),
        crate::view::BlobSource::BlobOid(oid) => eng.read_blob(oid, path),
        crate::view::BlobSource::CommitPath => eng.read_blob_at_commit_path(commit_oid, path),
    }
}

/// Builds the main view's uncommitted-changes rows from a worktree status scan.
///
/// Ordering and wording follow upstream Tig: untracked, then unstaged, then
/// staged, top to bottom, with empty sections omitted. Unmerged (conflicted)
/// paths are folded into the unstaged section, also matching upstream.
fn changes_rows_from_status(
    report: &tigrs_git::StatusReport,
    options: &ViewOptions,
) -> Vec<ChangesRow> {
    if !options.show_changes {
        return Vec::new();
    }

    let mut rows = Vec::with_capacity(3);

    if options.show_untracked && !report.untracked.is_empty() {
        rows.push(ChangesRow::new(
            ChangesKind::Untracked,
            report.untracked.len(),
        ));
    }

    let unstaged = report.unstaged.len() + report.unmerged.len();
    if unstaged > 0 {
        rows.push(ChangesRow::new(ChangesKind::Unstaged, unstaged));
    }

    if !report.staged.is_empty() {
        rows.push(ChangesRow::new(ChangesKind::Staged, report.staged.len()));
    }

    rows
}

/// Monotonic latest-generation-wins slot shared between background status scan workers
/// and the event loop: a preempted older worker (`scan_gen < existing_gen`) can NEVER
/// overwrite or destroy a newer worker's completed scan.
type LatestChangesSlot = Arc<std::sync::Mutex<Option<(u64, tigrs_git::StatusReport)>>>;

/// Publishes `(scan_gen, report)` into `latest_slot` if no strictly newer generation is
/// already buffered, waking the event loop via `wake_tx`.
fn publish_latest_changes_scan(
    latest_slot: &LatestChangesSlot,
    wake_tx: &Sender<()>,
    scan_gen: u64,
    report: tigrs_git::StatusReport,
) -> bool {
    if let Ok(mut guard) = latest_slot.lock()
        && guard
            .as_ref()
            .is_none_or(|(existing_gen, _)| scan_gen >= *existing_gen)
    {
        *guard = Some((scan_gen, report));
        let _ = wake_tx.try_send(());
        return true;
    }
    false
}

/// Spawns a background worktree status scan feeding the main view's changes rows.
///
/// The scan never runs on the startup path: it stats the whole worktree and
/// would delay time-to-first-frame, so results are folded in after the first
/// paint and on subsequent filesystem events.
fn spawn_changes_scan(
    engine: &GitEngine,
    latest_slot: &LatestChangesSlot,
    wake_tx: &Sender<()>,
    token: CancellationToken,
) {
    let eng = engine.clone();
    let latest_slot = Arc::clone(latest_slot);
    let wake_tx = wake_tx.clone();
    let scan_gen = eng.generation();
    tigrs_core::global_compute_pool().spawn(move || {
        if token.is_cancelled() || eng.generation() != scan_gen {
            return;
        }
        if let Ok(report) = eng.load_status(&token) {
            if token.is_cancelled() || eng.generation() != scan_gen {
                return;
            }
            let _ = publish_latest_changes_scan(&latest_slot, &wake_tx, scan_gen, report);
        }
    });
}

/// Primary interactive application runner managing TTY lifecycle, multiplexed channels, and active views.
pub fn run_app_with_state(
    mut app: AppState,
    commit_rx: &Receiver<Vec<CommitSummary>>,
    cancel_source: &CancellationSource,
) -> Result<()> {
    let mut tty = TtyController::enter_with_options(app.config.options.mouse)?;
    let signals = SignalCoordinator::new()?;
    let initial_mouse_mode = match tty.applied_mouse_mode() {
        crate::tty::AppliedMouseCapture::Known(m) => m,
        crate::tty::AppliedMouseCapture::Unknown => crate::tty::MouseCaptureMode::Off,
    };
    let input_reader = crate::tty::input::PacketInputReader::spawn(initial_mouse_mode);
    app.ui.mouse.capture_epoch = input_reader.gate().snapshot_mode_epoch().1;
    let input_rx = input_reader.receiver();
    let (mut width, mut height) = tty.size()?;

    app.apply_terminal_capabilities(crate::term_cap::TerminalCapabilities::detect());
    app.init_persistent_history();
    app.tasks.async_history_reload = true;

    if app.config.core_editor.is_none()
        && let Some(ref eng) = app.engine
    {
        app.config.core_editor = eng.core_editor(false);
    }

    // Populate ref badges on main view asynchronously after first paint so time-to-first-frame is never blocked
    let (refs_tx, refs_rx) = bounded::<RefsWorkerResponse>(4);
    app.tasks.refs_task.tx = Some(refs_tx);

    let mut is_streaming = app.views.main().is_some();
    let mut active_commit_rx = commit_rx.clone();
    let mut pending_split_sync_after_reload = false;
    let mut needs_render = true;
    let mut pending_input_render = false;
    let mut painted_content = false;
    // Which alternate-screen incarnation the damage-tracking cache describes.
    // Zero never matches a live controller, so the first pass through the loop
    // always starts from a clean cache.
    let mut painted_generation = 0u64;
    let mut last_render = Instant::now();
    let (blame_tx, blame_rx) = bounded::<BlameWorkerResponse>(16);
    app.tasks.blame_task.tx = Some(blame_tx);

    let (diff_tx, diff_rx) = bounded::<DiffWorkerResponse>(16);
    app.tasks.diff_task.tx = Some(diff_tx);

    let (prefetch_tx, prefetch_rx) = bounded::<DiffWorkerResponse>(16);
    app.tasks.prefetch_tx = Some(prefetch_tx);

    let (log_tx, log_rx) = bounded::<LogWorkerResponse>(16);
    app.tasks.log_task.tx = Some(log_tx);

    let (grep_tx, grep_rx) = bounded::<GrepWorkerResponse>(4);
    app.tasks.grep_task.tx = Some(grep_tx);

    let (refresh_tx, refresh_rx) = bounded::<RefreshWorkerResponse>(4);
    app.tasks.refresh_task.tx = Some(refresh_tx);

    let (blob_preview_tx, blob_preview_rx) = bounded::<crate::app::tasks::BlobPreviewResponse>(1);
    app.tasks.blob_preview.task.tx = Some(blob_preview_tx);

    let context_menu_rx = app.tasks.context_menu_task.init_channel();

    // Monotonic latest-gen-wins slot + 1-slot wakeup channel: older preempted workers
    // can never overwrite or drain a fresher worker's result.
    let latest_changes: LatestChangesSlot = Arc::new(std::sync::Mutex::new(None));
    let (changes_tx, changes_rx) = bounded::<()>(1);
    let mut post_paint_init_done = false;
    let mut watcher_debounce = Debounce::new(WATCHER_DEBOUNCE_INTERVAL);
    let mut last_input_at: Option<Instant> = None;
    let never_commit_rx = crossbeam_channel::never::<Vec<CommitSummary>>();
    let never_refs_rx = crossbeam_channel::never::<RefsWorkerResponse>();
    let never_changes_rx = crossbeam_channel::never::<()>();

    let mut watcher: Option<tigrs_git::RepoWatcher> = None;
    let (never_watcher_tx, never_watcher_rx) = bounded::<tigrs_git::RepoChangeEvent>(0);
    let _ = never_watcher_tx;

    if let Some(b) = app.views.blame()
        && b.is_loading()
        && let Some(engine) = &app.engine
    {
        let cid = b.commit_oid();
        let path = b.path().to_string();
        let eng = engine.clone();
        if let (req_id, token, Some(tx)) = app.tasks.blame_task.begin_request() {
            tigrs_core::global_compute_pool().spawn(move || {
                if token.is_cancelled() {
                    return;
                }
                let res = eng.blame_file_cancellable(cid, &path, &token);
                if token.is_cancelled() {
                    return;
                }
                let _ = tigrs_core::send_or_yield(
                    &tx,
                    BlameWorkerResponse {
                        commit_id: Some(cid),
                        path,
                        request_id: req_id,
                        nav: BlameNavKind::Initial,
                        result: res,
                    },
                    &token,
                );
            });
        }
    }

    if let Some(log) = app.views.log()
        && let Some(engine) = &app.engine
    {
        let pending_ids = log.placeholder_commit_ids();
        if !pending_ids.is_empty()
            && let (req_id, token, Some(worker_tx)) = app.tasks.log_task.begin_request()
        {
            let eng = engine.clone();
            tigrs_core::global_compute_pool().spawn(move || {
                let refs_by_commit = {
                    let refs_list = eng.list_refs().ok().unwrap_or_default();
                    let mut map: std::collections::HashMap<tigrs_git::ObjectId, Vec<String>> =
                        std::collections::HashMap::new();
                    for r in refs_list {
                        map.entry(r.commit_id).or_default().push(r.name);
                    }
                    map
                };
                for chunk in pending_ids.chunks(16) {
                    if token.is_cancelled() {
                        return;
                    }
                    let mut batch = Vec::with_capacity(chunk.len());
                    for &id in chunk {
                        if token.is_cancelled() {
                            return;
                        }
                        let ref_names = refs_by_commit.get(&id).cloned();
                        if let Ok(diff) = eng.compute_commit_diff_cancellable(id, &token) {
                            batch.push((diff, ref_names));
                        }
                    }
                    if !batch.is_empty()
                        && !tigrs_core::send_or_yield(
                            &worker_tx,
                            LogWorkerResponse {
                                request_id: req_id,
                                diffs: batch,
                                is_final: false,
                            },
                            &token,
                        )
                    {
                        return;
                    }
                }
            });
        }
    }

    let exit_res: Result<()> = loop {
        if cancel_source.is_cancelled() {
            break Ok(());
        }

        // Drain any pending input packets with highest priority before rendering or waiting,
        // coalescing repeated diff/syntax rebuilds (e.g., holding `]` or `[`) into a single
        // rebuild per frame and capping the batch so continuous key-repeat bursts never starve rendering.
        app.ui.defer_view_refresh = true;
        let mut drained_events = 0usize;
        while drained_events < 32
            && let Ok(packet) = input_rx.try_recv()
        {
            drained_events += 1;
            if process_input_packet(
                &packet,
                &mut app,
                &mut TerminalContext {
                    tty: &mut tty,
                    input_reader: &input_reader,
                    signals: &signals,
                },
                cancel_source,
                (&mut width, &mut height),
                last_render,
                &mut last_input_at,
                &mut needs_render,
                &mut pending_input_render,
            ) == Flow::Quit
            {
                app.ui.defer_view_refresh = false;
                break;
            }
        }
        if !app.ui.defer_view_refresh {
            break Ok(());
        }
        app.ui.defer_view_refresh = false;
        app.flush_deferred_view_refresh();

        // Flush any expired ambiguous keymap prefix (~250ms timeout) before rendering/sleeping.
        {
            let visible = app.active_view_visible_height(width, height);
            if let Some(flow) = flush_pending_ambiguous(&mut app, Instant::now(), visible) {
                if flow == Flow::Quit {
                    cancel_source.cancel();
                    break Ok(());
                }
                needs_render = true;
                if apply_post_action_side_effects(
                    &mut app,
                    &mut TerminalContext {
                        tty: &mut tty,
                        input_reader: &input_reader,
                        signals: &signals,
                    },
                    cancel_source,
                    (&mut width, &mut height),
                    &mut needs_render,
                ) == Flow::Quit
                {
                    break Ok(());
                }
            }
        }

        if std::mem::take(&mut app.tasks.pending_history_reload)
            && let Some(engine) = app.engine.clone()
        {
            match app.resolve_active_revwalk_spec(&engine) {
                Ok(resolved_spec) => {
                    if let Some(ref prev_cancel) = app.tasks.history_reload_cancel {
                        prev_cancel.cancel();
                    }
                    app.cancel_in_flight_diff_and_prefetch();
                    app.tasks.log_task.cancel_in_flight();

                    let prev_main_sel = dispatch::main_selection(&app);
                    if let Some(main) = app.views.main_mut() {
                        let new_title = if resolved_spec.display_title.is_empty() {
                            engine
                                .current_branch()
                                .unwrap_or_else(|_| "HEAD".to_string())
                        } else {
                            resolved_spec.display_title.clone()
                        };
                        main.set_branch_name(&new_title);
                        main.clear_for_reload();
                        app.tasks.pending_reload_main_selection = match prev_main_sel {
                            (None, None) => None,
                            sel => Some(sel),
                        };
                        pending_split_sync_after_reload = true;
                        let (reload_cancel_src, reload_token) = CancellationToken::new();
                        app.tasks.history_reload_cancel = Some(reload_cancel_src);
                        let (tx, rx) = bounded::<Vec<CommitSummary>>(64);
                        active_commit_rx = rx;
                        is_streaming = true;
                        let worker_engine = engine.clone();
                        let worker_spec = resolved_spec.clone();
                        tigrs_core::global_compute_pool().spawn(move || {
                            let Ok(stream) = worker_engine.stream_commits_spec(
                                worker_spec,
                                None,
                                reload_token.clone(),
                            ) else {
                                return;
                            };
                            for batch_res in stream {
                                let Ok(batch) = batch_res else { break };
                                if !tigrs_core::send_or_yield(&tx, batch, &reload_token) {
                                    break;
                                }
                            }
                        });
                        app.tasks.pending_main_refs_reload = true;
                    }
                    if app.views.log().is_some() {
                        if app.is_view_on_stack(ViewKind::Log) {
                            app.rebuild_log_view_from_order(&engine, &resolved_spec);
                        } else {
                            app.views.clear_view(ViewKind::Log);
                        }
                    }
                    needs_render = true;
                }
                Err(err) => {
                    app.ui.status_message = Some(format!("History reload failed: {err}"));
                    needs_render = true;
                }
            }
        }

        if let Some(panic_msg) = tigrs_core::global_compute_pool().take_last_panic() {
            app.ui.status_message = Some(format!("Internal worker error: {panic_msg}"));
            needs_render = true;
        }

        // ---- Render phase -------------------------------------------------
        reconcile_mouse_capture(&mut app, &mut tty, &input_reader, &mut needs_render);
        if !app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis) {
            app.sync_diff_layout_for_viewport(width, height);
        }
        if tty.screen_generation() != painted_generation {
            painted_generation = tty.screen_generation();
            app.invalidate_screen();
            needs_render = true;
        }

        // The first frame that actually carries content bypasses the coalescing
        // cap; it is the frame the user perceives as startup latency.
        let paced_due = app
            .ui
            .mouse
            .pointer_repaint_deadline
            .is_some_and(|dl| Instant::now() >= dl);
        if (needs_render || paced_due) && tty.is_active() {
            let has_content = app
                .active_view()
                .and_then(|k| app.view_ref(k))
                .is_some_and(View::has_content);

            let first_content = !painted_content && has_content;
            let cap_elapsed = !is_streaming || last_render.elapsed() >= FRAME_INTERVAL;

            if (needs_render && (first_content || pending_input_render || cap_elapsed)) || paced_due
            {
                let render_flush_res = render_active_buffered(&app, tty.writer(), width, height)
                    .and_then(|mapping_changed| {
                        if mapping_changed {
                            input_reader.gate().set_hit_revision(0);
                        }
                        tty.flush().map(|()| mapping_changed)
                    });
                match render_flush_res {
                    Ok(_) => {
                        app.ui.mouse.capture_failed_mode = None;
                        let rev = app.commit_presented_hits();
                        input_reader.gate().set_hit_revision(rev);
                    }
                    Err(err) => {
                        app.invalidate_presented_hits();
                        input_reader.gate().set_hit_revision(0);
                        if let tigrs_core::TigError::Io(ref io_err) = err
                            && (io_err.kind() == std::io::ErrorKind::BrokenPipe
                                || io_err.raw_os_error()
                                    == Some(rustix::io::Errno::IO.raw_os_error()))
                        {
                            cancel_source.cancel();
                            break Ok(());
                        }
                        break Err(err);
                    }
                }
                needs_render = width > 0
                    && height > 0
                    && app
                        .view_layout(width, height)
                        .is_some_and(|layout| match layout {
                            ViewLayout::Single(p) => app
                                .view_ref(p.kind)
                                .is_some_and(View::needs_followup_render),
                            ViewLayout::Split {
                                primary, secondary, ..
                            } => {
                                app.view_ref(primary.kind)
                                    .is_some_and(View::needs_followup_render)
                                    || app
                                        .view_ref(secondary.kind)
                                        .is_some_and(View::needs_followup_render)
                            }
                        });
                pending_input_render = false;
                app.ui.mouse.pointer_repaint_deadline = None;
                last_render = Instant::now();
                painted_content |= has_content;
            }
        }

        // Kick off the repository watcher, ref badge loader, and first worktree
        // scan only once a real content frame has been painted (or streaming ended),
        // so they never compete with time-to-first-frame.
        if !post_paint_init_done && (painted_content || !is_streaming) {
            post_paint_init_done = true;
            if let Some(ref eng) = app.engine {
                watcher = eng.start_watcher().ok();
                if app.views.main().is_some() {
                    app.tasks.pending_main_refs_reload = true;
                }
            }
        }
        if app.tasks.pending_main_refs_reload
            && (post_paint_init_done || !is_streaming)
            && app.views.main().is_some()
            && let Some(ref eng) = app.engine
        {
            app.tasks.pending_main_refs_reload = false;
            if let (req_id, token, Some(tx)) = app.tasks.refs_task.begin_request() {
                let eng_refs = eng.clone();
                tigrs_core::global_compute_pool().spawn(move || {
                    if token.is_cancelled() {
                        return;
                    }
                    if let Ok(refs) = eng_refs.list_refs()
                        && !token.is_cancelled()
                    {
                        let (head_commit, upstream_merge_base) =
                            eng_refs.head_and_upstream_merge_base();
                        if token.is_cancelled() {
                            return;
                        }
                        let _ = tigrs_core::send_or_yield(
                            &tx,
                            RefsWorkerResponse {
                                request_id: req_id,
                                refs,
                                head_commit,
                                upstream_merge_base,
                            },
                            &token,
                        );
                    }
                });
            }
            if app.tasks.changes_report.is_none() {
                let token = app.tasks.cancels.reset_status();
                spawn_changes_scan(eng, &latest_changes, &changes_tx, token);
            }
        }
        let watcher_rx = watcher
            .as_ref()
            .map_or(&never_watcher_rx, tigrs_git::RepoWatcher::receiver);
        let panic_rx = tigrs_core::global_compute_pool().panic_receiver();

        // If a repaint is still owed (and the TTY is active), wake when the frame budget expires.
        // Otherwise block until one of the sources produces something.
        let mut wait = if needs_render && tty.is_active() {
            FRAME_INTERVAL.saturating_sub(last_render.elapsed())
        } else {
            IDLE_WAIT
        };

        if let Some(ref amb) = app.ui.pending_ambiguous {
            let remaining = amb.deadline.saturating_duration_since(Instant::now());
            wait = wait.min(remaining);
        }

        if let Some(dl) = app.ui.mouse.pointer_repaint_deadline {
            let remaining = dl.saturating_duration_since(Instant::now());
            wait = wait.min(remaining);
        }

        // During an active key-repeat burst (< 60ms since last input event), defer background
        // revwalk batch absorption, ref badge updates, and initial worktree status row insertion
        // as long as MainView already has plenty of commits loaded ahead of the cursor.
        let input_burst_quiet_window = Duration::from_millis(60);
        let has_scroll_headroom = app
            .views
            .main()
            .is_some_and(|m| m.commit_count() > m.cursor_index().saturating_add(64));
        let input_burst_active = has_scroll_headroom
            && if let Some(t) = last_input_at {
                let elapsed = t.elapsed();
                if elapsed < input_burst_quiet_window {
                    wait = wait.min(input_burst_quiet_window.saturating_sub(elapsed));
                    true
                } else {
                    false
                }
            } else {
                false
            };
        let eff_commit_rx = if input_burst_active {
            &never_commit_rx
        } else {
            &active_commit_rx
        };
        let eff_refs_rx = if input_burst_active {
            &never_refs_rx
        } else {
            &refs_rx
        };
        let eff_changes_rx = if input_burst_active {
            &never_changes_rx
        } else {
            &changes_rx
        };

        // Dispatch debounced commit or working-tree diff computation if the debounce timer has expired
        if let Some((target, deadline, req_id)) = app.tasks.pending_diff_target.clone() {
            let now = Instant::now();
            if now >= deadline {
                app.tasks.pending_diff_target = None;
                let armed_gen = app.tasks.pending_diff_armed_gen.take();
                if let (Some(engine), Some(tx)) = (&app.engine, &app.tasks.diff_task.tx) {
                    let generation = engine.generation();
                    let stale_worktree_arm = !matches!(target, DiffRequestTarget::Commit(_))
                        && armed_gen.is_some_and(|ag| ag != generation);
                    if !stale_worktree_arm && app.tasks.diff_task.is_current(req_id) {
                        let eng = engine.clone();
                        let worker_tx = tx.clone();
                        let opts = app.effective_diff_options();
                        let caps = app.config.caps.clone();
                        let render_key = app.current_diff_render_key();
                        let report_generation = match &target {
                            DiffRequestTarget::Changes(_)
                            | DiffRequestTarget::StatusSection { .. } => {
                                app.tasks.changes_report_generation
                            }
                            DiffRequestTarget::StatusItem(item)
                                if crate::view::StatusView::is_collapsed_untracked_dir(item) =>
                            {
                                app.tasks.changes_report_generation
                            }
                            DiffRequestTarget::Commit(_) | DiffRequestTarget::StatusItem(_) => None,
                        };
                        let changes_report_snapshot = match &target {
                            DiffRequestTarget::Changes(kind) => {
                                app.tasks.changes_report.clone().map(|r| (*kind, r))
                            }
                            DiffRequestTarget::Commit(_)
                            | DiffRequestTarget::StatusItem(_)
                            | DiffRequestTarget::StatusSection { .. } => None,
                        };
                        let status_section_snapshot = match &target {
                            DiffRequestTarget::StatusSection { .. } => {
                                app.views.status().map(|s| s.report().clone())
                            }
                            _ => None,
                        };
                        let has_required_snapshot = match &target {
                            DiffRequestTarget::Changes(_) => changes_report_snapshot.is_some(),
                            DiffRequestTarget::StatusSection { .. } => {
                                status_section_snapshot.is_some()
                            }
                            DiffRequestTarget::Commit(_) | DiffRequestTarget::StatusItem(_) => true,
                        };
                        if has_required_snapshot {
                            let untracked_dir_snapshot = match &target {
                                DiffRequestTarget::StatusItem(item) => {
                                    dispatch::untracked_dir_items(&app, item)
                                }
                                DiffRequestTarget::Commit(_)
                                | DiffRequestTarget::Changes(_)
                                | DiffRequestTarget::StatusSection { .. } => None,
                            };
                            app.tasks.in_flight_diff_request_id = Some(req_id);
                            let token = app.tasks.diff_task.reset_cancel();
                            tigrs_core::global_compute_pool().spawn(move || {
                                struct DiffWorkerAbortGuard {
                                    tx: crossbeam_channel::Sender<DiffWorkerResponse>,
                                    target: Option<DiffRequestTarget>,
                                    generation: u64,
                                    report_generation: Option<u64>,
                                    request_id: u64,
                                    sent: bool,
                                }
                                impl Drop for DiffWorkerAbortGuard {
                                    fn drop(&mut self) {
                                        if !self.sent
                                            && let Some(target) = self.target.take()
                                        {
                                            let _ = self.tx.try_send(DiffWorkerResponse {
                                                target,
                                                render_key: None,
                                                is_prefetch: false,
                                                generation: self.generation,
                                                report_generation: self.report_generation,
                                                request_id: self.request_id,
                                                result: Err(tigrs_core::TigError::Cancelled),
                                                precomputed_view: None,
                                            });
                                        }
                                    }
                                }
                                let mut abort_guard = DiffWorkerAbortGuard {
                                    tx: worker_tx.clone(),
                                    target: Some(target.clone()),
                                    generation,
                                    report_generation,
                                    request_id: req_id,
                                    sent: false,
                                };
                                if token.is_cancelled() {
                                    return;
                                }
                                let res = match &target {
                                    DiffRequestTarget::Commit(oid) => {
                                        eng.compute_commit_diff_cancellable(*oid, &token)
                                    }
                                    DiffRequestTarget::Changes(_kind) => {
                                        let Some((kind, ref report)) = changes_report_snapshot
                                        else {
                                            return;
                                        };
                                        dispatch::compute_changes_diff_for_report(
                                            &eng, report, kind, &token,
                                        )
                                        .map(Arc::new)
                                    }
                                    DiffRequestTarget::StatusItem(item) => {
                                        if let Some(ref dir_items) = untracked_dir_snapshot {
                                            eng.compute_status_section_diff_cancellable(
                                                tigrs_git::StatusSection::Untracked,
                                                dir_items,
                                                &token,
                                            )
                                            .map(Arc::new)
                                        } else {
                                            eng.compute_status_item_diff_cancellable(item, &token)
                                                .map(Arc::new)
                                        }
                                    }
                                    DiffRequestTarget::StatusSection {
                                        section,
                                        excludes_unmerged,
                                        untracked_dir_prefix,
                                    } => {
                                        let Some(ref report) = status_section_snapshot else {
                                            return;
                                        };
                                        match dispatch::recompute_synthetic_section_diff(
                                            &eng,
                                            report,
                                            *section,
                                            !*excludes_unmerged,
                                            untracked_dir_prefix.as_deref(),
                                            &token,
                                        ) {
                                            Ok(Some(diff)) => Ok(Arc::new(diff)),
                                            Ok(None) => Err(tigrs_core::TigError::Cancelled),
                                            Err(err) => Err(err),
                                        }
                                    }
                                };
                                if token.is_cancelled() {
                                    return;
                                }
                                let status_item_opt = match &target {
                                    DiffRequestTarget::StatusItem(item)
                                        if untracked_dir_snapshot.is_none() =>
                                    {
                                        Some(item.clone())
                                    }
                                    _ => None,
                                };
                                let is_worktree = match &target {
                                    DiffRequestTarget::StatusItem(item) => matches!(
                                        item.section,
                                        tigrs_git::StatusSection::Unstaged
                                            | tigrs_git::StatusSection::Untracked
                                            | tigrs_git::StatusSection::Unmerged
                                    ),
                                    DiffRequestTarget::StatusSection { section, .. } => matches!(
                                        section,
                                        tigrs_git::StatusSection::Unstaged
                                            | tigrs_git::StatusSection::Untracked
                                            | tigrs_git::StatusSection::Unmerged
                                    ),
                                    DiffRequestTarget::Changes(kind) => {
                                        kind.to_synthetic_diff_kind().is_worktree_backed()
                                    }
                                    DiffRequestTarget::Commit(_) => false,
                                };
                                let precomputed_view = if let Ok(ref diff_data) = res {
                                    let mut built = with_engine_diff_blob_source(
                                        Some(&eng),
                                        is_worktree,
                                        |source| {
                                            DiffView::new_cancellable_with_caps_and_source(
                                                Arc::clone(diff_data),
                                                status_item_opt,
                                                &opts,
                                                Some(&caps),
                                                source,
                                                &token,
                                            )
                                        },
                                    );
                                    if let Some(ref mut v) = built {
                                        match &target {
                                            DiffRequestTarget::StatusItem(item)
                                                if untracked_dir_snapshot.is_some() =>
                                            {
                                                v.set_untracked_dir_prefix(Some(
                                                    item.raw_path_bytes().to_vec(),
                                                ));
                                            }
                                            DiffRequestTarget::StatusSection {
                                                excludes_unmerged,
                                                untracked_dir_prefix,
                                                ..
                                            } => {
                                                v.set_excludes_unmerged(*excludes_unmerged);
                                                if let Some(prefix) = untracked_dir_prefix {
                                                    v.set_untracked_dir_prefix(Some(
                                                        prefix.clone(),
                                                    ));
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    built
                                } else {
                                    None
                                };
                                if token.is_cancelled() {
                                    return;
                                }
                                abort_guard.sent = true;
                                let _ = tigrs_core::send_or_yield(
                                    &worker_tx,
                                    DiffWorkerResponse {
                                        target,
                                        render_key: Some(render_key),
                                        is_prefetch: false,
                                        generation,
                                        report_generation,
                                        request_id: req_id,
                                        result: res,
                                        precomputed_view,
                                    },
                                    &token,
                                );
                            });
                        }
                    }
                }
            } else {
                let remaining = deadline.saturating_duration_since(now);
                wait = wait.min(remaining);
            }
        }

        // Dispatch debounced status scan if watcher debounce timer has expired
        let now = Instant::now();
        if watcher_debounce.poll(now).is_some() {
            if let Some(ref eng) = app.engine {
                let token = app.tasks.cancels.reset_status();
                spawn_changes_scan(eng, &latest_changes, &changes_tx, token);
            }
        } else if let Some(remaining) = watcher_debounce.time_until_fire(now) {
            wait = wait.min(remaining);
        }

        // Dispatch speculative commit diff + DiffDocument prefetch on dedicated prefetch channel
        if let Some((target_oid, deadline)) = app.tasks.pending_speculative_prefetch {
            let now = Instant::now();
            if now >= deadline {
                app.tasks.pending_speculative_prefetch = None;
                let render_key = app.current_diff_render_key();
                let radius =
                    crate::options::UiMemoryBudget::for_profile(app.config.options.memory_profile)
                        .prefetch_window_radius;
                let mut prefetch_oids = Vec::with_capacity(radius * 2 + 1);
                {
                    let mut doc_cache = app.tasks.diff_document_cache.borrow_mut();
                    if doc_cache.get(target_oid, &render_key).is_none() {
                        prefetch_oids.push(target_oid);
                    }
                    if let Some(main) = app.views.main() {
                        let commits = main.commits();
                        let (_, sel_oid) = dispatch::main_selection(&app);
                        if let Some(center_oid) = sel_oid
                            && let Some(center) = main.commit_index_for_id(&center_oid)
                        {
                            for dist in 1..=radius {
                                if let Some(next_c) = commits.get(center + dist)
                                    && next_c.id != target_oid
                                    && doc_cache.get(next_c.id, &render_key).is_none()
                                {
                                    prefetch_oids.push(next_c.id);
                                }
                                if let Some(prev_idx) = center.checked_sub(dist)
                                    && let Some(prev_c) = commits.get(prev_idx)
                                    && prev_c.id != target_oid
                                    && doc_cache.get(prev_c.id, &render_key).is_none()
                                {
                                    prefetch_oids.push(prev_c.id);
                                }
                            }
                        }
                    }
                }
                if !prefetch_oids.is_empty()
                    && let Some(ref engine) = app.engine
                {
                    let eng = engine.clone();
                    let worker_tx = app.tasks.prefetch_tx.clone();
                    let opts = app.effective_diff_options();
                    let caps = app.config.caps.clone();
                    let generation = engine.generation();
                    let token = app.tasks.cancels.reset_prefetch();
                    tigrs_core::global_compute_pool().spawn(move || {
                        let blob_provider =
                            |oid: tigrs_git::ObjectId| eng.read_blob_raw_lines(oid).ok();
                        for oid in prefetch_oids {
                            if token.is_cancelled() {
                                return;
                            }
                            let res = eng.compute_commit_diff_cancellable(oid, &token);
                            if token.is_cancelled() {
                                return;
                            }
                            if let (Ok(diff_data), Some(tx)) = (&res, &worker_tx) {
                                let precomputed_view = DiffView::new_cancellable_with_caps(
                                    Arc::clone(diff_data),
                                    None,
                                    &opts,
                                    Some(&caps),
                                    Some(&blob_provider),
                                    &token,
                                );
                                if !token.is_cancelled() {
                                    let _ = tigrs_core::send_or_yield(
                                        tx,
                                        DiffWorkerResponse {
                                            target: DiffRequestTarget::Commit(oid),
                                            render_key: Some(render_key.clone()),
                                            is_prefetch: true,
                                            generation,
                                            report_generation: None,
                                            request_id: 0,
                                            result: res,
                                            precomputed_view,
                                        },
                                        &token,
                                    );
                                }
                            }
                        }
                    });
                }
            } else {
                let remaining = deadline.saturating_duration_since(now);
                wait = wait.min(remaining);
            }
        }

        select! {
            recv(eff_refs_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_refs_result(&mut app, &resp);
                }
            },

            recv(diff_rx) -> msg => {
                if let Ok(resp) = msg {
                    let vis = app.visible_height_for(
                        ViewKind::Diff,
                        app.active_view_visible_height(width, height),
                    );
                    needs_render |= on_diff_result_with_height(&mut app, resp, vis);
                }
            },

            recv(prefetch_rx) -> msg => {
                if let Ok(resp) = msg {
                    let vis = app.visible_height_for(
                        ViewKind::Diff,
                        app.active_view_visible_height(width, height),
                    );
                    needs_render |= on_diff_result_with_height(&mut app, resp, vis);
                }
            },

            recv(log_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_log_batch(&mut app, resp);
                }
            },

            recv(grep_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_grep_result(&mut app, resp);
                }
            },

            recv(refresh_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_refresh_result(&mut app, resp);
                }
            },

            recv(blob_preview_rx) -> msg => {
                if let Ok(resp) = msg {
                    let vis = app.visible_height_for(
                        ViewKind::Blob,
                        app.active_view_visible_height(width, height),
                    );
                    needs_render |= dispatch::on_blob_preview_result(&mut app, resp, vis);
                }
            },

            recv(context_menu_rx) -> msg => {
                if msg.is_ok()
                    && let Some(resp) = app.tasks.context_menu_task.take_latest()
                {
                    let vis = app.active_view_visible_height(width, height);
                    let (flow, changed) =
                        mouse::on_context_menu_task_response(&mut app, resp, vis);
                    needs_render |= changed;
                    if flow == Flow::Quit {
                        cancel_source.cancel();
                        break Ok(());
                    }
                    if changed
                        && apply_post_action_side_effects(
                            &mut app,
                            &mut TerminalContext {
                                tty: &mut tty,
                                input_reader: &input_reader,
                                signals: &signals,
                            },
                            cancel_source,
                            (&mut width, &mut height),
                            &mut needs_render,
                        ) == Flow::Quit
                    {
                        break Ok(());
                    }
                }
            },

            recv(eff_changes_rx) -> msg => {
                if msg.is_ok()
                    && let Some((scan_gen, report)) =
                        latest_changes.lock().ok().and_then(|mut g| g.take())
                {
                    needs_render |=
                        on_changes_result_with_gen(&mut app, report, Some(scan_gen), width, height);
                }
            },

            recv(blame_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_blame_result(&mut app, resp);
                }
            },

            recv(eff_commit_rx) -> msg => if let Ok(batch) = msg {
                let absorb_limit =
                    crate::options::UiMemoryBudget::for_profile(app.config.options.memory_profile)
                        .revwalk_absorb_batches;
                if let Some(main) = app.views.main_mut() {
                    main.append_commits(batch);
                    // Absorb up to a bounded number of batches per tick,
                    // breaking immediately if user input is pending so keystrokes remain instantaneous.
                    for _ in 0..absorb_limit {
                        if !input_rx.is_empty() {
                            break;
                        }
                        match active_commit_rx.try_recv() {
                            Ok(more) => main.append_commits(more),
                            Err(_) => break,
                        }
                    }
                }
                if let Some(sel) = app.tasks.pending_reload_main_selection {
                    let main_vis = app.visible_height_for(
                        ViewKind::Main,
                        app.active_view_visible_height(width, height),
                    );
                    if let Some(main) = app.views.main_mut() {
                        let restored = match sel {
                            (Some(kind), _) => {
                                if let Some(idx) =
                                    main.changes().iter().position(|c| c.kind == kind)
                                {
                                    main.set_cursor(idx, main_vis);
                                    true
                                } else {
                                    false
                                }
                            }
                            (None, Some(oid)) => {
                                if let Some(row) = main.row_for_commit_id(&oid) {
                                    main.set_cursor(row, main_vis);
                                    true
                                } else {
                                    false
                                }
                            }
                            (None, None) => true,
                        };
                        if restored {
                            app.tasks.pending_reload_main_selection = None;
                        }
                    } else {
                        app.tasks.pending_reload_main_selection = None;
                    }
                }
                if app.is_view_visible(ViewKind::Main) {
                    needs_render = true;
                }
                if pending_split_sync_after_reload
                    && app.tasks.pending_reload_main_selection.is_none()
                {
                    pending_split_sync_after_reload = false;
                    let maximized_focused_diff =
                        app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
                    if !maximized_focused_diff
                        && app.split_views() == Some((ViewKind::Main, ViewKind::Diff))
                    {
                        dispatch::sync_split_diff_if_open(&mut app);
                    }
                }
            } else {
                active_commit_rx = crossbeam_channel::never();
                if is_streaming {
                    is_streaming = false;
                    if let Some(main) = app.views.main_mut() {
                        main.set_finished();
                    }
                    app.tasks.pending_reload_main_selection = None;
                    if pending_split_sync_after_reload {
                        pending_split_sync_after_reload = false;
                        let maximized_focused_diff =
                            app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
                        if !maximized_focused_diff
                            && app.split_views() == Some((ViewKind::Main, ViewKind::Diff))
                        {
                            dispatch::refresh_diff_for_main_selection_with_force(&mut app, true);
                        }
                    }
                    if app.is_view_visible(ViewKind::Main) {
                        needs_render = true;
                    }
                }
            },

            recv(signals.receiver()) -> msg => {
                if msg.is_ok() {
                    let mut should_quit = false;
                    for sig in signals.take_pending() {
                        match handle_signal(sig, &mut app, &mut tty, &input_reader, &signals, &mut width, &mut height) {
                            Ok(Flow::Quit) => {
                                cancel_source.cancel();
                                should_quit = true;
                                break;
                            }
                            Ok(Flow::Continue) => {
                                needs_render = true;
                                if matches!(sig, UiSignal::Suspend) {
                                    // `Suspend` already ran `force_resume()`, updated terminal size,
                                    // and drained post-fg signals under the handover barrier; skip
                                    // any coalesced `Resume`/`Resize` in the same pending batch.
                                    break;
                                }
                            }
                            Err(err) => {
                                cancel_source.cancel();
                                app.cancel_all();
                                app.save_history_if_writable();
                                return Err(err);
                            }
                        }
                    }
                    if should_quit {
                        break Ok(());
                    }
                } else {
                    cancel_source.cancel();
                    break Ok(());
                }
            },

            recv(watcher_rx) -> msg => {
                if let Ok(_change) = msg {
                    on_watcher_event(&mut app, watcher.as_ref(), &mut watcher_debounce);
                }
            },

            recv(panic_rx) -> _ => {
                if let Some(panic_msg) = tigrs_core::global_compute_pool().take_last_panic() {
                    app.ui.status_message = Some(format!("Internal worker error: {panic_msg}"));
                    needs_render = true;
                }
            },

            recv(input_rx) -> msg => {
                if let Ok(packet) = msg {
                    if process_input_packet(
                        &packet,
                        &mut app,
                        &mut TerminalContext {
                            tty: &mut tty,
                            input_reader: &input_reader,
                            signals: &signals,
                        },
                        cancel_source,
                        (&mut width, &mut height),
                        last_render,
                        &mut last_input_at,
                        &mut needs_render,
                        &mut pending_input_render,
                    ) == Flow::Quit
                    {
                        break Ok(());
                    }
                } else {
                    // The reader thread died (e.g. controlling terminal hangup);
                    // record any pending exit signal (or SIGHUP = 1) and shut down cleanly.
                    let sig = signals
                        .exit_signal()
                        .unwrap_or(signal_hook::consts::SIGHUP);
                    crate::signal::record_exit_signal(sig);
                    cancel_source.cancel();
                    break Ok(());
                }
            },

            default(wait) => {}
        }
    };

    app.ui.defer_view_refresh = false;
    app.cancel_all();
    app.save_history_if_writable();
    exit_res
}

/// Generic debounce timer that tracks a pending payload and its deadline.
#[derive(Debug, Clone)]
pub struct Debounce<T> {
    pending: Option<(T, Instant)>,
    delay: Duration,
}

impl<T> Debounce<T> {
    /// Creates a new disarmed `Debounce` with the given delay duration.
    #[must_use]
    pub const fn new(delay: Duration) -> Self {
        Self {
            pending: None,
            delay,
        }
    }

    /// Arms or resets the debounce deadline with `item`.
    pub fn arm(&mut self, item: T) {
        self.pending = Some((item, Instant::now() + self.delay));
    }

    /// Disarms the debounce timer, discarding any pending item.
    pub fn disarm(&mut self) {
        self.pending = None;
    }

    /// Returns `Some(T)` if the timer has expired as of `now`, disarming it.
    pub fn poll(&mut self, now: Instant) -> Option<T> {
        if let Some((_, deadline)) = &self.pending
            && now >= *deadline
        {
            return self.pending.take().map(|(item, _)| item);
        }
        None
    }

    /// Returns the remaining duration until the timer fires, if armed.
    #[must_use]
    pub fn time_until_fire(&self, now: Instant) -> Option<Duration> {
        self.pending
            .as_ref()
            .map(|(_, deadline)| deadline.saturating_duration_since(now))
    }
}

#[cfg(test)]
fn on_diff_result(app: &mut AppState, resp: DiffWorkerResponse) -> bool {
    on_diff_result_with_height(app, resp, 24)
}

fn on_diff_result_with_height(
    app: &mut AppState,
    mut resp: DiffWorkerResponse,
    visible_height: usize,
) -> bool {
    // Always clear the in-flight foreground tracker for this request ID even if we discard
    // the payload due to a worktree generation bump, so split DiffView mouse interactions
    // can never remain permanently blocked by a stale `in_flight_diff_request_id`.
    if !resp.is_prefetch && app.tasks.in_flight_diff_request_id == Some(resp.request_id) {
        app.tasks.in_flight_diff_request_id = None;
    }
    let cur_engine_gen = app.engine.as_ref().map(GitEngine::generation);
    let is_current_foreground = resp.is_prefetch || app.tasks.diff_task.is_current(resp.request_id);
    let gen_mismatch = cur_engine_gen.is_some_and(|g| g != resp.generation);
    // Reject mismatched generations for all worktree targets (`Changes`, `StatusItem`) and for
    // prefetch/non-current `Commit` responses (preventing pre-refresh cache poisoning). Active
    // foreground `Commit` responses (`!is_prefetch && is_current(request_id)`) survive worktree
    // watcher bumps (`purge_worktree_caches`), while explicit `Action::Refresh` already
    // invalidates them via `diff_task.cancel_in_flight()`.
    let accept_commit_across_worktree_bump = matches!(resp.target, DiffRequestTarget::Commit(_))
        && !resp.is_prefetch
        && is_current_foreground;
    if gen_mismatch && !accept_commit_across_worktree_bump {
        return false;
    }
    let changes_report_fresh = match &resp.target {
        DiffRequestTarget::Changes(_) | DiffRequestTarget::StatusSection { .. } => {
            resp.report_generation
                .is_none_or(|rg| rg == resp.generation)
                && app.is_changes_report_fresh(resp.generation)
        }
        DiffRequestTarget::StatusItem(item)
            if crate::view::StatusView::is_collapsed_untracked_dir(item) =>
        {
            resp.report_generation
                .is_none_or(|rg| rg == resp.generation)
                && app.is_changes_report_fresh(resp.generation)
        }
        _ => true,
    };
    let effective_source_gen = if accept_commit_across_worktree_bump {
        cur_engine_gen.or(Some(resp.generation))
    } else if changes_report_fresh {
        Some(resp.generation)
    } else {
        resp.report_generation
            .or(app.tasks.changes_report_generation)
    };
    if let Some(ref mut view) = resp.precomputed_view {
        view.set_source_generation(effective_source_gen);
    }

    let current_key = app.current_diff_render_key();
    match &resp.target {
        DiffRequestTarget::Commit(commit_id) => {
            if is_current_foreground
                && let (Some(render_key), Some(view)) = (&resp.render_key, &resp.precomputed_view)
                && view.status_item().is_none()
                && !view.diff_arc().is_shallow
                && !commit_id.is_null()
                && *commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind())
            {
                app.tasks
                    .diff_document_cache
                    .borrow_mut()
                    .insert_with_blobs(
                        *commit_id,
                        render_key.clone(),
                        Arc::clone(view.document_arc()),
                        view.is_external_formatter(),
                        view.snapshot_cached_blobs(),
                    );
            }
        }
        DiffRequestTarget::Changes(kind) => {
            if is_current_foreground
                && changes_report_fresh
                && let (Ok(diff_data), Some(view)) = (&resp.result, &resp.precomputed_view)
                && resp.render_key.as_ref() == Some(&current_key)
            {
                app.tasks.changes_diff_cache.put(
                    (*kind, resp.generation),
                    (Arc::clone(diff_data), view.clone()),
                );
            }
        }
        DiffRequestTarget::StatusItem(item) => {
            if is_current_foreground
                && changes_report_fresh
                && let (Some(render_key), Some(view)) = (&resp.render_key, &resp.precomputed_view)
            {
                app.tasks.status_item_diff_cache.put(
                    (item.clone(), resp.generation, render_key.clone()),
                    view.clone(),
                );
            }
        }
        DiffRequestTarget::StatusSection { .. } => {
            // Never cache filtered StatusView section diffs (e.g. Unstaged excluding Unmerged)
            // under the unfiltered MainView `ChangesKind::Unstaged` cache key.
        }
    }
    if resp.is_prefetch {
        return false;
    }
    if !app.views.stack_contains(ViewKind::Diff) || !app.tasks.diff_task.is_current(resp.request_id)
    {
        return false;
    }
    let superseded_by_landed_report = !changes_report_fresh
        && resp
            .report_generation
            .is_some_and(|rg| rg != resp.generation)
        && app.tasks.changes_report_generation == Some(resp.generation);
    if superseded_by_landed_report && app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        app.tasks.in_flight_diff_request_id = None;
        let new_req_id = app.tasks.diff_task.active_request_id;
        app.tasks.pending_diff_target = Some((resp.target, Instant::now(), new_req_id));
        app.tasks.pending_diff_armed_gen = Some(resp.generation);
        return false;
    }
    let prev_scope = app.active_keymap_scope();
    if let Some(view) = resp.precomputed_view
        && resp.render_key.as_ref() == Some(&current_key)
    {
        app.install_diff_preserving_same_target(view, visible_height);
        if app.active_keymap_scope() != prev_scope {
            app.ui.clear_pending_keymap();
        }
        return true;
    }
    let changed = match resp.result {
        Ok(diff_data) => {
            let view = match resp.target {
                DiffRequestTarget::StatusItem(item) => {
                    let mut v = if crate::view::StatusView::is_collapsed_untracked_dir(&item) {
                        let mut view = app.create_diff_view(Arc::clone(&diff_data));
                        view.set_untracked_dir_prefix(Some(item.raw_path_bytes().to_vec()));
                        view
                    } else {
                        app.create_status_diff_view(Arc::clone(&diff_data), item.clone())
                    };
                    if changes_report_fresh {
                        app.tasks.status_item_diff_cache.put(
                            (item, resp.generation, app.current_diff_render_key()),
                            v.clone(),
                        );
                    } else {
                        v.set_source_generation(effective_source_gen);
                    }
                    v
                }
                DiffRequestTarget::Changes(kind) => {
                    let mut v = app.create_diff_view(Arc::clone(&diff_data));
                    if changes_report_fresh {
                        app.tasks
                            .changes_diff_cache
                            .put((kind, resp.generation), (diff_data, v.clone()));
                    } else {
                        v.set_source_generation(effective_source_gen);
                    }
                    v
                }
                DiffRequestTarget::StatusSection {
                    excludes_unmerged,
                    untracked_dir_prefix,
                    ..
                } => {
                    let mut v = app.create_diff_view(Arc::clone(&diff_data));
                    v.set_excludes_unmerged(excludes_unmerged);
                    if let Some(prefix) = untracked_dir_prefix {
                        v.set_untracked_dir_prefix(Some(prefix));
                    }
                    if !changes_report_fresh {
                        v.set_source_generation(effective_source_gen);
                    }
                    v
                }
                DiffRequestTarget::Commit(_) => app.create_diff_view(Arc::clone(&diff_data)),
            };
            app.install_diff_preserving_same_target(view, visible_height);
            true
        }
        Err(tigrs_core::TigError::Cancelled) => false,
        Err(err) => {
            app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
            true
        }
    };
    if app.active_keymap_scope() != prev_scope {
        app.ui.clear_pending_keymap();
    }
    changed
}

fn on_refs_result(app: &mut AppState, resp: &RefsWorkerResponse) -> bool {
    if !app.tasks.refs_task.is_current(resp.request_id) {
        return false;
    }
    if let Some(main) = app.views.main_mut() {
        main.set_head_and_upstream(resp.head_commit, resp.upstream_merge_base);
        main.set_ref_badges(&resp.refs);
        return true;
    }
    false
}

fn on_log_batch(app: &mut AppState, resp: LogWorkerResponse) -> bool {
    if app.tasks.log_task.is_current(resp.request_id) && app.views.log().is_some() {
        let log_vis = app.ui.last_terminal_size.map_or(24, |(w, h)| {
            app.visible_height_for(ViewKind::Log, app.active_view_visible_height(w, h))
        });
        let (was_empty, now_non_empty, restored_target) = {
            let log = app.views.log_mut().expect("checked is_some");
            let was_empty = log.is_empty();
            for (diff, refs) in resp.diffs {
                log.fill_commit_diff(&diff, refs.as_deref());
            }
            let restored = app.tasks.pending_reload_log_commit.is_some_and(|cid| {
                app.tasks
                    .pending_reload_log_file
                    .as_deref()
                    .is_some_and(|path| log.jump_to_commit_file(&cid, path, log_vis))
                    || log.jump_to_commit(&cid, log_vis)
            });
            (was_empty, !log.is_empty(), restored)
        };
        let mut should_sync_split = false;
        if restored_target || (resp.is_final && app.tasks.pending_reload_log_commit.is_some()) {
            app.tasks.clear_pending_reload_log();
            should_sync_split = true;
        } else if app.tasks.pending_reload_log_commit.is_none()
            && ((was_empty && now_non_empty) || (resp.is_final && !now_non_empty))
        {
            should_sync_split = true;
        }
        let maximized_focused_diff =
            app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
        if should_sync_split
            && !maximized_focused_diff
            && app.split_views() == Some((ViewKind::Log, ViewKind::Diff))
        {
            dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Log, true);
        }
        if should_sync_split {
            crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Log);
        }
        if app.is_view_visible(ViewKind::Log) {
            return true;
        }
    }
    false
}

fn on_grep_result(app: &mut AppState, resp: GrepWorkerResponse) -> bool {
    if !app.tasks.grep_task.is_current(resp.request_id) {
        return false;
    }
    let clean_pat = tigrs_core::strip_control_chars(&resp.pattern).into_owned();
    match resp.result {
        Ok(matches) => {
            let count = matches.len();
            let gv = GrepView::new(resp.pattern, matches);
            app.views.open_grep(gv);
            dispatch::sync_split_grep_blob_if_open_force(app, true);
            app.ui.clear_pending_keymap();
            app.invalidate_screen();
            let locale = app.config.options.locale();
            let cat = crate::i18n::catalog(locale);
            let tpl = crate::i18n::fmt::pick_plural(
                locale,
                count,
                cat.notices.grep_found_one,
                cat.notices.grep_found_many,
            );
            app.ui.status_message =
                Some(crate::i18n::fmt::fmt2(tpl, &count.to_string(), &clean_pat));
        }
        Err(tigrs_core::TigError::Cancelled) => return false,
        Err(err) => {
            app.ui.status_message = Some(format!("Grep failed: {err}"));
        }
    }
    true
}

fn on_refresh_result(app: &mut AppState, resp: RefreshWorkerResponse) -> bool {
    if !app.tasks.refresh_task.is_current(resp.request_id)
        || app
            .engine
            .as_ref()
            .is_some_and(|eng| eng.generation() != resp.generation)
    {
        return false;
    }
    let prev_scope = app.active_keymap_scope();
    match resp.payload {
        RefreshWorkerPayload::Status {
            report: Ok(report),
            old_cursor: _,
            visible_height,
        } => {
            app.set_changes_report(report.clone());
            let _ = app.apply_changes_rows();
            app.refresh_status_view(report.clone());
            if let Some(status) = app.views.status_mut() {
                let cur = status.cursor_index();
                status.set_cursor(cur, visible_height);
            }
            crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Status);
            if let Some(err_msg) = dispatch::reconcile_open_diff_after_status_refresh(
                app,
                Some(&report),
                visible_height,
            ) {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Refs {
            refs: Ok(refs),
            status_report,
            visible_height,
        } => {
            if let Some(old_cur) = app.views.refs().map(RefsView::cursor) {
                let mut rv = RefsView::new(refs);
                rv.set_cursor(old_cur, visible_height);
                app.views.set_refs(rv);
            }
            let maximized_focused_diff =
                app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
            if !maximized_focused_diff {
                dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Refs, true);
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if (maximized_focused_diff
                || app.split_views() != Some((ViewKind::Refs, ViewKind::Diff)))
                && status_report.is_some()
            {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                if maximized_focused_diff {
                    app.refresh_diff_view();
                }
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Stash {
            stashes: Ok(stashes),
            status_report,
            visible_height,
        } => {
            if let Some(old_cur) = app.views.stash().map(StashView::cursor) {
                let mut sv = StashView::new(stashes);
                sv.set_cursor(old_cur, visible_height);
                app.views.set_stash(sv);
            }
            let maximized_focused_diff =
                app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
            if !maximized_focused_diff {
                dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Stash, true);
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if (maximized_focused_diff
                || app.split_views() != Some((ViewKind::Stash, ViewKind::Diff)))
                && status_report.is_some()
            {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                if maximized_focused_diff {
                    app.refresh_diff_view();
                }
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Reflog {
            ref_name,
            entries: Ok(entries),
            status_report,
            visible_height,
        } => {
            if let Some(old_cur) = app.views.reflog().map(ReflogView::cursor) {
                let mut rv = ReflogView::new(ref_name, entries);
                rv.set_cursor(old_cur, visible_height);
                app.views.set_reflog(rv);
            }
            let maximized_focused_diff =
                app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
            if !maximized_focused_diff {
                dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Reflog, true);
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if (maximized_focused_diff
                || app.split_views() != Some((ViewKind::Reflog, ViewKind::Diff)))
                && status_report.is_some()
            {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                if maximized_focused_diff {
                    app.refresh_diff_view();
                }
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Blob {
            commit_oid,
            path,
            source,
            blob: Ok(blob),
            status_report,
            visible_height,
        } => {
            if let Some(old_cur) = app
                .views
                .blob()
                .filter(|b| {
                    b.commit_oid() == commit_oid && b.path() == path && b.source() == source
                })
                .map(BlobView::cursor)
            {
                let mut bv = BlobView::new_with_options(commit_oid, blob, &app.config.options)
                    .with_source(source);
                bv.set_cursor(old_cur, visible_height);
                app.views.set_blob(bv);
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if status_report.is_some() {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Grep {
            pattern,
            scope_to_prefix,
            matches: Ok(matches),
            status_report,
            visible_height,
        } => {
            if let Some(old_cur) = app
                .views
                .grep()
                .filter(|g| g.pattern() == pattern)
                .map(GrepView::cursor)
            {
                let mut gv = GrepView::new(pattern, matches).with_scope_to_prefix(scope_to_prefix);
                gv.set_cursor(old_cur, visible_height);
                app.views.set_grep(gv);
                if !(app.views.is_maximized() && app.active_view() == Some(ViewKind::Blob)) {
                    dispatch::sync_split_grep_blob_if_open_force(app, true);
                }
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if status_report.is_some() {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Blame {
            commit_oid,
            path,
            result: Ok(res),
            status_report,
            visible_height,
        } => {
            let maximized_focused_diff =
                app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
            if let Some(blame) = app.views.blame_mut()
                && blame.commit_oid() == commit_oid
                && blame.path() == path
            {
                blame.apply_blame_result_with_options(res, &app.config.options);
                if !maximized_focused_diff {
                    dispatch::sync_split_commit_diff_if_open_force(app, ViewKind::Blame, true);
                }
                crate::app::actions::view_switch::sync_split_file_blob_if_open(
                    app,
                    ViewKind::Blame,
                );
            }
            if let Some(ref report) = status_report {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            let reconcile_err = if (maximized_focused_diff
                || app.split_views() != Some((ViewKind::Blame, ViewKind::Diff)))
                && status_report.is_some()
            {
                dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    status_report.as_ref(),
                    visible_height,
                )
            } else {
                if maximized_focused_diff {
                    app.refresh_diff_view();
                }
                None
            };
            if let Some(err_msg) = reconcile_err {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::General {
            report: Ok(report_opt),
            visible_height,
        } => {
            if let Some(ref report) = report_opt {
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.refresh_status_view(report.clone());
            }
            if let Some(err_msg) = dispatch::reconcile_open_diff_after_status_refresh(
                app,
                report_opt.as_ref(),
                visible_height,
            ) {
                app.ui.status_message = Some(err_msg);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.refreshed.to_string());
            }
        }
        RefreshWorkerPayload::Status {
            report: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Refs {
            refs: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Stash {
            stashes: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Reflog {
            entries: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Blob {
            blob: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Grep {
            matches: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Blame {
            result: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::General {
            report: Err(tigrs_core::TigError::Cancelled),
            ..
        } => {
            return false;
        }
        RefreshWorkerPayload::Status {
            report: Err(err), ..
        }
        | RefreshWorkerPayload::Refs { refs: Err(err), .. }
        | RefreshWorkerPayload::Stash {
            stashes: Err(err), ..
        }
        | RefreshWorkerPayload::Reflog {
            entries: Err(err), ..
        }
        | RefreshWorkerPayload::Blob { blob: Err(err), .. }
        | RefreshWorkerPayload::Grep {
            matches: Err(err), ..
        }
        | RefreshWorkerPayload::Blame {
            result: Err(err), ..
        }
        | RefreshWorkerPayload::General {
            report: Err(err), ..
        } => {
            app.ui.status_message = Some(format!("Refresh failed: {err}"));
        }
    }
    if app.active_keymap_scope() != prev_scope {
        app.ui.clear_pending_keymap();
    }
    app.invalidate_screen();
    true
}

#[cfg(test)]
fn on_changes_result(
    app: &mut AppState,
    report: tigrs_git::StatusReport,
    width: u16,
    height: u16,
) -> bool {
    on_changes_result_with_gen(app, report, None, width, height)
}

fn on_changes_result_with_gen(
    app: &mut AppState,
    report: tigrs_git::StatusReport,
    scan_gen: Option<u64>,
    width: u16,
    height: u16,
) -> bool {
    if let Some(sg) = scan_gen
        && app
            .engine
            .as_ref()
            .is_some_and(|eng| eng.generation() != sg)
    {
        return false;
    }
    let prev_scope = app.active_keymap_scope();
    let mut needs_render = false;
    if let Some(ref eng) = app.engine {
        let generation = eng.generation();
        if !app.is_changes_report_fresh(generation) {
            app.tasks.changes_diff_cache.clear();
        }
        app.tasks.retain_generation(generation);
    } else {
        app.tasks.changes_diff_cache.clear();
        app.tasks.status_item_diff_cache.clear();
    }
    let mut sections_to_warm: Vec<ChangesKind> = Vec::with_capacity(3);
    if app.config.options.memory_profile != tigrs_core::MemoryProfile::Lean
        && app.config.options.show_changes
    {
        let generation = app.engine.as_ref().map_or(0, GitEngine::generation);
        if app.config.options.show_untracked
            && !report.untracked.is_empty()
            && !app
                .tasks
                .changes_diff_cache
                .contains(&(ChangesKind::Untracked, generation))
        {
            sections_to_warm.push(ChangesKind::Untracked);
        }
        if (!report.unstaged.is_empty() || !report.unmerged.is_empty())
            && !app
                .tasks
                .changes_diff_cache
                .contains(&(ChangesKind::Unstaged, generation))
        {
            sections_to_warm.push(ChangesKind::Unstaged);
        }
        if !report.staged.is_empty()
            && !app
                .tasks
                .changes_diff_cache
                .contains(&(ChangesKind::Staged, generation))
        {
            sections_to_warm.push(ChangesKind::Staged);
        }
    }
    let report_for_warmup = (!sections_to_warm.is_empty()).then(|| report.clone());
    let visible = app.active_view_visible_height(width, height);
    let diff_visible = app.visible_height_for(ViewKind::Diff, visible);
    let status_visible = app.visible_height_for(ViewKind::Status, visible);
    let is_status_visible = app.is_view_visible(ViewKind::Status);
    let has_status_in_stack = app.views.stack_contains(ViewKind::Status);
    app.refresh_status_view(report.clone());
    if let Some(status) = app.views.status_mut()
        && is_status_visible
    {
        let cur = status.cursor_index();
        status.set_cursor(cur, status_visible);
        needs_render = true;
    }

    // Reconcile any visible OR buried dynamic `DiffView` while preserving interactive staging state.
    let focused_stage_item = (app.active_view() == Some(ViewKind::Diff))
        .then(|| app.views.diff().and_then(DiffView::status_item).cloned())
        .flatten();
    let updated_focused_item = focused_stage_item.as_ref().and_then(|open_item| {
        let section_items = match open_item.section {
            tigrs_git::StatusSection::Staged => report.staged.as_slice(),
            tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
            tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
            tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
        };
        section_items
            .iter()
            .find(|cand| cand.os_path() == open_item.os_path())
            .cloned()
    });
    let maximized_section_emptied = app.active_view() == Some(ViewKind::Diff)
        && app.views.is_maximized()
        && app.views.diff().is_some_and(|dv| {
            dv.status_item().is_none()
                && match dv.diff().synthetic_kind {
                    Some(tigrs_git::SyntheticDiffKind::StagedSection) => {
                        !dispatch::section_has_items(
                            &report,
                            tigrs_git::StatusSection::Staged,
                            !dv.excludes_unmerged(),
                        )
                    }
                    Some(tigrs_git::SyntheticDiffKind::UnstagedSection) => {
                        !dispatch::section_has_items(
                            &report,
                            tigrs_git::StatusSection::Unstaged,
                            !dv.excludes_unmerged(),
                        )
                    }
                    Some(tigrs_git::SyntheticDiffKind::UntrackedSection) => {
                        if let Some(prefix) = dv.untracked_dir_prefix() {
                            !report
                                .untracked
                                .iter()
                                .any(|it| it.raw_path_bytes().starts_with(prefix))
                        } else {
                            !dispatch::section_has_items(
                                &report,
                                tigrs_git::StatusSection::Untracked,
                                !dv.excludes_unmerged(),
                            )
                        }
                    }
                    Some(tigrs_git::SyntheticDiffKind::UnmergedSection) => {
                        !dispatch::section_has_items(
                            &report,
                            tigrs_git::StatusSection::Unmerged,
                            !dv.excludes_unmerged(),
                        )
                    }
                    _ => false,
                }
        });
    let report_is_empty = report.is_empty();
    let report_for_other_dynamic = (focused_stage_item.is_none()
        && !maximized_section_emptied
        && app.split_views() != Some((ViewKind::Status, ViewKind::Diff))
        && app.split_views() != Some((ViewKind::Main, ViewKind::Diff))
        && app
            .views
            .diff()
            .is_some_and(|d| d.status_item().is_some() || d.diff().synthetic_kind.is_some()))
    .then(|| report.clone());
    app.set_changes_report(report);
    if app.apply_changes_rows() && app.is_view_visible(ViewKind::Main) {
        needs_render = true;
    }

    if has_status_in_stack && app.split_views() == Some((ViewKind::Status, ViewKind::Blob)) {
        crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Status);
    }

    if focused_stage_item.is_some() {
        if let Some(updated_item) = updated_focused_item {
            dispatch::sync_active_status_diff_item(app, updated_item, diff_visible);
            needs_render = true;
        } else if app.split_views() == Some((ViewKind::Status, ViewKind::Diff))
            && !app.views.is_maximized()
            && !report_is_empty
        {
            dispatch::sync_split_status_diff_if_open(app);
            needs_render = true;
        } else {
            app.close_or_empty_diff_view(diff_visible);
            needs_render = true;
        }
    } else if maximized_section_emptied {
        app.close_or_empty_diff_view(diff_visible);
        needs_render = true;
    } else if has_status_in_stack && app.split_views() == Some((ViewKind::Status, ViewKind::Diff)) {
        dispatch::sync_split_status_diff_if_open(app);
    } else if app.split_views() == Some((ViewKind::Main, ViewKind::Diff)) {
        if app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff) {
            let synthetic_changes_kind =
                app.views
                    .diff()
                    .and_then(|d| match d.diff().synthetic_kind {
                        Some(tigrs_git::SyntheticDiffKind::StagedSection) => {
                            Some(crate::view::ChangesKind::Staged)
                        }
                        Some(tigrs_git::SyntheticDiffKind::UnstagedSection) => {
                            Some(crate::view::ChangesKind::Unstaged)
                        }
                        Some(tigrs_git::SyntheticDiffKind::UntrackedSection) => {
                            Some(crate::view::ChangesKind::Untracked)
                        }
                        _ => None,
                    });
            if let Some(kind) = synthetic_changes_kind {
                dispatch::request_changes_diff_with_force(app, kind, true);
                needs_render = true;
            }
        } else {
            let (changes_kind, commit_id) = dispatch::main_selection(app);
            let diff_is_synthetic = app
                .views
                .diff()
                .is_some_and(|d| d.diff().synthetic_kind.is_some());
            if changes_kind.is_some() || diff_is_synthetic {
                dispatch::refresh_diff_for_main_selection_with_force(
                    app,
                    changes_kind.is_none() && commit_id.is_none(),
                );
                needs_render = true;
            }
        }
    } else if let Some(ref rep) = report_for_other_dynamic {
        let _ = dispatch::reconcile_open_diff_after_status_refresh(app, Some(rep), diff_visible);
        if app.is_view_visible(ViewKind::Diff) {
            needs_render = true;
        }
    }

    if app.active_keymap_scope() != prev_scope {
        if !app.ui.pending_keys.is_empty() || app.ui.pending_ambiguous.is_some() {
            needs_render = true;
        }
        app.ui.clear_pending_keymap();
    }
    if let Some(warmup_report) = report_for_warmup
        && let (Some(engine), Some(worker_tx)) = (app.engine.clone(), app.tasks.prefetch_tx.clone())
    {
        let generation = engine.generation();
        let eng = engine;
        let opts = app.effective_diff_options();
        let caps = app.config.caps.clone();
        let render_key = app.current_diff_render_key();
        let token = app.tasks.cancels.reset_changes_warmup();
        tigrs_core::global_compute_pool().spawn(move || {
            for kind in sections_to_warm {
                if token.is_cancelled() {
                    break;
                }
                let res =
                    dispatch::compute_changes_diff_for_report(&eng, &warmup_report, kind, &token)
                        .map(Arc::new);
                if let Ok(ref diff_data) = res {
                    let is_worktree = diff_data
                        .synthetic_kind
                        .as_ref()
                        .is_some_and(tigrs_git::SyntheticDiffKind::is_worktree_backed);
                    let precomputed_view =
                        with_engine_diff_blob_source(Some(&eng), is_worktree, |source| {
                            DiffView::new_cancellable_with_caps_and_source(
                                Arc::clone(diff_data),
                                None,
                                &opts,
                                Some(&caps),
                                source,
                                &token,
                            )
                        });
                    let _ = tigrs_core::send_or_yield(
                        &worker_tx,
                        DiffWorkerResponse {
                            target: DiffRequestTarget::Changes(kind),
                            render_key: Some(render_key.clone()),
                            is_prefetch: true,
                            generation,
                            report_generation: Some(generation),
                            request_id: 0,
                            result: res,
                            precomputed_view,
                        },
                        &token,
                    );
                }
            }
        });
    }
    needs_render
}

fn on_blame_result(app: &mut AppState, resp: BlameWorkerResponse) -> bool {
    if !app.tasks.blame_task.is_current(resp.request_id) {
        return false;
    }
    match resp.result {
        Ok(res) => {
            if let Some(blame) = app.views.blame_mut() {
                match resp.nav {
                    BlameNavKind::Initial => {
                        blame.apply_blame_result_with_options(res, &app.config.options);
                    }
                    BlameNavKind::Parent {
                        commit_id,
                        path,
                        cursor,
                        visible_height,
                    } => {
                        blame.navigate_to(commit_id, path, cursor);
                        blame.apply_blame_result_with_options(res, &app.config.options);
                        blame.set_cursor(cursor, visible_height);
                    }
                    BlameNavKind::Back {
                        prev_entry,
                        visible_height,
                    } => {
                        let _ = blame.pop_history();
                        blame.navigate_back_to_with_options(
                            prev_entry,
                            res,
                            &app.config.options,
                            visible_height,
                        );
                    }
                }
                if !(app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff)) {
                    dispatch::sync_split_commit_diff_if_open(app, ViewKind::Blame);
                }
                crate::app::actions::view_switch::sync_split_file_blob_if_open(
                    app,
                    ViewKind::Blame,
                );
                return true;
            }
        }
        Err(err) => {
            if let Some(blame) = app.views.blame_mut() {
                blame.clear_loading();
                blame.set_status_message(format!("Blame error: {err}"));
                return true;
            }
        }
    }
    false
}

fn on_watcher_event(
    app: &mut AppState,
    watcher: Option<&tigrs_git::RepoWatcher>,
    watcher_debounce: &mut Debounce<()>,
) {
    if let Some(w) = watcher {
        let _ = w.drain_events();
    }
    let prev_gen = app.engine.as_ref().map(GitEngine::generation);
    if let Some(ref mut eng) = app.engine {
        let _ = eng.purge_worktree_caches();
    }
    if app.tasks.changes_report_generation.is_none() {
        app.tasks.changes_report_generation = prev_gen;
    }
    app.tasks.cancels.status_cancel.cancel();
    app.tasks.cancels.changes_warmup_cancel.cancel();
    app.tasks.refresh_task.cancel_in_flight();
    let cat = crate::i18n::catalog(app.config.options.locale());
    if app.ui.status_message.as_deref() == Some(cat.notices.refreshing) {
        app.ui.status_message = None;
    }
    app.tasks.changes_diff_cache.clear();
    watcher_debounce.arm(());

    let should_shed = match app.config.options.memory_profile {
        tigrs_core::MemoryProfile::Lean => {
            tigrs_core::evaluate_memory_pressure() >= tigrs_core::MemoryPressureLevel::High
        }
        tigrs_core::MemoryProfile::Balanced | tigrs_core::MemoryProfile::Greedy => {
            tigrs_core::read_cgroup_memory_usage().is_some_and(|u| {
                u.limit_bytes.is_some()
                    && u.pressure_level() >= tigrs_core::MemoryPressureLevel::Critical
            })
        }
    };
    if should_shed {
        if let Some(main) = app.views.main_mut() {
            main.shrink_to_fit();
        }
        if let Some(ref mut eng) = app.engine {
            eng.shrink_object_cache(8 * 1024 * 1024);
        }
    }
}

/// Cancels all active pointer gestures, clearing any partial uncopied `DiffView` drag
/// selection so aborted drags never remain stuck highlighted across signals or handovers.
fn cancel_pointer_gestures(app: &mut AppState) -> bool {
    let cleared_partial_sel = app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved)
        && app
            .views
            .diff_mut()
            .is_some_and(crate::view::DiffView::clear_code_selection);
    app.ui.mouse.cancel_gestures();
    cleared_partial_sel
}

/// Variant of [`cancel_pointer_gestures`] used when the mouse capture mode / epoch changes.
fn cancel_pointer_gestures_for_capture_change(app: &mut AppState, new_epoch: u64) {
    if app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved)
        && let Some(dv) = app.views.diff_mut()
    {
        dv.clear_code_selection();
    }
    app.ui.mouse.on_capture_mode_changed(new_epoch);
}

/// Applies a POSIX signal to the terminal state.
fn handle_signal(
    sig: UiSignal,
    app: &mut AppState,
    tty: &mut TtyController,
    input_reader: &crate::tty::input::PacketInputReader,
    signals: &SignalCoordinator,
    width: &mut u16,
    height: &mut u16,
) -> Result<Flow> {
    match sig {
        UiSignal::Resize => {
            let _ = cancel_pointer_gestures(app);
            app.tasks.context_menu_task.cancel_and_invalidate();
            if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
                app.modal = None;
            }
            app.invalidate_presented_hits();
            input_reader.gate().set_hit_revision(0);
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
                app.ui.last_terminal_size = Some((w, h));
                app.reconcile_split_viewports();
            }
            app.invalidate_screen();
        }
        UiSignal::Quit => {
            if let Some(signo) = signals.exit_signal() {
                crate::signal::record_exit_signal(signo);
            }
            return Ok(Flow::Quit);
        }
        UiSignal::Suspend => {
            let new_epoch = input_reader
                .gate()
                .set_mode(crate::tty::MouseCaptureMode::Off);
            app.tasks.context_menu_task.cancel_and_invalidate();
            if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
                app.modal = None;
            }
            app.invalidate_presented_hits();
            input_reader.gate().set_hit_revision(0);
            cancel_pointer_gestures_for_capture_change(app, new_epoch);
            signals.begin_handover();
            let suspend_res = tty.suspend_for_job_control_with_control(input_reader);
            signals.end_handover();
            if let Err(err) = suspend_res {
                if !tty.is_active() {
                    return Ok(Flow::Quit);
                }
                app.ui.status_message = Some(format!("Suspend failed: {err}"));
            }
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
                app.ui.last_terminal_size = Some((w, h));
                app.reconcile_split_viewports();
            }
            sync_input_gate_after_resume(app, tty, input_reader);
            app.invalidate_screen();
        }
        UiSignal::Resume => {
            let _ = cancel_pointer_gestures(app);
            app.ui.mouse.capture_failed_mode = None;
            app.tasks.context_menu_task.cancel_and_invalidate();
            if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
                app.modal = None;
            }
            app.invalidate_presented_hits();
            input_reader.gate().set_hit_revision(0);
            tty.force_resume()?;
            sync_input_gate_after_resume(app, tty, input_reader);
            input_reader.resume();
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
                app.ui.last_terminal_size = Some((w, h));
                app.reconcile_split_viewports();
            }
            app.invalidate_screen();
        }
    }
    Ok(Flow::Continue)
}

/// Fires any pending ambiguous keymap action whose [`KEY_AMBIGUOUS_TIMEOUT`] has elapsed as of `now`.
///
/// Returns `Some(flow)` when a pending action was executed, or `None` if nothing was ready.
pub fn flush_pending_ambiguous(
    app: &mut AppState,
    now: Instant,
    visible_height: usize,
) -> Option<Flow> {
    if app.modal.is_some() {
        app.ui.clear_pending_keymap();
        return None;
    }
    let expired = app
        .ui
        .pending_ambiguous
        .as_ref()
        .is_some_and(|amb| now >= amb.deadline);
    if !expired {
        return None;
    }
    let amb = app.ui.pending_ambiguous.take()?;
    if amb.scope != app.active_keymap_scope() {
        app.ui.clear_pending_keymap();
        return None;
    }
    let trailing: Vec<Key> = if amb.prefix_len <= app.ui.pending_keys.len() {
        app.ui.pending_keys.drain(amb.prefix_len..).collect()
    } else {
        Vec::new()
    };
    app.ui.clear_pending_keymap();

    let flow = execute_action(app, &amb.action, visible_height);
    if flow == Flow::Quit {
        return Some(Flow::Quit);
    }
    for key in trailing {
        if app.modal.is_some() {
            let key_event = crossterm::event::KeyEvent::new(key.code, key.modifiers);
            if handle_modal_key_event(app, &key_event, visible_height) == Flow::Quit {
                return Some(Flow::Quit);
            }
        } else if feed_keymap_key(app, key, visible_height) == Flow::Quit {
            return Some(Flow::Quit);
        }
    }
    Some(Flow::Continue)
}

/// Feeds a single normalized [`Key`] into the keymap state machine, handling prefixes,
/// Vim-style ~250ms ambiguous chords, and trailing-key replay on divergence (including
/// forwarding trailing keys into a modal opened by the resolved prefix action).
fn feed_keymap_key(app: &mut AppState, key_entry: Key, visible_height: usize) -> Flow {
    let mut queue = std::collections::VecDeque::with_capacity(2);
    queue.push_back(key_entry);
    // Bound total iterations so malformed replay chains can never loop indefinitely.
    let mut budget = 16usize;

    while let Some(k) = queue.pop_front() {
        if budget == 0 {
            break;
        }
        budget -= 1;

        if app.modal.is_some() {
            app.ui.clear_pending_keymap();
            let key_event = crossterm::event::KeyEvent::new(k.code, k.modifiers);
            if handle_modal_key_event(app, &key_event, visible_height) == Flow::Quit {
                return Flow::Quit;
            }
            continue;
        }

        let scope = app.active_keymap_scope();
        if app.ui.pending_keys_scope.is_some_and(|s| s != scope)
            || app
                .ui
                .pending_ambiguous
                .as_ref()
                .is_some_and(|amb| amb.scope != scope)
        {
            app.ui.clear_pending_keymap();
        }
        if app.ui.pending_keys.is_empty() {
            app.ui.pending_keys_scope = Some(scope);
        }
        app.ui.pending_keys.push(k);
        match app.ui.keymap.lookup(scope, &app.ui.pending_keys) {
            KeymapLookupResult::Prefix => {}
            KeymapLookupResult::Ambiguous(action) => {
                app.ui.pending_ambiguous = Some(PendingAmbiguous {
                    scope,
                    action,
                    prefix_len: app.ui.pending_keys.len(),
                    deadline: Instant::now() + KEY_AMBIGUOUS_TIMEOUT,
                });
            }
            KeymapLookupResult::Match(action) => {
                app.ui.clear_pending_keymap();
                if execute_action(app, &action, visible_height) == Flow::Quit {
                    return Flow::Quit;
                }
            }
            KeymapLookupResult::NoMatch => {
                if let Some(amb) = app.ui.pending_ambiguous.take() {
                    let trailing: Vec<Key> = if amb.prefix_len <= app.ui.pending_keys.len() {
                        app.ui.pending_keys.drain(amb.prefix_len..).collect()
                    } else {
                        Vec::new()
                    };
                    app.ui.clear_pending_keymap();
                    if execute_action(app, &amb.action, visible_height) == Flow::Quit {
                        return Flow::Quit;
                    }
                    // Prepend trailing keys ahead of any keys already queued.
                    for tk in trailing.into_iter().rev() {
                        queue.push_front(tk);
                    }
                } else {
                    app.ui.clear_pending_keymap();
                }
            }
        }
    }

    Flow::Continue
}

/// Sanitizes a status message into a single-line drawer notice, stripping terminal escape
/// sequences and normalizing tabs and newlines to spaces.
fn sanitize_single_line_notice(msg: &str) -> String {
    // Map bare `\r` before `strip_control_chars` (which drops `\r`) so CR-delimited
    // text stays space-separated rather than running words together.
    let normalized_cr: std::borrow::Cow<'_, str> = if msg.contains('\r') {
        std::borrow::Cow::Owned(msg.replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(msg)
    };
    let clean = tigrs_core::ansi::strip_control_chars(&normalized_cr);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if matches!(ch, '\n' | '\t') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Applies a [`PromptResult`] produced by keyboard or mouse modal interaction.
pub(crate) fn apply_modal_result(
    app: &mut AppState,
    result: PromptResult,
    visible_height: usize,
) -> Flow {
    match result {
        PromptResult::None => Flow::Continue,
        PromptResult::Cancel => {
            app.modal = None;
            app.ui.mouse.cancel_gestures();
            Flow::Continue
        }
        PromptResult::Confirm(confirmed) => {
            app.ui.mouse.cancel_gestures();
            let Some(modal_obj) = app.modal.take() else {
                return Flow::Continue;
            };
            if let ModalState::Confirm(confirm) = modal_obj
                && confirmed
            {
                return execute_run_command(app, &confirm.expanded_command, &confirm.run_command);
            }
            Flow::Continue
        }
        PromptResult::OptionSelected(menu_action) => {
            app.modal = None;
            app.ui.mouse.cancel_gestures();
            app.apply_menu_action(menu_action);
            Flow::Continue
        }
        PromptResult::OptionChanged(menu_action) => {
            let prev_mouse = app.config.options.mouse;
            app.apply_menu_action(menu_action);
            if prev_mouse && !app.config.options.mouse {
                app.ui.mouse.cancel_gestures();
                if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                    menu.notice = Some(
                        crate::i18n::catalog(app.config.options.locale())
                            .options
                            .mouse_disabled_notice
                            .to_string(),
                    );
                }
            } else if matches!(menu_action, crate::options::MenuAction::ResetAll)
                && let Some(ModalState::OptionMenu(ref mut menu)) = app.modal
            {
                menu.notice = app
                    .ui
                    .status_message
                    .as_deref()
                    .map(sanitize_single_line_notice);
            }
            Flow::Continue
        }
        PromptResult::SaveConfig { path, minimal } => {
            app.save_config_to_toml(path.as_deref(), minimal);
            if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                menu.notice = app
                    .ui
                    .status_message
                    .as_deref()
                    .map(sanitize_single_line_notice);
            }
            Flow::Continue
        }
        PromptResult::Submit(text) => {
            app.ui.mouse.cancel_gestures();
            let Some(modal_obj) = app.modal.take() else {
                return Flow::Continue;
            };
            if !text.is_empty() && app.config.options.history_size > 0 {
                app.ui.history.add(&text);
                app.ui.history_dirty = true;
                app.save_history_if_writable();
            }
            match modal_obj {
                ModalState::OptionMenu(_) => {
                    app.toggle_option(&text);
                    Flow::Continue
                }
                ModalState::Confirm(_) | ModalState::ContextMenu(_) => Flow::Continue,
                ModalState::Prompt(prompt_obj) => match prompt_obj.kind {
                    PromptKind::Command => {
                        let parsed = ParsedCommand::parse(&text);
                        execute_parsed_command(app, parsed, visible_height)
                    }
                    PromptKind::SearchForward => {
                        execute_search(app, &text, SearchDirection::Forward, visible_height);
                        Flow::Continue
                    }
                    PromptKind::SearchBackward => {
                        execute_search(app, &text, SearchDirection::Backward, visible_height);
                        Flow::Continue
                    }
                    PromptKind::InteractiveMacro {
                        template,
                        answers,
                        run_command,
                        context,
                        ..
                    } => handle_interactive_macro_submit(
                        app,
                        &template,
                        answers,
                        &text,
                        run_command.as_deref(),
                        context,
                    ),
                },
            }
        }
    }
}

/// Dispatches a key event to the active modal overlay (`Prompt`, `OptionMenu`, `Confirm`, or `ContextMenu`).
fn handle_modal_key_event(
    app: &mut AppState,
    key: &crossterm::event::KeyEvent,
    visible_height: usize,
) -> Flow {
    if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
        return mouse::handle_context_menu_key_event(app, key, visible_height);
    }
    let Some(ref mut modal) = app.modal else {
        return Flow::Continue;
    };
    if let ModalState::OptionMenu(ref mut menu) = *modal {
        let (w, h) = app
            .ui
            .last_terminal_size
            .map_or((80, visible_height.max(24)), |(tw, th)| {
                (tw as usize, th as usize)
            });
        menu.set_viewport_rows(crate::options::OptionMenuState::drawer_list_rows(w, h));
    }
    let result = modal.handle_key(key, &mut app.ui.history);
    apply_modal_result(app, result, visible_height)
}

/// Applies a terminal event to the active view, reporting whether the app should exit.
///
/// Mouse events are routed to the focused pane. Prefer
/// [`handle_event_with_dimensions`], which knows the terminal size and can route
/// the wheel to whichever pane the pointer is over.
pub fn handle_event(event: &Event, app: &mut AppState, visible_height: usize) -> Flow {
    handle_event_outcome_impl(
        event,
        Instant::now(),
        1,
        None,
        None,
        None,
        app,
        visible_height,
        None,
    )
    .flow
}

/// Applies a terminal event to the active view using terminal dimensions to derive
/// pane geometry, so the visible height and mouse targeting match what is on screen.
pub fn handle_event_with_dimensions(
    event: &Event,
    app: &mut AppState,
    width: u16,
    height: u16,
) -> Flow {
    handle_event_outcome_with_dimensions(
        event,
        Instant::now(),
        1,
        None,
        None,
        None,
        app,
        width,
        height,
    )
    .flow
}

/// Internal packet dispatcher shared by the 32-event drain loop, the blocking `select!` arm,
/// and deterministic unit tests.
pub(crate) fn handle_packet_with_dimensions(
    packet: &crate::tty::input::InputPacket,
    app: &mut AppState,
    width: u16,
    height: u16,
    enforce_epoch: bool,
) -> EventOutcome {
    handle_event_outcome_with_dimensions(
        &packet.event,
        packet.observed_at,
        packet.count.max(1),
        packet.drag_bounds,
        enforce_epoch.then_some(packet.epoch),
        Some(packet.hit_revision),
        app,
        width,
        height,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_event_outcome_with_dimensions(
    event: &Event,
    observed_at: Instant,
    count: u8,
    drag_bounds: Option<crate::tty::input::DragRunBounds>,
    expected_epoch: Option<u64>,
    hit_revision: Option<u64>,
    app: &mut AppState,
    width: u16,
    height: u16,
) -> EventOutcome {
    let (eff_w, eff_h) = match event {
        Event::Resize(rw, rh) => (*rw, *rh),
        _ => (width, height),
    };
    let is_passive_pointer_motion = matches!(
        event,
        Event::Mouse(m)
            if matches!(
                m.kind,
                crossterm::event::MouseEventKind::Drag(_)
                    | crossterm::event::MouseEventKind::Moved
            )
    );
    if !is_passive_pointer_motion && !app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis) {
        app.sync_diff_layout_for_viewport(eff_w, eff_h);
    }
    let visible = app.active_view_visible_height(eff_w, eff_h);
    let outcome = handle_event_outcome_impl(
        event,
        observed_at,
        count,
        drag_bounds,
        expected_epoch,
        hit_revision,
        app,
        visible,
        Some((eff_w, eff_h)),
    );
    if !is_passive_pointer_motion && !app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis) {
        app.sync_diff_layout_for_viewport(eff_w, eff_h);
    }
    outcome
}

/// Shared event handling. `dimensions` carries the terminal size when known,
/// enabling pointer-accurate mouse routing; `None` falls back to the focused pane.
#[allow(clippy::too_many_arguments)]
fn handle_event_outcome_impl(
    event: &Event,
    observed_at: Instant,
    count: u8,
    drag_bounds: Option<crate::tty::input::DragRunBounds>,
    expected_epoch: Option<u64>,
    hit_revision: Option<u64>,
    app: &mut AppState,
    visible_height: usize,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    match event {
        Event::Key(key) => {
            // Key events repeat on release under the Kitty protocol; only act on press.
            if key.kind == KeyEventKind::Release {
                return EventOutcome::IGNORED;
            }
            // Plain Escape during an active split-divider or diff-selection drag cancels and consumes the key.
            if app.modal.is_none()
                && key.code == KeyCode::Esc
                && key.modifiers.is_empty()
                && (app.ui.mouse.divider_drag.is_some()
                    || app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved))
            {
                let had_guide = app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis);
                let had_sel_drag = app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved);
                app.ui.mouse.cancel_gestures();
                let cleared_sel = had_sel_drag
                    && app
                        .views
                        .diff_mut()
                        .is_some_and(crate::view::DiffView::clear_code_selection);
                return if had_guide || cleared_sel {
                    EventOutcome::immediate(Flow::Continue)
                } else {
                    EventOutcome::IGNORED
                };
            }
            // Any intervening keypress cancels an in-progress pointer gesture or click pair.
            let had_partial_sel_drag = app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved);
            app.ui.mouse.cancel_gestures();
            if had_partial_sel_drag && let Some(dv) = app.views.diff_mut() {
                dv.clear_code_selection();
            }

            // If a modal overlay (prompt, option menu, or confirmation) is active, intercept all key events.
            if app.modal.is_some() {
                app.ui.clear_pending_keymap();
                return EventOutcome::immediate_nav(handle_modal_key_event(
                    app,
                    key,
                    visible_height,
                ));
            }

            // Global quit via Ctrl-C
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                app.ui.clear_pending_keymap();
                return EventOutcome::immediate_nav(Flow::Quit);
            }

            // If user presses Escape while multi-key sequence is pending, cancel the pending sequence
            if key.code == KeyCode::Esc && !app.ui.pending_keys.is_empty() {
                app.ui.clear_pending_keymap();
                return EventOutcome::immediate_nav(Flow::Continue);
            }

            // Plain Escape with an active DiffView code selection clears it instead of closing the view.
            if key.code == KeyCode::Esc
                && key.modifiers.is_empty()
                && app.active_view() == Some(ViewKind::Diff)
                && app
                    .views
                    .diff_mut()
                    .is_some_and(crate::view::DiffView::clear_code_selection)
            {
                return EventOutcome::immediate(Flow::Continue);
            }

            let key_entry = Key::from(*key);
            EventOutcome::immediate_nav(feed_keymap_key(app, key_entry, visible_height))
        }

        Event::Resize(rw, rh) => {
            if app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved)
                && let Some(dv) = app.views.diff_mut()
            {
                dv.clear_code_selection();
            }
            app.ui.mouse.cancel_gestures();
            app.tasks.context_menu_task.cancel_and_invalidate();
            if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
                app.modal = None;
            }
            app.invalidate_presented_hits();
            if *rw > 0 && *rh > 0 {
                app.ui.last_terminal_size = Some((*rw, *rh));
                app.reconcile_split_viewports();
            }
            EventOutcome::immediate(Flow::Continue)
        }

        Event::FocusLost => {
            let had_guide = app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis);
            let had_active_diff_drag = app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved);
            let cleared_partial_sel = had_active_diff_drag
                && app
                    .views
                    .diff_mut()
                    .is_some_and(crate::view::DiffView::clear_code_selection);
            let mut menu_visual_changed = false;
            if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                let prev_hi = menu.active_highlight();
                menu.pressed_item_id = None;
                menu.hovered = None;
                if menu.active_highlight() != prev_hi {
                    menu_visual_changed = true;
                }
                if let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) =
                    menu.phase
                {
                    cfg.pressed_button = None;
                }
            }
            app.ui.mouse.cancel_gestures();
            if had_guide || cleared_partial_sel || menu_visual_changed {
                EventOutcome::immediate(Flow::Continue)
            } else {
                EventOutcome::IGNORED
            }
        }

        Event::Mouse(mouse) => mouse::handle_mouse_event(
            *mouse,
            observed_at,
            count,
            drag_bounds,
            expected_epoch,
            hit_revision,
            app,
            visible_height,
            dimensions,
        ),

        _ => EventOutcome::IGNORED,
    }
}
