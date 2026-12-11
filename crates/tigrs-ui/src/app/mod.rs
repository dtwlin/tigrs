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
pub mod render;
pub mod session_config;
pub mod tasks;
pub mod ui_session;
pub mod view_manager;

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

    /// Checks whether the application is in Read-Only Mode. If so, sets [`READ_ONLY_WARNING_MSG`]
    /// on the status bar, invalidates the screen, and returns `true` (indicating the action must be blocked).
    pub fn check_read_only_blocked(&mut self, _action_desc: &str) -> bool {
        if self.is_read_only() {
            self.ui.status_message = Some(READ_ONLY_WARNING_MSG.to_string());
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
        self.tasks.diff_task.cancel_in_flight();
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.views.open_diff(diff_view);
        self.views.set_maximized(maximized);
        self.invalidate_screen();
    }

    /// Opens `blob_view`, cancels speculative prefetch, applies `maximized`, and invalidates the screen.
    pub fn open_blob_view(&mut self, blob_view: BlobView, maximized: bool) {
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.views.open_blob(blob_view);
        self.views.set_maximized(maximized);
        self.invalidate_screen();
    }

    /// Returns `true` if `candidate` resolves inside the active repository's working tree or `.git` metadata directory,
    /// even when `candidate` or its parent directories do not yet exist on disk.
    #[must_use]
    pub fn is_path_inside_repo(&self, candidate: &std::path::Path) -> bool {
        let Some(ref eng) = self.engine else {
            return false;
        };
        let work_dir = eng.work_dir();
        let git_dir = &eng.info().git_dir;
        let work_canon = work_dir
            .canonicalize()
            .unwrap_or_else(|_| work_dir.to_path_buf());
        let git_canon = git_dir.canonicalize().unwrap_or_else(|_| git_dir.clone());

        let cand_canon = canonicalize_existing_prefix(candidate);
        if cand_canon.starts_with(&work_canon) || cand_canon.starts_with(&git_canon) {
            return true;
        }
        if candidate.is_relative() {
            let rel_to_work = canonicalize_existing_prefix(&work_dir.join(candidate));
            if rel_to_work.starts_with(&work_canon) || rel_to_work.starts_with(&git_canon) {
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
                self.apply_changes_rows();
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
            self.tasks.diff_task.cancel_in_flight();
        }
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
    }

    /// Synchronously reloads open history views (`MainView`, `LogView`) using the current
    /// [`ViewOptions::commit_order`] and [`SessionConfig::active_revwalk_spec`].
    pub fn reload_history_sync(&mut self) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let mut spec = self.config.active_revwalk_spec.clone().unwrap_or_default();
        spec.order = self.config.options.commit_order;
        let resolved_spec = match engine.resolve_spec_tips(spec) {
            Ok(resolved) => resolved,
            Err(err) => {
                self.ui.status_message = Some(format!("History reload failed: {err}"));
                return;
            }
        };

        self.cancel_in_flight_diff_and_prefetch();
        self.tasks.log_task.cancel_in_flight();

        if let Some(main) = self.views.main_mut() {
            main.clear_for_reload();
            let (_src, token) = CancellationToken::new();
            if let Ok(iter) = engine.stream_commits_spec(resolved_spec.clone(), Some(100), token) {
                for batch in iter.flatten() {
                    main.append_commits(batch);
                }
            }
            main.set_finished();
        }

        if self.views.log().is_some() {
            if self.is_view_on_stack(ViewKind::Log) {
                self.rebuild_log_view_from_order(&engine, &resolved_spec);
            } else {
                self.views.clear_view(ViewKind::Log);
            }
        }

        match self.split_views() {
            Some((ViewKind::Main, ViewKind::Diff)) => dispatch::sync_split_diff_if_open(self),
            Some((ViewKind::Log, ViewKind::Diff)) => {
                dispatch::sync_split_commit_diff_if_open(self, ViewKind::Log);
            }
            _ => {}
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

        self.tasks.log_task.cancel_in_flight();

        let branch = self.views.log().map_or_else(
            || {
                engine
                    .current_branch()
                    .unwrap_or_else(|_| "HEAD".to_string())
            },
            |l| l.branch_name().to_string(),
        );

        if self.tasks.log_task.has_sender() {
            let cached_refs = self
                .views
                .main()
                .map(MainView::ref_names_by_commit)
                .filter(|m| !m.is_empty());
            self.views.set_log(LogView::new(branch));
            if let (req_id, token, Some(worker_tx)) = self.tasks.log_task.begin_request() {
                let eng = engine.clone();
                let spec = resolved_spec.clone();
                tigrs_core::global_compute_pool().spawn(move || {
                    let refs_by_commit = cached_refs.unwrap_or_else(|| {
                        let refs_list = eng.list_refs().ok().unwrap_or_default();
                        let mut map: std::collections::HashMap<tigrs_git::ObjectId, Vec<String>> =
                            std::collections::HashMap::new();
                        for r in refs_list {
                            map.entry(r.commit_id).or_default().push(r.name);
                        }
                        map
                    });
                    let Ok(stream) = eng.stream_commits_spec(spec, Some(16), token.clone()) else {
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
                    if !batch.is_empty() && !token.is_cancelled() {
                        let _ = tigrs_core::send_or_yield(
                            &worker_tx,
                            LogWorkerResponse {
                                request_id: req_id,
                                diffs: batch,
                            },
                            &token,
                        );
                    }
                });
            }
            return;
        }

        // Synchronous path (used in headless unit tests without background worker channels).
        let mut log = LogView::new(branch);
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

    /// Applies an option menu entry activation, setting the status message and
    /// refreshing only the affected views.
    pub fn apply_menu_action(&mut self, action: crate::options::MenuAction) {
        use crate::options::{MenuAction, OptionEffect};

        let prev_order = self.config.options.commit_order;
        let (msg, effect) = self.config.options.apply_menu_action(action);
        if matches!(action, MenuAction::ResetAll) {
            self.config.options =
                std::mem::take(&mut self.config.options).with_capabilities(&self.config.caps);
            if let Some(ro_override) = self.config.cli_read_only_override {
                self.config.options.read_only = ro_override;
            }
        }
        self.sync_read_only_state();
        self.sync_history_size();
        if matches!(action, MenuAction::ResetAll) {
            self.apply_changes_rows();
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
        if self.config.options.commit_order != prev_order && effect != OptionEffect::ReloadHistory {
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
            self.ui.status_message = Some(READ_ONLY_WARNING_MSG.to_string());
            self.invalidate_screen();
            return;
        }

        self.config
            .options
            .write_into_config(&mut self.config.loaded_config);
        match self.config.loaded_config.save_to_path(
            &tigrs_core::Config::default(),
            &target_path,
            minimal,
        ) {
            Ok(count) => {
                self.config.saved_options_baseline = self.config.options.clone();
                self.config.config_file_path = Some(target_path.clone());
                let mode_str = if minimal { "modified" } else { "total" };
                self.ui.status_message = Some(format!(
                    "Saved {count} {mode_str} option(s) to {}",
                    target_path.display()
                ));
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
                let mut new_opts = ViewOptions::default();
                new_opts.apply_config(&cfg);
                new_opts = new_opts.with_capabilities(&self.config.caps);
                if let Some(ro_override) = self.config.cli_read_only_override {
                    new_opts.read_only = ro_override;
                }
                let _ = self.ui.keymap.apply_config(&cfg.keybindings);
                if self.views.help().is_some() {
                    self.views.set_help(HelpView::from_keymap(&self.ui.keymap));
                }
                let prev_order = self.config.options.commit_order;
                self.config.options = new_opts.clone();
                self.config.saved_options_baseline = new_opts;
                self.config.loaded_config = cfg;
                self.config.config_file_path = Some(target_path.clone());
                self.sync_read_only_state();
                self.sync_history_size();
                self.invalidate_screen();
                self.apply_changes_rows();
                self.ui.status_message = Some(format!(
                    "Sourced configuration from {}",
                    target_path.display()
                ));
                self.apply_option_effect(crate::options::OptionEffect::RefreshSyntax);
                if self.config.options.commit_order != prev_order {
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
        match self.config.options.toggle_by_name_with_effect(name) {
            Ok((msg, effect)) => {
                self.sync_read_only_state();
                self.sync_history_size();
                self.invalidate_screen();
                self.ui.status_message = Some(msg);
                self.apply_option_effect(effect);
            }
            Err(err) => {
                self.ui.status_message = Some(err);
            }
        }
    }

    /// Invokes `f` with a repository blob line provider closure if `self.engine` is present.
    pub(crate) fn with_blob_provider<R>(
        &self,
        f: impl FnOnce(Option<&dyn Fn(tigrs_git::ObjectId) -> Option<Arc<[Arc<str>]>>>) -> R,
    ) -> R {
        let fallback_path = self.views.diff().and_then(DiffView::worktree_fallback_path);
        with_engine_blob_provider(self.engine.as_ref(), fallback_path.as_deref(), f)
    }

    /// Invokes `f` with a repository blob line provider closure for `status_item` if `self.engine` is present.
    pub(crate) fn with_status_blob_provider<R>(
        &self,
        status_item: Option<&StatusItem>,
        f: impl FnOnce(Option<&dyn Fn(tigrs_git::ObjectId) -> Option<Arc<[Arc<str>]>>>) -> R,
    ) -> R {
        let worktree_fallback_path = status_item.and_then(|item| match item.section {
            tigrs_git::StatusSection::Unstaged
            | tigrs_git::StatusSection::Untracked
            | tigrs_git::StatusSection::Unmerged => Some(item.path.as_str()),
            tigrs_git::StatusSection::Staged => None,
        });
        with_engine_blob_provider(self.engine.as_ref(), worktree_fallback_path, f)
    }

    /// Returns the active [`crate::diff::DiffRenderKey`] for `self.config.options` and `self.config.caps`.
    #[inline]
    #[must_use]
    pub fn current_diff_render_key(&self) -> crate::diff::DiffRenderKey {
        crate::diff::DiffRenderKey::from_options(
            &self.config.options,
            self.config.caps.color_profile,
        )
    }

    /// Creates a new `DiffView` using current options, consulting `diff_document_cache` first
    /// to avoid repeating `syntect` highlighting and `word_diff` layout on visited/prefetched commits.
    pub fn create_diff_view(&self, diff: impl Into<Arc<tigrs_git::CommitDiff>>) -> DiffView {
        let diff_arc: Arc<tigrs_git::CommitDiff> = diff.into();
        let commit_id = diff_arc.commit_id;
        let render_key = self.current_diff_render_key();

        let cacheable_commit = !diff_arc.is_shallow
            && !commit_id.is_null()
            && commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind());

        if cacheable_commit
            && let Some((cached_doc, is_ext)) = self
                .tasks
                .diff_document_cache
                .borrow_mut()
                .get(commit_id, &render_key)
        {
            return DiffView::from_arc_and_document(
                diff_arc,
                cached_doc,
                None,
                is_ext,
                &self.config.options,
            );
        }

        let (doc, is_ext) = self.with_blob_provider(|provider| {
            DiffView::build_documents(&diff_arc, &self.config.options, &self.config.caps, provider)
        });
        let doc_arc = Arc::new(doc);

        if cacheable_commit {
            self.tasks.diff_document_cache.borrow_mut().insert(
                commit_id,
                render_key,
                Arc::clone(&doc_arc),
                is_ext,
            );
        }

        DiffView::from_arc_and_document(diff_arc, doc_arc, None, is_ext, &self.config.options)
    }

    /// Creates a new status `DiffView` using current options and repository blob provider.
    pub fn create_status_diff_view(
        &self,
        diff: impl Into<Arc<tigrs_git::CommitDiff>>,
        item: StatusItem,
    ) -> DiffView {
        let diff_arc: Arc<tigrs_git::CommitDiff> = diff.into();
        let (doc, is_ext) = self.with_status_blob_provider(Some(&item), |provider| {
            DiffView::build_documents(&diff_arc, &self.config.options, &self.config.caps, provider)
        });
        DiffView::from_arc_and_document(
            diff_arc,
            Arc::new(doc),
            Some(item),
            is_ext,
            &self.config.options,
        )
    }

    /// Rebuilds the structured diff document in the current diff view (if any)
    /// using updated view options (e.g. diff-presentation, diff-layout, diff-context),
    /// reusing `diff_document_cache` in `< 20 µs` when toggling back to a previously rendered key.
    pub fn refresh_diff_view(&mut self) {
        self.tasks.changes_diff_cache.clear();
        self.tasks.diff_task.cancel_in_flight();
        self.tasks.cancels.cancel_prefetch();
        self.tasks.cancels.changes_warmup_cancel.cancel();
        if let Some((_, _, ref mut req_id)) = self.tasks.pending_diff_target {
            *req_id = self.tasks.diff_task.active_request_id;
        }
        let render_key = self.current_diff_render_key();
        if let Some(diff_view) = self.views.diff_mut() {
            let fallback_path = diff_view.worktree_fallback_path();
            if diff_view.last_collapse_generated() != self.config.options.diff_collapse_generated {
                diff_view.sync_default_folds(&self.config.options);
            }
            if diff_view.has_custom_fold_or_hunk_state() {
                with_engine_blob_provider(
                    self.engine.as_ref(),
                    fallback_path.as_deref(),
                    |provider| {
                        diff_view.refresh_with_caps(
                            &self.config.options,
                            &self.config.caps,
                            provider,
                        );
                    },
                );
                return;
            }

            let commit_id = diff_view.commit_id();
            let is_commit_diff = diff_view.status_item().is_none()
                && !diff_view.diff_arc().is_shallow
                && !commit_id.is_null()
                && commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind());

            if is_commit_diff
                && let Some((cached_doc, is_ext)) = self
                    .tasks
                    .diff_document_cache
                    .borrow_mut()
                    .get(commit_id, &render_key)
            {
                diff_view.sync_default_folds(&self.config.options);
                diff_view.refresh_with_document(cached_doc, is_ext);
                return;
            }

            let diff_arc = Arc::clone(diff_view.diff_arc());
            let (new_doc, is_ext) = with_engine_blob_provider(
                self.engine.as_ref(),
                fallback_path.as_deref(),
                |provider| {
                    DiffView::build_documents(
                        &diff_arc,
                        &self.config.options,
                        &self.config.caps,
                        provider,
                    )
                },
            );
            let doc_arc = Arc::new(new_doc);
            if is_commit_diff {
                self.tasks.diff_document_cache.borrow_mut().insert(
                    commit_id,
                    render_key,
                    Arc::clone(&doc_arc),
                    is_ext,
                );
            }
            diff_view.sync_default_folds(&self.config.options);
            diff_view.refresh_with_document(doc_arc, is_ext);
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

        let Some(main) = self.views.main_mut() else {
            return false;
        };
        if main.changes() == rows.as_slice() {
            return false;
        }
        main.set_changes(rows);
        true
    }

    /// Pushes a view kind onto the stack.
    pub fn push_view(&mut self, kind: ViewKind) {
        self.tasks.pending_speculative_prefetch = None;
        self.tasks.cancels.cancel_prefetch();
        self.views.push_view(kind);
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
                    let right_w = compute_split_secondary(
                        avail_w,
                        self.config.options.split_view_width,
                        VSPLIT_MIN_PANE_WIDTH,
                    );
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
                    let bottom_h = compute_split_secondary(
                        height,
                        self.config.options.split_view_height,
                        HSPLIT_MIN_PANE_HEIGHT,
                    );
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

        // 1. Commit & Head (prioritize active view first)
        if let Some(id) = self
            .active_view()
            .and_then(|k| self.view_ref(k))
            .and_then(View::selected_commit_id)
        {
            ctx.commit = Some(id.to_string());
        } else if let Some(diff) = self.views.diff() {
            ctx.commit = Some(diff.commit_id().to_string());
        } else if let Some(main) = self.views.main() {
            if let Some(c) = main.selected_commit() {
                ctx.commit = Some(c.id.to_string());
            }
        } else if let Some(blame) = self.views.blame()
            && let Some(l) = blame.selected_line()
        {
            ctx.commit = Some(l.commit_id.to_string());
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
        }

        // 2. Blob
        if let Some(blob) = self.views.blob() {
            ctx.blob = Some(blob.blob_oid().to_string());
        }

        // 3. File, Directory & Line (prioritize active view via polymorphic View::populate_macro_context,
        //    falling back to open background views if the active view doesn't supply file context)
        let mut populated_from_active = false;
        if let Some(active_kind) = self.active_view()
            && matches!(
                active_kind,
                ViewKind::Status
                    | ViewKind::Tree
                    | ViewKind::Blame
                    | ViewKind::Blob
                    | ViewKind::Diff
            )
            && let Some(v) = self.view_ref(active_kind)
        {
            v.populate_macro_context(&mut ctx);
            populated_from_active = true;
        }

        if !populated_from_active {
            for fallback_kind in [
                ViewKind::Diff,
                ViewKind::Status,
                ViewKind::Tree,
                ViewKind::Blame,
                ViewKind::Blob,
            ] {
                if let Some(v) = self.view_ref(fallback_kind) {
                    v.populate_macro_context(&mut ctx);
                    break;
                }
            }
        }

        ctx
    }

    /// Constructs a new `AppState` configured with `engine` and optional `config`.
    #[must_use]
    pub fn with_engine_and_config(
        mut engine: Option<GitEngine>,
        config: Option<&tigrs_core::Config>,
    ) -> Self {
        let mut options = ViewOptions::default();
        let mut keymap = KeymapEngine::default();
        let mut keymap_warnings = Vec::new();
        let cli_read_only_override = config.and_then(|c| c.cli_read_only_override);
        if let Some(cfg) = config {
            options.apply_config(cfg);
            keymap_warnings = keymap.apply_config(&cfg.keybindings);
        }
        if let Some(ro_override) = cli_read_only_override {
            options.read_only = ro_override;
        }
        if let Some(ref mut eng) = engine {
            let effective_ro = options.read_only || eng.is_read_only();
            options.read_only = effective_ro;
            eng.set_read_only(effective_ro);
            eng.set_memory_profile(options.memory_profile);
        }
        // A TUI cannot print to stderr without corrupting the screen, so bad
        // config is reported through the status line instead.
        let status_message = keymap_warnings.first().map(|first| {
            let extra = keymap_warnings.len() - 1;
            if extra == 0 {
                format!("Config warning: {first}")
            } else {
                format!("Config warning: {first} (+{extra} more)")
            }
        });
        let saved_options_baseline = options.clone();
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

/// Invokes `f` with a repository blob line provider closure when `engine` is present,
/// allowing callers to hold `&mut app.views` across the callback via split struct borrows.
pub(crate) fn with_engine_blob_provider<R>(
    engine: Option<&GitEngine>,
    worktree_fallback_path: Option<&str>,
    f: impl FnOnce(Option<&dyn Fn(tigrs_git::ObjectId) -> Option<Arc<[Arc<str>]>>>) -> R,
) -> R {
    if let Some(engine) = engine {
        let provider = |oid: tigrs_git::ObjectId| -> Option<Arc<[Arc<str>]>> {
            resolve_blob_lines_with_worktree_fallback(engine, worktree_fallback_path, oid)
        };
        f(Some(&provider))
    } else {
        f(None)
    }
}

/// Canonicalizes the longest existing ancestor prefix of `path` and appends
/// any remaining non-existent path components, normalizing `.` and `..`.
fn canonicalize_existing_prefix(path: &std::path::Path) -> std::path::PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut cur: &std::path::Path = &abs;
    let mut tail = Vec::new();
    loop {
        if let Ok(canon) = cur.canonicalize() {
            let mut result = canon;
            for comp in tail.into_iter().rev() {
                match comp {
                    std::path::Component::Normal(c) => result.push(c),
                    std::path::Component::ParentDir => {
                        let _ = result.pop();
                    }
                    _ => {}
                }
            }
            return result;
        }
        if let Some(parent) = cur.parent()
            && parent != cur
        {
            if let Some(comp) = cur.components().next_back() {
                tail.push(comp);
            }
            cur = parent;
        } else {
            return abs;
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

fn run_standalone_view(app: AppState, cancel_source: &CancellationSource) -> Result<()> {
    let never_rx = crossbeam_channel::never::<Vec<CommitSummary>>();
    run_app_with_state(app, &never_rx, cancel_source)
}

/// Runs the interactive main view application loop until the user exits.
pub fn run_app(
    main_view: MainView,
    commit_rx: &Receiver<Vec<CommitSummary>>,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    run_app_with_spec(
        main_view,
        commit_rx,
        cancel_source,
        engine,
        config,
        None,
        None,
    )
}

/// Runs the interactive main view application loop, retaining `active_spec` so runtime
/// `commit-order` changes preserve the initial revision range and pathspecs, and cancelling
/// `initial_walk_cancel` immediately if the user reloads history before startup streaming finishes.
pub fn run_app_with_spec(
    main_view: MainView,
    commit_rx: &Receiver<Vec<CommitSummary>>,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
    active_spec: Option<tigrs_git::RevwalkSpec>,
    initial_walk_cancel: Option<CancellationSource>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.config.active_revwalk_spec = active_spec;
    app.tasks.history_reload_cancel = initial_walk_cancel;
    app.views.open_main(main_view);
    run_app_with_state(app, commit_rx, cancel_source)
}

/// Runs the interactive standalone diff view loop for a single commit.
pub fn run_diff_app(
    diff_view: DiffView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.config.caps = crate::term_cap::TerminalCapabilities::detect();
    app.config.options = app.config.options.with_capabilities(&app.config.caps);
    app.views.open_diff(diff_view);
    app.refresh_diff_view();
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone status view loop for working tree inspection.
pub fn run_status_app(
    status_view: StatusView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_status(status_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone tree view loop for repository directory inspection.
pub fn run_tree_app(
    tree_view: TreeView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_tree(tree_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone blob view loop for inspecting file content.
pub fn run_blob_app(
    blob_view: BlobView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_blob(blob_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone blame view loop for inspecting file annotations.
pub fn run_blame_app(
    blame_view: BlameView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_blame(blame_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone references view loop.
pub fn run_refs_app(
    refs_view: RefsView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_refs(refs_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone stash view loop.
pub fn run_stash_app(
    stash_view: StashView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_stash(stash_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone reflog view loop.
pub fn run_reflog_app(
    reflog_view: ReflogView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_reflog(reflog_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone log view loop.
pub fn run_log_app(
    log_view: LogView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    run_log_app_with_spec(log_view, cancel_source, engine, config, None)
}

/// Runs the interactive standalone log view loop while preserving `active_spec` across
/// runtime `commit-order` changes and switches to `MainView`.
pub fn run_log_app_with_spec(
    log_view: LogView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
    active_spec: Option<tigrs_git::RevwalkSpec>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.config.active_revwalk_spec = active_spec;
    app.views.open_log(log_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone grep view loop.
pub fn run_grep_app(
    grep_view: GrepView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_grep(grep_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone help view loop.
pub fn run_help_app(
    help_view: HelpView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_help(help_view);
    run_standalone_view(app, cancel_source)
}

/// Runs the interactive standalone pager view loop.
pub fn run_pager_app(
    pager_view: PagerView,
    cancel_source: &CancellationSource,
    engine: Option<GitEngine>,
    config: Option<&tigrs_core::Config>,
) -> Result<()> {
    let mut app = AppState::with_engine_and_config(engine, config);
    app.views.open_pager(pager_view);
    run_standalone_view(app, cancel_source)
}

/// The terminal-side collaborators the event loop needs when an event turns
/// into a child-process handover (`!` commands and `e`/`edit`).
struct TerminalContext<'a> {
    tty: &'a mut TtyController,
    input_reader: &'a crate::tty::InputReader,
    signals: &'a SignalCoordinator,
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

    if app.config.options.mouse != tty.is_mouse_enabled() {
        let _ = tty.set_mouse_capture(app.config.options.mouse);
    }

    if app.ui.pending_suspend {
        app.ui.pending_suspend = false;
        if let Err(err) = tty.suspend_for_job_control(input_reader) {
            app.ui.status_message = Some(format!("Suspend failed: {err}"));
        }
        after_handover(tty, signals, (width, height));
        app.invalidate_screen();
        *needs_render = true;
    }

    if let Some((cmd_line, run_cmd)) = app.ui.pending_handover.take() {
        let mut shell_cmd = commands::build_shell_command(&cmd_line);
        if let Err(err) = commands::harden_external_command(app, &mut shell_cmd) {
            app.ui.status_message = Some(format!("Command blocked: {err}"));
            return Flow::Continue;
        }
        let mut guard = match crate::tty::TtyHandoverGuard::enter(tty, Some(input_reader)) {
            Ok(g) => g,
            Err(err) => {
                app.ui.status_message = Some(format!("Handover error: {err}"));
                return Flow::Continue;
            }
        };
        let res = guard.execute_command(shell_cmd);
        if res.is_ok() && run_cmd.flags.contains(RunFlags::EXIT) {
            guard.disarm();
            drop(guard);
            cancel_source.cancel();
            return Flow::Quit;
        }
        let _ = guard.reclaim();
        drop(guard);
        after_handover(tty, signals, (width, height));

        let is_status = app.active_view() == Some(ViewKind::Status);
        let mut status_report = None;
        if let Some(ref mut eng) = app.engine {
            let _ = eng.purge_worktree_caches();
            if is_status {
                let (_src, token) = CancellationToken::new();
                status_report = eng.load_status(&token).ok();
            }
        }
        if let Some(report) = status_report {
            let old_cursor = app.views.status().map_or(0, StatusView::cursor_index);
            let visible = app.active_view_visible_height(*width, *height);
            let mut new_status = StatusView::new(report);
            new_status.set_cursor(old_cursor, visible);
            app.views.set_status(new_status);
        }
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
        if tty.is_piped() {
            app.ui.status_message = Some("Cannot open editor in piped mode".to_string());
            return Flow::Continue;
        }

        let mut guard = match crate::tty::TtyHandoverGuard::enter(tty, Some(input_reader)) {
            Ok(g) => g,
            Err(err) => {
                app.ui.status_message = Some(format!("Handover error: {err}"));
                return Flow::Continue;
            }
        };

        let mut cmd = commands::build_shell_command(&inv.command_line);
        if let Err(err) = commands::harden_external_command(app, &mut cmd) {
            let _ = guard.reclaim();
            drop(guard);
            after_handover(tty, signals, (width, height));
            app.ui.status_message = Some(format!("Editor blocked: {err}"));
            *needs_render = true;
            return Flow::Continue;
        }

        let res = guard.execute_command(cmd);
        let _ = guard.reclaim();
        drop(guard);
        after_handover(tty, signals, (width, height));

        refresh_after_editor(app, (*width, *height));
        *needs_render = true;

        match res {
            Ok(status) => {
                if !status.success() {
                    if inv.used_line_number {
                        app.config.editor_line_number_disabled = true;
                        app.ui.status_message = Some(
                            "Editor failed; line numbers disabled for this session (set editor-line-number = no to persist)".to_string(),
                        );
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

fn process_ui_event(
    event: &crossterm::event::Event,
    app: &mut AppState,
    term: &mut TerminalContext<'_>,
    cancel_source: &CancellationSource,
    (width, height): (&mut u16, &mut u16),
    needs_render: &mut bool,
) -> Flow {
    match handle_event_with_dimensions(event, app, *width, *height) {
        Flow::Quit => {
            cancel_source.cancel();
            return Flow::Quit;
        }
        Flow::Continue => *needs_render = true,
    }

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
    signals.drain();
    if let Ok((w, h)) = tty.size() {
        *width = w;
        *height = h;
    }
}
fn refresh_after_editor(app: &mut AppState, (width, height): (u16, u16)) {
    let visible = app.active_view_visible_height(width, height);
    if let Some(ref mut eng) = app.engine {
        let _ = eng.purge_worktree_caches();
    }

    match app.active_view() {
        Some(ViewKind::Status) => {
            if let Some(ref eng) = app.engine {
                let (_src, token) = CancellationToken::new();
                if let Ok(report) = eng.load_status(&token) {
                    let old_cursor = app.views.status().map_or(0, StatusView::cursor_index);
                    let mut new_status = StatusView::new(report);
                    new_status.set_cursor(old_cursor, visible);
                    app.views.set_status(new_status);
                }
            }
        }
        Some(ViewKind::Diff) => {
            if let Some(eng) = app.engine.clone() {
                let status_item = app.views.diff().and_then(|d| d.status_item().cloned());
                if let Some(item) = status_item
                    && let Ok(diff_data) = eng.compute_status_item_diff(&item)
                {
                    let old_cursor = app.views.diff().map_or(0, DiffView::cursor_index);
                    let mut new_diff = app.create_status_diff_view(diff_data, item);
                    new_diff.set_cursor(old_cursor, visible);
                    app.views.set_diff(new_diff);
                }
            }
        }
        Some(ViewKind::Blame) => {
            let blame_info = app
                .views
                .blame()
                .map(|b| (b.commit_oid(), b.path().to_string(), b.cursor()));
            if let (Some((commit_id, path, cursor)), Some(eng)) = (blame_info, &app.engine)
                && let Ok(res) = eng.blame_file(commit_id, &path)
            {
                let mut bv = BlameView::from_result_with_options(res, &app.config.options);
                bv.set_cursor(cursor, visible);
                app.views.set_blame(bv);
            }
        }
        Some(ViewKind::Blob) => {
            let blob_info = app
                .views
                .blob()
                .map(|b| (b.commit_oid(), b.path().to_string(), b.cursor()));
            if let (Some((commit_oid, path, cursor)), Some(eng)) = (blob_info, &app.engine)
                && let Ok(blob) = eng.read_blob_at_commit_path(commit_oid, &path)
            {
                let mut bv = BlobView::new_with_options(commit_oid, blob, &app.config.options);
                bv.set_cursor(cursor, visible);
                app.views.set_blob(bv);
            }
        }
        _ => {}
    }

    if app.active_view() != Some(ViewKind::Status)
        && let Some(status) = app.views.status_mut()
        && let Some(ref eng) = app.engine
    {
        let (_src, token) = CancellationToken::new();
        if let Ok(report) = eng.load_status(&token) {
            status.refresh(report);
        }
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

/// Spawns a background worktree status scan feeding the main view's changes rows.
///
/// The scan never runs on the startup path: it stats the whole worktree and
/// would delay time-to-first-frame, so results are folded in after the first
/// paint and on subsequent filesystem events.
fn spawn_changes_scan(
    engine: &GitEngine,
    tx: &Sender<tigrs_git::StatusReport>,
    token: CancellationToken,
) {
    let eng = engine.clone();
    let tx = tx.clone();
    tigrs_core::global_compute_pool().spawn(move || {
        if token.is_cancelled() {
            return;
        }
        if let Ok(report) = eng.load_status(&token) {
            if token.is_cancelled() {
                return;
            }
            // A full channel means a newer scan is already queued; dropping
            // this result is correct, not an error.
            let _ = tx.try_send(report);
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
    let input_reader = crate::tty::InputReader::spawn();
    let input_rx = input_reader.receiver();
    let (mut width, mut height) = tty.size()?;

    app.config.caps = crate::term_cap::TerminalCapabilities::detect();
    app.config.options = app.config.options.with_capabilities(&app.config.caps);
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

    // Capacity of one: filesystem event bursts collapse into a single pending
    // scan result instead of queueing up stale ones.
    let (changes_tx, changes_rx) = bounded::<tigrs_git::StatusReport>(1);
    let mut post_paint_init_done = false;
    let mut watcher_debounce = Debounce::new(WATCHER_DEBOUNCE_INTERVAL);
    let mut last_input_at: Option<Instant> = None;
    let never_commit_rx = crossbeam_channel::never::<Vec<CommitSummary>>();
    let never_refs_rx = crossbeam_channel::never::<RefsWorkerResponse>();
    let never_changes_rx = crossbeam_channel::never::<tigrs_git::StatusReport>();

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

    let exit_res: Result<()> = loop {
        if cancel_source.is_cancelled() {
            break Ok(());
        }

        // Drain any pending input events with highest priority before rendering or waiting,
        // coalescing repeated diff/syntax rebuilds (e.g., holding `]` or `[`) into a single
        // rebuild per frame and capping the batch so continuous key-repeat bursts never starve rendering.
        app.ui.defer_view_refresh = true;
        let mut drained_events = 0usize;
        while drained_events < 32
            && let Ok(event) = input_rx.try_recv()
        {
            drained_events += 1;
            last_input_at = Some(Instant::now());
            pending_input_render = true;
            if process_ui_event(
                &event,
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
            let mut spec = app.config.active_revwalk_spec.clone().unwrap_or_default();
            spec.order = app.config.options.commit_order;
            match engine.resolve_spec_tips(spec) {
                Ok(resolved_spec) => {
                    if let Some(ref prev_cancel) = app.tasks.history_reload_cancel {
                        prev_cancel.cancel();
                    }
                    app.cancel_in_flight_diff_and_prefetch();
                    app.tasks.log_task.cancel_in_flight();

                    if let Some(main) = app.views.main_mut() {
                        main.clear_for_reload();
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
        if tty.screen_generation() != painted_generation {
            painted_generation = tty.screen_generation();
            app.invalidate_screen();
            needs_render = true;
        }

        // The first frame that actually carries content bypasses the coalescing
        // cap; it is the frame the user perceives as startup latency.
        if needs_render && tty.is_active() {
            let has_content = app
                .active_view()
                .and_then(|k| app.view_ref(k))
                .is_some_and(View::has_content);

            let first_content = !painted_content && has_content;
            let cap_elapsed = !is_streaming || last_render.elapsed() >= FRAME_INTERVAL;

            if first_content || pending_input_render || cap_elapsed {
                if let Err(err) =
                    render_active(&app, tty.writer(), width, height).and_then(|()| tty.flush())
                {
                    if let tigrs_core::TigError::Io(ref io_err) = err
                        && (io_err.kind() == std::io::ErrorKind::BrokenPipe
                            || io_err.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()))
                    {
                        cancel_source.cancel();
                        break Ok(());
                    }
                    break Err(err);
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
                        let _ = tigrs_core::send_or_yield(
                            &tx,
                            RefsWorkerResponse {
                                request_id: req_id,
                                refs,
                            },
                            &token,
                        );
                    }
                });
            }
            if app.tasks.changes_report.is_none() {
                let token = app.tasks.cancels.reset_status();
                spawn_changes_scan(eng, &changes_tx, token);
            }
        }
        let watcher_rx = watcher
            .as_ref()
            .map_or(&never_watcher_rx, tigrs_git::RepoWatcher::receiver);
        let panic_rx = tigrs_core::global_compute_pool().panic_receiver();

        // If a repaint is still owed, wake when the frame budget expires.
        // Otherwise block until one of the sources produces something.
        let mut wait = if needs_render {
            FRAME_INTERVAL.saturating_sub(last_render.elapsed())
        } else {
            IDLE_WAIT
        };

        if let Some(ref amb) = app.ui.pending_ambiguous {
            let remaining = amb.deadline.saturating_duration_since(Instant::now());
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
                if let (Some(engine), Some(tx)) = (&app.engine, &app.tasks.diff_task.tx) {
                    let eng = engine.clone();
                    let worker_tx = tx.clone();
                    let opts = app.config.options.clone();
                    let caps = app.config.caps.clone();
                    let render_key = app.current_diff_render_key();
                    let generation = engine.generation();
                    let changes_items = match &target {
                        DiffRequestTarget::Changes(kind) => {
                            app.tasks.changes_report.as_ref().map(|r| {
                                let (sec, slice) = match kind {
                                    ChangesKind::Untracked => {
                                        (tigrs_git::StatusSection::Untracked, r.untracked.clone())
                                    }
                                    ChangesKind::Unstaged => {
                                        (tigrs_git::StatusSection::Unstaged, r.unstaged.clone())
                                    }
                                    ChangesKind::Staged => {
                                        (tigrs_git::StatusSection::Staged, r.staged.clone())
                                    }
                                };
                                (*kind, sec, slice)
                            })
                        }
                        DiffRequestTarget::Commit(_) | DiffRequestTarget::StatusItem(_) => None,
                    };
                    let token = app.tasks.diff_task.reset_cancel();
                    tigrs_core::global_compute_pool().spawn(move || {
                        if token.is_cancelled() {
                            return;
                        }
                        let res = match &target {
                            DiffRequestTarget::Commit(oid) => {
                                eng.compute_commit_diff_cancellable(*oid, &token)
                            }
                            DiffRequestTarget::Changes(_kind) => {
                                let Some((_, sec, items)) = changes_items else {
                                    return;
                                };
                                eng.compute_status_section_diff_cancellable(sec, &items, &token)
                                    .map(Arc::new)
                            }
                            DiffRequestTarget::StatusItem(item) => eng
                                .compute_status_item_diff_cancellable(item, &token)
                                .map(Arc::new),
                        };
                        if token.is_cancelled() {
                            return;
                        }
                        let status_item_opt = match &target {
                            DiffRequestTarget::StatusItem(item) => Some(item.clone()),
                            _ => None,
                        };
                        let worktree_fallback_path = match &target {
                            DiffRequestTarget::StatusItem(item) => match item.section {
                                tigrs_git::StatusSection::Unstaged
                                | tigrs_git::StatusSection::Untracked
                                | tigrs_git::StatusSection::Unmerged => Some(item.path.as_str()),
                                tigrs_git::StatusSection::Staged => None,
                            },
                            _ => None,
                        };
                        let precomputed_view = if let Ok(ref diff_data) = res {
                            let blob_provider = |oid: tigrs_git::ObjectId| {
                                resolve_blob_lines_with_worktree_fallback(
                                    &eng,
                                    worktree_fallback_path,
                                    oid,
                                )
                            };
                            DiffView::new_cancellable_with_caps(
                                Arc::clone(diff_data),
                                status_item_opt,
                                &opts,
                                Some(&caps),
                                Some(&blob_provider),
                                &token,
                            )
                        } else {
                            None
                        };
                        if token.is_cancelled() {
                            return;
                        }
                        let _ = tigrs_core::send_or_yield(
                            &worker_tx,
                            DiffWorkerResponse {
                                target,
                                render_key: Some(render_key),
                                is_prefetch: false,
                                generation,
                                request_id: req_id,
                                result: res,
                                precomputed_view,
                            },
                            &token,
                        );
                    });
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
                spawn_changes_scan(eng, &changes_tx, token);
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
                    let opts = app.config.options.clone();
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
                    needs_render |= on_diff_result(&mut app, resp);
                }
            },

            recv(prefetch_rx) -> msg => {
                if let Ok(resp) = msg {
                    needs_render |= on_diff_result(&mut app, resp);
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

            recv(eff_changes_rx) -> msg => {
                if let Ok(report) = msg {
                    needs_render |= on_changes_result(&mut app, report, width, height);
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
                    if app.is_view_visible(ViewKind::Main) {
                        needs_render = true;
                    }
                }
                if pending_split_sync_after_reload {
                    pending_split_sync_after_reload = false;
                    if app.split_views() == Some((ViewKind::Main, ViewKind::Diff)) {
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
                    if pending_split_sync_after_reload {
                        pending_split_sync_after_reload = false;
                        if app.split_views() == Some((ViewKind::Main, ViewKind::Diff)) {
                            dispatch::sync_split_diff_if_open(&mut app);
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
                            Ok(Flow::Continue) => needs_render = true,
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
                if let Ok(event) = msg {
                    last_input_at = Some(Instant::now());
                    pending_input_render = true;
                    if process_ui_event(
                        &event,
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

/// Resolves blob lines by OID, falling back to the worktree file when `oid` is
/// all-zeros (representing an unstaged, untracked, or unmerged working-tree file).
fn resolve_blob_lines_with_worktree_fallback(
    engine: &GitEngine,
    worktree_fallback_path: Option<&str>,
    oid: tigrs_git::ObjectId,
) -> Option<Arc<[Arc<str>]>> {
    if oid.is_null() {
        return worktree_fallback_path
            .and_then(|path| engine.read_worktree_raw_lines(path).ok())
            .filter(|lines| !lines.is_empty());
    }
    engine
        .read_blob_raw_lines(oid)
        .ok()
        .filter(|lines| !lines.is_empty())
}

fn on_diff_result(app: &mut AppState, resp: DiffWorkerResponse) -> bool {
    let is_worktree_target = matches!(
        resp.target,
        DiffRequestTarget::Changes(_) | DiffRequestTarget::StatusItem(_)
    );
    if is_worktree_target
        && app
            .engine
            .as_ref()
            .is_some_and(|eng| eng.generation() != resp.generation)
    {
        return false;
    }

    let current_key = app.current_diff_render_key();
    match &resp.target {
        DiffRequestTarget::Commit(commit_id) => {
            if let (Some(render_key), Some(view)) = (&resp.render_key, &resp.precomputed_view)
                && view.status_item().is_none()
                && !view.diff_arc().is_shallow
                && !commit_id.is_null()
                && *commit_id != tigrs_git::ObjectId::empty_tree(commit_id.kind())
            {
                app.tasks.diff_document_cache.borrow_mut().insert(
                    *commit_id,
                    render_key.clone(),
                    Arc::clone(view.document_arc()),
                    view.is_external_formatter(),
                );
            }
        }
        DiffRequestTarget::Changes(kind) => {
            if let (Ok(diff_data), Some(view)) = (&resp.result, &resp.precomputed_view)
                && resp.render_key.as_ref() == Some(&current_key)
            {
                app.tasks.changes_diff_cache.put(
                    (*kind, resp.generation),
                    (Arc::clone(diff_data), view.clone()),
                );
            }
        }
        DiffRequestTarget::StatusItem(item) => {
            if let (Some(render_key), Some(view)) = (&resp.render_key, &resp.precomputed_view) {
                app.tasks.status_item_diff_cache.put(
                    (item.clone(), resp.generation, render_key.clone()),
                    view.clone(),
                );
            }
        }
    }
    if resp.is_prefetch {
        return false;
    }
    if !app.views.stack_contains(ViewKind::Diff) || !app.tasks.diff_task.is_current(resp.request_id)
    {
        return false;
    }
    let prev_scope = app.active_keymap_scope();
    if let Some(view) = resp.precomputed_view
        && resp.render_key.as_ref() == Some(&current_key)
    {
        app.views.set_diff(view);
        if app.active_keymap_scope() != prev_scope {
            app.ui.clear_pending_keymap();
        }
        return true;
    }
    let changed = match resp.result {
        Ok(diff_data) => {
            let view = match resp.target {
                DiffRequestTarget::StatusItem(item) => {
                    let v = app.create_status_diff_view(Arc::clone(&diff_data), item.clone());
                    app.tasks.status_item_diff_cache.put(
                        (item, resp.generation, app.current_diff_render_key()),
                        v.clone(),
                    );
                    v
                }
                DiffRequestTarget::Changes(kind) => {
                    let v = app.create_diff_view(Arc::clone(&diff_data));
                    app.tasks
                        .changes_diff_cache
                        .put((kind, resp.generation), (diff_data, v.clone()));
                    v
                }
                DiffRequestTarget::Commit(_) => app.create_diff_view(Arc::clone(&diff_data)),
            };
            app.views.set_diff(view);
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
        main.set_ref_badges(&resp.refs);
        return true;
    }
    false
}

fn on_log_batch(app: &mut AppState, resp: LogWorkerResponse) -> bool {
    if app.tasks.log_task.is_current(resp.request_id)
        && let Some(log) = app.views.log_mut()
    {
        let was_empty = log.is_empty();
        for (diff, refs) in resp.diffs {
            log.fill_commit_diff(&diff, refs.as_deref());
        }
        let now_non_empty = !log.is_empty();
        if was_empty && now_non_empty && app.split_views() == Some((ViewKind::Log, ViewKind::Diff))
        {
            dispatch::sync_split_commit_diff_if_open(app, ViewKind::Log);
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
            app.ui.clear_pending_keymap();
            app.invalidate_screen();
            app.ui.status_message = Some(format!("Found {count} grep matches for '{clean_pat}'"));
        }
        Err(tigrs_core::TigError::Cancelled) => return false,
        Err(err) => {
            app.ui.status_message = Some(format!("Grep failed: {err}"));
        }
    }
    true
}

fn on_refresh_result(app: &mut AppState, resp: RefreshWorkerResponse) -> bool {
    if !app.tasks.refresh_task.is_current(resp.request_id) {
        return false;
    }
    let prev_scope = app.active_keymap_scope();
    match resp.payload {
        RefreshWorkerPayload::Status {
            report: Ok(report),
            old_cursor,
            visible_height,
        } => {
            app.tasks.changes_report = Some(report.clone());
            let _ = app.apply_changes_rows();
            if app.views.status().is_some() {
                let mut new_status = StatusView::new(report);
                new_status.set_cursor(old_cursor, visible_height);
                app.views.set_status(new_status);
            }
            dispatch::sync_split_status_diff_if_open_force(app, true);
            app.ui.status_message = Some("Refreshed".to_string());
        }
        RefreshWorkerPayload::Refs(Ok(refs)) => {
            if app.views.refs().is_some() {
                app.views.set_refs(RefsView::new(refs));
            }
            app.ui.status_message = Some("Refreshed".to_string());
        }
        RefreshWorkerPayload::Stash(Ok(stashes)) => {
            if app.views.stash().is_some() {
                app.views.set_stash(StashView::new(stashes));
            }
            app.ui.status_message = Some("Refreshed".to_string());
        }
        RefreshWorkerPayload::General(Ok(report)) => {
            app.tasks.changes_report = Some(report);
            let _ = app.apply_changes_rows();
            app.refresh_diff_view();
            app.ui.status_message = Some("Refreshed".to_string());
        }
        RefreshWorkerPayload::Status {
            report: Err(tigrs_core::TigError::Cancelled),
            ..
        }
        | RefreshWorkerPayload::Refs(Err(tigrs_core::TigError::Cancelled))
        | RefreshWorkerPayload::Stash(Err(tigrs_core::TigError::Cancelled))
        | RefreshWorkerPayload::General(Err(tigrs_core::TigError::Cancelled)) => {
            return false;
        }
        RefreshWorkerPayload::Status {
            report: Err(err), ..
        }
        | RefreshWorkerPayload::Refs(Err(err))
        | RefreshWorkerPayload::Stash(Err(err))
        | RefreshWorkerPayload::General(Err(err)) => {
            app.ui.status_message = Some(format!("Refresh failed: {err}"));
        }
    }
    if app.active_keymap_scope() != prev_scope {
        app.ui.clear_pending_keymap();
    }
    app.invalidate_screen();
    true
}

fn on_changes_result(
    app: &mut AppState,
    report: tigrs_git::StatusReport,
    width: u16,
    height: u16,
) -> bool {
    let prev_scope = app.active_keymap_scope();
    let mut needs_render = false;
    if let Some(ref eng) = app.engine {
        let generation = eng.generation();
        app.tasks.retain_generation(generation);
    } else {
        app.tasks.changes_diff_cache.clear();
        app.tasks.status_item_diff_cache.clear();
    }
    let mut sections_to_warm = Vec::with_capacity(3);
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
            sections_to_warm.push((
                ChangesKind::Untracked,
                tigrs_git::StatusSection::Untracked,
                report.untracked.clone(),
            ));
        }
        if !report.unstaged.is_empty()
            && !app
                .tasks
                .changes_diff_cache
                .contains(&(ChangesKind::Unstaged, generation))
        {
            sections_to_warm.push((
                ChangesKind::Unstaged,
                tigrs_git::StatusSection::Unstaged,
                report.unstaged.clone(),
            ));
        }
        if !report.staged.is_empty()
            && !app
                .tasks
                .changes_diff_cache
                .contains(&(ChangesKind::Staged, generation))
        {
            sections_to_warm.push((
                ChangesKind::Staged,
                tigrs_git::StatusSection::Staged,
                report.staged.clone(),
            ));
        }
    }
    let visible = app.active_view_visible_height(width, height);
    let is_status_active = app.active_view() == Some(ViewKind::Status);
    let has_status_in_stack = app.views.stack_contains(ViewKind::Status);
    if let Some(status) = app.views.status_mut() {
        status.refresh(report.clone());
        if is_status_active {
            let cur = status.cursor_index();
            status.set_cursor(cur, visible);
        }
        if has_status_in_stack {
            needs_render = true;
        }
    }
    if has_status_in_stack {
        dispatch::sync_split_status_diff_if_open(app);
    }
    if app.active_keymap_scope() != prev_scope {
        if !app.ui.pending_keys.is_empty() || app.ui.pending_ambiguous.is_some() {
            needs_render = true;
        }
        app.ui.clear_pending_keymap();
    }
    app.tasks.changes_report = Some(report);
    if app.apply_changes_rows() && app.active_view() == Some(ViewKind::Main) {
        needs_render = true;
    }
    if !sections_to_warm.is_empty()
        && let (Some(engine), Some(worker_tx)) = (app.engine.clone(), app.tasks.prefetch_tx.clone())
    {
        let generation = engine.generation();
        let eng = engine;
        let opts = app.config.options.clone();
        let caps = app.config.caps.clone();
        let render_key = app.current_diff_render_key();
        let token = app.tasks.cancels.reset_changes_warmup();
        tigrs_core::global_compute_pool().spawn(move || {
            let blob_provider = |oid: tigrs_git::ObjectId| eng.read_blob_raw_lines(oid).ok();
            for (kind, section, items) in sections_to_warm {
                if token.is_cancelled() {
                    break;
                }
                let res = eng
                    .compute_status_section_diff(section, &items)
                    .map(Arc::new);
                if let Ok(ref diff_data) = res {
                    let precomputed_view = DiffView::new_cancellable_with_caps(
                        Arc::clone(diff_data),
                        None,
                        &opts,
                        Some(&caps),
                        Some(&blob_provider),
                        &token,
                    );
                    let _ = tigrs_core::send_or_yield(
                        &worker_tx,
                        DiffWorkerResponse {
                            target: DiffRequestTarget::Changes(kind),
                            render_key: Some(render_key.clone()),
                            is_prefetch: true,
                            generation,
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
                return true;
            }
        }
        Err(err) => {
            if let Some(blame) = app.views.blame_mut() {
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
    if let Some(ref mut eng) = app.engine {
        let _ = eng.purge_worktree_caches();
    }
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

/// Applies a POSIX signal to the terminal state.
fn handle_signal(
    sig: UiSignal,
    app: &mut AppState,
    tty: &mut TtyController,
    input_reader: &crate::tty::InputReader,
    signals: &SignalCoordinator,
    width: &mut u16,
    height: &mut u16,
) -> Result<Flow> {
    match sig {
        UiSignal::Resize => {
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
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
            if let Err(err) = tty.suspend_for_job_control(input_reader) {
                app.ui.status_message = Some(format!("Suspend failed: {err}"));
            }
            signals.drain();
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
            }
            app.invalidate_screen();
        }
        UiSignal::Resume => {
            tty.force_resume()?;
            input_reader.resume();
            if let Ok((w, h)) = tty.size() {
                *width = w;
                *height = h;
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

/// Dispatches a key event to the active modal overlay (`Prompt`, `OptionMenu`, or `Confirm`).
fn handle_modal_key_event(
    app: &mut AppState,
    key: &crossterm::event::KeyEvent,
    visible_height: usize,
) -> Flow {
    let Some(ref mut modal) = app.modal else {
        return Flow::Continue;
    };
    let result = modal.handle_key(key, &mut app.ui.history);
    match result {
        PromptResult::None => Flow::Continue,
        PromptResult::Cancel => {
            app.modal = None;
            Flow::Continue
        }
        PromptResult::Confirm(confirmed) => {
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
            app.apply_menu_action(menu_action);
            Flow::Continue
        }
        PromptResult::OptionChanged(menu_action) => {
            app.apply_menu_action(menu_action);
            Flow::Continue
        }
        PromptResult::SaveConfig { path, minimal } => {
            app.save_config_to_toml(path.as_deref(), minimal);
            if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                menu.config_file_path
                    .clone_from(&app.config.config_file_path);
            }
            Flow::Continue
        }
        PromptResult::Submit(text) => {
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
                ModalState::Confirm(_) => Flow::Continue,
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
                        ..
                    } => handle_interactive_macro_submit(
                        app,
                        &template,
                        answers,
                        &text,
                        run_command.as_deref(),
                    ),
                },
            }
        }
    }
}

/// Applies a terminal event to the active view, reporting whether the app should exit.
///
/// Mouse events are routed to the focused pane. Prefer
/// [`handle_event_with_dimensions`], which knows the terminal size and can route
/// the wheel to whichever pane the pointer is over.
pub fn handle_event(event: &Event, app: &mut AppState, visible_height: usize) -> Flow {
    handle_event_impl(event, app, visible_height, None)
}

/// Applies a terminal event to the active view using terminal dimensions to derive
/// pane geometry, so the visible height and mouse targeting match what is on screen.
pub fn handle_event_with_dimensions(
    event: &Event,
    app: &mut AppState,
    width: u16,
    height: u16,
) -> Flow {
    app.ui.last_terminal_size = Some((width, height));
    let visible = app.active_view_visible_height(width, height);
    handle_event_impl(event, app, visible, Some((width, height)))
}

/// Shared event handling. `dimensions` carries the terminal size when known,
/// enabling pointer-accurate mouse routing; `None` falls back to the focused pane.
fn handle_event_impl(
    event: &Event,
    app: &mut AppState,
    visible_height: usize,
    dimensions: Option<(u16, u16)>,
) -> Flow {
    match event {
        Event::Key(key) => {
            // Key events repeat on release under the Kitty protocol; only act on press.
            if key.kind == KeyEventKind::Release {
                return Flow::Continue;
            }

            // If a modal overlay (prompt, option menu, or confirmation) is active, intercept all key events.
            if app.modal.is_some() {
                app.ui.clear_pending_keymap();
                return handle_modal_key_event(app, key, visible_height);
            }

            // Global quit via Ctrl-C
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                app.ui.pending_keys.clear();
                app.ui.pending_ambiguous = None;
                return Flow::Quit;
            }

            // If user presses Escape while multi-key sequence is pending, cancel the pending sequence
            if key.code == KeyCode::Esc && !app.ui.pending_keys.is_empty() {
                app.ui.pending_keys.clear();
                app.ui.pending_ambiguous = None;
                return Flow::Continue;
            }

            let key_entry = Key::from(*key);
            feed_keymap_key(app, key_entry, visible_height)
        }

        Event::Mouse(mouse) => {
            if app.modal.is_some() {
                return Flow::Continue;
            }

            // Scroll whichever pane the pointer is over, not merely the focused
            // one: in a split layout the user expects the wheel to act on the
            // pane under the cursor. Focus deliberately stays where it is.
            let pointed = dimensions
                .and_then(|(width, height)| app.view_layout(width, height))
                .and_then(|layout| layout.pane_at(mouse.column, mouse.row));
            let (target, pane_height) = match pointed {
                Some(pane) => (Some(pane.kind), pane.visible_height()),
                None => (app.active_view(), visible_height),
            };
            let Some(target) = target else {
                return Flow::Continue;
            };

            match mouse.kind {
                crossterm::event::MouseEventKind::ScrollDown => {
                    scroll_view_down(app, target, MOUSE_SCROLL_LINES, pane_height);
                    sync_split_views_after_scroll(app, target);
                    Flow::Continue
                }
                crossterm::event::MouseEventKind::ScrollUp => {
                    scroll_view_up(app, target, MOUSE_SCROLL_LINES, pane_height);
                    sync_split_views_after_scroll(app, target);
                    Flow::Continue
                }
                _ => Flow::Continue,
            }
        }

        _ => Flow::Continue,
    }
}
