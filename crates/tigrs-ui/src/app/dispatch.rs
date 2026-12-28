// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! View navigation, cursor motion, and split view synchronization.

use super::layout::ViewKind;
use super::{
    AppState, BlameWorkerResponse, DIFF_DEBOUNCE_INTERVAL, DiffRequestTarget, Flow,
    SPECULATIVE_PREFETCH_INTERVAL,
};
use crate::view::{BlameView, ChangesKind, DiffView, MainRow, MainView, View};
use std::sync::Arc;
use std::time::Instant;
use tigrs_core::cancel::CancellationToken;

/// Computes the current visible height (in rows) of the `DiffView` pane using the last known
/// terminal dimensions, falling back to `24` in headless tests without a recorded viewport size.
fn diff_visible_height(app: &AppState) -> usize {
    app.ui.last_terminal_size.map_or(24, |(w, h)| {
        app.visible_height_for(ViewKind::Diff, app.active_view_visible_height(w, h))
    })
}

/// Opens the `BlameView` for `path` at `commit_id`, seeding the view immediately
/// with blob lines when async workers are enabled and computing per-line blame in the background.
pub fn open_blame(
    app: &mut AppState,
    commit_id: tigrs_git::ObjectId,
    path: &str,
    cursor: usize,
    visible_height: usize,
) {
    let engine = match app.engine {
        Some(ref e) => e.clone(),
        None => return,
    };

    if let Some(cached) = engine.get_cached_blame(commit_id, path) {
        app.tasks.blame_task.cancel_in_flight();
        let bv = BlameView::from_result_with_options(cached, &app.config.options);
        app.views.open_blame(bv);
        let blame_vis = app.visible_height_for(ViewKind::Blame, visible_height);
        if let Some(blame) = app.views.blame_mut() {
            blame.set_cursor(cursor, blame_vis);
        }
        app.reconcile_split_viewports();
        sync_split_commit_diff_if_open(app, ViewKind::Blame);
        crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Blame);
        app.invalidate_screen();
        return;
    }

    if app.tasks.blame_task.has_sender() {
        match engine.read_blob_at_commit_path(commit_id, path) {
            Ok(blob) => {
                let bv = BlameView::from_blob_with_options(commit_id, &blob, &app.config.options);
                app.views.open_blame(bv);
                let blame_vis = app.visible_height_for(ViewKind::Blame, visible_height);
                if let Some(blame) = app.views.blame_mut() {
                    blame.set_cursor(cursor, blame_vis);
                }
                app.reconcile_split_viewports();
                app.invalidate_screen();

                if let (req_id, token, Some(tx)) = app.tasks.blame_task.begin_request() {
                    let eng = engine.clone();
                    let p = path.to_string();
                    tigrs_core::global_compute_pool().spawn(move || {
                        if token.is_cancelled() {
                            return;
                        }
                        let res = eng.blame_file_cancellable(commit_id, &p, &token);
                        if token.is_cancelled() {
                            return;
                        }
                        let _ = tigrs_core::send_or_yield(
                            &tx,
                            BlameWorkerResponse {
                                commit_id: Some(commit_id),
                                path: p,
                                request_id: req_id,
                                nav: crate::app::BlameNavKind::Initial,
                                result: res,
                            },
                            &token,
                        );
                    });
                }
                return;
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to read file: {err}"));
                return;
            }
        }
    }

    match engine.blame_file(commit_id, path) {
        Ok(res) => {
            let bv = BlameView::from_result_with_options(res, &app.config.options);
            app.views.open_blame(bv);
            let blame_vis = app.visible_height_for(ViewKind::Blame, visible_height);
            if let Some(blame) = app.views.blame_mut() {
                blame.set_cursor(cursor, blame_vis);
            }
            app.reconcile_split_viewports();
            sync_split_commit_diff_if_open(app, ViewKind::Blame);
            crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Blame);
            app.invalidate_screen();
        }
        Err(err) => {
            app.ui.status_message = Some(format!("Blame failed: {err}"));
        }
    }
}

/// Returns whether `section` has at least one item in `report`.
///
/// When `include_unmerged_in_unstaged` is `true` (used by `MainView`'s folded `"Unstaged changes"`
/// row and non-`StatusView`-owned `UnstagedSection` diffs), `report.unmerged` counts toward
/// [`tigrs_git::StatusSection::Unstaged`].
pub(crate) fn section_has_items(
    report: &tigrs_git::StatusReport,
    section: tigrs_git::StatusSection,
    include_unmerged_in_unstaged: bool,
) -> bool {
    match section {
        tigrs_git::StatusSection::Staged => !report.staged.is_empty(),
        tigrs_git::StatusSection::Unstaged => {
            !report.unstaged.is_empty()
                || (include_unmerged_in_unstaged && !report.unmerged.is_empty())
        }
        tigrs_git::StatusSection::Untracked => !report.untracked.is_empty(),
        tigrs_git::StatusSection::Unmerged => !report.unmerged.is_empty(),
    }
}

/// Computes the section diff for `section` against `report`.
///
/// When `include_unmerged_in_unstaged` is `true` and `section` is `Unstaged`, merges
/// `report.unmerged` combined conflict diffs into the returned `UnstagedSection` diff so
/// `MainView`'s `"Unstaged changes"` row matches its displayed count.
pub(crate) fn compute_section_diff_for_report(
    engine: &tigrs_git::GitEngine,
    report: &tigrs_git::StatusReport,
    section: tigrs_git::StatusSection,
    include_unmerged_in_unstaged: bool,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> tigrs_core::error::Result<tigrs_git::CommitDiff> {
    match section {
        tigrs_git::StatusSection::Staged => engine.compute_status_section_diff_cancellable(
            tigrs_git::StatusSection::Staged,
            &report.staged,
            cancel,
        ),
        tigrs_git::StatusSection::Untracked => engine.compute_status_section_diff_cancellable(
            tigrs_git::StatusSection::Untracked,
            &report.untracked,
            cancel,
        ),
        tigrs_git::StatusSection::Unmerged => engine.compute_status_section_diff_cancellable(
            tigrs_git::StatusSection::Unmerged,
            &report.unmerged,
            cancel,
        ),
        tigrs_git::StatusSection::Unstaged => {
            if !include_unmerged_in_unstaged || report.unmerged.is_empty() {
                engine.compute_status_section_diff_cancellable(
                    tigrs_git::StatusSection::Unstaged,
                    &report.unstaged,
                    cancel,
                )
            } else if report.unstaged.is_empty() {
                let mut diff = engine.compute_status_section_diff_cancellable(
                    tigrs_git::StatusSection::Unmerged,
                    &report.unmerged,
                    cancel,
                )?;
                diff.synthetic_kind = Some(tigrs_git::SyntheticDiffKind::UnstagedSection);
                diff.title = std::sync::Arc::from(
                    tigrs_git::SyntheticDiffKind::UnstagedSection.canonical_title(),
                );
                Ok(diff)
            } else {
                let mut diff = engine.compute_status_section_diff_cancellable(
                    tigrs_git::StatusSection::Unstaged,
                    &report.unstaged,
                    cancel,
                )?;
                let unmerged = engine.compute_status_section_diff_cancellable(
                    tigrs_git::StatusSection::Unmerged,
                    &report.unmerged,
                    cancel,
                )?;
                diff.files.extend(unmerged.files);
                diff.stats.files_changed = diff
                    .stats
                    .files_changed
                    .saturating_add(unmerged.stats.files_changed);
                diff.stats.insertions = diff
                    .stats
                    .insertions
                    .saturating_add(unmerged.stats.insertions);
                diff.stats.deletions = diff
                    .stats
                    .deletions
                    .saturating_add(unmerged.stats.deletions);
                Ok(diff)
            }
        }
    }
}

/// Computes the diff for a `MainView` [`ChangesKind`] row against `report`, folding
/// `report.unmerged` into [`ChangesKind::Unstaged`].
pub(crate) fn compute_changes_diff_for_report(
    engine: &tigrs_git::GitEngine,
    report: &tigrs_git::StatusReport,
    kind: ChangesKind,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> tigrs_core::error::Result<tigrs_git::CommitDiff> {
    let section = match kind {
        ChangesKind::Untracked => tigrs_git::StatusSection::Untracked,
        ChangesKind::Unstaged => tigrs_git::StatusSection::Unstaged,
        ChangesKind::Staged => tigrs_git::StatusSection::Staged,
    };
    compute_section_diff_for_report(engine, report, section, true, cancel)
}

/// Builds the diff for an uncommitted-changes row from the cached status scan.
///
/// Returns `None` when there is no engine or no scan yet, or when the section
/// turns out to be empty.
pub fn compute_changes_diff(
    app: &AppState,
    kind: ChangesKind,
) -> Option<std::sync::Arc<tigrs_git::CommitDiff>> {
    compute_changes_diff_with_force(app, kind, false)
}

fn compute_changes_diff_with_force(
    app: &AppState,
    kind: ChangesKind,
    force: bool,
) -> Option<std::sync::Arc<tigrs_git::CommitDiff>> {
    let engine = app.engine.as_ref()?;
    let generation = engine.generation();
    if !force
        && app.is_changes_report_fresh(generation)
        && let Some((cached_diff, _)) = app.tasks.changes_diff_cache.peek(&(kind, generation))
    {
        return Some(std::sync::Arc::clone(cached_diff));
    }
    let report = app.tasks.changes_report.as_ref()?;
    let (_src, token) = tigrs_core::cancel::CancellationToken::new();
    compute_changes_diff_for_report(engine, report, kind, &token)
        .ok()
        .map(std::sync::Arc::new)
}

/// Returns a cached `DiffView` for `kind` at the current repository generation,
/// or computes and caches it on miss.
///
/// When `app.tasks.changes_report` lags `engine.generation()` (e.g., inside the
/// `RepoWatcher` debounce window before the fresh status scan finishes), the computed
/// view is NOT cached at the newer generation and is stamped with the report's older
/// generation so `on_changes_result` cleanly refreshes it once the scan lands.
pub fn get_or_create_changes_diff_view(app: &mut AppState, kind: ChangesKind) -> Option<DiffView> {
    get_or_create_changes_diff_view_with_force(app, kind, false)
}

fn get_or_create_changes_diff_view_with_force(
    app: &mut AppState,
    kind: ChangesKind,
    force: bool,
) -> Option<DiffView> {
    let generation = app.engine.as_ref()?.generation();
    let report_fresh = app.is_changes_report_fresh(generation);
    if !force
        && report_fresh
        && let Some((_, cached_view)) = app.tasks.changes_diff_cache.get(&(kind, generation))
    {
        let mut view = cached_view.clone();
        view.set_excludes_unmerged(false);
        return Some(view);
    }
    let diff_data = compute_changes_diff_with_force(app, kind, force)?;
    let mut view = app.create_diff_view(std::sync::Arc::clone(&diff_data));
    view.set_excludes_unmerged(false);
    if report_fresh {
        app.tasks
            .changes_diff_cache
            .put((kind, generation), (diff_data, view.clone()));
    } else {
        view.set_source_generation(app.tasks.changes_report_generation);
    }
    Some(view)
}

/// Returns the main view's current selection as owned, `Copy` values.
///
/// Exactly one element is `Copy` when a row is selected. Returning plain values
/// (rather than a borrowed `MainRow`) lets callers mutate `app` afterwards.
pub fn main_selection(app: &AppState) -> (Option<ChangesKind>, Option<tigrs_git::ObjectId>) {
    match app.views.main().and_then(MainView::selected_row) {
        Some(MainRow::Changes(change)) => (Some(change.kind), None),
        Some(MainRow::Commit(commit)) => (None, Some(commit.id)),
        None => (None, None),
    }
}

/// Rebuilds the diff view to match the main view's current selection.
///
/// No-ops when the diff already shows that selection, so this is cheap to call
/// on every cursor movement.
pub fn refresh_diff_for_main_selection(app: &mut AppState) {
    refresh_diff_for_main_selection_with_force(app, false);
}

/// Rebuilds the diff view to match the main view's current selection, bypassing
/// same-selection short-circuits when `force` is `true` (e.g. after `Action::Refresh`).
pub fn refresh_diff_for_main_selection_with_force(app: &mut AppState, force: bool) {
    let (changes_kind, commit_id) = main_selection(app);

    if let Some(kind) = changes_kind {
        request_changes_diff_with_force(app, kind, force);
        return;
    }

    if let Some(commit_id) = commit_id {
        request_commit_diff_with_force(app, commit_id, force);
        return;
    }

    if force {
        let main_loading =
            app.tasks.pending_history_reload || app.views.main().is_some_and(MainView::is_loading);
        if !main_loading {
            app.tasks.pending_diff_target = None;
            app.tasks.pending_diff_armed_gen = None;
            app.tasks.diff_task.cancel_in_flight();
            app.views.clear_view(ViewKind::Diff);
        }
    }
}

/// Points the diff view at `kind` (`Staged`, `Unstaged`, or `Untracked`),
/// using the generation-scoped cache or background worker pool when available.
pub fn request_changes_diff(app: &mut AppState, kind: ChangesKind) {
    request_changes_diff_with_force(app, kind, false);
}

pub(crate) fn request_changes_diff_with_force(app: &mut AppState, kind: ChangesKind, force: bool) {
    let Some(engine) = &app.engine else {
        return;
    };
    let generation = engine.generation();

    let target_kind = kind.to_synthetic_diff_kind();
    let status_owned_scope_mismatch = (kind == ChangesKind::Unstaged
        && app.views.diff().is_some_and(DiffView::excludes_unmerged))
        || (kind == ChangesKind::Untracked
            && app
                .views
                .diff()
                .is_some_and(|d| d.untracked_dir_prefix().is_some()));
    if !force
        && !status_owned_scope_mismatch
        && app.views.diff().is_some_and(|d| {
            d.diff().synthetic_kind.as_ref() == Some(&target_kind)
                && d.source_generation() == Some(generation)
        })
    {
        app.tasks.pending_diff_target = None;
        app.tasks.pending_diff_armed_gen = None;
        app.tasks.diff_task.cancel_in_flight();
        return;
    }

    if !force
        && app.is_changes_report_fresh(generation)
        && let Some((_, cached_view)) = app.tasks.changes_diff_cache.get(&(kind, generation))
    {
        app.tasks.pending_diff_target = None;
        app.tasks.pending_diff_armed_gen = None;
        app.tasks.diff_task.cancel_in_flight();
        let mut cached = cached_view.clone();
        cached.set_excludes_unmerged(false);
        let diff_vis = diff_visible_height(app);
        app.install_diff_preserving_same_target(cached, diff_vis);
        return;
    }

    if app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        let req_id = app.tasks.diff_task.active_request_id;
        let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
        app.tasks.pending_diff_target = Some((DiffRequestTarget::Changes(kind), deadline, req_id));
        app.tasks.pending_diff_armed_gen = Some(generation);
        return;
    }

    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    if let Some(view) = get_or_create_changes_diff_view_with_force(app, kind, force) {
        let diff_vis = diff_visible_height(app);
        app.install_diff_preserving_same_target(view, diff_vis);
    }
}

/// Points the diff view at `commit_id`, preferring the cheapest path available.
///
/// Order of preference: no-op when already displayed, `DiffDocumentCache` + `GitLruCache`
/// zero-copy hit (`< 20 µs`), debounced background computation, and finally a synchronous
/// compute when no worker channel is wired up (tests, piped mode).
pub fn request_commit_diff(app: &mut AppState, commit_id: tigrs_git::ObjectId) {
    request_commit_diff_with_force(app, commit_id, false);
}

fn request_commit_diff_with_force(app: &mut AppState, commit_id: tigrs_git::ObjectId, force: bool) {
    let Some(engine) = app.engine.clone() else {
        return;
    };

    let generation = engine.generation();
    if !force
        && app.views.diff().is_some_and(|d| {
            d.commit_id() == commit_id
                && d.diff().synthetic_kind.is_none()
                && d.status_item().is_none()
                && (!d.diff().is_shallow || d.source_generation() == Some(generation))
        })
    {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        return;
    }

    // Fast path: instant zero-copy lookup from LRU cache (`Arc<CommitDiff>` + `DiffDocumentCache`)
    if !force && let Some(cached) = engine.get_cached_diff(&commit_id) {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        let view = app.create_diff_view(cached);
        app.views.set_diff(view);
        return;
    }

    // Debounced async path when diff_task channel is active
    if app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        let req_id = app.tasks.diff_task.active_request_id;
        let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
        app.tasks.pending_diff_target =
            Some((DiffRequestTarget::Commit(commit_id), deadline, req_id));
        app.tasks.pending_diff_armed_gen = Some(generation);
        return;
    }

    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    match engine.compute_commit_diff(commit_id) {
        Ok(diff_data) => {
            let view = app.create_diff_view(diff_data);
            app.views.set_diff(view);
        }
        Err(err) => {
            app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
        }
    }
}

/// Opens the diff view for the main view's current selection and pushes it onto
/// the view stack.
pub fn open_diff_for_main_selection(app: &mut AppState) {
    open_diff_for_main_selection_with_mode(app, false);
}

/// Opens diff for current main selection, optionally maximizing the diff view
/// to full-window (matching upstream Tig's `REQ_VIEW_DIFF` / `'d'` key) or
/// maintaining/opening a dual split view (matching `REQ_ENTER` / `<Enter>`).
pub fn open_diff_for_main_selection_with_mode(app: &mut AppState, maximize: bool) {
    app.tasks.pending_speculative_prefetch = None;
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    app.tasks.diff_task.cancel_in_flight();
    let (changes_kind, commit_id) = main_selection(app);

    if let Some(kind) = changes_kind {
        let target_kind = kind.to_synthetic_diff_kind();
        let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
        let status_owned_scope_mismatch = (kind == ChangesKind::Unstaged
            && app.views.diff().is_some_and(DiffView::excludes_unmerged))
            || (kind == ChangesKind::Untracked
                && app
                    .views
                    .diff()
                    .is_some_and(|d| d.untracked_dir_prefix().is_some()));
        if !status_owned_scope_mismatch
            && app.views.diff().is_some_and(|d| {
                d.diff().synthetic_kind.as_ref() == Some(&target_kind)
                    && d.source_generation() == cur_gen
            })
        {
            app.push_view(ViewKind::Diff);
            app.views.set_maximized(maximize);
            app.reconcile_split_viewports();
            return;
        }
        if let Some(view) = get_or_create_changes_diff_view(app, kind) {
            app.open_diff_view(view, maximize);
        }
        return;
    }

    if let (Some(commit_id), Some(engine)) = (commit_id, app.engine.clone()) {
        let cur_gen = engine.generation();
        if app.views.diff().is_some_and(|d| {
            d.commit_id() == commit_id
                && d.diff().synthetic_kind.is_none()
                && d.status_item().is_none()
                && (!d.diff().is_shallow || d.source_generation() == Some(cur_gen))
        }) {
            app.push_view(ViewKind::Diff);
            app.views.set_maximized(maximize);
            app.reconcile_split_viewports();
            return;
        }
        let diff = match engine.get_cached_diff(&commit_id) {
            Some(cached) => Ok(cached),
            None => engine.compute_commit_diff(commit_id),
        };
        match diff {
            Ok(diff_data) => {
                let view = app.create_diff_view(diff_data);
                app.open_diff_view(view, maximize);
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
            }
        }
    }
}

/// Synchronizes the split `DiffView` pane with the current `MainView` selection if open.
pub fn sync_split_diff_if_open(app: &mut AppState) {
    if app.split_views() != Some((ViewKind::Main, ViewKind::Diff)) || app.views.diff().is_none() {
        return;
    }
    refresh_diff_for_main_selection(app);
}

/// When `item` is a collapsed untracked directory entry (e.g. `"dir/"` when
/// `status-show-untracked-dirs` is disabled), returns the matching individual untracked
/// files from the live status report so diff/stage/discard never touch tracked or ignored files.
pub(crate) fn untracked_dir_items(
    app: &AppState,
    item: &tigrs_git::StatusItem,
) -> Option<Vec<tigrs_git::StatusItem>> {
    if !crate::view::StatusView::is_collapsed_untracked_dir(item) {
        return None;
    }
    let prefix = item.raw_path_bytes();
    let report = app
        .views
        .status()
        .map(crate::view::StatusView::report)
        .or(app.tasks.changes_report.as_ref());
    let items = report
        .map(|r| {
            r.untracked
                .iter()
                .filter(|cand| cand.raw_path_bytes().starts_with(prefix))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Some(items)
}

/// Returns a cached `DiffView` for `item` at the current repository generation and render key,
/// or computes and caches it on miss, propagating any git error.
pub(crate) fn get_or_create_status_item_diff_view_result(
    app: &mut AppState,
    item: tigrs_git::StatusItem,
) -> tigrs_core::error::Result<Option<DiffView>> {
    get_or_create_status_item_diff_view_result_with_force(app, item, false)
}

fn get_or_create_status_item_diff_view_result_with_force(
    app: &mut AppState,
    item: tigrs_git::StatusItem,
    force: bool,
) -> tigrs_core::error::Result<Option<DiffView>> {
    let Some(engine) = app.engine.clone() else {
        return Ok(None);
    };
    let generation = engine.generation();
    let is_collapsed_dir = crate::view::StatusView::is_collapsed_untracked_dir(&item);
    let report_fresh = !is_collapsed_dir || app.is_changes_report_fresh(generation);
    let render_key = app.current_diff_render_key();
    let cache_key = (item.clone(), generation, render_key);
    if !force
        && report_fresh
        && let Some(cached_view) = app.tasks.status_item_diff_cache.get(&cache_key)
    {
        return Ok(Some(cached_view.clone()));
    }
    let view = if let Some(dir_items) = untracked_dir_items(app, &item) {
        let diff_data =
            engine.compute_status_section_diff(tigrs_git::StatusSection::Untracked, &dir_items)?;
        let mut v = app.create_diff_view(diff_data);
        v.set_untracked_dir_prefix(Some(item.raw_path_bytes().to_vec()));
        if !report_fresh {
            v.set_source_generation(app.tasks.changes_report_generation);
        }
        v
    } else {
        let diff_data = engine.compute_status_item_diff(&item)?;
        app.create_status_diff_view(diff_data, item)
    };
    if report_fresh {
        app.tasks
            .status_item_diff_cache
            .put(cache_key, view.clone());
    }
    Ok(Some(view))
}

/// Returns a cached `DiffView` for `item` at the current repository generation and render key,
/// or computes and caches it on miss.
pub fn get_or_create_status_item_diff_view(
    app: &mut AppState,
    item: tigrs_git::StatusItem,
) -> Option<DiffView> {
    get_or_create_status_item_diff_view_result(app, item)
        .ok()
        .flatten()
}

/// Refreshes an actively focused staging `DiffView` for `item` (via `diff_task` or sync),
/// preserving cursor, scroll, folds, and expanded hunk context when the target is unchanged.
pub(crate) fn sync_active_status_diff_item(
    app: &mut AppState,
    item: tigrs_git::StatusItem,
    visible_height: usize,
) {
    let Some(engine) = app.engine.as_ref() else {
        return;
    };
    let generation = engine.generation();
    if app.views.diff().is_some_and(|d| {
        d.status_item() == Some(&item) && d.source_generation() == Some(generation)
    }) {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        return;
    }
    let render_key = app.current_diff_render_key();
    if let Some(cached_view) =
        app.tasks
            .status_item_diff_cache
            .get(&(item.clone(), generation, render_key))
    {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        let cached = cached_view.clone();
        app.install_diff_preserving_same_target(cached, visible_height);
        return;
    }
    if app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        let req_id = app.tasks.diff_task.active_request_id;
        let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
        app.tasks.pending_diff_target =
            Some((DiffRequestTarget::StatusItem(item), deadline, req_id));
        app.tasks.pending_diff_armed_gen = Some(generation);
        return;
    }
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    if let Ok(Some(view)) = get_or_create_status_item_diff_view_result(app, item) {
        app.install_diff_preserving_same_target(view, visible_height);
    }
}

/// Computes a refreshed `CommitDiff` for an open synthetic section diff (respecting
/// `untracked_dir_prefix` when the diff is scoped to a single collapsed untracked directory),
/// returning `Ok(None)` when the backing section or directory no longer has any items.
pub(crate) fn recompute_synthetic_section_diff(
    engine: &tigrs_git::GitEngine,
    report: &tigrs_git::StatusReport,
    section: tigrs_git::StatusSection,
    include_unmerged: bool,
    untracked_dir_prefix: Option<&[u8]>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> tigrs_core::error::Result<Option<tigrs_git::CommitDiff>> {
    if section == tigrs_git::StatusSection::Untracked
        && let Some(prefix) = untracked_dir_prefix
    {
        let dir_items: Vec<tigrs_git::StatusItem> = report
            .untracked
            .iter()
            .filter(|cand| cand.raw_path_bytes().starts_with(prefix))
            .cloned()
            .collect();
        if dir_items.is_empty() {
            return Ok(None);
        }
        return engine
            .compute_status_section_diff_cancellable(
                tigrs_git::StatusSection::Untracked,
                &dir_items,
                cancel,
            )
            .map(Some);
    }
    if !section_has_items(report, section, include_unmerged) {
        return Ok(None);
    }
    compute_section_diff_for_report(engine, report, section, include_unmerged, cancel).map(Some)
}

/// Opens the diff view for the currently selected `StatusView` item or `StatusRow::Header` section.
///
/// Used by `Enter` (split mode, `maximize = false`) as well as `d` (`ViewDiff`) and `c`
/// (`ViewStage`) when focused in `StatusView` (`maximize = true`).
pub(crate) fn open_status_selection_diff(app: &mut AppState, maximize: bool) {
    let item = app.views.status().and_then(|s| s.selected_item().cloned());
    let section = app
        .views
        .status()
        .and_then(crate::view::status_view::StatusView::selected_section);
    let Some(engine) = app.engine.clone() else {
        return;
    };
    if let Some(item) = item {
        match get_or_create_status_item_diff_view_result(app, item) {
            Ok(Some(view)) => {
                app.open_diff_view(view, maximize);
            }
            Ok(None) => {}
            Err(e) => {
                app.ui.status_message = Some(format!("Failed to load diff: {e}"));
            }
        }
    } else if let Some(sec) = section {
        let has_unmerged = app
            .views
            .status()
            .is_some_and(|s| !s.report().unmerged.is_empty());
        let kind_opt = match sec {
            tigrs_git::StatusSection::Staged => Some(ChangesKind::Staged),
            tigrs_git::StatusSection::Unstaged if !has_unmerged => Some(ChangesKind::Unstaged),
            tigrs_git::StatusSection::Untracked => Some(ChangesKind::Untracked),
            tigrs_git::StatusSection::Unstaged | tigrs_git::StatusSection::Unmerged => None,
        };
        let generation = engine.generation();
        if let Some(kind) = kind_opt
            && app.is_changes_report_fresh(generation)
            && let Some((_, cached_view)) = app.tasks.changes_diff_cache.get(&(kind, generation))
        {
            let mut view = cached_view.clone();
            view.set_excludes_unmerged(sec == tigrs_git::StatusSection::Unstaged);
            app.open_diff_view(view, maximize);
            return;
        }
        let items: Vec<tigrs_git::StatusItem> = app
            .views
            .status()
            .map(|s| {
                let r = s.report();
                match sec {
                    tigrs_git::StatusSection::Staged => r.staged.clone(),
                    tigrs_git::StatusSection::Unstaged => r.unstaged.clone(),
                    tigrs_git::StatusSection::Untracked => r.untracked.clone(),
                    tigrs_git::StatusSection::Unmerged => r.unmerged.clone(),
                }
            })
            .unwrap_or_default();
        let (_src, token) = CancellationToken::new();
        match engine.compute_status_section_diff_cancellable(sec, &items, &token) {
            Ok(diff_data) => {
                let diff_arc = Arc::new(diff_data);
                let mut view = app.create_diff_view(Arc::clone(&diff_arc));
                if app.is_changes_report_fresh(generation) {
                    if let Some(kind) = kind_opt {
                        // Store canonical `excludes_unmerged = false` view in shared cache
                        // so `MainView` never receives a StatusView-flagged entry.
                        view.set_excludes_unmerged(false);
                        app.tasks
                            .changes_diff_cache
                            .put((kind, generation), (diff_arc, view.clone()));
                    }
                } else {
                    view.set_source_generation(app.tasks.changes_report_generation);
                }
                view.set_excludes_unmerged(sec == tigrs_git::StatusSection::Unstaged);
                app.open_diff_view(view, maximize);
            }
            Err(e) => {
                app.ui.status_message = Some(format!("Failed to load section diff: {e}"));
            }
        }
    }
}

/// Synchronizes the split `DiffView` pane with the current `StatusView` item selection if open,
/// consulting `status_item_diff_cache` first and offloading cold misses to `diff_task`.
pub fn sync_split_status_diff_if_open(app: &mut AppState) {
    let _ = sync_split_status_diff_if_open_inner(app, false, true);
}

/// Synchronizes the split `DiffView` pane with the current `StatusView` item selection if open,
/// bypassing the same-item short-circuit when `force_recompute` is `true` (e.g. after `Action::Refresh`).
///
/// Returns `Some(err_msg)` if recomputing a section diff failed, so refresh callers can surface
/// the error instead of falsely reporting `"Refreshed"`.
pub(crate) fn sync_split_status_diff_if_open_force(
    app: &mut AppState,
    force_recompute: bool,
) -> Option<String> {
    sync_split_status_diff_if_open_inner(app, force_recompute, true)
}

fn sync_split_status_diff_if_open_inner(
    app: &mut AppState,
    force_recompute: bool,
    preserve_maximized_section: bool,
) -> Option<String> {
    if app.split_views() != Some((ViewKind::Status, ViewKind::Diff)) || app.views.diff().is_none() {
        return None;
    }
    // If a maximized synthetic section or collapsed untracked-directory diff is currently focused
    // during a background/staging refresh, refresh that exact diff scope in place rather than
    // replacing it with `StatusView`'s hidden cursor selection. Explicit user stepping
    // (`preserve_maximized_section == false`) follows the newly selected item instead.
    if preserve_maximized_section
        && app.views.is_maximized()
        && app.active_view() == Some(ViewKind::Diff)
        && let Some((section, excludes_unmerged, dir_prefix, is_stale_diff)) =
            app.views.diff().and_then(|d| {
                let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
                if d.status_item().is_some() {
                    return None;
                }
                let section = match d.diff().synthetic_kind.as_ref()? {
                    tigrs_git::SyntheticDiffKind::StagedSection => tigrs_git::StatusSection::Staged,
                    tigrs_git::SyntheticDiffKind::UnstagedSection => {
                        tigrs_git::StatusSection::Unstaged
                    }
                    tigrs_git::SyntheticDiffKind::UntrackedSection => {
                        tigrs_git::StatusSection::Untracked
                    }
                    tigrs_git::SyntheticDiffKind::UnmergedSection => {
                        tigrs_git::StatusSection::Unmerged
                    }
                    tigrs_git::SyntheticDiffKind::StagedFile(_)
                    | tigrs_git::SyntheticDiffKind::UnstagedFile(_)
                    | tigrs_git::SyntheticDiffKind::UntrackedFile(_)
                    | tigrs_git::SyntheticDiffKind::UnmergedFile(_) => return None,
                };
                Some((
                    section,
                    d.excludes_unmerged(),
                    d.untracked_dir_prefix().map(<[u8]>::to_vec),
                    d.source_generation() != cur_gen,
                ))
            })
    {
        if !force_recompute && !is_stale_diff {
            return None;
        }
        let engine = app.engine.clone()?;
        let report = app.views.status().map(|s| s.report().clone())?;
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        let (_src, token) = CancellationToken::new();
        let diff_vis = diff_visible_height(app);
        match recompute_synthetic_section_diff(
            &engine,
            &report,
            section,
            !excludes_unmerged,
            dir_prefix.as_deref(),
            &token,
        ) {
            Ok(Some(diff_data)) => {
                let mut view = app.create_diff_view(diff_data);
                view.set_excludes_unmerged(excludes_unmerged);
                if let Some(prefix) = dir_prefix {
                    view.set_untracked_dir_prefix(Some(prefix));
                }
                if !app.is_changes_report_fresh(engine.generation()) {
                    view.set_source_generation(app.tasks.changes_report_generation);
                }
                app.install_diff_preserving_same_target(view, diff_vis);
            }
            Ok(None) => {
                app.close_or_empty_diff_view(diff_vis);
            }
            Err(err) => return Some(format!("Refresh failed: {err}")),
        }
        return None;
    }
    let Some(item) = app.views.status().and_then(|s| s.selected_item().cloned()) else {
        if app
            .views
            .status()
            .is_some_and(crate::view::StatusView::is_visibly_empty)
        {
            app.tasks.pending_diff_target = None;
            app.tasks.diff_task.cancel_in_flight();
            app.views.clear_view(ViewKind::Diff);
            return None;
        }
        let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
        let is_stale_diff = app
            .views
            .diff()
            .is_some_and(|d| d.source_generation() != cur_gen);
        if !force_recompute && !is_stale_diff {
            return None;
        }
        let engine = app.engine.clone()?;
        let status_info = app
            .views
            .status()
            .map(|s| (s.selected_section(), s.report().clone()));
        let (selected_section, report) = status_info?;

        // If the open split diff displays a specific collapsed untracked directory, preserve its
        // directory scope while cursor is on a `StatusRow::Header` as long as files remain inside.
        if let Some(prefix) = app
            .views
            .diff()
            .and_then(DiffView::untracked_dir_prefix)
            .map(<[u8]>::to_vec)
            && app.config.options.show_untracked
        {
            let (_src, token) = CancellationToken::new();
            match recompute_synthetic_section_diff(
                &engine,
                &report,
                tigrs_git::StatusSection::Untracked,
                true,
                Some(&prefix),
                &token,
            ) {
                Ok(Some(diff_data)) => {
                    app.tasks.pending_diff_target = None;
                    app.tasks.diff_task.cancel_in_flight();
                    let mut view = app.create_diff_view(diff_data);
                    view.set_untracked_dir_prefix(Some(prefix));
                    if !app.is_changes_report_fresh(engine.generation()) {
                        view.set_source_generation(app.tasks.changes_report_generation);
                    }
                    let diff_vis = diff_visible_height(app);
                    app.install_diff_preserving_same_target(view, diff_vis);
                    return None;
                }
                Ok(None) => {}
                Err(err) => return Some(format!("Refresh failed: {err}")),
            }
        }

        // If the open split diff displays a specific `StatusItem`, refresh it if still present.
        if let Some(open_item) = app.views.diff().and_then(DiffView::status_item).cloned()
            && (open_item.section != tigrs_git::StatusSection::Untracked
                || app.config.options.show_untracked)
        {
            let section_items = match open_item.section {
                tigrs_git::StatusSection::Staged => report.staged.as_slice(),
                tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
                tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
                tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
            };
            if let Some(updated_item) = section_items
                .iter()
                .find(|cand| cand.os_path() == open_item.os_path())
                .cloned()
            {
                if app.tasks.diff_task.has_sender() {
                    app.tasks.diff_task.cancel_in_flight();
                    let req_id = app.tasks.diff_task.active_request_id;
                    let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
                    app.tasks.pending_diff_target = Some((
                        DiffRequestTarget::StatusItem(updated_item),
                        deadline,
                        req_id,
                    ));
                    app.tasks.pending_diff_armed_gen = Some(engine.generation());
                } else {
                    app.tasks.pending_diff_target = None;
                    app.tasks.pending_diff_armed_gen = None;
                    match get_or_create_status_item_diff_view_result_with_force(
                        app,
                        updated_item,
                        force_recompute,
                    ) {
                        Ok(Some(view)) => {
                            let diff_vis = diff_visible_height(app);
                            app.install_diff_preserving_same_target(view, diff_vis);
                        }
                        Ok(None) => {}
                        Err(err) => return Some(format!("Refresh failed: {err}")),
                    }
                }
                return None;
            }
        }

        // Otherwise refresh the selected `StatusSection` diff (e.g. cursor on `StatusRow::Header`),
        // or clear the split diff if that section is now empty.
        if let Some(section) = selected_section {
            let items = match section {
                tigrs_git::StatusSection::Staged => report.staged.as_slice(),
                tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
                tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
                tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
            };
            app.tasks.pending_diff_target = None;
            app.tasks.diff_task.cancel_in_flight();
            if items.is_empty() {
                app.views.clear_view(ViewKind::Diff);
            } else {
                match engine.compute_status_section_diff(section, items) {
                    Ok(diff_data) => {
                        let mut view = app.create_diff_view(diff_data);
                        if section == tigrs_git::StatusSection::Unstaged {
                            view.set_excludes_unmerged(true);
                        }
                        if !app.is_changes_report_fresh(engine.generation()) {
                            view.set_source_generation(app.tasks.changes_report_generation);
                        }
                        let diff_vis = diff_visible_height(app);
                        app.install_diff_preserving_same_target(view, diff_vis);
                    }
                    Err(err) => {
                        return Some(format!("Refresh failed: {err}"));
                    }
                }
            }
        } else {
            app.tasks.pending_diff_target = None;
            app.tasks.diff_task.cancel_in_flight();
            app.views.clear_view(ViewKind::Diff);
        }
        return None;
    };
    let engine = app.engine.as_ref()?;
    let generation = engine.generation();
    if !force_recompute
        && app.views.diff().is_some_and(|d| {
            d.status_item() == Some(&item) && d.source_generation() == Some(generation)
        })
    {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        return None;
    }
    let is_collapsed_dir = crate::view::StatusView::is_collapsed_untracked_dir(&item);
    let report_fresh = !is_collapsed_dir || app.is_changes_report_fresh(generation);
    let render_key = app.current_diff_render_key();
    if !force_recompute
        && report_fresh
        && let Some(cached_view) =
            app.tasks
                .status_item_diff_cache
                .get(&(item.clone(), generation, render_key))
    {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        let cached = cached_view.clone();
        let diff_vis = diff_visible_height(app);
        app.install_diff_preserving_same_target(cached, diff_vis);
        return None;
    }
    if app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        let req_id = app.tasks.diff_task.active_request_id;
        let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
        app.tasks.pending_diff_target =
            Some((DiffRequestTarget::StatusItem(item), deadline, req_id));
        app.tasks.pending_diff_armed_gen = Some(generation);
        return None;
    }
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    match get_or_create_status_item_diff_view_result_with_force(app, item, force_recompute) {
        Ok(Some(view)) => {
            let diff_vis = diff_visible_height(app);
            app.install_diff_preserving_same_target(view, diff_vis);
        }
        Ok(None) => {}
        Err(err) => return Some(format!("Refresh failed: {err}")),
    }
    None
}

/// Schedules or installs the section diff corresponding to a deliberately clicked
/// `StatusRow::Header` while a `Status` + `Diff` split pane is already open.
///
/// Mirrors Enter's `StatusSection` semantics (preserving `Unmerged` vs `Unstaged`
/// separation) and cancels any pending file-level diff request without altering
/// keyboard navigation over headers.
pub(crate) fn sync_split_status_section_header_click(app: &mut AppState) {
    if app.split_views() != Some((ViewKind::Status, ViewKind::Diff)) || app.views.diff().is_none() {
        return;
    }
    let Some(section) = app
        .views
        .status()
        .and_then(|s| match s.row_at(s.cursor_index())? {
            crate::view::StatusRow::Header { section, .. } => Some(*section),
            _ => None,
        })
    else {
        return;
    };
    let Some(engine) = app.engine.clone() else {
        return;
    };
    let generation = engine.generation();
    let excludes_unmerged = section == tigrs_git::StatusSection::Unstaged;
    let target = DiffRequestTarget::StatusSection {
        section,
        excludes_unmerged,
        untracked_dir_prefix: None,
    };

    if app.tasks.diff_task.has_sender() {
        app.tasks.diff_task.cancel_in_flight();
        let req_id = app.tasks.diff_task.active_request_id;
        let deadline = Instant::now() + DIFF_DEBOUNCE_INTERVAL;
        app.tasks.pending_diff_target = Some((target, deadline, req_id));
        app.tasks.pending_diff_armed_gen = Some(generation);
        return;
    }

    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    app.tasks.diff_task.cancel_in_flight();
    let Some(report) = app.views.status().map(|s| s.report().clone()) else {
        return;
    };
    let (_src, token) = CancellationToken::new();
    match recompute_synthetic_section_diff(
        &engine,
        &report,
        section,
        !excludes_unmerged,
        None,
        &token,
    ) {
        Ok(Some(diff_data)) => {
            let mut view = app.create_diff_view(diff_data);
            view.set_excludes_unmerged(excludes_unmerged);
            if !app.is_changes_report_fresh(generation) {
                view.set_source_generation(app.tasks.changes_report_generation);
            }
            let diff_vis = diff_visible_height(app);
            app.install_diff_preserving_same_target(view, diff_vis);
        }
        Ok(None) => {
            let diff_vis = diff_visible_height(app);
            app.close_or_empty_diff_view(diff_vis);
        }
        Err(err) => {
            app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
        }
    }
}

/// Resolves the commit that `kind`'s cursor currently points at.
///
/// Only covers the views whose `Enter` action opens a commit diff, which are
/// exactly the views that can act as a parent of the diff view.
pub fn selected_commit_for_view(app: &AppState, kind: ViewKind) -> Option<tigrs_git::ObjectId> {
    match kind {
        ViewKind::Refs | ViewKind::Stash | ViewKind::Reflog | ViewKind::Log | ViewKind::Blame => {
            app.view_ref(kind).and_then(View::selected_commit_id)
        }
        _ => None,
    }
}

/// Synchronizes the split `DiffView` pane with `kind`'s selected commit if open.
pub fn sync_split_commit_diff_if_open(app: &mut AppState, kind: ViewKind) {
    sync_split_commit_diff_if_open_force(app, kind, false);
}

/// Synchronizes the split `DiffView` pane with `kind`'s selected commit if open,
/// bypassing same-commit short-circuits and clearing `DiffView` when the refreshed list
/// is empty if `force` is `true` (e.g. after `Action::Refresh` on `Refs | Diff` or `Stash | Diff`).
pub(crate) fn sync_split_commit_diff_if_open_force(
    app: &mut AppState,
    kind: ViewKind,
    force: bool,
) {
    if app.split_views() != Some((kind, ViewKind::Diff)) || app.views.diff().is_none() {
        return;
    }
    if let Some(commit_id) = selected_commit_for_view(app, kind) {
        request_commit_diff_with_force(app, commit_id, force);
    } else if force {
        app.tasks.pending_diff_target = None;
        app.tasks.diff_task.cancel_in_flight();
        app.views.clear_view(ViewKind::Diff);
    }
}

/// Reconciles any open or buried `DiffView` after a status refresh (`Action::Refresh`,
/// sync or async) while preserving split ownership (`Status` / `Main` / etc.).
///
/// - When `Status | Diff` is the active split pair, delegates to [`sync_split_status_diff_if_open_force`].
/// - When `Main | Diff` is the active split pair, delegates to [`refresh_diff_for_main_selection_with_force`].
/// - When a non-split or buried `DiffView` holds a `StatusItem` or synthetic `StatusSection`,
///   recomputes it in place against `report` (preserving its `diff_owner` and updating
///   `source_generation`), or clears it if the item/section is now clean or unmounted.
/// - Otherwise (commit diff), refreshes `DiffView` layout cleanly.
pub(crate) fn reconcile_open_diff_after_status_refresh(
    app: &mut AppState,
    report: Option<&tigrs_git::StatusReport>,
    visible_height: usize,
) -> Option<String> {
    app.views.diff()?;
    let maximized_focused_diff =
        app.views.is_maximized() && app.active_view() == Some(ViewKind::Diff);
    if !maximized_focused_diff && app.split_views() == Some((ViewKind::Status, ViewKind::Diff)) {
        return sync_split_status_diff_if_open_force(app, true);
    }
    if !maximized_focused_diff && app.split_views() == Some((ViewKind::Main, ViewKind::Diff)) {
        refresh_diff_for_main_selection_with_force(app, true);
        return None;
    }

    let dynamic_info = app.views.diff().map(|dv| {
        (
            dv.status_item().cloned(),
            dv.diff().synthetic_kind.clone(),
            dv.is_worktree_backed(),
        )
    });
    if let Some((Some(item), _, is_worktree)) = dynamic_info {
        let report = report?;
        let eng = app.engine.clone()?;
        let section_items = match item.section {
            tigrs_git::StatusSection::Staged => report.staged.as_slice(),
            tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
            tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
            tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
        };
        if let Some(updated_item) = section_items
            .iter()
            .find(|cand| cand.os_path() == item.os_path())
            .cloned()
        {
            match eng.compute_status_item_diff(&updated_item) {
                Ok(new_diff) => {
                    let cur_gen = eng.generation();
                    let effective_opts = app.effective_diff_options();
                    let caps = &app.config.caps;
                    let eng_ref = app.engine.as_ref();
                    if let Some(dv) = app.views.diff_mut() {
                        crate::app::with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                            dv.replace_status_diff_preserving_state_with_source(
                                new_diff,
                                updated_item,
                                &effective_opts,
                                caps,
                                source,
                                visible_height,
                            );
                        });
                        dv.set_source_generation(Some(cur_gen));
                    }
                    return None;
                }
                Err(err) => return Some(format!("Refresh failed: {err}")),
            }
        }
        // Item was reverted, staged, committed, or deleted — clear stale buried staging diff
        // (or empty it in place if `DiffView` is the sole view on the stack).
        app.close_or_empty_diff_view(visible_height);
        return None;
    }

    if let Some((None, Some(kind), is_worktree)) = dynamic_info {
        if !app.views.stack_contains(ViewKind::Diff) {
            app.views.clear_view(ViewKind::Diff);
            return None;
        }
        let section_opt = match kind {
            tigrs_git::SyntheticDiffKind::StagedSection => Some(tigrs_git::StatusSection::Staged),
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
        if let (Some(section), Some(report), Some(eng)) = (section_opt, report, app.engine.clone())
        {
            let include_unmerged = !app.views.diff().is_some_and(DiffView::excludes_unmerged);
            let dir_prefix = app
                .views
                .diff()
                .and_then(|d| d.untracked_dir_prefix().map(ToOwned::to_owned));
            let (_src, token) = tigrs_core::cancel::CancellationToken::new();
            match recompute_synthetic_section_diff(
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
                        crate::app::with_engine_diff_blob_source(eng_ref, is_worktree, |source| {
                            dv.replace_diff_preserving_state_with_source(
                                new_diff,
                                &effective_opts,
                                caps,
                                source,
                                visible_height,
                            );
                        });
                        dv.set_source_generation(Some(cur_gen));
                    }
                    return None;
                }
                Ok(None) => {
                    app.close_or_empty_diff_view(visible_height);
                    return None;
                }
                Err(err) => return Some(format!("Refresh failed: {err}")),
            }
        }
    }

    app.refresh_diff_view();
    let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
    if let Some(dv) = app.views.diff_mut() {
        dv.set_source_generation(cur_gen);
    }
    None
}

/// Navigation motions supported across all views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavMotion {
    /// Move the cursor down by `n` rows.
    Down(usize),
    /// Move the cursor up by `n` rows.
    Up(usize),
    /// Advance the viewport and cursor down by one full page.
    PageDown,
    /// Move the viewport and cursor up by one full page.
    PageUp,
    /// Advance the viewport and cursor down by half a page.
    HalfPageDown,
    /// Move the viewport and cursor up by half a page.
    HalfPageUp,
    /// Jump to the first row (`0`).
    FirstLine,
    /// Jump to the final row.
    LastLine,
    /// Scroll the viewport down by `n` lines without shifting focus.
    ScrollDown(usize),
    /// Scroll the viewport up by `n` lines without shifting focus.
    ScrollUp(usize),
    /// Place the cursor directly on the 0-based row index.
    SetCursor(usize),
}

impl AppState {
    /// Clears the active view instance of `kind` and cancels its background tasks.
    pub fn clear_view(&mut self, kind: ViewKind) {
        self.cancel_for_view(kind);
        self.views.clear_view(kind);
    }
}

/// Applies `motion` to `view`.
pub fn dispatch_motion(view: &mut dyn View, motion: NavMotion, visible_height: usize) {
    match motion {
        NavMotion::Down(n) => view.move_down_by(n, visible_height),
        NavMotion::Up(n) => view.move_up_by(n, visible_height),
        NavMotion::PageDown => view.page_down(visible_height),
        NavMotion::PageUp => view.page_up(visible_height),
        NavMotion::HalfPageDown => view.move_down_by((visible_height / 2).max(1), visible_height),
        NavMotion::HalfPageUp => view.move_up_by((visible_height / 2).max(1), visible_height),
        NavMotion::FirstLine => view.scroll_top(),
        NavMotion::LastLine => view.scroll_bottom(visible_height),
        NavMotion::ScrollDown(n) => view.scroll_line_down(n, visible_height),
        NavMotion::ScrollUp(n) => view.scroll_line_up(n, visible_height),
        NavMotion::SetCursor(row) => view.set_cursor(row, visible_height),
    }
}

/// Dispatches a `NavMotion` to the view corresponding to `kind`.
pub fn dispatch_nav_motion_for_view(
    app: &mut AppState,
    kind: ViewKind,
    motion: NavMotion,
    visible_height: usize,
) {
    match kind {
        ViewKind::Main => app.tasks.pending_reload_main_selection = None,
        ViewKind::Log => app.tasks.clear_pending_reload_log(),
        _ => {}
    }
    if let Some(view) = app.view_mut(kind) {
        dispatch_motion(view, motion, visible_height);
    }
}

/// Dispatches a `NavMotion` to the current active view.
pub fn dispatch_nav_motion(app: &mut AppState, motion: NavMotion, visible_height: usize) {
    if let Some(kind) = app.active_view() {
        dispatch_nav_motion_for_view(app, kind, motion, visible_height);
    }
}

/// Returns the cursor row of the view identified by `kind`, if it exists.
pub fn view_cursor_index(app: &AppState, kind: ViewKind) -> Option<usize> {
    app.view_ref(kind).map(View::cursor)
}

/// Applies `motion` to the parent pane when an owned split secondary view is focused,
/// synchronizing the child pane afterward.
pub fn move_in_parent_view(app: &mut AppState, motion: NavMotion, visible_height: usize) -> Flow {
    let parent = app
        .split_views()
        .and_then(|(primary, secondary)| (app.active_view() == Some(secondary)).then_some(primary));
    let Some(parent) = parent else {
        dispatch_nav_motion(app, motion, visible_height);
        sync_split_views_after_motion(app);
        return Flow::Continue;
    };

    let parent_height = app.visible_height_for(parent, visible_height);
    let before = view_cursor_index(app, parent);
    dispatch_nav_motion_for_view(app, parent, motion, parent_height);

    if view_cursor_index(app, parent) != before {
        sync_split_views_after_scroll(app, parent);
    }

    Flow::Continue
}

/// Scrolls `kind`'s viewport down by `n` lines without moving input focus.
pub fn scroll_view_down(app: &mut AppState, kind: ViewKind, n: usize, visible_height: usize) {
    dispatch_nav_motion_for_view(app, kind, NavMotion::ScrollDown(n), visible_height);
}

/// Scrolls `kind`'s viewport up by `n` lines without moving input focus.
pub fn scroll_view_up(app: &mut AppState, kind: ViewKind, n: usize, visible_height: usize) {
    dispatch_nav_motion_for_view(app, kind, NavMotion::ScrollUp(n), visible_height);
}

fn reconcile_diff_horizontal_wrap_transition(
    app: &mut AppState,
    kind: ViewKind,
    was_zero: bool,
    fallback_height: usize,
) {
    if kind != ViewKind::Diff || !app.config.options.wrap_lines {
        return;
    }
    let is_zero = app.views.diff().is_some_and(|dv| dv.col_offset() == 0);
    if is_zero == was_zero {
        return;
    }
    let vh = app.visible_height_for(ViewKind::Diff, fallback_height);
    if vh > 0
        && let Some(dv) = app.views.diff_mut()
    {
        dv.adjust_scroll(vh);
    }
}

/// Scrolls `kind`'s viewport left by `n` columns, reconciling soft-wrap scroll when
/// `DiffView` transitions across `col_offset == 0`.
pub(crate) fn scroll_view_left_with_height(
    app: &mut AppState,
    kind: ViewKind,
    n: usize,
    fallback_height: usize,
) {
    let was_zero =
        kind == ViewKind::Diff && app.views.diff().is_some_and(|dv| dv.col_offset() == 0);
    if let Some(view) = app.view_mut(kind) {
        view.scroll_left(n);
    }
    reconcile_diff_horizontal_wrap_transition(app, kind, was_zero, fallback_height);
}

/// Scrolls `kind`'s viewport right by `n` columns, reconciling soft-wrap scroll when
/// `DiffView` transitions across `col_offset == 0`.
pub(crate) fn scroll_view_right_with_height(
    app: &mut AppState,
    kind: ViewKind,
    n: usize,
    fallback_height: usize,
) {
    let was_zero =
        kind == ViewKind::Diff && app.views.diff().is_some_and(|dv| dv.col_offset() == 0);
    if let Some(view) = app.view_mut(kind) {
        view.scroll_right(n);
    }
    reconcile_diff_horizontal_wrap_transition(app, kind, was_zero, fallback_height);
}

/// Resets `kind`'s horizontal scroll offset to column 0, reconciling soft-wrap scroll when
/// `DiffView` transitions across `col_offset == 0`.
pub(crate) fn scroll_view_first_col_with_height(
    app: &mut AppState,
    kind: ViewKind,
    fallback_height: usize,
) {
    let was_zero =
        kind == ViewKind::Diff && app.views.diff().is_some_and(|dv| dv.col_offset() == 0);
    if let Some(view) = app.view_mut(kind) {
        view.scroll_first_col();
    }
    reconcile_diff_horizontal_wrap_transition(app, kind, was_zero, fallback_height);
}

/// Scrolls `kind`'s viewport left by `n` columns.
pub fn scroll_view_left(app: &mut AppState, kind: ViewKind, n: usize) {
    scroll_view_left_with_height(app, kind, n, 0);
}

/// Scrolls `kind`'s viewport right by `n` columns.
pub fn scroll_view_right(app: &mut AppState, kind: ViewKind, n: usize) {
    scroll_view_right_with_height(app, kind, n, 0);
}

/// Resets `kind`'s horizontal scroll offset to column 0.
pub fn scroll_view_first_col(app: &mut AppState, kind: ViewKind) {
    scroll_view_first_col_with_height(app, kind, 0);
}

/// Refreshes the split diff or blob pane after `kind`'s selection may have moved,
/// and triggers speculative diff prefetching on idle when single-pane.
pub fn sync_split_views_after_scroll(app: &mut AppState, kind: ViewKind) {
    match kind {
        ViewKind::Main => {
            sync_split_diff_if_open(app);
            schedule_speculative_diff_prefetch_if_idle(app);
        }
        ViewKind::Status => {
            let _ = sync_split_status_diff_if_open_inner(app, false, false);
            crate::app::actions::view_switch::sync_split_file_blob_after_navigation(
                app,
                ViewKind::Status,
            );
        }
        ViewKind::Refs | ViewKind::Stash | ViewKind::Reflog => {
            sync_split_commit_diff_if_open(app, kind);
        }
        ViewKind::Blame | ViewKind::Log => {
            sync_split_commit_diff_if_open(app, kind);
            crate::app::actions::view_switch::sync_split_file_blob_after_navigation(app, kind);
        }
        ViewKind::Tree => sync_split_tree_blob_if_open(app),
        ViewKind::Grep => sync_split_grep_blob_if_open(app),
        _ => {}
    }
}

/// Executes one Tree/Grep blob preview load on the global Rayon pool.
///
/// Guarantees exactly one nonblocking `try_send` completion signal on exit (including
/// early cancellation, error, or panic unwind) so the single-in-flight slot is never wedged.
pub(crate) fn spawn_blob_preview_worker(
    engine: tigrs_git::GitEngine,
    request_id: u64,
    token: CancellationToken,
    tx: crossbeam_channel::Sender<crate::app::tasks::BlobPreviewResponse>,
    intent: crate::app::tasks::BlobPreviewIntent,
) {
    use crate::app::tasks::{BlobPreviewIntent, BlobPreviewResponse};

    let generation = engine.generation();
    tigrs_core::global_compute_pool().spawn(move || {
        // Ensure a single completion notification is delivered even if cancelled or unwinding.
        let mut guard = scopeguard::guard(Some((tx, intent)), move |state| {
            if let Some((tx, intent)) = state {
                let _ = tx.try_send(BlobPreviewResponse {
                    request_id,
                    generation,
                    intent,
                    payload: None,
                });
            }
        });

        let is_tree_intent = matches!(guard.as_ref(), Some((_, BlobPreviewIntent::Tree { .. })));
        if token.is_cancelled() || (!is_tree_intent && engine.generation() != generation) {
            return;
        }

        let payload = match guard.as_ref().map(|(_, i)| i) {
            Some(BlobPreviewIntent::Tree {
                commit_id,
                entry_kind,
                entry_oid,
                path,
                ..
            }) => {
                let commit_id = *commit_id;
                let entry_kind = *entry_kind;
                let entry_oid = *entry_oid;
                let res = if entry_kind == tigrs_git::TreeEntryKind::Commit {
                    Ok(Arc::new(tigrs_git::BlobContent {
                        oid: entry_oid,
                        path: path.clone(),
                        size: 0,
                        is_binary: false,
                        lines: tigrs_core::LineBuffer::from(vec![format!(
                            "Subproject commit {entry_oid}"
                        )]),
                    }))
                } else {
                    engine.read_blob(entry_oid, path)
                };
                if token.is_cancelled() {
                    return;
                }
                Some(res.map(|blob| (commit_id, blob, false)))
            }
            Some(BlobPreviewIntent::Grep { path, .. }) => {
                let head_opt = engine.head_commit_id().ok();
                if token.is_cancelled() || engine.generation() != generation {
                    return;
                }
                let (blob_res, is_worktree) = match engine.read_worktree_blob(path) {
                    Ok(blob) => (Ok(Arc::new(blob)), true),
                    Err(wt_err) => {
                        if let Some(head_id) = head_opt {
                            (engine.read_blob_at_commit_path(head_id, path), false)
                        } else {
                            (Err(wt_err), false)
                        }
                    }
                };
                if token.is_cancelled() || engine.generation() != generation {
                    return;
                }
                Some(blob_res.map(|blob| {
                    let commit_id =
                        head_opt.unwrap_or_else(|| tigrs_git::ObjectId::null(blob.oid.kind()));
                    (commit_id, blob, is_worktree)
                }))
            }
            None => None,
        };

        if let Some((tx, intent)) = guard.take() {
            let _ = tx.try_send(BlobPreviewResponse {
                request_id,
                generation,
                intent,
                payload,
            });
        }
    });
}

/// Validates whether `intent` still matches the live owner/child split pair and cursor target.
fn blob_preview_intent_still_matches(
    app: &AppState,
    intent: &crate::app::tasks::BlobPreviewIntent,
) -> bool {
    use crate::app::tasks::BlobPreviewIntent;

    if intent.owner_epoch() != app.tasks.blob_preview.owner_epoch {
        return false;
    }
    if app.split_views() != Some((intent.owner_kind(), ViewKind::Blob))
        || app.views.blob().is_none()
    {
        return false;
    }
    match intent {
        BlobPreviewIntent::Tree {
            commit_id,
            entry_kind,
            entry_oid,
            path,
            ..
        } => app.views.tree().is_some_and(|t| {
            t.commit_oid() == *commit_id
                && matches!(
                    t.selected_row(),
                    Some(crate::view::TreeRow::Entry(e))
                        if !e.is_dir()
                            && e.kind == *entry_kind
                            && e.oid == *entry_oid
                            && e.exact_utf8_path() == Some(path.as_str())
                )
        }),
        BlobPreviewIntent::Grep { path, .. } => app
            .views
            .grep()
            .and_then(crate::view::GrepView::selected_match)
            .is_some_and(|m| m.exact_utf8_path() == Some(path.as_str())),
    }
}

/// Handles one completed [`crate::app::tasks::BlobPreviewResponse`] on the UI thread:
/// releases the running slot, installs the blob only if still current, and spawns at most
/// one queued pending intent if still valid.
pub(crate) fn on_blob_preview_result(
    app: &mut AppState,
    resp: crate::app::tasks::BlobPreviewResponse,
    visible_height: usize,
) -> bool {
    use crate::app::tasks::BlobPreviewIntent;

    app.tasks.blob_preview.mark_completed(resp.request_id);

    let mut installed = false;
    let is_current = app.tasks.blob_preview.task.is_current(resp.request_id);
    let is_tree_intent = matches!(resp.intent, BlobPreviewIntent::Tree { .. });
    let gen_ok = is_tree_intent
        || app
            .engine
            .as_ref()
            .is_some_and(|e| e.generation() == resp.generation);
    let intent_matches = blob_preview_intent_still_matches(app, &resp.intent);

    if is_current && gen_ok && intent_matches {
        match resp.payload {
            Some(Ok((commit_id, blob, is_worktree))) => {
                let mut bv =
                    crate::view::BlobView::new_with_options(commit_id, blob, &app.config.options)
                        .with_worktree_backed(is_worktree);
                if let BlobPreviewIntent::Grep { .. } = resp.intent {
                    let live_line = app
                        .views
                        .grep()
                        .and_then(crate::view::GrepView::selected_match)
                        .map_or(1, |m| m.line_num);
                    bv.set_cursor(live_line.saturating_sub(1), visible_height);
                }
                app.views.set_blob(bv);
                installed = true;
            }
            Some(Err(_)) => {
                if let BlobPreviewIntent::Grep { force: true, .. } = resp.intent {
                    app.views.clear_view(ViewKind::Blob);
                    installed = true;
                }
            }
            None => {}
        }
    } else if is_current
        && !gen_ok
        && intent_matches
        && app.tasks.blob_preview.pending_intent.is_none()
    {
        // Worktree generation bumped mid-load for a Grep preview: re-queue once at the current
        // generation so the split Blob preview never strands on the previous file.
        app.tasks.blob_preview.pending_intent = Some(resp.intent);
    }

    // Launch the single replaceable pending intent if idle and still current.
    if app.tasks.blob_preview.running_request_id.is_none()
        && let Some(next_intent) = app.tasks.blob_preview.pending_intent.take()
        && blob_preview_intent_still_matches(app, &next_intent)
        && let Some(engine) = app.engine.clone()
        && let Some((req_id, token, tx, intent)) =
            app.tasks.blob_preview.schedule_or_queue(next_intent)
    {
        spawn_blob_preview_worker(engine, req_id, token, tx, intent);
    }

    installed
}

/// Synchronizes the split `BlobView` pane with `TreeView`'s selected file entry if open.
pub fn sync_split_tree_blob_if_open(app: &mut AppState) {
    if app.split_views() != Some((ViewKind::Tree, ViewKind::Blob)) || app.views.blob().is_none() {
        return;
    }
    let Some((entry_kind, entry_oid, entry_path, commit_id)) =
        app.views.tree().and_then(|t| match t.selected_row()? {
            crate::view::TreeRow::Entry(e) if !e.is_dir() => Some((
                e.kind,
                e.oid,
                e.exact_utf8_path()?.to_string(),
                t.commit_oid(),
            )),
            _ => None,
        })
    else {
        return;
    };
    if app.views.blob().is_some_and(|bv| {
        bv.commit_oid() == commit_id && bv.blob_oid() == entry_oid && bv.path() == entry_path
    }) {
        app.tasks.blob_preview.cancel_and_clear(false);
        return;
    }
    let Some(engine) = app.engine.clone() else {
        return;
    };
    if app.tasks.blob_preview.task.has_sender() {
        let intent = crate::app::tasks::BlobPreviewIntent::Tree {
            commit_id,
            entry_kind,
            entry_oid,
            path: entry_path,
            owner_epoch: app.tasks.blob_preview.owner_epoch,
        };
        if let Some((req_id, token, tx, intent)) = app.tasks.blob_preview.schedule_or_queue(intent)
        {
            spawn_blob_preview_worker(engine, req_id, token, tx, intent);
        }
        return;
    }
    let blob_res = if entry_kind == tigrs_git::TreeEntryKind::Commit {
        Ok(std::sync::Arc::new(tigrs_git::BlobContent {
            oid: entry_oid,
            path: entry_path,
            size: 0,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec![format!("Subproject commit {entry_oid}")]),
        }))
    } else {
        engine.read_blob(entry_oid, &entry_path)
    };
    if let Ok(blob) = blob_res {
        app.views.set_blob(crate::view::BlobView::new_with_options(
            commit_id,
            blob,
            &app.config.options,
        ));
    }
}

/// Synchronizes the split `BlobView` pane with `GrepView`'s selected match if open.
pub fn sync_split_grep_blob_if_open(app: &mut AppState) {
    sync_split_grep_blob_if_open_force(app, false);
}

/// Synchronizes the split `BlobView` pane with `GrepView`'s selected match if open,
/// reloading the worktree file (or clearing `BlobView` when no match remains) when `force` is `true`.
pub fn sync_split_grep_blob_if_open_force(app: &mut AppState, force: bool) {
    if app.split_views() != Some((ViewKind::Grep, ViewKind::Blob)) || app.views.blob().is_none() {
        return;
    }
    let Some((path, line_num)) = app.views.grep().and_then(|g| {
        let m = g.selected_match()?;
        Some((m.exact_utf8_path()?.to_string(), m.line_num))
    }) else {
        if force {
            app.tasks.blob_preview.cancel_and_clear(true);
            app.views.clear_view(ViewKind::Blob);
        }
        return;
    };
    let visible = app.ui.last_terminal_size.map_or(24, |(w, h)| {
        app.visible_height_for(ViewKind::Blob, app.active_view_visible_height(w, h))
    });
    // Same-file worktree shortcut MUST run before any Git calls (`head_commit_id`).
    if !force
        && let Some(bv) = app.views.blob_mut()
        && bv.is_worktree_backed()
        && bv.path() == path
    {
        bv.set_cursor(line_num.saturating_sub(1), visible);
        app.tasks.blob_preview.cancel_and_clear(false);
        return;
    }
    let Some(engine) = app.engine.clone() else {
        return;
    };
    if app.tasks.blob_preview.task.has_sender() {
        let intent = crate::app::tasks::BlobPreviewIntent::Grep {
            path,
            line_num,
            force,
            owner_epoch: app.tasks.blob_preview.owner_epoch,
        };
        if let Some((req_id, token, tx, intent)) = app.tasks.blob_preview.schedule_or_queue(intent)
        {
            spawn_blob_preview_worker(engine, req_id, token, tx, intent);
        }
        return;
    }
    let head_opt = engine.head_commit_id().ok();
    let (blob_res, is_worktree) = match engine.read_worktree_blob(&path) {
        Ok(blob) => (Ok(std::sync::Arc::new(blob)), true),
        Err(wt_err) => {
            if let Some(head_id) = head_opt {
                (engine.read_blob_at_commit_path(head_id, &path), false)
            } else {
                (Err(wt_err), false)
            }
        }
    };
    if let Ok(blob) = blob_res {
        let commit_id = head_opt.unwrap_or_else(|| tigrs_git::ObjectId::null(blob.oid.kind()));
        let mut bv = crate::view::BlobView::new_with_options(commit_id, blob, &app.config.options)
            .with_worktree_backed(is_worktree);
        bv.set_cursor(line_num.saturating_sub(1), visible);
        app.views.set_blob(bv);
    } else if force {
        app.views.clear_view(ViewKind::Blob);
    }
}

/// Schedules a speculative background commit diff calculation when user idles on a commit.
pub fn schedule_speculative_diff_prefetch_if_idle(app: &mut AppState) {
    app.tasks.cancels.cancel_prefetch();
    let (changes_kind, commit_id) = main_selection(app);
    if changes_kind.is_some() {
        app.tasks.pending_speculative_prefetch = None;
        return;
    }
    if let (Some(commit_id), Some(engine)) = (commit_id, &app.engine) {
        let radius = crate::options::UiMemoryBudget::for_profile(app.config.options.memory_profile)
            .prefetch_window_radius;
        if radius == 0 {
            app.tasks.pending_speculative_prefetch = None;
            return;
        }
        // Check the selected commit first, then ±1..=radius neighbors in main_view.
        let mut candidate_oid = None;
        if engine.get_cached_diff(&commit_id).is_none() {
            candidate_oid = Some(commit_id);
        } else if let Some(main) = app.views.main() {
            let commits = main.commits();
            if let Some(center) = main.commit_index_for_id(&commit_id) {
                for dist in 1..=radius {
                    if let Some(next_c) = commits.get(center + dist)
                        && engine.get_cached_diff(&next_c.id).is_none()
                    {
                        candidate_oid = Some(next_c.id);
                        break;
                    }
                    if let Some(prev_idx) = center.checked_sub(dist)
                        && let Some(prev_c) = commits.get(prev_idx)
                        && engine.get_cached_diff(&prev_c.id).is_none()
                    {
                        candidate_oid = Some(prev_c.id);
                        break;
                    }
                }
            }
        }
        if let Some(target_oid) = candidate_oid {
            let deadline = Instant::now() + SPECULATIVE_PREFETCH_INTERVAL;
            app.tasks.pending_speculative_prefetch = Some((target_oid, deadline));
        } else {
            app.tasks.pending_speculative_prefetch = None;
        }
    } else {
        app.tasks.pending_speculative_prefetch = None;
    }
}

/// Synchronizes split views after a cursor motion in the currently active view.
pub fn sync_split_views_after_motion(app: &mut AppState) {
    if let Some(kind) = app.active_view() {
        sync_split_views_after_scroll(app, kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::MainView;

    #[test]
    fn test_view_ref_and_mut_dispatch() {
        let mut app = AppState::default();
        assert!(app.view_ref(ViewKind::Main).is_none());
        assert!(!app.has_view(ViewKind::Main));

        let mut main = MainView::new("main".to_string());
        main.set_cursor(0, 24);
        app.views.set_main(main);

        assert!(app.view_ref(ViewKind::Main).is_some());
        assert!(app.has_view(ViewKind::Main));
        assert_eq!(view_cursor_index(&app, ViewKind::Main), Some(0));
        assert_eq!(
            app.view_ref(ViewKind::Main).map(View::scroll_offset),
            Some(0)
        );
        assert_eq!(app.view_ref(ViewKind::Main).map(View::line_count), Some(0));

        dispatch_nav_motion_for_view(&mut app, ViewKind::Main, NavMotion::Down(1), 24);
        assert_eq!(view_cursor_index(&app, ViewKind::Main), Some(0));

        app.clear_view(ViewKind::Main);
        assert!(app.views.main().is_none());
        assert!(!app.has_view(ViewKind::Main));
    }

    fn dispatch_run_git(dir: &std::path::Path, args: &[&str]) -> bool {
        std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
            .env("GIT_CONFIG_VALUE_0", "true")
            .args([
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("spawn git")
            .status
            .success()
    }

    fn make_dispatch_repo() -> (tempfile::TempDir, tigrs_git::GitEngine) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        assert!(dispatch_run_git(root, &["init", "-b", "main"]));
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(root.join("b.rs"), "fn b() {}\nfn b2() {}\n").unwrap();
        assert!(dispatch_run_git(root, &["add", "."]));
        assert!(dispatch_run_git(root, &["commit", "-m", "initial"]));
        let eng = tigrs_git::GitEngine::open(Some(root)).expect("open repo");
        (tmp, eng)
    }

    #[test]
    fn test_blob_preview_worker_and_on_blob_preview_result_lifecycle() {
        use crate::app::tasks::{BlobPreviewIntent, BlobPreviewResponse};
        use crate::view::{BlobView, GrepView, TreeView};
        use std::time::Duration;
        use tigrs_git::{BlobContent, GrepMatch, ObjectId, TreeEntry, TreeEntryKind, TreeListing};

        let (tmp, eng) = make_dispatch_repo();
        let root = tmp.path();
        let head = eng.head_commit_id().unwrap();
        let listing = eng.read_tree(head, "").unwrap();
        let a_entry = listing
            .entries
            .iter()
            .find(|e| e.name == "a.rs")
            .unwrap()
            .clone();
        let b_entry = listing
            .entries
            .iter()
            .find(|e| e.name == "b.rs")
            .unwrap()
            .clone();

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let (tx, rx) = crossbeam_channel::bounded::<BlobPreviewResponse>(1);
        app.tasks.blob_preview.task.tx = Some(tx);

        // Open Tree | Blob split showing b.rs, with Tree cursor on a.rs.
        let mut tv = TreeView::new(listing.clone());
        let a_idx = (0..tv.total_rows())
            .find(|&i| matches!(tv.row_at(i), Some(crate::view::TreeRow::Entry(e)) if e.name == "a.rs"))
            .unwrap();
        let b_idx = (0..tv.total_rows())
            .find(|&i| matches!(tv.row_at(i), Some(crate::view::TreeRow::Entry(e)) if e.name == "b.rs"))
            .unwrap();
        tv.set_cursor(a_idx, 20);
        app.views.open_tree(tv);
        let b_blob = eng.read_blob(b_entry.oid, "b.rs").unwrap();
        app.views.open_blob(BlobView::new(head, b_blob));
        assert_eq!(app.split_views(), Some((ViewKind::Tree, ViewKind::Blob)));

        // Async Tree preview spawns worker and installs a.rs even after a worktree generation bump.
        sync_split_tree_blob_if_open(&mut app);
        let _ = app.engine.as_mut().unwrap().purge_worktree_caches();
        let resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tree blob resp");
        assert!(on_blob_preview_result(&mut app, resp, 20));
        assert_eq!(app.views.blob().unwrap().path(), "a.rs");

        // Same-entry shortcut does not spawn a worker.
        sync_split_tree_blob_if_open(&mut app);
        assert!(app.tasks.blob_preview.running_request_id.is_none());

        // Pre-cancelled worker emits payload: None via scopeguard so slot never wedges.
        let (src, tok) = CancellationToken::new();
        src.cancel();
        let (req_id, _, tx_opt) = app.tasks.blob_preview.task.begin_request();
        app.tasks.blob_preview.running_request_id = Some(req_id);
        let cancel_intent = BlobPreviewIntent::Tree {
            commit_id: head,
            entry_kind: TreeEntryKind::Blob,
            entry_oid: b_entry.oid,
            path: "b.rs".to_string(),
            owner_epoch: app.tasks.blob_preview.owner_epoch,
        };
        assert_eq!(cancel_intent.owner_kind(), ViewKind::Tree);
        assert_eq!(
            cancel_intent.owner_epoch(),
            app.tasks.blob_preview.owner_epoch
        );
        spawn_blob_preview_worker(eng.clone(), req_id, tok, tx_opt.unwrap(), cancel_intent);
        let cancel_resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("cancel sentinel");
        assert!(cancel_resp.payload.is_none());
        assert!(!on_blob_preview_result(&mut app, cancel_resp, 20));
        assert!(app.tasks.blob_preview.running_request_id.is_none());

        // Submodule (TreeEntryKind::Commit) preview synthesizes "Subproject commit <oid>".
        let sub_oid = ObjectId::from_bytes_or_panic(&[7u8; 20]);
        let sub_listing = TreeListing {
            commit_oid: head,
            path: String::new(),
            parent_path: None,
            entries: vec![TreeEntry {
                name: "sub".to_string(),
                path: "sub".to_string(),
                raw_path: None,
                kind: TreeEntryKind::Commit,
                mode: 0o160_000,
                oid: sub_oid,
                size: None,
            }],
        };
        app.views.tree_mut().unwrap().set_listing(sub_listing);
        sync_split_tree_blob_if_open(&mut app);
        let sub_resp = rx.recv_timeout(Duration::from_secs(10)).expect("sub resp");
        assert!(on_blob_preview_result(&mut app, sub_resp, 20));
        assert_eq!(app.views.blob().unwrap().path(), "sub");

        // Stale owner_epoch discards reply while launching a queued valid pending_intent.
        app.views.tree_mut().unwrap().set_listing(listing);
        app.views.tree_mut().unwrap().set_cursor(b_idx, 20);
        let cur_epoch = app.tasks.blob_preview.owner_epoch;
        let stale_resp = BlobPreviewResponse {
            request_id: app.tasks.blob_preview.task.active_request_id,
            generation: eng.generation(),
            intent: BlobPreviewIntent::Tree {
                commit_id: head,
                entry_kind: TreeEntryKind::Blob,
                entry_oid: a_entry.oid,
                path: "a.rs".to_string(),
                owner_epoch: cur_epoch.wrapping_sub(1),
            },
            payload: Some(Err(tigrs_core::TigError::Git("stale".to_string()))),
        };
        app.tasks.blob_preview.pending_intent = Some(BlobPreviewIntent::Tree {
            commit_id: head,
            entry_kind: TreeEntryKind::Blob,
            entry_oid: b_entry.oid,
            path: "b.rs".to_string(),
            owner_epoch: cur_epoch,
        });
        assert!(!on_blob_preview_result(&mut app, stale_resp, 20));
        let queued_resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("queued b.rs");
        assert!(on_blob_preview_result(&mut app, queued_resp, 20));
        assert_eq!(app.views.blob().unwrap().path(), "b.rs");

        // Grep | Blob async preview: worktree hit, generation-mismatch re-queue, HEAD fallback, and force:true error clear.
        let gv = GrepView::new(
            "fn",
            vec![
                GrepMatch {
                    path: "b.rs".to_string(),
                    raw_path: None,
                    line_num: 2,
                    content: "fn b2() {}".to_string(),
                },
                GrepMatch {
                    path: "a.rs".to_string(),
                    raw_path: None,
                    line_num: 1,
                    content: "fn a() {}".to_string(),
                },
            ],
        );
        app.views.open_grep(gv);
        let dummy_blob = Arc::new(BlobContent {
            oid: sub_oid,
            path: "other.rs".to_string(),
            size: 1,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec!["x".to_string()]),
        });
        app.views.open_blob(BlobView::new(head, dummy_blob));
        sync_split_grep_blob_if_open(&mut app);
        let grep_resp = rx.recv_timeout(Duration::from_secs(10)).expect("grep b.rs");
        assert!(on_blob_preview_result(&mut app, grep_resp, 20));
        assert_eq!(app.views.blob().unwrap().path(), "b.rs");
        assert_eq!(app.views.blob().unwrap().cursor(), 1);
        assert!(app.views.blob().unwrap().is_worktree_backed());

        // Same-file worktree shortcut moves cursor without spawning worker.
        sync_split_grep_blob_if_open(&mut app);
        assert!(app.tasks.blob_preview.running_request_id.is_none());

        // Delete a.rs from worktree so Grep preview falls back to HEAD commit blob.
        std::fs::remove_file(root.join("a.rs")).unwrap();
        app.views.grep_mut().unwrap().set_cursor(1, 20);
        sync_split_grep_blob_if_open(&mut app);
        let fallback_resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("grep head fallback");
        assert!(on_blob_preview_result(&mut app, fallback_resp, 20));
        assert_eq!(app.views.blob().unwrap().path(), "a.rs");
        assert!(!app.views.blob().unwrap().is_worktree_backed());

        // Generation mismatch for a current Grep response re-queues once automatically.
        let (req_g, _, _) = app.tasks.blob_preview.task.begin_request();
        let gen_resp = BlobPreviewResponse {
            request_id: req_g,
            generation: eng.generation().wrapping_sub(1),
            intent: BlobPreviewIntent::Grep {
                path: "a.rs".to_string(),
                line_num: 1,
                force: false,
                owner_epoch: app.tasks.blob_preview.owner_epoch,
            },
            payload: Some(Err(tigrs_core::TigError::Git("old gen".to_string()))),
        };
        assert_eq!(gen_resp.intent.owner_kind(), ViewKind::Grep);
        assert!(!on_blob_preview_result(&mut app, gen_resp, 20));
        let retry_resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("re-queued grep");
        assert!(on_blob_preview_result(&mut app, retry_resp, 20));

        // force: false error keeps BlobView; force: true error clears BlobView.
        let (req_e1, _, _) = app.tasks.blob_preview.task.begin_request();
        let err_soft = BlobPreviewResponse {
            request_id: req_e1,
            generation: eng.generation(),
            intent: BlobPreviewIntent::Grep {
                path: "a.rs".to_string(),
                line_num: 1,
                force: false,
                owner_epoch: app.tasks.blob_preview.owner_epoch,
            },
            payload: Some(Err(tigrs_core::TigError::Git("nope".to_string()))),
        };
        assert!(!on_blob_preview_result(&mut app, err_soft, 20));
        assert!(app.views.blob().is_some());

        let (req_e2, _, _) = app.tasks.blob_preview.task.begin_request();
        let err_force = BlobPreviewResponse {
            request_id: req_e2,
            generation: eng.generation(),
            intent: BlobPreviewIntent::Grep {
                path: "a.rs".to_string(),
                line_num: 1,
                force: true,
                owner_epoch: app.tasks.blob_preview.owner_epoch,
            },
            payload: Some(Err(tigrs_core::TigError::Git("missing".to_string()))),
        };
        assert!(on_blob_preview_result(&mut app, err_force, 20));
        assert!(app.views.blob().is_none());

        // Empty grep with force: true clears open BlobView.
        app.views.open_grep(GrepView::new("none", Vec::new()));
        let b_blob2 = eng.read_blob(b_entry.oid, "b.rs").unwrap();
        app.views.open_blob(BlobView::new(head, b_blob2));
        sync_split_grep_blob_if_open_force(&mut app, true);
        assert!(app.views.blob().is_none());
    }

    #[test]
    fn test_status_header_click_split_sync_unmerged_sections_and_prefetch() {
        use crate::view::StatusView;
        use tigrs_git::{StatusReport, StatusSection, SyntheticDiffKind};

        let (tmp, eng) = make_dispatch_repo();
        let root = tmp.path();

        // Create a real merge conflict in a.rs plus an unstaged edit in b.rs.
        assert!(dispatch_run_git(root, &["checkout", "-b", "side"]));
        std::fs::write(root.join("a.rs"), "fn a_side() {}\n").unwrap();
        assert!(dispatch_run_git(root, &["add", "a.rs"]));
        assert!(dispatch_run_git(root, &["commit", "-m", "side"]));
        assert!(dispatch_run_git(root, &["checkout", "main"]));
        std::fs::write(root.join("a.rs"), "fn a_main() {}\n").unwrap();
        assert!(dispatch_run_git(root, &["add", "a.rs"]));
        assert!(dispatch_run_git(root, &["commit", "-m", "main"]));
        let _ = dispatch_run_git(root, &["merge", "side"]); // expected conflict
        std::fs::write(root.join("b.rs"), "fn b_mod() {}\nfn b2() {}\n").unwrap();
        std::fs::write(root.join("u.rs"), "fn u() {}\n").unwrap();

        let (_s, tok) = CancellationToken::new();
        let full_report = eng.load_status(&tok).expect("load conflict status");
        assert!(!full_report.unmerged.is_empty());
        assert!(!full_report.unstaged.is_empty());

        // section_has_items + compute_section_diff_for_report across unmerged-only, unstaged-only, and both.
        let unmerged_only = StatusReport {
            unmerged: full_report.unmerged.clone(),
            ..StatusReport::default()
        };
        assert!(section_has_items(
            &unmerged_only,
            StatusSection::Unstaged,
            true
        ));
        assert!(!section_has_items(
            &unmerged_only,
            StatusSection::Unstaged,
            false
        ));
        assert!(section_has_items(
            &unmerged_only,
            StatusSection::Unmerged,
            false
        ));
        assert!(!section_has_items(
            &unmerged_only,
            StatusSection::Staged,
            false
        ));
        let d_unmerged_only = compute_section_diff_for_report(
            &eng,
            &unmerged_only,
            StatusSection::Unstaged,
            true,
            &tok,
        )
        .expect("unmerged-only unstaged");
        assert_eq!(
            d_unmerged_only.synthetic_kind,
            Some(SyntheticDiffKind::UnstagedSection)
        );

        let d_both = compute_section_diff_for_report(
            &eng,
            &full_report,
            StatusSection::Unstaged,
            true,
            &tok,
        )
        .expect("combined unstaged+unmerged");
        assert!(d_both.files.len() >= 2);
        let d_raw_unmerged = compute_section_diff_for_report(
            &eng,
            &full_report,
            StatusSection::Unmerged,
            false,
            &tok,
        )
        .expect("raw unmerged");
        assert!(!d_raw_unmerged.files.is_empty());

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.set_changes_report(full_report.clone());
        assert!(compute_changes_diff(&app, ChangesKind::Unstaged).is_some());
        assert!(compute_changes_diff(&app, ChangesKind::Unstaged).is_some());
        request_changes_diff(&mut app, ChangesKind::Untracked);

        // sync_split_status_section_header_click: not in split -> no-op.
        sync_split_status_section_header_click(&mut app);

        let mut sv = StatusView::new(full_report.clone());
        let unstaged_hdr = (0..sv.line_count())
            .find(|&i| {
                matches!(
                    sv.row_at(i),
                    Some(crate::view::StatusRow::Header {
                        section: StatusSection::Unstaged,
                        ..
                    })
                )
            })
            .expect("unstaged header");
        sv.set_cursor(unstaged_hdr, 20);
        app.views.open_status(sv);
        let item_diff =
            get_or_create_status_item_diff_view(&mut app, full_report.unstaged[0].clone())
                .expect("status item diff");
        app.views.open_diff(item_diff);
        app.views.cycle_next(); // focus Status

        // Sync header click installs UnstagedSection with excludes_unmerged == true (stale report gen too).
        app.tasks.changes_report_generation = Some(0);
        sync_split_status_section_header_click(&mut app);
        assert!(app.views.diff().unwrap().excludes_unmerged());

        // Async header click arms DiffRequestTarget::StatusSection.
        let (dtx, _drx) = crossbeam_channel::bounded(4);
        app.tasks.diff_task.tx = Some(dtx);
        sync_split_status_section_header_click(&mut app);
        assert!(matches!(
            app.tasks.pending_diff_target,
            Some((
                DiffRequestTarget::StatusSection {
                    section: StatusSection::Unstaged,
                    excludes_unmerged: true,
                    ..
                },
                _,
                _
            ))
        ));
        app.tasks.diff_task.tx = None;

        // Cursor on header with open_item still present (sync & async) and missing open_item (section refresh).
        let open_it = full_report.unstaged[0].clone();
        let mut it_dv = DiffView::new_status(
            eng.compute_status_item_diff(&open_it).unwrap(),
            open_it.clone(),
        );
        it_dv.set_source_generation(Some(0));
        app.views.set_diff(it_dv);
        assert_eq!(sync_split_status_diff_if_open_force(&mut app, true), None);

        let (dtx2, _drx2) = crossbeam_channel::bounded(4);
        app.tasks.diff_task.tx = Some(dtx2);
        app.views.diff_mut().unwrap().set_source_generation(Some(0));
        assert_eq!(sync_split_status_diff_if_open_force(&mut app, false), None);
        assert!(app.tasks.pending_diff_target.is_some());

        // sync_active_status_diff_item: async, cached, and same-item no-op.
        sync_active_status_diff_item(&mut app, open_it.clone(), 20);
        app.views
            .diff_mut()
            .unwrap()
            .set_source_generation(Some(eng.generation()));
        sync_active_status_diff_item(&mut app, open_it, 20);
        app.tasks.diff_task.tx = None;

        // Maximized StagedSection empties -> closes diff; non-stale returns early.
        let mut unmerged_dv = app.create_diff_view(d_raw_unmerged);
        unmerged_dv.set_source_generation(Some(eng.generation()));
        app.views.set_diff(unmerged_dv);
        app.views.cycle_next(); // focus Diff
        app.views.set_maximized(true);
        assert_eq!(sync_split_status_diff_if_open_force(&mut app, false), None);
        assert_eq!(sync_split_status_diff_if_open_force(&mut app, true), None);

        // Visibly empty StatusView clears split diff.
        app.views.set_maximized(false);
        app.views
            .open_status(StatusView::new(StatusReport::default()));
        let u_dv = get_or_create_status_item_diff_view(&mut app, full_report.untracked[0].clone())
            .expect("untracked item diff");
        app.views.open_diff(u_dv);
        app.views.cycle_next();
        assert_eq!(app.active_view(), Some(ViewKind::Status));
        sync_split_status_diff_if_open(&mut app);
        assert!(app.views.diff().is_none());

        // selected_commit_for_view on non-commit view returns None.
        assert_eq!(selected_commit_for_view(&app, ViewKind::Help), None);

        // Speculative prefetch under MemoryProfile::Lean uses prefetch_window_radius == 1:
        // it schedules an uncached HEAD commit, and clears once HEAD is cached with no uncached neighbor.
        let head = eng.head_commit_id().unwrap();
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![tigrs_git::CommitSummary {
            id: head,
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("main"),
        }]);
        app.views.open_main(mv);
        app.config.options.memory_profile = tigrs_core::MemoryProfile::Lean;
        schedule_speculative_diff_prefetch_if_idle(&mut app);
        assert!(
            app.tasks
                .pending_speculative_prefetch
                .is_some_and(|(oid, _)| oid == head)
        );
        let _ = eng.compute_commit_diff(head).unwrap();
        schedule_speculative_diff_prefetch_if_idle(&mut app);
        assert!(app.tasks.pending_speculative_prefetch.is_none());
    }
}
