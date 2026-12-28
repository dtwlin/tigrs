// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Navigation, drill-down (`Enter`), parent navigation, and hunk/file jumps.

use crate::app::dispatch::open_diff_for_main_selection;
use crate::app::layout::ViewKind;
use crate::app::{AppState, Flow, with_engine_diff_blob_source};
use crate::view::{BlobView, TreeRow, TreeView, View};
use std::sync::Arc;

/// Handles the `Enter` action: drilling down into commits, diffs, directories, or blobs.
pub fn handle_enter(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Main) => open_diff_for_main_selection(app),
        Some(ViewKind::Status) => {
            crate::app::dispatch::open_status_selection_diff(app, false);
        }
        Some(ViewKind::Tree) => {
            let selected = app.views.tree().and_then(|t| t.selected_row().cloned());
            let commit_oid = app.views.tree().map(TreeView::commit_oid);
            if let (Some(row), Some(commit_id)) = (selected, commit_oid) {
                match row {
                    TreeRow::ParentDir => {
                        let parent = app
                            .views
                            .tree()
                            .and_then(|t| t.parent_path())
                            .unwrap_or("")
                            .to_string();
                        if let Some(engine) = &app.engine
                            && let Ok(listing) = engine.read_tree(commit_id, &parent)
                            && let Some(tree) = app.views.tree_mut()
                        {
                            tree.set_listing(listing);
                            crate::app::dispatch::sync_split_tree_blob_if_open(app);
                        }
                    }
                    TreeRow::Entry(entry) => {
                        if entry.is_dir() {
                            let Some(subpath) = entry.exact_utf8_path() else {
                                return Flow::Continue;
                            };
                            if let Some(engine) = &app.engine
                                && let Ok(listing) = engine.read_tree(commit_id, subpath)
                                && let Some(tree) = app.views.tree_mut()
                            {
                                tree.set_listing(listing);
                                crate::app::dispatch::sync_split_tree_blob_if_open(app);
                            }
                        } else {
                            let Some(file_path) = entry.exact_utf8_path() else {
                                return Flow::Continue;
                            };
                            app.tasks.blob_preview.cancel_and_clear(false);
                            let oid = entry.oid;
                            let is_commit_entry = entry.kind == tigrs_git::TreeEntryKind::Commit;
                            if let Some(engine) = &app.engine {
                                let blob_res = if is_commit_entry {
                                    Ok(Arc::new(tigrs_git::BlobContent {
                                        oid,
                                        path: file_path.to_string(),
                                        size: 0,
                                        is_binary: false,
                                        lines: tigrs_core::LineBuffer::from(vec![format!(
                                            "Subproject commit {oid}"
                                        )]),
                                    }))
                                } else {
                                    engine.read_blob(oid, file_path)
                                };
                                if let Ok(blob) = blob_res {
                                    let bv = BlobView::new_with_options(
                                        commit_id,
                                        blob,
                                        &app.config.options,
                                    );
                                    app.open_blob_view(bv, false);
                                }
                            }
                        }
                    }
                }
            }
        }
        Some(
            kind @ (ViewKind::Blame
            | ViewKind::Refs
            | ViewKind::Stash
            | ViewKind::Reflog
            | ViewKind::Log),
        ) => {
            let commit_id = app.view_ref(kind).and_then(View::selected_commit_id);
            if let (Some(commit_id), Some(engine)) = (commit_id, app.engine.clone()) {
                match engine.compute_commit_diff(commit_id) {
                    Ok(diff_data) => {
                        let view = app.create_diff_view(diff_data);
                        app.open_diff_view(view, false);
                    }
                    Err(err) => {
                        app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
                    }
                }
            }
        }
        Some(ViewKind::Grep) => {
            app.tasks.blob_preview.cancel_and_clear(false);
            let m = app.views.grep().and_then(|g| g.selected_match().cloned());
            if let (Some(m), Some(engine)) = (m, &app.engine) {
                let Some(exact_path) = m.exact_utf8_path() else {
                    app.ui.status_message =
                        Some(format!("Cannot open '{}': non-UTF-8 path", m.path));
                    return Flow::Continue;
                };
                let head_opt = engine.head_commit_id().ok();
                let (blob_res, is_worktree) = match engine.read_worktree_blob(exact_path) {
                    Ok(blob) => (Ok(Arc::new(blob)), true),
                    Err(wt_err) => {
                        if let Some(head_id) = head_opt {
                            (engine.read_blob_at_commit_path(head_id, exact_path), false)
                        } else {
                            (Err(wt_err), false)
                        }
                    }
                };
                match blob_res {
                    Ok(blob) => {
                        let commit_id =
                            head_opt.unwrap_or_else(|| tigrs_git::ObjectId::null(blob.oid.kind()));
                        let bv = BlobView::new_with_options(commit_id, blob, &app.config.options)
                            .with_worktree_backed(is_worktree);
                        app.open_blob_view(bv, false);
                        let blob_vis = app.visible_height_for(ViewKind::Blob, visible_height);
                        if let Some(open_bv) = app.views.blob_mut() {
                            open_bv.set_cursor(m.line_num.saturating_sub(1), blob_vis);
                        }
                    }
                    Err(err) => {
                        app.ui.status_message = Some(format!("Cannot open '{}': {err}", m.path));
                    }
                }
            }
        }
        Some(ViewKind::Diff) => {
            let effective_opts = app.effective_diff_options();
            let (msg, target) = if let Some(diff_view) = app.views.diff_mut() {
                let is_wt = diff_view.is_worktree_backed();
                let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
                    diff_view.handle_enter_with_source(&effective_opts, source, visible_height)
                });
                if msg.is_some() {
                    (msg, None)
                } else if diff_view.selected_file_and_lineno().is_some() {
                    (None, crate::view::View::selected_file_target(diff_view))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };

            if let Some(msg) = msg {
                app.ui.status_message = Some(msg);
            } else if let Some(target) = target {
                crate::app::actions::view_switch::open_blob_from_target(
                    app,
                    target,
                    Some(ViewKind::Diff),
                    visible_height,
                );
            }
        }
        _ => {}
    }
    Flow::Continue
}

/// Handles the `Parent` action: navigates to parent directory, parent blame, or older log commit.
pub fn handle_parent(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Diff) => {
            if matches!(app.split_views(), Some((_, ViewKind::Diff))) {
                let _ = crate::app::dispatch::move_in_parent_view(
                    app,
                    crate::app::dispatch::NavMotion::Down(1),
                    visible_height,
                );
            }
        }
        Some(ViewKind::Tree) => {
            let sub_info = app.views.tree().and_then(|t| {
                (!t.current_path().is_empty())
                    .then(|| (t.parent_path().unwrap_or("").to_string(), t.commit_oid()))
            });
            if let Some((parent, commit_oid)) = sub_info
                && let Some(engine) = &app.engine
                && let Ok(listing) = engine.read_tree(commit_oid, &parent)
                && let Some(tree) = app.views.tree_mut()
            {
                tree.set_listing(listing);
                crate::app::dispatch::sync_split_tree_blob_if_open(app);
            }
        }
        Some(ViewKind::Blame) => {
            let blame_info = match app.views.blame().and_then(|b| {
                let line = b.selected_line()?;
                let parent = line.parent_commit_id?;
                let raw_path = if line.source_path.is_some() || line.raw_source_path.is_some() {
                    line.exact_utf8_source_path().map(str::to_string).ok_or(())
                } else {
                    Ok(b.path().to_string())
                };
                let target_cursor = line.source_line_number.saturating_sub(1);
                Some(raw_path.map(|p| (parent, line.commit_id, p, target_cursor)))
            }) {
                Some(Ok(info)) => Some(info),
                Some(Err(())) => {
                    if let Some(blame) = app.views.blame_mut() {
                        blame.set_status_message(
                            "Cannot blame parent: non-UTF-8 source path".to_string(),
                        );
                    }
                    return Flow::Continue;
                }
                None => None,
            };
            if let Some((parent_id, blamed_commit_id, raw_path, cursor)) = blame_info {
                let path = app.engine.as_ref().map_or(raw_path.clone(), |eng| {
                    eng.resolve_parent_blame_path(parent_id, blamed_commit_id, &raw_path)
                });
                if let Some(engine) = &app.engine
                    && let Some(cached) = engine.get_cached_blame(parent_id, &path)
                {
                    app.tasks.blame_task.cancel_in_flight();
                    if let Some(blame) = app.views.blame_mut() {
                        blame.navigate_to(parent_id, path, cursor);
                        blame.apply_blame_result_with_options(cached, &app.config.options);
                        blame.set_cursor(cursor, visible_height);
                    }
                    crate::app::dispatch::sync_split_commit_diff_if_open(app, ViewKind::Blame);
                    crate::app::actions::view_switch::sync_split_file_blob_if_open(
                        app,
                        ViewKind::Blame,
                    );
                    return Flow::Continue;
                }
                if app.tasks.blame_task.has_sender() {
                    if let Some(engine) = &app.engine {
                        let eng = engine.clone();
                        if let (req_id, token, Some(worker_tx)) =
                            app.tasks.blame_task.begin_request()
                        {
                            let p = path.clone();
                            let loading_msg = crate::i18n::catalog(app.config.options.locale())
                                .notices
                                .loading_blame
                                .to_string();
                            if let Some(blame) = app.views.blame_mut() {
                                blame.set_status_message(loading_msg);
                            }
                            tigrs_core::global_compute_pool().spawn(move || {
                                if token.is_cancelled() {
                                    return;
                                }
                                let res = eng.blame_file_cancellable(parent_id, &p, &token);
                                if token.is_cancelled() {
                                    return;
                                }
                                let _ = tigrs_core::send_or_yield(
                                    &worker_tx,
                                    crate::app::BlameWorkerResponse {
                                        commit_id: Some(parent_id),
                                        path: p.clone(),
                                        request_id: req_id,
                                        nav: crate::app::BlameNavKind::Parent {
                                            commit_id: parent_id,
                                            path: p,
                                            cursor,
                                            visible_height,
                                        },
                                        result: res,
                                    },
                                    &token,
                                );
                            });
                        }
                    }
                } else if let Some(engine) = &app.engine {
                    match engine.blame_file(parent_id, &path) {
                        Ok(res) => {
                            if let Some(blame) = app.views.blame_mut() {
                                blame.navigate_to(parent_id, path, cursor);
                                blame.apply_blame_result_with_options(res, &app.config.options);
                                blame.set_cursor(cursor, visible_height);
                            }
                            crate::app::dispatch::sync_split_commit_diff_if_open(
                                app,
                                ViewKind::Blame,
                            );
                            crate::app::actions::view_switch::sync_split_file_blob_if_open(
                                app,
                                ViewKind::Blame,
                            );
                        }
                        Err(err) => {
                            if let Some(blame) = app.views.blame_mut() {
                                blame.set_status_message(format!("Cannot blame parent: {err}"));
                            }
                        }
                    }
                }
            } else {
                let msg = crate::i18n::catalog(app.config.options.locale())
                    .notices
                    .blame_no_parents
                    .to_string();
                if let Some(blame) = app.views.blame_mut() {
                    blame.set_status_message(msg);
                }
            }
        }
        _ => {}
    }
    Flow::Continue
}

/// Handles the `Back` action: navigates backwards in blame history or tree directory hierarchy.
pub fn handle_back(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Blame) => {
            let prev_entry = app.views.blame().and_then(|b| b.peek_history().cloned());
            if let Some(prev) = prev_entry {
                if let Some(engine) = &app.engine
                    && let Some(cached) = engine.get_cached_blame(prev.commit_oid, &prev.path)
                {
                    app.tasks.blame_task.cancel_in_flight();
                    if let Some(blame) = app.views.blame_mut() {
                        let _ = blame.pop_history();
                        blame.navigate_back_to_with_options(
                            prev,
                            cached,
                            &app.config.options,
                            visible_height,
                        );
                    }
                    crate::app::dispatch::sync_split_commit_diff_if_open(app, ViewKind::Blame);
                    crate::app::actions::view_switch::sync_split_file_blob_if_open(
                        app,
                        ViewKind::Blame,
                    );
                    return Flow::Continue;
                }
                if app.tasks.blame_task.has_sender() {
                    if let Some(engine) = &app.engine {
                        let eng = engine.clone();
                        if let (req_id, token, Some(worker_tx)) =
                            app.tasks.blame_task.begin_request()
                        {
                            let commit_oid = prev.commit_oid;
                            let path = prev.path.clone();
                            let loading_msg = crate::i18n::catalog(app.config.options.locale())
                                .notices
                                .loading_blame
                                .to_string();
                            if let Some(blame) = app.views.blame_mut() {
                                blame.set_status_message(loading_msg);
                            }
                            tigrs_core::global_compute_pool().spawn(move || {
                                if token.is_cancelled() {
                                    return;
                                }
                                let res = eng.blame_file_cancellable(commit_oid, &path, &token);
                                if token.is_cancelled() {
                                    return;
                                }
                                let _ = tigrs_core::send_or_yield(
                                    &worker_tx,
                                    crate::app::BlameWorkerResponse {
                                        commit_id: Some(commit_oid),
                                        path,
                                        request_id: req_id,
                                        nav: crate::app::BlameNavKind::Back {
                                            prev_entry: prev,
                                            visible_height,
                                        },
                                        result: res,
                                    },
                                    &token,
                                );
                            });
                        }
                    }
                } else if let Some(engine) = &app.engine {
                    match engine.blame_file(prev.commit_oid, &prev.path) {
                        Ok(res) => {
                            if let Some(blame) = app.views.blame_mut() {
                                let _ = blame.pop_history();
                                blame.navigate_back_to_with_options(
                                    prev,
                                    res,
                                    &app.config.options,
                                    visible_height,
                                );
                                crate::app::dispatch::sync_split_commit_diff_if_open(
                                    app,
                                    ViewKind::Blame,
                                );
                                crate::app::actions::view_switch::sync_split_file_blob_if_open(
                                    app,
                                    ViewKind::Blame,
                                );
                            }
                        }
                        Err(err) => {
                            if let Some(blame) = app.views.blame_mut() {
                                blame.set_status_message(format!("Cannot restore blame: {err}"));
                            }
                        }
                    }
                }
            } else {
                let msg = crate::i18n::catalog(app.config.options.locale())
                    .notices
                    .blame_start_of_history
                    .to_string();
                if let Some(blame) = app.views.blame_mut() {
                    blame.set_status_message(msg);
                }
            }
        }
        Some(ViewKind::Tree) => {
            let sub_info = app.views.tree().and_then(|t| {
                (!t.current_path().is_empty())
                    .then(|| (t.parent_path().unwrap_or("").to_string(), t.commit_oid()))
            });
            if let Some((parent, commit_oid)) = sub_info {
                if let Some(engine) = &app.engine
                    && let Ok(listing) = engine.read_tree(commit_oid, &parent)
                    && let Some(tree) = app.views.tree_mut()
                {
                    tree.set_listing(listing);
                    crate::app::dispatch::sync_split_tree_blob_if_open(app);
                }
            } else if app.views.stack_len() > 1 {
                app.pop_active_view();
            }
        }
        _ => {
            if app.views.stack_len() > 1 {
                app.pop_active_view();
            }
        }
    }
    Flow::Continue
}

/// Handles the `NextHunk` action in `DiffView`.
pub fn handle_next_hunk(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff) = app.views.diff_mut() {
        diff.next_hunk(visible_height);
    }
    Flow::Continue
}

/// Handles the `PrevHunk` action in `DiffView`.
pub fn handle_prev_hunk(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff) = app.views.diff_mut() {
        diff.prev_hunk(visible_height);
    }
    Flow::Continue
}

/// Handles the `NextFile` action in `DiffView`.
pub fn handle_next_file(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff) = app.views.diff_mut() {
        diff.next_file(visible_height);
    }
    Flow::Continue
}

/// Handles the `PrevFile` action in `DiffView`.
pub fn handle_prev_file(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff) = app.views.diff_mut() {
        diff.prev_file(visible_height);
    }
    Flow::Continue
}

/// Handles the `ToggleFileFold` (`za`) action in `DiffView`.
pub fn handle_toggle_file_fold(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let is_wt = diff_view.is_worktree_backed();
        let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.toggle_fold_current_file_with_source(&effective_opts, source, visible_height)
        });
        if let Some(msg) = msg {
            app.ui.status_message = Some(msg);
        }
    }
    Flow::Continue
}

/// Handles the `FoldAllFiles` (`zM`) action in `DiffView`.
pub fn handle_fold_all_files(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let is_wt = diff_view.is_worktree_backed();
        let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.fold_all_files_with_source(&effective_opts, source, visible_height)
        });
        if !msg.is_empty() {
            app.ui.status_message = Some(msg);
        }
    }
    Flow::Continue
}

/// Handles the `UnfoldAllFiles` (`zR`) action in `DiffView`.
pub fn handle_unfold_all_files(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let is_wt = diff_view.is_worktree_backed();
        let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.unfold_all_files_with_source(&effective_opts, source, visible_height)
        });
        if !msg.is_empty() {
            app.ui.status_message = Some(msg);
        }
    }
    Flow::Continue
}

/// Handles the `ExpandHunkContext` (`+` / `=`) action in `DiffView`.
pub fn handle_expand_hunk_context(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let is_wt = diff_view.is_worktree_backed();
        let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.expand_current_hunk_context_with_source(
                10,
                &effective_opts,
                source,
                visible_height,
            )
        });
        if let Some(msg) = msg {
            app.ui.status_message = Some(msg);
        }
    }
    Flow::Continue
}

/// Handles the `ShrinkHunkContext` (`_`) action in `DiffView`.
pub fn handle_shrink_hunk_context(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let is_wt = diff_view.is_worktree_backed();
        let msg = with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.shrink_current_hunk_context_with_source(
                10,
                &effective_opts,
                source,
                visible_height,
            )
        });
        if let Some(msg) = msg {
            app.ui.status_message = Some(msg);
        }
    }
    Flow::Continue
}

/// Handles the `ToggleDiffFileDetails` (`i`) action in `DiffView`.
pub fn handle_toggle_diff_file_details(app: &mut AppState) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff_view) = app.views.diff_mut() {
        diff_view.toggle_file_details();
    }
    Flow::Continue
}

/// Queues `text` as a bounded (64 KiB) OSC 52 clipboard payload and sets a localized
/// status confirmation (`Copied N lines` for multi-line selections, or single-line preview).
pub(crate) fn queue_diff_clipboard_copy(
    app: &mut AppState,
    text: &str,
    selected_line_count: Option<usize>,
) {
    let (bounded, truncated) = crate::canvas::bound_osc52_payload(text);
    *app.ui.pending_clipboard_yank.borrow_mut() = Some(bounded.to_string());
    let cat = crate::i18n::catalog(app.config.options.locale());
    app.ui.status_message = Some(match selected_line_count {
        Some(lines) if lines > 1 => {
            let count_str = lines.to_string();
            if truncated {
                crate::i18n::fmt::fmt1(cat.notices.copied_lines_truncated, &count_str)
            } else {
                crate::i18n::fmt::fmt1(cat.notices.copied_lines, &count_str)
            }
        }
        _ => {
            let first_line = bounded.lines().next().unwrap_or(bounded);
            if truncated {
                crate::i18n::fmt::fmt1(cat.notices.copied_truncated, first_line)
            } else {
                crate::i18n::fmt::fmt1(cat.notices.copied, first_line)
            }
        }
    });
}

/// Copies the active `DiffView` mouse code selection to the system clipboard via OSC 52.
///
/// Returns `true` if a non-empty selection was copied.
pub(crate) fn copy_diff_selection_to_clipboard(app: &mut AppState) -> bool {
    let Some((selected, lines)) = app
        .views
        .diff()
        .and_then(|dv| dv.extract_selected_code(&app.config.options))
    else {
        return false;
    };
    queue_diff_clipboard_copy(app, &selected, Some(lines));
    true
}

/// Handles the `YankDiffText` (`y`) action in `DiffView`, copying the active multi-line
/// mouse code selection when present, or otherwise the canonical `diff --git` / `@@` header
/// or current line, and queuing a bounded (64 KiB) OSC 52 clipboard payload for emission
/// on the next render flush.
pub fn handle_yank_diff_text(app: &mut AppState) -> Flow {
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some((yanked, line_count)) = app
        .views
        .diff()
        .and_then(|dv| dv.yank_selection_or_cursor(&app.config.options))
    {
        queue_diff_clipboard_copy(app, &yanked, line_count);
    }
    Flow::Continue
}
