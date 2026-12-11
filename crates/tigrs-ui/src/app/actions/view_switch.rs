// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! View switching, opening, maximizing, and hierarchy navigation.

use crate::app::dispatch::{
    compute_changes_diff, main_selection, open_blame, open_diff_for_main_selection_with_mode,
};
use crate::app::layout::ViewKind;
use crate::app::{AppState, Flow};
use crate::prompt::{ModalState, PromptKind};
use crate::view::{
    BlobView, DiffView, HelpView, LogView, MainView, ReflogView, RefsView, SelectedFileTarget,
    StashView, StatusView, TreeView, View,
};
use std::sync::Arc;
use tigrs_core::cancel::CancellationToken;
use tigrs_git::ObjectId;

/// Opens or switches focus to `kind`, delegating to the view-specific handler.
///
/// This is the single entry point for the `view-*` family of actions; the
/// exhaustive match guarantees every [`ViewKind`] stays wired up.
pub fn handle_open_view(app: &mut AppState, kind: ViewKind, visible_height: usize) -> Flow {
    match kind {
        ViewKind::Main => handle_view_main(app),
        ViewKind::Status => handle_view_status(app),
        ViewKind::Tree => handle_view_tree(app),
        ViewKind::Blob => handle_view_blob(app, visible_height),
        ViewKind::Blame => handle_view_blame(app, visible_height),
        ViewKind::Diff => handle_view_diff(app),
        ViewKind::Help => handle_view_help(app),
        ViewKind::Refs => handle_view_refs(app),
        ViewKind::Stash => handle_view_stash(app),
        ViewKind::Grep => handle_view_grep(app),
        ViewKind::Reflog => handle_view_reflog(app),
        ViewKind::Log => handle_view_log(app, visible_height),
        ViewKind::Pager => handle_view_pager(app),
    }
}

/// Handles the `ViewClose` action: navigates up the directory hierarchy or pops the active view.
pub fn handle_view_close(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Diff)
        && let Some(diff_view) = app.views.diff_mut()
        && diff_view.close_file_details()
    {
        return Flow::Continue;
    }
    if app.active_view() == Some(ViewKind::Tree) {
        let tree_info = app.views.tree().and_then(|tree| {
            if tree.current_path().is_empty() {
                None
            } else {
                Some((
                    tree.parent_path().unwrap_or("").to_string(),
                    tree.commit_oid(),
                ))
            }
        });
        if let Some((parent, commit_oid)) = tree_info {
            if let Some(engine) = &app.engine
                && let Ok(listing) = engine.read_tree(commit_oid, &parent)
                && let Some(tree) = app.views.tree_mut()
            {
                tree.set_listing(listing);
            }
            return Flow::Continue;
        }
    }

    if app.views.stack_len() > 1 {
        app.pop_active_view();
        Flow::Continue
    } else {
        Flow::Quit
    }
}

/// Handles the `ViewMain` action: opens or brings focus to the commit log (`MainView`).
pub fn handle_view_main(app: &mut AppState) -> Flow {
    if app.views.main().is_some() {
        app.push_view(ViewKind::Main);
        app.views.set_maximized(true);
    } else if let Some(engine) = &app.engine {
        let branch = engine
            .current_branch()
            .unwrap_or_else(|_| "HEAD".to_string());
        let mut main = MainView::new(branch);
        if let Some(total) = engine.fast_commit_count_estimate() {
            main.set_total_commits(total);
        }
        if app.tasks.async_history_reload {
            app.views.open_main(main);
            app.views.set_maximized(true);
            let _ = app.apply_changes_rows();
            app.tasks.pending_history_reload = true;
            app.tasks.pending_main_refs_reload = true;
            app.invalidate_screen();
        } else {
            let (_cancel_src, token) = CancellationToken::new();
            let mut spec = app.config.active_revwalk_spec.clone().unwrap_or_default();
            spec.order = app.config.options.commit_order;
            if let Ok(iter) = engine
                .resolve_spec_tips(spec)
                .and_then(|s| engine.stream_commits_spec(s, Some(100), token))
            {
                for commits in iter.flatten() {
                    main.append_commits(commits);
                }
            }
            if let Ok(refs) = engine.list_refs() {
                main.set_ref_badges(&refs);
            }
            main.set_finished();
            app.views.open_main(main);
            app.views.set_maximized(true);
            let _ = app.apply_changes_rows();
            app.invalidate_screen();
        }
    }
    Flow::Continue
}

/// Handles the `ViewLog` action: opens the rich revision log view with diffstats.
pub fn handle_view_log(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() == Some(ViewKind::Log) {
        if !app.views.is_maximized() {
            app.views.set_maximized(true);
        }
    } else {
        let target_commit_id = app
            .active_view()
            .and_then(|kind| app.view_ref(kind))
            .and_then(View::selected_commit_id)
            .or_else(|| app.engine.as_ref().and_then(|e| e.head_commit_id().ok()));

        if app.views.log().is_none()
            && let Some(engine) = app.engine.clone()
        {
            const MAX_LOG_VIEW_WINDOW: usize = 4096;
            const LOG_VIEW_LOOKBEHIND: usize = 512;
            let branch = engine
                .current_branch()
                .unwrap_or_else(|_| "HEAD".to_string());
            let mut log = LogView::new(branch);
            let commit_ids: Vec<ObjectId> = if let Some(main) = app.views.main() {
                let commits = main.commits();
                let full_target_idx = target_commit_id
                    .and_then(|tid| main.commit_index_for_id(&tid))
                    .unwrap_or(0);
                let win_start = full_target_idx.saturating_sub(LOG_VIEW_LOOKBEHIND);
                let win_end = (win_start + MAX_LOG_VIEW_WINDOW).min(commits.len());
                commits[win_start..win_end].iter().map(|c| c.id).collect()
            } else {
                let (_src, token) = CancellationToken::new();
                let mut ids = Vec::new();
                let mut spec = app.config.active_revwalk_spec.clone().unwrap_or_default();
                spec.order = app.config.options.commit_order;
                if let Ok(iter) = engine
                    .resolve_spec_tips(spec)
                    .and_then(|s| engine.stream_commits_spec(s, Some(100), token))
                {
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
                if let Some(main) = app.views.main()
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

            let target_idx = target_commit_id
                .and_then(|tid| commit_ids.iter().position(|id| *id == tid))
                .unwrap_or(0);

            let (sync_start, sync_end) =
                if app.tasks.log_task.has_sender() && !commit_ids.is_empty() {
                    (
                        target_idx.saturating_sub(2),
                        (target_idx + 2).min(commit_ids.len() - 1),
                    )
                } else {
                    (0, commit_ids.len().saturating_sub(1))
                };

            for (idx, &id) in commit_ids.iter().enumerate() {
                let ref_names = refs_by_commit.get(&id).map(Vec::as_slice);
                if !app.tasks.log_task.has_sender() || (idx >= sync_start && idx <= sync_end) {
                    if let Ok(diff) = engine.compute_commit_diff(id) {
                        log.append_commit_diff(&diff, ref_names);
                    } else {
                        log.append_commit_placeholder(id, ref_names);
                    }
                } else {
                    log.append_commit_placeholder(id, ref_names);
                }
            }
            app.views.open_log(log);
            app.views.set_maximized(true);
            app.invalidate_screen();

            if app.tasks.log_task.has_sender() && !commit_ids.is_empty() {
                let after = (sync_end + 1)..commit_ids.len();
                let before = (0..sync_start).rev();
                let rem: Vec<tigrs_git::ObjectId> =
                    after.chain(before).map(|i| commit_ids[i]).collect();

                if !rem.is_empty()
                    && let (req_id, token, Some(worker_tx)) = app.tasks.log_task.begin_request()
                {
                    let eng = engine;
                    tigrs_core::global_compute_pool().spawn(move || {
                        for chunk in rem.chunks(16) {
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
                                    crate::app::LogWorkerResponse {
                                        request_id: req_id,
                                        diffs: batch,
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
        } else if app.views.log().is_some() {
            app.push_view(ViewKind::Log);
            app.views.set_maximized(true);
        }

        if let (Some(target_id), Some(log)) = (target_commit_id, app.views.log_mut()) {
            let log_visible_height =
                app.ui
                    .last_terminal_size
                    .map_or(visible_height, |(_, height)| {
                        (height as usize).saturating_sub(crate::app::layout::VIEW_CHROME_ROWS)
                    });
            log.jump_to_commit(&target_id, log_visible_height);
        }
    }
    Flow::Continue
}

/// Handles the `ViewDiff` action: opens or brings focus to the diff view for the selection.
pub fn handle_view_diff(app: &mut AppState) -> Flow {
    match app.active_view() {
        Some(ViewKind::Main) => open_diff_for_main_selection_with_mode(app, true),
        Some(ViewKind::Diff) => {
            if app.views.stack_len() >= 2 && !app.views.is_maximized() {
                app.views.set_maximized(true);
            }
        }
        Some(ViewKind::Status) => {
            let item = app.views.status().and_then(|s| s.selected_item().cloned());
            if let Some(item) = item
                && let Some(view) =
                    crate::app::dispatch::get_or_create_status_item_diff_view(app, item)
            {
                app.open_diff_view(view, true);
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
                        app.open_diff_view(view, true);
                    }
                    Err(err) => {
                        if kind != ViewKind::Blame {
                            app.ui.status_message = Some(format!("Failed to compute diff: {err}"));
                        }
                    }
                }
            }
        }
        _ => {
            if app.views.diff().is_some() {
                app.push_view(ViewKind::Diff);
                app.views.set_maximized(true);
            }
        }
    }
    Flow::Continue
}

/// Handles the `ViewStatus` action: toggles or opens the working tree status view.
pub fn handle_view_status(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Status) {
        if app.views.stack_len() > 1 {
            app.pop_active_view();
        } else {
            return Flow::Quit;
        }
    } else if app.views.status().is_some() {
        app.push_view(ViewKind::Status);
    } else if let Some(engine) = &app.engine {
        let (_src, token) = CancellationToken::new();
        if let Ok(report) = engine.load_status(&token) {
            app.views.open_status(StatusView::new(report));
            app.invalidate_screen();
        }
    }
    Flow::Continue
}

/// Handles the `ViewStage` action: opens the staging view for the active status item or diff.
pub fn handle_view_stage(app: &mut AppState) -> Flow {
    match app.active_view() {
        Some(ViewKind::Status) => {
            let item = app.views.status().and_then(|s| s.selected_item().cloned());
            if let Some(item) = item
                && let Some(view) =
                    crate::app::dispatch::get_or_create_status_item_diff_view(app, item)
            {
                app.open_diff_view(view, true);
            }
        }
        Some(ViewKind::Main) => {
            let (changes_kind, _) = main_selection(app);
            if let Some(kind) = changes_kind {
                if let Some(diff_data) = compute_changes_diff(app, kind) {
                    let view = app.create_diff_view(diff_data);
                    app.open_diff_view(view, true);
                }
            } else if app.views.diff().and_then(DiffView::status_item).is_some() {
                app.push_view(ViewKind::Diff);
                app.views.set_maximized(true);
            } else {
                app.ui.status_message = Some(
                    "No stage content, press 's' to open the status view and choose file"
                        .to_string(),
                );
            }
        }
        Some(ViewKind::Diff) => {
            if app.views.diff().and_then(DiffView::status_item).is_some() {
                app.views.set_maximized(true);
            } else {
                app.ui.status_message = Some(
                    "No stage content, press 's' to open the status view and choose file"
                        .to_string(),
                );
            }
        }
        _ => {
            if app.views.diff().and_then(DiffView::status_item).is_some() {
                app.push_view(ViewKind::Diff);
                app.views.set_maximized(true);
            } else {
                app.ui.status_message = Some(
                    "No stage content, press 's' to open the status view and choose file"
                        .to_string(),
                );
            }
        }
    }
    Flow::Continue
}

/// Handles the `ViewTree` action: opens directory tree view for the selected commit or HEAD.
pub fn handle_view_tree(app: &mut AppState) -> Flow {
    let active = app.active_view();
    if matches!(
        active,
        Some(
            ViewKind::Diff
                | ViewKind::Status
                | ViewKind::Main
                | ViewKind::Blame
                | ViewKind::Blob
                | ViewKind::Refs
                | ViewKind::Stash
                | ViewKind::Reflog
                | ViewKind::Log
        )
    ) {
        let Some(engine) = &app.engine else {
            return Flow::Continue;
        };
        let commit_id = active
            .and_then(|kind| app.view_ref(kind))
            .and_then(View::selected_commit_id)
            .or_else(|| {
                if matches!(
                    active,
                    Some(ViewKind::Diff | ViewKind::Status | ViewKind::Main)
                ) {
                    engine.head_commit_id().ok()
                } else {
                    None
                }
            });
        if let Some(id) = commit_id
            && let Ok(listing) = engine.read_tree(id, "")
        {
            app.views.open_tree(TreeView::new(listing));
            app.invalidate_screen();
        }
    } else if app.views.tree().is_some() {
        app.push_view(ViewKind::Tree);
    } else if let Some(engine) = &app.engine
        && let Ok(head_id) = engine.head_commit_id()
        && let Ok(listing) = engine.read_tree(head_id, "")
    {
        app.views.open_tree(TreeView::new(listing));
        app.invalidate_screen();
    }
    Flow::Continue
}

/// Handles the `ViewBlob` action: inspects the selected file blob in `BlobView`
/// via [`View::selected_file_target`].
pub fn handle_view_blob(app: &mut AppState, visible_height: usize) -> Flow {
    let active = app.active_view();
    if active == Some(ViewKind::Blob) {
        return Flow::Continue;
    }

    let target = active
        .and_then(|kind| app.view_ref(kind))
        .and_then(View::selected_file_target);

    if let Some(SelectedFileTarget::File {
        path,
        commit_id,
        blob_oid,
        line,
        is_submodule,
        ..
    }) = target
    {
        let Some(engine) = &app.engine else {
            return Flow::Continue;
        };
        let resolved_commit = match commit_id {
            Some(cid) => cid,
            None => match engine.head_commit_id() {
                Ok(head) => head,
                Err(_) => return Flow::Continue,
            },
        };
        let blob_res = if is_submodule && let Some(oid) = blob_oid {
            Ok(Arc::new(tigrs_git::BlobContent {
                oid,
                path,
                size: 0,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec![format!("Subproject commit {oid}")]),
            }))
        } else if let Some(oid) = blob_oid {
            engine.read_blob(oid, &path)
        } else {
            engine.read_blob_at_commit_path(resolved_commit, &path)
        };
        if let Ok(blob) = blob_res {
            let mut bv = BlobView::new_with_options(resolved_commit, blob, &app.config.options);
            if let Some(line_num) = line {
                bv.set_cursor(line_num.saturating_sub(1) as usize, visible_height);
            }
            app.views.open_blob(bv);
            app.invalidate_screen();
        }
        return Flow::Continue;
    }

    let is_file_bearing_view = matches!(
        active,
        Some(
            ViewKind::Status
                | ViewKind::Diff
                | ViewKind::Tree
                | ViewKind::Grep
                | ViewKind::Log
                | ViewKind::Blob
                | ViewKind::Blame
        )
    );
    if target.is_none() && !is_file_bearing_view {
        if app.views.blob().is_some() {
            app.push_view(ViewKind::Blob);
        } else {
            app.ui.status_message = Some("No file chosen, press 't' to open tree view".to_string());
        }
    }
    Flow::Continue
}

/// Handles the `ViewBlame` action: opens line annotations in `BlameView`
/// via [`View::selected_file_target`].
pub fn handle_view_blame(app: &mut AppState, visible_height: usize) -> Flow {
    let active = app.active_view();
    if active == Some(ViewKind::Blame) {
        return Flow::Continue;
    }

    let target = active
        .and_then(|kind| app.view_ref(kind))
        .and_then(View::selected_file_target);

    if let Some(SelectedFileTarget::File {
        path,
        commit_id,
        line,
        ..
    }) = target
    {
        let resolved_commit =
            commit_id.or_else(|| app.engine.as_ref().and_then(|e| e.head_commit_id().ok()));
        if let Some(cid) = resolved_commit {
            let cursor = line.map_or(0, |l| l.saturating_sub(1) as usize);
            open_blame(app, cid, &path, cursor, visible_height);
        }
        return Flow::Continue;
    }

    let is_file_bearing_view = matches!(
        active,
        Some(
            ViewKind::Status
                | ViewKind::Diff
                | ViewKind::Tree
                | ViewKind::Grep
                | ViewKind::Log
                | ViewKind::Blob
                | ViewKind::Blame
        )
    );
    if target.is_none() && !is_file_bearing_view {
        if app.views.blame().is_some() {
            app.push_view(ViewKind::Blame);
        } else {
            app.ui.status_message = Some("No file chosen, press 't' to open tree view".to_string());
        }
    }
    Flow::Continue
}

/// Handles the `ViewHelp` action: displays keybinding quick-reference guide derived from the live keymap.
pub fn handle_view_help(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Help) {
        if app.views.stack_len() > 1 {
            app.pop_active_view();
        }
    } else {
        app.views.open_help(HelpView::from_keymap(&app.ui.keymap));
        app.invalidate_screen();
    }
    Flow::Continue
}

/// Handles the `ViewRefs` action: displays repository branches, tags, and remotes.
pub fn handle_view_refs(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Refs) {
        if app.views.stack_len() > 1 {
            app.pop_active_view();
        }
    } else if let Some(ref engine) = app.engine {
        match engine.list_refs() {
            Ok(refs) => {
                app.views.open_refs(RefsView::new(refs));
                app.invalidate_screen();
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to list refs: {err}"));
            }
        }
    } else if app.views.refs().is_some() {
        app.push_view(ViewKind::Refs);
    }
    Flow::Continue
}

/// Handles the `ViewStash` action: displays git stash stack.
pub fn handle_view_stash(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Stash) {
        if app.views.stack_len() > 1 {
            app.pop_active_view();
        }
    } else if let Some(ref engine) = app.engine {
        match engine.list_stashes() {
            Ok(stashes) => {
                app.views.open_stash(StashView::new(stashes));
                app.invalidate_screen();
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to list stashes: {err}"));
            }
        }
    } else if app.views.stash().is_some() {
        app.push_view(ViewKind::Stash);
    }
    Flow::Continue
}

/// Handles the `ViewReflog` action: displays HEAD/branch reference transitions.
pub fn handle_view_reflog(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Reflog) {
        if app.views.stack_len() > 1 {
            app.pop_active_view();
        }
    } else if let Some(ref engine) = app.engine {
        let branch = engine
            .current_branch()
            .unwrap_or_else(|_| "HEAD".to_string());
        match engine.read_reflog(&branch) {
            Ok(entries) => {
                app.views.open_reflog(ReflogView::new(branch, entries));
                app.invalidate_screen();
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Failed to read reflog: {err}"));
            }
        }
    } else if app.views.reflog().is_some() {
        app.push_view(ViewKind::Reflog);
    }
    Flow::Continue
}

/// Handles the `ViewGrep` action: opens prompt for grep query or switches to results.
pub fn handle_view_grep(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Grep) || app.views.grep().is_none() {
        app.modal = Some(ModalState::prompt_with_initial_text(
            PromptKind::Command,
            "grep ",
        ));
    } else {
        app.push_view(ViewKind::Grep);
    }
    Flow::Continue
}

/// Handles the `ViewPager` action: displays arbitrary piped text in `PagerView`.
pub fn handle_view_pager(app: &mut AppState) -> Flow {
    if app.active_view() == Some(ViewKind::Pager) {
        if app.views.stack_len() > 1 {
            app.views.hide_view(ViewKind::Pager);
            app.invalidate_screen();
        }
    } else if app.views.pager().is_some() {
        app.push_view(ViewKind::Pager);
    } else {
        app.ui.status_message = Some("No pager content".to_string());
    }
    Flow::Continue
}

/// Handles the `ViewNext` action: cycles active pane focus across the split panes or view stack.
pub fn handle_view_next(app: &mut AppState) -> Flow {
    if app.views.cycle_next() {
        app.invalidate_screen();
    }
    Flow::Continue
}

/// Handles the `Maximize` action: toggles between split-view and full-screen layout.
pub fn handle_maximize(app: &mut AppState) -> Flow {
    match app.views.toggle_maximized() {
        Some(maximized) => {
            app.invalidate_screen();
            app.ui.status_message = Some(if maximized {
                "View maximized".to_string()
            } else {
                "View split restored".to_string()
            });
        }
        None => {
            app.ui.status_message = Some("No split view to maximize".to_string());
        }
    }
    Flow::Continue
}
