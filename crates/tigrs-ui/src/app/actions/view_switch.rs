// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! View switching, opening, maximizing, and hierarchy navigation.

use crate::app::dispatch::{main_selection, open_blame, open_diff_for_main_selection_with_mode};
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
        ViewKind::Diff => handle_view_diff(app, visible_height),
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
                crate::app::dispatch::sync_split_tree_blob_if_open(app);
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
        app.set_maximized(true);
    } else if let Some(engine) = &app.engine {
        let branch = engine
            .current_branch()
            .unwrap_or_else(|_| "HEAD".to_string());
        let mut main = MainView::new(branch);
        let (user_name, user_email) = engine.configured_user_identity();
        if user_name.is_some() || user_email.is_some() {
            main.set_current_user(
                user_name.unwrap_or_default(),
                user_email.unwrap_or_default(),
            );
        }
        if let Some(total) = engine.fast_commit_count_estimate() {
            main.set_total_commits(total);
        }
        if app.tasks.async_history_reload {
            app.views.open_main(main);
            app.set_maximized(true);
            let _ = app.apply_changes_rows();
            app.tasks.pending_history_reload = true;
            app.tasks.pending_main_refs_reload = true;
        } else {
            let (_cancel_src, token) = CancellationToken::new();
            if let Ok(resolved) = app.resolve_active_revwalk_spec(engine) {
                if !resolved.display_title.is_empty() {
                    main.set_branch_name(&resolved.display_title);
                }
                if let Ok(iter) = engine.stream_commits_spec(resolved, Some(100), token) {
                    for commits in iter.flatten() {
                        main.append_commits(commits);
                    }
                }
            }
            let (head_oid, upstream_mb) = engine.head_and_upstream_merge_base();
            main.set_head_and_upstream(head_oid, upstream_mb);
            if let Ok(refs) = engine.list_refs() {
                main.set_ref_badges(&refs);
            }
            main.set_finished();
            app.views.open_main(main);
            app.set_maximized(true);
            let _ = app.apply_changes_rows();
        }
    }
    Flow::Continue
}

/// Handles the `ViewLog` action: opens the rich revision log view with diffstats.
pub fn handle_view_log(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() == Some(ViewKind::Log) {
        if !app.views.is_maximized() {
            app.set_maximized(true);
        }
    } else {
        let explicit_target = app
            .active_view()
            .and_then(|kind| app.view_ref(kind))
            .and_then(View::selected_commit_id);

        let log_visible_height = app
            .ui
            .last_terminal_size
            .map_or(visible_height, |(_, height)| {
                (height as usize).saturating_sub(crate::app::layout::VIEW_CHROME_ROWS)
            });
        let cached_log_has_target = match (explicit_target, app.views.log_mut()) {
            (Some(tid), Some(log)) => log.jump_to_commit(&tid, log_visible_height),
            (None, Some(_)) => true,
            (_, None) => false,
        };

        if !cached_log_has_target && let Some(engine) = app.engine.clone() {
            const MAX_LOG_VIEW_WINDOW: usize = 4096;
            const LOG_VIEW_LOOKBEHIND: usize = 512;
            let mut branch = engine
                .current_branch()
                .unwrap_or_else(|_| "HEAD".to_string());
            app.tasks.log_task.cancel_in_flight();
            let commit_ids: Vec<ObjectId> = if let Some(main) = app.views.main()
                && main.commit_count() > 0
                && explicit_target.is_none_or(|tid| main.commit_index_for_id(&tid).is_some())
            {
                if !main.branch_name().is_empty() {
                    branch = main.branch_name().to_string();
                }
                let commits = main.commits();
                let full_target_idx = explicit_target
                    .and_then(|tid| main.commit_index_for_id(&tid))
                    .unwrap_or(0);
                let win_start = full_target_idx.saturating_sub(LOG_VIEW_LOOKBEHIND);
                let win_end = (win_start + MAX_LOG_VIEW_WINDOW).min(commits.len());
                commits[win_start..win_end].iter().map(|c| c.id).collect()
            } else {
                let (_src, token) = CancellationToken::new();
                let mut ids = Vec::new();
                if let Some(tid) = explicit_target {
                    if let Ok(iter) = engine.stream_commits(Some(tid), Some(100), token) {
                        'outer_tid: for batch in iter.flatten() {
                            for c in batch {
                                ids.push(c.id);
                                if ids.len() >= MAX_LOG_VIEW_WINDOW {
                                    break 'outer_tid;
                                }
                            }
                        }
                    }
                } else if let Ok(spec) = app.resolve_active_revwalk_spec(&engine) {
                    if !spec.display_title.is_empty() {
                        branch.clone_from(&spec.display_title);
                    }
                    if let Ok(iter) = engine.stream_commits_spec(spec, Some(100), token) {
                        'outer_spec: for batch in iter.flatten() {
                            for c in batch {
                                ids.push(c.id);
                                if ids.len() >= MAX_LOG_VIEW_WINDOW {
                                    break 'outer_spec;
                                }
                            }
                        }
                    }
                }
                ids
            };
            let mut log = LogView::new_with_locale(branch, app.config.options.locale());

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

            let target_idx = explicit_target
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
            app.tasks.clear_pending_reload_log();
            app.views.open_log(log);
            app.set_maximized(true);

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
        } else if app.views.log().is_some() {
            app.tasks.clear_pending_reload_log();
            app.push_view(ViewKind::Log);
            app.set_maximized(true);
        }

        if let (Some(target_id), Some(log)) = (explicit_target, app.views.log_mut()) {
            log.jump_to_commit(&target_id, log_visible_height);
            app.tasks.clear_pending_reload_log();
        }
    }
    Flow::Continue
}

/// Validates and refreshes any existing dynamic `DiffView` (`StatusItem` or `SyntheticDiffKind`)
/// whose `source_generation` lags the current repository generation before bringing it into focus.
///
/// Always queries live `load_status` so externally cleaned, committed, or staged items (including
/// formerly untracked files that are now tracked) are cleared instead of resurrected.
/// Returns `true` if `app.views.diff()` remains valid and ready to focus, or `false` if it was
/// cleared or absent.
fn reconcile_stale_diff_before_focus(app: &mut AppState, visible_height: usize) -> bool {
    let Some((status_item, synthetic_kind, is_worktree, source_gen)) = app.views.diff().map(|dv| {
        (
            dv.status_item().cloned(),
            dv.diff().synthetic_kind.clone(),
            dv.is_worktree_backed(),
            dv.source_generation(),
        )
    }) else {
        return false;
    };

    let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
    if source_gen == cur_gen || (status_item.is_none() && synthetic_kind.is_none()) {
        return true;
    }

    let Some(eng) = app.engine.clone() else {
        return true;
    };
    let (_src, token) = CancellationToken::new();
    let Ok(report) = eng.load_status(&token) else {
        app.clear_view(ViewKind::Diff);
        return false;
    };
    app.set_changes_report(report.clone());
    let _ = app.apply_changes_rows();
    app.refresh_status_view(report.clone());

    if let Some(item) = status_item {
        let section_items = match item.section {
            tigrs_git::StatusSection::Staged => report.staged.as_slice(),
            tigrs_git::StatusSection::Unstaged => report.unstaged.as_slice(),
            tigrs_git::StatusSection::Untracked => report.untracked.as_slice(),
            tigrs_git::StatusSection::Unmerged => report.unmerged.as_slice(),
        };
        let Some(updated_item) = section_items
            .iter()
            .find(|cand| cand.os_path() == item.os_path())
            .cloned()
        else {
            app.clear_view(ViewKind::Diff);
            return false;
        };
        match eng.compute_status_item_diff(&updated_item) {
            Ok(new_diff) if !new_diff.files.is_empty() => {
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
                    dv.set_source_generation(cur_gen);
                }
                return true;
            }
            _ => {
                app.clear_view(ViewKind::Diff);
                return false;
            }
        }
    }

    if let Some(kind) = synthetic_kind {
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
        if let Some(section) = section_opt {
            let include_unmerged = !app.views.diff().is_some_and(DiffView::excludes_unmerged);
            let dir_prefix = app
                .views
                .diff()
                .and_then(|d| d.untracked_dir_prefix().map(ToOwned::to_owned));
            if let Ok(Some(new_diff)) = crate::app::dispatch::recompute_synthetic_section_diff(
                &eng,
                &report,
                section,
                include_unmerged,
                dir_prefix.as_deref(),
                &token,
            ) {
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
                    dv.set_source_generation(cur_gen);
                }
                return true;
            }
            app.clear_view(ViewKind::Diff);
            return false;
        }
    }

    true
}

/// Handles the `ViewDiff` action: opens or brings focus to the diff view for the selection.
pub fn handle_view_diff(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Main) => open_diff_for_main_selection_with_mode(app, true),
        Some(ViewKind::Diff) => {
            if app.views.split_views().is_some() && !app.views.is_maximized() {
                app.set_maximized(true);
            }
        }
        Some(ViewKind::Status) => {
            crate::app::dispatch::open_status_selection_diff(app, true);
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
            if reconcile_stale_diff_before_focus(app, visible_height) {
                app.push_view(ViewKind::Diff);
                app.set_maximized(true);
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
        }
    } else if app.views.status().is_some() {
        app.push_view(ViewKind::Status);
    } else if let Some(engine) = &app.engine {
        let (_src, token) = CancellationToken::new();
        match engine.load_status(&token) {
            Ok(report) => {
                let tracked_dirs = engine.tracked_ancestor_dirs(&report.untracked);
                app.set_changes_report(report.clone());
                let _ = app.apply_changes_rows();
                app.views
                    .open_status(StatusView::new_with_options_and_tracked(
                        report,
                        app.config.options.show_untracked,
                        app.config.options.status_show_untracked_dirs,
                        tracked_dirs,
                    ));
                app.invalidate_screen();
            }
            Err(err) => {
                app.ui.status_message = Some(format!("Status failed: {err}"));
            }
        }
    }
    Flow::Continue
}

/// Focuses and maximizes an existing staging `DiffView` (one backed by a `StatusItem`),
/// validating and recomputing it against live `load_status` if its `source_generation`
/// lags the current repository generation.
fn focus_existing_stage_diff(app: &mut AppState, visible_height: usize) {
    if app.views.diff().and_then(DiffView::status_item).is_none() {
        let cat = crate::i18n::catalog(app.config.options.locale());
        app.ui.status_message = Some(cat.notices.no_stage_content.to_string());
        return;
    }
    if !reconcile_stale_diff_before_focus(app, visible_height)
        || app.views.diff().and_then(DiffView::status_item).is_none()
    {
        let cat = crate::i18n::catalog(app.config.options.locale());
        app.ui.status_message = Some(cat.notices.no_stage_content.to_string());
        return;
    }
    app.push_view(ViewKind::Diff);
    app.set_maximized(true);
}

/// Handles the `ViewStage` action: opens the staging view for the active status item or diff.
pub fn handle_view_stage(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Status) => {
            crate::app::dispatch::open_status_selection_diff(app, true);
        }
        Some(ViewKind::Main) => {
            let (changes_kind, _) = main_selection(app);
            if let Some(kind) = changes_kind {
                if let Some(view) = crate::app::dispatch::get_or_create_changes_diff_view(app, kind)
                {
                    app.open_diff_view(view, true);
                }
            } else {
                focus_existing_stage_diff(app, visible_height);
            }
        }
        Some(ViewKind::Diff) => {
            if app.views.diff().and_then(DiffView::status_item).is_some() {
                app.set_maximized(true);
            } else {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.no_stage_content.to_string());
            }
        }
        _ => {
            focus_existing_stage_diff(app, visible_height);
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
            app.tasks.blob_preview.cancel_and_clear(true);
            app.views.open_tree(TreeView::new(listing));
            app.reconcile_split_viewports();
            crate::app::dispatch::sync_split_tree_blob_if_open(app);
            app.invalidate_screen();
        }
    } else if app.views.tree().is_some() {
        app.push_view(ViewKind::Tree);
    } else if let Some(engine) = &app.engine
        && let Ok(head_id) = engine.head_commit_id()
        && let Ok(listing) = engine.read_tree(head_id, "")
    {
        app.tasks.blob_preview.cancel_and_clear(true);
        app.views.open_tree(TreeView::new(listing));
        app.reconcile_split_viewports();
        crate::app::dispatch::sync_split_tree_blob_if_open(app);
        app.invalidate_screen();
    }
    Flow::Continue
}

/// Resolves and opens a `BlobView` for a [`SelectedFileTarget`] produced by `active`.
///
/// Shared by `ViewBlob` (`b`), split-pane blob sync, and `DiffView`'s `Enter` handler so
/// staged, worktree, deleted, renamed/copied (`R100`/`C100`), typechanged (`T`), submodule
/// (`0o160_000`), and unborn-HEAD targets all follow the exact same resolution rules.
pub(crate) fn build_blob_view_for_target(
    app: &AppState,
    target: SelectedFileTarget,
    active: Option<ViewKind>,
) -> Option<(BlobView, Option<u32>)> {
    let SelectedFileTarget::File {
        path,
        commit_id,
        blob_oid,
        line,
        is_submodule,
        is_deleted,
    } = target
    else {
        return None;
    };
    let engine = app.engine.as_ref()?;
    let is_non_empty_oid = |oid: tigrs_git::ObjectId| {
        !oid.is_null() && oid != tigrs_git::ObjectId::empty_tree(oid.kind())
    };
    let extract_subproject_line = |file: &tigrs_git::FileDiff, deleted: bool| -> Option<String> {
        let preferred_kind = if deleted {
            tigrs_git::DiffLineKind::Remove
        } else {
            tigrs_git::DiffLineKind::Add
        };
        file.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .find(|l| l.kind == preferred_kind && l.content.starts_with("Subproject commit "))
            .or_else(|| {
                file.hunks
                    .iter()
                    .flat_map(|h| h.lines.iter())
                    .find(|l| l.content.starts_with("Subproject commit "))
            })
            .map(|l| l.content.clone())
    };

    let mut effective_oid = blob_oid.filter(|&oid| is_non_empty_oid(oid));
    let mut effective_is_submodule = is_submodule;
    let mut is_worktree_source = false;
    let mut is_staged_source = false;
    let mut fallback_cid: Option<tigrs_git::ObjectId> = None;
    let mut source_path: Option<String> = None;
    let mut submodule_summary_line: Option<String> = None;

    if active == Some(ViewKind::Diff)
        && let Some(dv) = app.views.diff()
    {
        is_worktree_source = dv.is_worktree_backed();
        is_staged_source = dv
            .status_item()
            .is_some_and(|item| item.section == tigrs_git::StatusSection::Staged)
            || matches!(
                dv.diff().synthetic_kind,
                Some(
                    tigrs_git::SyntheticDiffKind::StagedSection
                        | tigrs_git::SyntheticDiffKind::StagedFile(_)
                )
            );
        fallback_cid = Some(dv.commit_id());
        source_path = dv.selected_file_source_path().map(str::to_owned);
        if effective_is_submodule {
            submodule_summary_line = dv.selected_submodule_summary_line(is_deleted);
        }
    } else if active == Some(ViewKind::Grep) {
        is_worktree_source = true;
    } else if active == Some(ViewKind::Status)
        && let Some(item) = app.views.status().and_then(|s| s.selected_item())
    {
        source_path.clone_from(&item.old_path);
        is_staged_source = item.section == tigrs_git::StatusSection::Staged;
        is_worktree_source = matches!(
            item.section,
            tigrs_git::StatusSection::Unstaged
                | tigrs_git::StatusSection::Untracked
                | tigrs_git::StatusSection::Unmerged
        );
        if let Ok(diff) = engine.compute_status_item_diff(item) {
            fallback_cid = Some(diff.commit_id);
            // For `TypeChanged` (`T`), git emits two `FileDiff`s (`Deleted` old + `Added` new);
            // pick the non-deleted entry when opening the new side so we never open the deleted HEAD blob.
            let relevant_file = if is_deleted {
                diff.files
                    .iter()
                    .find(|f| f.status == tigrs_git::FileChangeStatus::Deleted)
                    .or_else(|| diff.files.first())
            } else {
                diff.files
                    .iter()
                    .find(|f| f.status != tigrs_git::FileChangeStatus::Deleted)
                    .or_else(|| diff.files.first())
            };
            if let Some(f) = relevant_file {
                let mode = if is_deleted {
                    f.old_mode
                } else {
                    f.new_mode.or(f.old_mode)
                };
                if mode == Some(0o160_000) {
                    effective_is_submodule = true;
                    submodule_summary_line = extract_subproject_line(f, is_deleted);
                }
                if effective_oid.is_none() {
                    effective_oid = (if is_deleted {
                        f.old_id
                    } else {
                        f.new_id.or(f.old_id)
                    })
                    .filter(|&oid| is_non_empty_oid(oid));
                }
                if source_path.is_none() {
                    source_path = match &f.status {
                        tigrs_git::FileChangeStatus::Renamed { source_path, .. }
                        | tigrs_git::FileChangeStatus::Copied { source_path, .. } => {
                            Some(source_path.clone())
                        }
                        _ => None,
                    };
                }
            }
        }
    }

    let resolved_commit_opt = match commit_id {
        Some(cid) => Some(cid),
        None => engine
            .head_commit_id()
            .ok()
            .or(fallback_cid)
            .or_else(|| effective_oid.map(|oid| tigrs_git::ObjectId::null(oid.kind()))),
    };
    if resolved_commit_opt.is_none() && !is_worktree_source && !effective_is_submodule {
        return None;
    }

    let read_commit_or_source_blob = |cid: tigrs_git::ObjectId| {
        engine.read_blob_at_commit_path(cid, &path).or_else(|err| {
            // Pure 100% staged renames/copies (`git mv`) emit no `index <old>..<new>` line;
            // their content is byte-identical to `HEAD:<source_path>`.
            if let Some(ref src) = source_path {
                engine.read_blob_at_commit_path(cid, src).map(|blob| {
                    let mut renamed = (*blob).clone();
                    renamed.path.clone_from(&path);
                    Arc::new(renamed)
                })
            } else {
                Err(err)
            }
        })
    };

    let mut blob_source = crate::view::BlobSource::CommitPath;
    let blob_res = if effective_is_submodule {
        if let Some(oid) = effective_oid {
            let line_text =
                submodule_summary_line.unwrap_or_else(|| format!("Subproject commit {oid}"));
            Ok(Arc::new(tigrs_git::BlobContent {
                oid,
                path,
                size: 0,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec![line_text]),
            }))
        } else if let Some(line_text) = submodule_summary_line {
            let synth_oid = resolved_commit_opt.map_or_else(
                || tigrs_git::ObjectId::from_bytes_or_panic(&[0u8; 20]),
                |c| tigrs_git::ObjectId::null(c.kind()),
            );
            Ok(Arc::new(tigrs_git::BlobContent {
                oid: synth_oid,
                path,
                size: 0,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec![line_text]),
            }))
        } else {
            let cid = resolved_commit_opt?;
            read_commit_or_source_blob(cid)
        }
    } else if is_worktree_source && !is_deleted {
        match engine.read_worktree_blob(&path) {
            Ok(blob) => {
                blob_source = crate::view::BlobSource::Worktree;
                Ok(Arc::new(blob))
            }
            Err(err) => {
                if let Some(oid) = effective_oid {
                    match engine.read_blob(oid, &path) {
                        Ok(blob) => {
                            blob_source = crate::view::BlobSource::BlobOid(oid);
                            Ok(blob)
                        }
                        Err(e) => resolved_commit_opt.map_or(Err(e), read_commit_or_source_blob),
                    }
                } else {
                    resolved_commit_opt.map_or(Err(err), read_commit_or_source_blob)
                }
            }
        }
    } else if is_staged_source && !is_deleted {
        match engine.read_index_blob(&path) {
            Ok(blob) => {
                blob_source = crate::view::BlobSource::IndexStaged;
                Ok(blob)
            }
            Err(err) => {
                if let Some(oid) = effective_oid {
                    match engine.read_blob(oid, &path) {
                        Ok(blob) => {
                            blob_source = crate::view::BlobSource::BlobOid(oid);
                            Ok(blob)
                        }
                        Err(e) => resolved_commit_opt.map_or(Err(e), read_commit_or_source_blob),
                    }
                } else {
                    resolved_commit_opt.map_or(Err(err), read_commit_or_source_blob)
                }
            }
        }
    } else if let Some(oid) = effective_oid {
        match engine.read_blob(oid, &path) {
            Ok(blob) => {
                blob_source = crate::view::BlobSource::BlobOid(oid);
                Ok(blob)
            }
            Err(err) => resolved_commit_opt.map_or(Err(err), read_commit_or_source_blob),
        }
    } else {
        let cid = resolved_commit_opt?;
        read_commit_or_source_blob(cid)
    };

    blob_res.ok().map(|blob| {
        let resolved_commit =
            resolved_commit_opt.unwrap_or_else(|| tigrs_git::ObjectId::null(blob.oid.kind()));
        let bv = BlobView::new_with_options(resolved_commit, blob, &app.config.options)
            .with_source(blob_source);
        (bv, line)
    })
}

/// Opens `BlobView` for `target` in split mode, adjusting cursor scroll against the post-split
/// `BlobView` pane height so the target line is never placed off-screen.
pub(crate) fn open_blob_from_target(
    app: &mut AppState,
    target: SelectedFileTarget,
    active: Option<ViewKind>,
    visible_height: usize,
) {
    if let Some((bv, line)) = build_blob_view_for_target(app, target, active) {
        app.open_blob_view(bv, false);
        if let Some(line_num) = line {
            let blob_vis = app.visible_height_for(ViewKind::Blob, visible_height);
            if let Some(open_bv) = app.views.blob_mut() {
                open_bv.set_cursor(line_num.saturating_sub(1) as usize, blob_vis);
            }
        }
    }
}

/// Synchronizes an open owned split `BlobView` during background/watcher/option refreshes
/// (preserving a maximized focused `BlobView`).
pub(crate) fn sync_split_file_blob_if_open(app: &mut AppState, owner: ViewKind) {
    sync_split_file_blob_if_open_inner(app, owner, true);
}

/// Synchronizes an open owned split `BlobView` after explicit user navigation in `owner`
/// (including `J`/`K`/`Ctrl-N`/`Ctrl-P` stepping while `BlobView` is maximized).
pub(crate) fn sync_split_file_blob_after_navigation(app: &mut AppState, owner: ViewKind) {
    sync_split_file_blob_if_open_inner(app, owner, false);
}

fn sync_split_file_blob_if_open_inner(
    app: &mut AppState,
    owner: ViewKind,
    preserve_maximized_blob: bool,
) {
    if app.split_views() != Some((owner, ViewKind::Blob)) || app.views.blob().is_none() {
        return;
    }
    if preserve_maximized_blob
        && app.views.is_maximized()
        && app.active_view() == Some(ViewKind::Blob)
    {
        return;
    }
    if owner == ViewKind::Status
        && app
            .views
            .status()
            .is_some_and(crate::view::StatusView::is_visibly_empty)
    {
        app.views.clear_view(ViewKind::Blob);
        app.invalidate_screen();
        return;
    }
    let Some(target) = app.view_ref(owner).and_then(View::selected_file_target) else {
        return;
    };
    let blob_vis = app.visible_height_for(ViewKind::Blob, 24);
    let prev_same_state = app.views.blob().map(|b| {
        (
            b.path().to_string(),
            b.source(),
            b.cursor(),
            b.scroll_offset(),
            b.col_offset(),
        )
    });
    if let Some((mut bv, line)) = build_blob_view_for_target(app, target, Some(owner)) {
        if let Some(line_num) = line {
            bv.set_cursor(line_num.saturating_sub(1) as usize, blob_vis);
        } else if let Some((prev_path, prev_source, prev_cursor, prev_scroll, prev_col)) =
            prev_same_state
            && prev_path == bv.path()
            && prev_source == bv.source()
        {
            let last = bv.line_count().saturating_sub(1);
            let max_scroll = bv.line_count().saturating_sub(blob_vis);
            let nav = bv.nav_mut();
            nav.cursor = prev_cursor.min(last);
            nav.scroll_offset = prev_scroll.min(max_scroll);
            nav.adjust_scroll(blob_vis);
            if prev_col > 0 {
                bv.scroll_right(prev_col);
            }
        }
        app.views.set_blob(bv);
    }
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

    if let Some(target @ SelectedFileTarget::File { .. }) = target {
        open_blob_from_target(app, target, active, visible_height);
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
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.no_file_chosen.to_string());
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
        is_deleted,
        ..
    }) = target
    {
        let resolved_commit = if matches!(active, Some(ViewKind::Diff | ViewKind::Log))
            && is_deleted
            && let Some(cid) = commit_id
        {
            let parent = match active {
                Some(ViewKind::Diff) => app
                    .views
                    .diff()
                    .and_then(|d| d.diff().parent_ids.first().copied()),
                Some(ViewKind::Log) => app.views.log().and_then(|l| l.first_parent_of(cid)),
                _ => None,
            };
            if parent.is_none() {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.blame_no_parents.to_string());
                return Flow::Continue;
            }
            parent
        } else {
            commit_id.or_else(|| app.engine.as_ref().and_then(|e| e.head_commit_id().ok()))
        };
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
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.no_file_chosen.to_string());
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
        app.views.open_help(HelpView::from_keymap_with_locale(
            &app.ui.keymap,
            app.config.options.locale(),
        ));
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
                app.reconcile_split_viewports();
                crate::app::dispatch::sync_split_commit_diff_if_open_force(
                    app,
                    ViewKind::Refs,
                    true,
                );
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
                app.reconcile_split_viewports();
                crate::app::dispatch::sync_split_commit_diff_if_open_force(
                    app,
                    ViewKind::Stash,
                    true,
                );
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
        let ref_name = "HEAD".to_string();
        match engine.read_reflog(&ref_name) {
            Ok(entries) => {
                app.views.open_reflog(ReflogView::new(ref_name, entries));
                app.reconcile_split_viewports();
                crate::app::dispatch::sync_split_commit_diff_if_open_force(
                    app,
                    ViewKind::Reflog,
                    true,
                );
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
            app.reconcile_split_viewports();
            app.invalidate_screen();
        }
    } else if app.views.pager().is_some() {
        app.push_view(ViewKind::Pager);
        app.reconcile_split_viewports();
    } else {
        let cat = crate::i18n::catalog(app.config.options.locale());
        app.ui.status_message = Some(cat.notices.no_pager_content.to_string());
    }
    Flow::Continue
}

/// Handles the `ViewNext` action: cycles active pane focus across the split panes or view stack.
pub fn handle_view_next(app: &mut AppState) -> Flow {
    if app.views.cycle_next() {
        app.reconcile_split_viewports();
        app.invalidate_screen();
    }
    Flow::Continue
}

/// Handles the `Maximize` action: toggles between split-view and full-screen layout.
pub fn handle_maximize(app: &mut AppState) -> Flow {
    let cat = crate::i18n::catalog(app.config.options.locale());
    match app.views.toggle_maximized() {
        Some(maximized) => {
            if !maximized && let Some((owner, child)) = app.split_views() {
                match child {
                    ViewKind::Diff => match owner {
                        ViewKind::Main
                            if crate::app::dispatch::main_selection(app) == (None, None)
                                && !app.tasks.pending_history_reload
                                && !app.views.main().is_some_and(MainView::is_loading) =>
                        {
                            app.tasks.pending_diff_target = None;
                            app.tasks.pending_diff_armed_gen = None;
                            app.tasks.diff_task.cancel_in_flight();
                            app.views.clear_view(ViewKind::Diff);
                        }
                        ViewKind::Log
                            if app.views.log().is_some_and(LogView::is_empty)
                                && app.tasks.pending_reload_log_commit.is_none() =>
                        {
                            app.tasks.pending_diff_target = None;
                            app.tasks.pending_diff_armed_gen = None;
                            app.tasks.diff_task.cancel_in_flight();
                            app.views.clear_view(ViewKind::Diff);
                        }
                        ViewKind::Refs | ViewKind::Stash | ViewKind::Reflog | ViewKind::Blame
                            if crate::app::dispatch::selected_commit_for_view(app, owner)
                                .is_none()
                                && (owner != ViewKind::Blame
                                    || !app
                                        .views
                                        .blame()
                                        .is_some_and(crate::view::BlameView::is_loading)) =>
                        {
                            app.tasks.pending_diff_target = None;
                            app.tasks.pending_diff_armed_gen = None;
                            app.tasks.diff_task.cancel_in_flight();
                            app.views.clear_view(ViewKind::Diff);
                        }
                        _ => {
                            crate::app::dispatch::sync_split_views_after_scroll(app, owner);
                        }
                    },
                    ViewKind::Blob => match owner {
                        ViewKind::Tree => {
                            let diverged = app.views.blob().is_some_and(|bv| {
                                app.views.tree().is_some_and(|t| {
                                    matches!(
                                        t.selected_row(),
                                        Some(crate::view::TreeRow::Entry(e))
                                            if !e.is_dir()
                                                && e.exact_utf8_path().is_some_and(|exact| {
                                                    bv.commit_oid() != t.commit_oid()
                                                        || bv.blob_oid() != e.oid
                                                        || bv.path() != exact
                                                })
                                    )
                                })
                            });
                            if diverged {
                                crate::app::dispatch::sync_split_tree_blob_if_open(app);
                            }
                        }
                        ViewKind::Grep => {
                            if app
                                .views
                                .grep()
                                .and_then(crate::view::GrepView::selected_match)
                                .is_none()
                            {
                                app.tasks.blob_preview.cancel_and_clear(true);
                                app.views.clear_view(ViewKind::Blob);
                            } else {
                                let diverged = app.views.blob().is_some_and(|bv| {
                                    app.views
                                        .grep()
                                        .and_then(crate::view::GrepView::selected_match)
                                        .is_some_and(|m| {
                                            m.exact_utf8_path()
                                                .is_some_and(|exact| bv.path() != exact)
                                        })
                                });
                                if diverged {
                                    crate::app::dispatch::sync_split_grep_blob_if_open(app);
                                }
                            }
                        }
                        ViewKind::Status => {
                            sync_split_file_blob_if_open(app, ViewKind::Status);
                        }
                        ViewKind::Log => {
                            if app.views.log().is_some_and(LogView::is_empty)
                                && app.tasks.pending_reload_log_commit.is_none()
                            {
                                app.views.clear_view(ViewKind::Blob);
                            } else {
                                let diverged = app.views.blob().is_some_and(|bv| {
                                    app.view_ref(ViewKind::Log)
                                        .and_then(View::selected_file_target)
                                        .is_some_and(|target| match target {
                                            SelectedFileTarget::File {
                                                commit_id, path, ..
                                            } => {
                                                bv.path() != path
                                                    || commit_id
                                                        .is_some_and(|id| bv.commit_oid() != id)
                                            }
                                            SelectedFileTarget::NotAFile => false,
                                        })
                                });
                                if diverged {
                                    sync_split_file_blob_if_open(app, ViewKind::Log);
                                }
                            }
                        }
                        ViewKind::Blame => {
                            let diverged = app.views.blob().is_some_and(|bv| {
                                app.view_ref(owner)
                                    .and_then(View::selected_file_target)
                                    .is_some_and(|target| match target {
                                        SelectedFileTarget::File {
                                            commit_id, path, ..
                                        } => {
                                            bv.path() != path
                                                || commit_id.is_some_and(|id| bv.commit_oid() != id)
                                        }
                                        SelectedFileTarget::NotAFile => false,
                                    })
                            });
                            if diverged {
                                sync_split_file_blob_if_open(app, owner);
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
            app.reconcile_split_viewports();
            app.invalidate_screen();
            app.ui.status_message = if maximized {
                Some(cat.notices.view_maximized.to_string())
            } else if app.split_views().is_some() {
                Some(cat.notices.view_split_restored.to_string())
            } else {
                None
            };
        }
        None => {
            app.ui.status_message = Some(cat.notices.no_split_to_maximize.to_string());
        }
    }
    Flow::Continue
}
