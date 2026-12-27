// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Action execution and keybinding command dispatch.

pub mod navigation;
pub mod options;
pub mod prompt;
pub mod staging;
pub mod view_switch;

pub use navigation::*;
pub use options::*;
pub use prompt::*;
pub use staging::*;
pub use view_switch::*;

use super::dispatch::{
    NavMotion, dispatch_nav_motion, move_in_parent_view, scroll_view_down,
    scroll_view_first_col_with_height, scroll_view_left_with_height, scroll_view_right_with_height,
    scroll_view_up, sync_split_views_after_motion, sync_split_views_after_scroll,
};
use super::{AppState, Flow};
use crate::keymap::Action;

/// Dispatches a resolved keymap action to the active view or application state.
pub fn execute_action(app: &mut AppState, action: &Action, visible_height: usize) -> Flow {
    // 1. Delegate option toggles and settings menu actions
    if let Some(flow) = options::handle_options_action(app, action) {
        return flow;
    }

    // Flush any coalesced diff/syntax refresh before running non-option actions (e.g. navigation/staging).
    app.flush_deferred_view_refresh();

    // Clear any completed DiffView mouse code selection when executing non-copy actions
    // (preserving it for `y` copy and split maximize/restore).
    if !matches!(action, Action::YankDiffText | Action::Maximize)
        && let Some(dv) = app.views.diff_mut()
    {
        dv.clear_code_selection();
    }

    // 2. Delegate view switching and lifecycle actions
    match action {
        Action::Quit => Flow::Quit,

        Action::ViewClose => view_switch::handle_view_close(app),
        Action::OpenView(kind) => view_switch::handle_open_view(app, *kind, visible_height),
        Action::ViewStage => view_switch::handle_view_stage(app, visible_height),
        Action::ViewNext => view_switch::handle_view_next(app),
        Action::Maximize => view_switch::handle_maximize(app),

        // Navigation & drill-down
        Action::Enter => navigation::handle_enter(app, visible_height),
        Action::Parent => navigation::handle_parent(app, visible_height),
        Action::Back => navigation::handle_back(app, visible_height),
        Action::NextHunk => navigation::handle_next_hunk(app, visible_height),
        Action::PrevHunk => navigation::handle_prev_hunk(app, visible_height),
        Action::NextFile => navigation::handle_next_file(app, visible_height),
        Action::PrevFile => navigation::handle_prev_file(app, visible_height),
        Action::ToggleFileFold => navigation::handle_toggle_file_fold(app, visible_height),
        Action::FoldAllFiles => navigation::handle_fold_all_files(app, visible_height),
        Action::UnfoldAllFiles => navigation::handle_unfold_all_files(app, visible_height),
        Action::ExpandHunkContext => navigation::handle_expand_hunk_context(app, visible_height),
        Action::ShrinkHunkContext => navigation::handle_shrink_hunk_context(app, visible_height),
        Action::ToggleDiffFileDetails => navigation::handle_toggle_diff_file_details(app),
        Action::YankDiffText => navigation::handle_yank_diff_text(app),

        // Stepping parent view selection in dual split view
        Action::Next => move_in_parent_view(app, NavMotion::Down(1), visible_height),
        Action::Previous => move_in_parent_view(app, NavMotion::Up(1), visible_height),

        // Motion & Scrolling
        Action::MoveDown => {
            dispatch_nav_motion(app, NavMotion::Down(1), visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MoveUp => {
            dispatch_nav_motion(app, NavMotion::Up(1), visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MovePageDown => {
            dispatch_nav_motion(app, NavMotion::PageDown, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MovePageUp => {
            dispatch_nav_motion(app, NavMotion::PageUp, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MoveHalfPageDown => {
            dispatch_nav_motion(app, NavMotion::HalfPageDown, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MoveHalfPageUp => {
            dispatch_nav_motion(app, NavMotion::HalfPageUp, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MoveFirstLine => {
            dispatch_nav_motion(app, NavMotion::FirstLine, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::GotoHead => {
            if let Some(head_oid) = app.engine.as_ref().and_then(|e| e.head_commit_id().ok()) {
                match app.active_view() {
                    Some(crate::app::layout::ViewKind::Main) => {
                        let main_vis = app
                            .visible_height_for(crate::app::layout::ViewKind::Main, visible_height);
                        if let Some(main) = app.views.main_mut()
                            && let Some(row) = main.row_for_commit_id(&head_oid)
                        {
                            app.tasks.pending_reload_main_selection = None;
                            main.set_cursor(row, main_vis);
                            sync_split_views_after_scroll(app, crate::app::layout::ViewKind::Main);
                            return Flow::Continue;
                        }
                    }
                    Some(crate::app::layout::ViewKind::Log) => {
                        let log_vis = app
                            .visible_height_for(crate::app::layout::ViewKind::Log, visible_height);
                        if let Some(log) = app.views.log_mut()
                            && log.jump_to_commit(&head_oid, log_vis)
                        {
                            app.tasks.clear_pending_reload_log();
                            sync_split_views_after_scroll(app, crate::app::layout::ViewKind::Log);
                            return Flow::Continue;
                        }
                    }
                    _ => {}
                }
            }
            dispatch_nav_motion(app, NavMotion::FirstLine, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::MoveLastLine => {
            dispatch_nav_motion(app, NavMotion::LastLine, visible_height);
            sync_split_views_after_motion(app);
            Flow::Continue
        }
        Action::ScrollLineDown => {
            if let Some(kind) = app.active_view() {
                scroll_view_down(app, kind, 1, visible_height);
                sync_split_views_after_scroll(app, kind);
            }
            Flow::Continue
        }
        Action::ScrollLineUp => {
            if let Some(kind) = app.active_view() {
                scroll_view_up(app, kind, 1, visible_height);
                sync_split_views_after_scroll(app, kind);
            }
            Flow::Continue
        }
        Action::ScrollPageDown => {
            if let Some(kind) = app.active_view() {
                let step = visible_height.saturating_sub(2).max(1);
                scroll_view_down(app, kind, step, visible_height);
                sync_split_views_after_scroll(app, kind);
            }
            Flow::Continue
        }
        Action::ScrollPageUp => {
            if let Some(kind) = app.active_view() {
                let step = visible_height.saturating_sub(2).max(1);
                scroll_view_up(app, kind, step, visible_height);
                sync_split_views_after_scroll(app, kind);
            }
            Flow::Continue
        }
        Action::ScrollLeft => {
            if let Some(kind) = app.active_view() {
                let step = app.horizontal_scroll_step(kind);
                scroll_view_left_with_height(app, kind, step, visible_height);
            }
            Flow::Continue
        }
        Action::ScrollRight => {
            if let Some(kind) = app.active_view() {
                let step = app.horizontal_scroll_step(kind);
                scroll_view_right_with_height(app, kind, step, visible_height);
            }
            Flow::Continue
        }
        Action::ScrollFirstCol => {
            if let Some(kind) = app.active_view() {
                scroll_view_first_col_with_height(app, kind, visible_height);
            }
            Flow::Continue
        }

        // Staging & Reverting
        Action::StatusUpdate => {
            if app.check_read_only_blocked("status-update") {
                return Flow::Continue;
            }
            staging::handle_status_update(app, visible_height)
        }
        Action::StageUpdateLine | Action::StageUpdatePart => {
            if app.check_read_only_blocked("stage-update-line") {
                return Flow::Continue;
            }
            staging::handle_stage_update_line(app, visible_height)
        }
        Action::StageSplitChunk => {
            if app.check_read_only_blocked("stage-split-chunk") {
                return Flow::Continue;
            }
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.chunk_cannot_split.to_string());
            Flow::Continue
        }
        Action::StatusMerge => {
            if app.check_read_only_blocked("status-merge") {
                return Flow::Continue;
            }
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.no_merge_tool.to_string());
            Flow::Continue
        }
        Action::ToggleSortOrder | Action::ToggleSortField => {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.sorting_fixed.to_string());
            Flow::Continue
        }
        Action::StatusRevert => {
            if app.check_read_only_blocked("status-revert") {
                return Flow::Continue;
            }
            staging::handle_status_revert(app, visible_height)
        }

        // Prompts, Search, External execution, Editor
        Action::Prompt => prompt::handle_prompt(app),
        Action::Search => prompt::handle_search(app),
        Action::SearchBack => prompt::handle_search_back(app),
        Action::Run(cmd) => {
            if !cmd.flags.contains(crate::keymap::RunFlags::INTERNAL)
                && app.check_read_only_blocked("external command")
            {
                return Flow::Continue;
            }
            prompt::handle_run_command_action(app, cmd)
        }
        Action::FindNext => prompt::handle_find_next(app, visible_height),
        Action::FindPrev => prompt::handle_find_prev(app, visible_height),
        Action::Edit => {
            if app.check_read_only_blocked("edit") {
                return Flow::Continue;
            }
            prompt::handle_edit(app)
        }

        // Utility & System Actions
        Action::ScreenRedraw => {
            app.invalidate_screen();
            Flow::Continue
        }
        Action::StopLoading => {
            app.cancel_all();
            if let Some(blame) = app.views.blame_mut() {
                blame.clear_loading();
            }
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.stopped_loading.to_string());
            Flow::Continue
        }
        Action::ShowVersion => {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(crate::i18n::fmt::fmt1(
                cat.notices.version_toast,
                env!("CARGO_PKG_VERSION"),
            ));
            Flow::Continue
        }
        Action::Suspend => {
            app.ui.pending_suspend = true;
            Flow::Continue
        }
        Action::Refresh => {
            let prev_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
            if let Some(ref mut eng) = app.engine {
                let _ = eng.purge_caches();
            }
            if app.tasks.changes_report_generation.is_none() {
                app.tasks.changes_report_generation = prev_gen;
            }
            app.tasks.changes_diff_cache.clear();
            app.tasks.status_item_diff_cache.clear();
            app.tasks.diff_document_cache.borrow_mut().clear();
            app.tasks.refresh_task.cancel_in_flight();
            app.tasks.diff_task.cancel_in_flight();
            app.tasks.pending_diff_target = None;
            app.tasks.pending_diff_armed_gen = None;
            app.tasks.pending_speculative_prefetch = None;
            app.tasks.cancels.cancel_prefetch();
            app.tasks.cancels.status_cancel.cancel();
            app.tasks.cancels.changes_warmup_cancel.cancel();
            if app.views.main().is_some() {
                app.tasks.pending_main_refs_reload = true;
            }
            let has_history_views = app.views.main().is_some() || app.views.log().is_some();
            if has_history_views
                && (app.tasks.async_history_reload || app.tasks.refresh_task.has_sender())
            {
                app.tasks.pending_history_reload = true;
            }

            if let Some(eng) = app.engine.clone() {
                let active = app.active_view();
                if active == Some(crate::app::layout::ViewKind::Diff) {
                    let refresh_target = app.views.diff().map(|dv| {
                        (
                            dv.status_item().cloned(),
                            dv.diff().synthetic_kind.clone(),
                            dv.is_worktree_backed(),
                        )
                    });
                    let (_cancel_src, token) = tigrs_core::cancel::CancellationToken::new();
                    let is_dynamic_diff = refresh_target
                        .as_ref()
                        .is_some_and(|(item, kind, _)| item.is_some() || kind.is_some());
                    let status_res = if eng.info().is_bare && !is_dynamic_diff {
                        Ok(None)
                    } else {
                        eng.load_status(&token).map(Some)
                    };
                    if let Ok(Some(ref report)) = status_res {
                        app.set_changes_report(report.clone());
                        let _ = app.apply_changes_rows();
                        app.refresh_status_view(report.clone());
                    }

                    let mut refresh_err: Option<String> = None;
                    let mut handled_dynamic = false;
                    if let Some((status_item, synthetic_kind, is_worktree)) = refresh_target {
                        if let Some(item) = status_item {
                            handled_dynamic = true;
                            match status_res {
                                Ok(Some(report)) => {
                                    let section_items = match item.section {
                                        tigrs_git::StatusSection::Staged => {
                                            report.staged.as_slice()
                                        }
                                        tigrs_git::StatusSection::Unstaged => {
                                            report.unstaged.as_slice()
                                        }
                                        tigrs_git::StatusSection::Untracked => {
                                            report.untracked.as_slice()
                                        }
                                        tigrs_git::StatusSection::Unmerged => {
                                            report.unmerged.as_slice()
                                        }
                                    };
                                    let updated_item = section_items
                                        .iter()
                                        .find(|cand| cand.os_path() == item.os_path())
                                        .cloned();
                                    if let Some(updated_item) = updated_item {
                                        match eng.compute_status_item_diff(&updated_item) {
                                            Ok(new_diff) if new_diff.files.is_empty() => {
                                                app.close_or_empty_diff_view(visible_height);
                                            }
                                            Ok(new_diff) => {
                                                let effective_opts = app.effective_diff_options();
                                                let caps = &app.config.caps;
                                                let eng_ref = app.engine.as_ref();
                                                if let Some(dv) = app.views.diff_mut() {
                                                    crate::app::with_engine_diff_blob_source(
                                                        eng_ref,
                                                        is_worktree,
                                                        |source| {
                                                            dv.replace_status_diff_preserving_state_with_source(
                                                                new_diff,
                                                                updated_item,
                                                                &effective_opts,
                                                                caps,
                                                                source,
                                                                visible_height,
                                                            );
                                                        },
                                                    );
                                                    dv.set_source_generation(Some(
                                                        eng.generation(),
                                                    ));
                                                }
                                            }
                                            Err(err) => {
                                                refresh_err =
                                                    Some(format!("Refresh failed: {err}"));
                                            }
                                        }
                                    } else {
                                        app.close_or_empty_diff_view(visible_height);
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    refresh_err = Some(format!("Refresh failed: {err}"));
                                }
                            }
                        } else if let Some(kind) = synthetic_kind {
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
                            if let Some(section) = section_opt {
                                handled_dynamic = true;
                                match status_res {
                                    Ok(Some(report)) => {
                                        let include_unmerged = !app
                                            .views
                                            .diff()
                                            .is_some_and(crate::view::DiffView::excludes_unmerged);
                                        let dir_prefix = app.views.diff().and_then(|d| {
                                            d.untracked_dir_prefix().map(ToOwned::to_owned)
                                        });
                                        match crate::app::dispatch::recompute_synthetic_section_diff(
                                            &eng,
                                            &report,
                                            section,
                                            include_unmerged,
                                            dir_prefix.as_deref(),
                                            &token,
                                        ) {
                                            Ok(Some(new_diff)) => {
                                                let effective_opts = app.effective_diff_options();
                                                let caps = &app.config.caps;
                                                let eng_ref = app.engine.as_ref();
                                                if let Some(dv) = app.views.diff_mut() {
                                                    crate::app::with_engine_diff_blob_source(
                                                        eng_ref,
                                                        is_worktree,
                                                        |source| {
                                                            dv.replace_diff_preserving_state_with_source(
                                                                new_diff,
                                                                &effective_opts,
                                                                caps,
                                                                source,
                                                                visible_height,
                                                            );
                                                        },
                                                    );
                                                    dv.set_source_generation(Some(
                                                        eng.generation(),
                                                    ));
                                                }
                                            }
                                            Ok(None) => {
                                                app.close_or_empty_diff_view(visible_height);
                                            }
                                            Err(err) => {
                                                refresh_err =
                                                    Some(format!("Refresh failed: {err}"));
                                            }
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        refresh_err = Some(format!("Refresh failed: {err}"));
                                    }
                                }
                            }
                        }
                    }
                    if !handled_dynamic {
                        if let Some(dv) = app.views.diff_mut() {
                            dv.clear_cached_blobs_for_refresh();
                        }
                        app.refresh_diff_view();
                        if let Some(dv) = app.views.diff_mut() {
                            dv.set_source_generation(Some(eng.generation()));
                        }
                    }
                    app.invalidate_screen();
                    if let Some(err_msg) = refresh_err {
                        app.ui.status_message = Some(err_msg);
                    } else {
                        let cat = crate::i18n::catalog(app.config.options.locale());
                        app.ui.status_message = Some(cat.notices.refreshed.to_string());
                    }
                    return Flow::Continue;
                }

                if app.tasks.refresh_task.has_sender() {
                    let old_cursor = app
                        .views
                        .status()
                        .map_or(0, crate::view::StatusView::cursor_index);
                    let reflog_name = app
                        .views
                        .reflog()
                        .map_or_else(|| "HEAD".to_string(), |r| r.ref_name().to_string());
                    let blob_target = app
                        .views
                        .blob()
                        .map(|b| (b.commit_oid(), b.path().to_string(), b.source()));
                    let blame_target = app
                        .views
                        .blame()
                        .map(|b| (b.commit_oid(), b.path().to_string()));
                    let grep_target = app
                        .views
                        .grep()
                        .map(|g| (g.pattern().to_string(), g.is_scoped_to_prefix()));
                    let needs_status_reconcile = !eng.info().is_bare
                        && (app.views.status().is_some()
                            || app.views.main().is_some()
                            || app.views.diff().is_some_and(|dv| {
                                dv.status_item().is_some() || dv.diff().synthetic_kind.is_some()
                            }));
                    let refresh_gen = eng.generation();
                    if let (req_id, token, Some(worker_tx)) = app.tasks.refresh_task.begin_request()
                    {
                        tigrs_core::global_compute_pool().spawn(move || {
                            if token.is_cancelled() || eng.generation() != refresh_gen {
                                return;
                            }
                            let payload = match active {
                                Some(crate::app::layout::ViewKind::Status) => {
                                    crate::app::RefreshWorkerPayload::Status {
                                        report: eng.load_status(&token),
                                        old_cursor,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Refs) => {
                                    let refs = eng.list_refs();
                                    let status_report = if needs_status_reconcile && refs.is_ok() {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Refs {
                                        refs,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Stash) => {
                                    let stashes = eng.list_stashes();
                                    let status_report = if needs_status_reconcile && stashes.is_ok()
                                    {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Stash {
                                        stashes,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Reflog) => {
                                    let entries = eng.read_reflog(&reflog_name);
                                    let status_report = if needs_status_reconcile && entries.is_ok()
                                    {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Reflog {
                                        ref_name: reflog_name,
                                        entries,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Blob)
                                    if blob_target.is_some() =>
                                {
                                    let (commit_oid, path, source) =
                                        blob_target.expect("checked is_some");
                                    let blob = crate::app::read_blob_for_source(
                                        &eng, commit_oid, &path, source,
                                    );
                                    let status_report = if needs_status_reconcile && blob.is_ok() {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Blob {
                                        commit_oid,
                                        path,
                                        source,
                                        blob,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Grep)
                                    if grep_target.is_some() =>
                                {
                                    let (pattern, scope_to_prefix) =
                                        grep_target.expect("checked is_some");
                                    let matches = if scope_to_prefix {
                                        eng.grep_in_prefix(&pattern)
                                    } else {
                                        eng.grep(&pattern)
                                    };
                                    let status_report = if needs_status_reconcile && matches.is_ok()
                                    {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Grep {
                                        pattern,
                                        scope_to_prefix,
                                        matches,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                Some(crate::app::layout::ViewKind::Blame)
                                    if blame_target.is_some() =>
                                {
                                    let (commit_oid, path) = blame_target.expect("checked is_some");
                                    let result =
                                        eng.blame_file_cancellable(commit_oid, &path, &token);
                                    let status_report = if needs_status_reconcile && result.is_ok()
                                    {
                                        eng.load_status(&token).ok()
                                    } else {
                                        None
                                    };
                                    crate::app::RefreshWorkerPayload::Blame {
                                        commit_oid,
                                        path,
                                        result,
                                        status_report,
                                        visible_height,
                                    }
                                }
                                _ => {
                                    let report = if eng.info().is_bare {
                                        Ok(None)
                                    } else {
                                        eng.load_status(&token).map(Some)
                                    };
                                    crate::app::RefreshWorkerPayload::General {
                                        report,
                                        visible_height,
                                    }
                                }
                            };
                            if token.is_cancelled() || eng.generation() != refresh_gen {
                                return;
                            }
                            let _ = tigrs_core::send_or_yield(
                                &worker_tx,
                                crate::app::RefreshWorkerResponse {
                                    request_id: req_id,
                                    generation: refresh_gen,
                                    payload,
                                },
                                &token,
                            );
                        });
                    }
                    let cat = crate::i18n::catalog(app.config.options.locale());
                    app.ui.status_message = Some(cat.notices.refreshing.to_string());
                    app.invalidate_screen();
                    return Flow::Continue;
                }

                let mut sync_refresh_err: Option<String> = None;
                match active {
                    Some(crate::app::layout::ViewKind::Status) => {
                        let (_src, token) = tigrs_core::cancel::CancellationToken::new();
                        match eng.load_status(&token) {
                            Ok(report) => {
                                app.set_changes_report(report.clone());
                                let _ = app.apply_changes_rows();
                                app.refresh_status_view(report.clone());
                                if let Some(status) = app.views.status_mut() {
                                    let cur = status.cursor_index();
                                    status.set_cursor(cur, visible_height);
                                }
                                crate::app::actions::view_switch::sync_split_file_blob_if_open(
                                    app,
                                    crate::app::layout::ViewKind::Status,
                                );
                                if let Some(err_msg) =
                                    crate::app::dispatch::reconcile_open_diff_after_status_refresh(
                                        app,
                                        Some(&report),
                                        visible_height,
                                    )
                                {
                                    sync_refresh_err = Some(err_msg);
                                }
                            }
                            Err(err) => {
                                sync_refresh_err = Some(format!("Refresh failed: {err}"));
                            }
                        }
                    }
                    Some(crate::app::layout::ViewKind::Refs) => match eng.list_refs() {
                        Ok(refs) => {
                            let old_cur = app.views.refs().map_or(0, crate::view::RefsView::cursor);
                            let mut rv = crate::view::RefsView::new(refs);
                            rv.set_cursor(old_cur, visible_height);
                            app.views.set_refs(rv);
                            crate::app::dispatch::sync_split_commit_diff_if_open_force(
                                app,
                                crate::app::layout::ViewKind::Refs,
                                true,
                            );
                            sync_refresh_err = reconcile_status_and_diff_sync(
                                app,
                                &eng,
                                visible_height,
                                Some(crate::app::layout::ViewKind::Refs),
                            );
                        }
                        Err(err) => {
                            sync_refresh_err = Some(format!("Refresh failed: {err}"));
                        }
                    },
                    Some(crate::app::layout::ViewKind::Stash) => match eng.list_stashes() {
                        Ok(stashes) => {
                            let old_cur =
                                app.views.stash().map_or(0, crate::view::StashView::cursor);
                            let mut sv = crate::view::StashView::new(stashes);
                            sv.set_cursor(old_cur, visible_height);
                            app.views.set_stash(sv);
                            crate::app::dispatch::sync_split_commit_diff_if_open_force(
                                app,
                                crate::app::layout::ViewKind::Stash,
                                true,
                            );
                            sync_refresh_err = reconcile_status_and_diff_sync(
                                app,
                                &eng,
                                visible_height,
                                Some(crate::app::layout::ViewKind::Stash),
                            );
                        }
                        Err(err) => {
                            sync_refresh_err = Some(format!("Refresh failed: {err}"));
                        }
                    },
                    Some(crate::app::layout::ViewKind::Reflog) => {
                        let ref_name = app
                            .views
                            .reflog()
                            .map_or_else(|| "HEAD".to_string(), |r| r.ref_name().to_string());
                        let old_cursor = app
                            .views
                            .reflog()
                            .map_or(0, crate::view::ReflogView::cursor);
                        match eng.read_reflog(&ref_name) {
                            Ok(entries) => {
                                let mut rv = crate::view::ReflogView::new(ref_name, entries);
                                rv.set_cursor(old_cursor, visible_height);
                                app.views.set_reflog(rv);
                                crate::app::dispatch::sync_split_commit_diff_if_open_force(
                                    app,
                                    crate::app::layout::ViewKind::Reflog,
                                    true,
                                );
                                sync_refresh_err = reconcile_status_and_diff_sync(
                                    app,
                                    &eng,
                                    visible_height,
                                    Some(crate::app::layout::ViewKind::Reflog),
                                );
                            }
                            Err(err) => {
                                sync_refresh_err = Some(format!("Refresh failed: {err}"));
                            }
                        }
                    }
                    Some(crate::app::layout::ViewKind::Blob) => {
                        let blob_info = app.views.blob().map(|b| {
                            (b.commit_oid(), b.path().to_string(), b.cursor(), b.source())
                        });
                        if let Some((commit_oid, path, cursor, source)) = blob_info {
                            match crate::app::read_blob_for_source(&eng, commit_oid, &path, source)
                            {
                                Ok(blob) => {
                                    let mut bv = crate::view::BlobView::new_with_options(
                                        commit_oid,
                                        blob,
                                        &app.config.options,
                                    )
                                    .with_source(source);
                                    bv.set_cursor(cursor, visible_height);
                                    app.views.set_blob(bv);
                                    sync_refresh_err = reconcile_status_and_diff_sync(
                                        app,
                                        &eng,
                                        visible_height,
                                        None,
                                    );
                                }
                                Err(err) => {
                                    sync_refresh_err = Some(format!("Refresh failed: {err}"));
                                }
                            }
                        }
                    }
                    Some(crate::app::layout::ViewKind::Blame) => {
                        let blame_info = app
                            .views
                            .blame()
                            .map(|b| (b.commit_oid(), b.path().to_string()));
                        if let Some((commit_oid, path)) = blame_info {
                            match eng.blame_file(commit_oid, &path) {
                                Ok(res) => {
                                    if let Some(blame) = app.views.blame_mut() {
                                        blame.apply_blame_result_with_options(
                                            res,
                                            &app.config.options,
                                        );
                                    }
                                    crate::app::dispatch::sync_split_commit_diff_if_open_force(
                                        app,
                                        crate::app::layout::ViewKind::Blame,
                                        true,
                                    );
                                    crate::app::actions::view_switch::sync_split_file_blob_if_open(
                                        app,
                                        crate::app::layout::ViewKind::Blame,
                                    );
                                    sync_refresh_err = reconcile_status_and_diff_sync(
                                        app,
                                        &eng,
                                        visible_height,
                                        Some(crate::app::layout::ViewKind::Blame),
                                    );
                                }
                                Err(err) => {
                                    sync_refresh_err = Some(format!("Refresh failed: {err}"));
                                }
                            }
                        }
                    }
                    Some(crate::app::layout::ViewKind::Grep) => {
                        let grep_info = app.views.grep().map(|g| {
                            (g.pattern().to_string(), g.cursor(), g.is_scoped_to_prefix())
                        });
                        if let Some((pattern, old_cur, scope_to_prefix)) = grep_info {
                            let res = if scope_to_prefix {
                                eng.grep_in_prefix(&pattern)
                            } else {
                                eng.grep(&pattern)
                            };
                            match res {
                                Ok(matches) => {
                                    let mut gv = crate::view::GrepView::new(pattern, matches)
                                        .with_scope_to_prefix(scope_to_prefix);
                                    gv.set_cursor(old_cur, visible_height);
                                    app.views.set_grep(gv);
                                    crate::app::dispatch::sync_split_grep_blob_if_open_force(
                                        app, true,
                                    );
                                    sync_refresh_err = reconcile_status_and_diff_sync(
                                        app,
                                        &eng,
                                        visible_height,
                                        None,
                                    );
                                }
                                Err(err) => {
                                    sync_refresh_err = Some(format!("Refresh failed: {err}"));
                                }
                            }
                        }
                    }
                    _ => {
                        if has_history_views {
                            app.reload_history_sync();
                        }
                        let mut loaded_report: Option<tigrs_git::StatusReport> = None;
                        if !eng.info().is_bare {
                            let (_src, token) = tigrs_core::cancel::CancellationToken::new();
                            match eng.load_status(&token) {
                                Ok(report) => {
                                    app.set_changes_report(report.clone());
                                    let _ = app.apply_changes_rows();
                                    app.refresh_status_view(report.clone());
                                    loaded_report = Some(report);
                                }
                                Err(err) => {
                                    sync_refresh_err = Some(format!("Refresh failed: {err}"));
                                }
                            }
                        }
                        if sync_refresh_err.is_none()
                            && let Some(err_msg) =
                                crate::app::dispatch::reconcile_open_diff_after_status_refresh(
                                    app,
                                    loaded_report.as_ref(),
                                    visible_height,
                                )
                        {
                            sync_refresh_err = Some(err_msg);
                        }
                    }
                }
                app.invalidate_screen();
                if let Some(err_msg) = sync_refresh_err {
                    app.ui.status_message = Some(err_msg);
                } else {
                    let cat = crate::i18n::catalog(app.config.options.locale());
                    app.ui.status_message = Some(cat.notices.refreshed.to_string());
                }
                return Flow::Continue;
            }
            app.invalidate_screen();
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.refreshed.to_string());
            Flow::Continue
        }

        _ => Flow::Continue,
    }
}

/// Reloads working-tree status synchronously for non-bare repos and reconciles buried
/// `StatusView` / `DiffView` panes unless `DiffView` is currently owned in a split with
/// `skip_diff_split_owner`.
fn reconcile_status_and_diff_sync(
    app: &mut AppState,
    eng: &tigrs_git::GitEngine,
    visible_height: usize,
    skip_diff_split_owner: Option<crate::app::layout::ViewKind>,
) -> Option<String> {
    if eng.info().is_bare {
        return None;
    }
    let (_src, token) = tigrs_core::cancel::CancellationToken::new();
    let Ok(report) = eng.load_status(&token) else {
        return None;
    };
    app.set_changes_report(report.clone());
    let _ = app.apply_changes_rows();
    app.refresh_status_view(report.clone());
    let skip_diff = skip_diff_split_owner.is_some_and(|owner| {
        app.split_views() == Some((owner, crate::app::layout::ViewKind::Diff))
    });
    if !skip_diff {
        return crate::app::dispatch::reconcile_open_diff_after_status_refresh(
            app,
            Some(&report),
            visible_height,
        );
    }
    None
}
