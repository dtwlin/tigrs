// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Staging, hunk management, and reverting action handlers.

use crate::app::layout::ViewKind;
use crate::app::{AppState, Flow};
use std::sync::Arc;
use tigrs_core::cancel::CancellationToken;
use tigrs_git::{CommitDiff, StatusItem, StatusSection};

fn refresh_status_report_and_views(app: &mut AppState, visible_height: usize) {
    if let Some(ref engine) = app.engine {
        let (_src, token) = CancellationToken::new();
        if let Ok(report) = engine.load_status(&token) {
            app.tasks.changes_report = Some(report.clone());
            let _ = app.apply_changes_rows();
            let is_status_active = app.active_view() == Some(ViewKind::Status);
            if let Some(status) = app.views.status_mut() {
                status.refresh(report);
                if is_status_active {
                    let cur = status.cursor_index();
                    status.set_cursor(cur, visible_height);
                }
            }
        }
    }
}

fn apply_updated_status_diff(
    app: &mut AppState,
    diff_data: CommitDiff,
    status_item: StatusItem,
    visible_height: usize,
) {
    let is_empty_diff = diff_data.files.is_empty()
        || diff_data
            .files
            .iter()
            .all(|f| f.hunks.is_empty() && !f.is_binary);
    if is_empty_diff {
        app.pop_active_view();
        refresh_status_report_and_views(app, visible_height);
        crate::app::dispatch::sync_split_status_diff_if_open(app);
        return;
    }

    if let Some(diff_view) = app.views.diff_mut() {
        let diff_arc = Arc::new(diff_data);
        let fallback_path = match status_item.section {
            StatusSection::Unstaged | StatusSection::Untracked | StatusSection::Unmerged => {
                Some(status_item.path.clone())
            }
            StatusSection::Staged => None,
        };
        crate::app::with_engine_blob_provider(
            app.engine.as_ref(),
            fallback_path.as_deref(),
            |provider| {
                diff_view.replace_status_diff_preserving_state(
                    diff_arc,
                    status_item,
                    &app.config.options,
                    &app.config.caps,
                    provider,
                    visible_height,
                );
            },
        );
    } else {
        let new_view = app.create_status_diff_view(diff_data, status_item);
        app.views.set_diff(new_view);
    }
    refresh_status_report_and_views(app, visible_height);
}

/// Handles the `StatusUpdate` action: stages/unstages the selected file in `StatusView`
/// or the selected hunk in `DiffView`.
pub fn handle_status_update(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Status) => {
            let item = app.views.status().and_then(|s| s.selected_item().cloned());
            if let (Some(item), Some(engine)) = (item, &app.engine) {
                let res = match item.section {
                    StatusSection::Staged => {
                        engine.unstage_file_os(item.os_path(), item.os_old_path())
                    }
                    StatusSection::Unstaged | StatusSection::Untracked => {
                        engine.stage_file_os(item.os_path(), item.os_old_path())
                    }
                    StatusSection::Unmerged => Ok(()),
                };
                match res {
                    Ok(()) => {
                        refresh_status_report_and_views(app, visible_height);
                        crate::app::dispatch::sync_split_status_diff_if_open(app);
                    }
                    Err(e) => {
                        app.ui.status_message = Some(format!("Staging failed: {e}"));
                    }
                }
            }
        }
        Some(ViewKind::Diff) => {
            let action = app.views.diff().and_then(|diff| {
                let status_item = diff.status_item()?.clone();
                let (file, hunk) = diff.selected_hunk()?;
                Some((status_item, file.clone(), hunk.clone()))
            });
            if let Some((mut status_item, file, hunk)) = action {
                let outcome = app.engine.as_ref().map(|engine| {
                    let res = match status_item.section {
                        StatusSection::Staged => engine.unstage_hunk(&file, &hunk),
                        StatusSection::Untracked => {
                            let r = engine
                                .stage_file_os(status_item.os_path(), status_item.os_old_path());
                            if r.is_ok() {
                                status_item.section = StatusSection::Unstaged;
                                status_item.status_code = 'M';
                            }
                            r
                        }
                        StatusSection::Unstaged | StatusSection::Unmerged => {
                            engine.stage_hunk(&file, &hunk)
                        }
                    };
                    res.map(|()| engine.compute_status_item_diff(&status_item))
                });
                match outcome {
                    Some(Ok(Ok(diff_data))) => {
                        apply_updated_status_diff(app, diff_data, status_item, visible_height);
                    }
                    Some(Ok(Err(e))) => {
                        app.ui.status_message = Some(format!("Failed to refresh diff: {e}"));
                    }
                    Some(Err(e)) => {
                        app.ui.status_message = Some(format!("Stage hunk failed: {e}"));
                    }
                    None => {}
                }
            }
        }
        _ => {}
    }
    Flow::Continue
}

/// Handles the `StageUpdateLine` action: stages or unstages individual selected diff lines.
pub fn handle_stage_update_line(app: &mut AppState, visible_height: usize) -> Flow {
    let action = app.views.diff().and_then(|diff| {
        let status_item = diff.status_item()?.clone();
        let (file, hunk, line_indices) = diff.selected_lines()?;
        Some((status_item, file.clone(), hunk.clone(), line_indices))
    });
    if let Some((mut status_item, file, hunk, line_indices)) = action {
        let outcome = app.engine.as_ref().map(|engine| {
            let is_staged = status_item.section == StatusSection::Staged;
            let res = if is_staged {
                engine.unstage_lines(&file, &hunk, &line_indices)
            } else {
                let r = engine.stage_lines(&file, &hunk, &line_indices);
                if r.is_ok() && status_item.section == StatusSection::Untracked {
                    status_item.section = StatusSection::Unstaged;
                    status_item.status_code = 'M';
                }
                r
            };
            res.map(|()| engine.compute_status_item_diff(&status_item))
        });
        match outcome {
            Some(Ok(Ok(diff_data))) => {
                apply_updated_status_diff(app, diff_data, status_item, visible_height);
            }
            Some(Ok(Err(e))) => {
                app.ui.status_message = Some(format!("Failed to refresh diff: {e}"));
            }
            Some(Err(e)) => {
                app.ui.status_message = Some(format!("Stage line failed: {e}"));
            }
            None => {}
        }
    }
    Flow::Continue
}

/// Handles the `StatusRevert` action: discards unstaged or untracked changes for the selected file or hunk.
pub fn handle_status_revert(app: &mut AppState, visible_height: usize) -> Flow {
    if app.active_view() == Some(ViewKind::Status) {
        let item = app.views.status().and_then(|s| s.selected_item().cloned());
        if let (Some(item), Some(engine)) = (item, &app.engine) {
            let res = match item.section {
                StatusSection::Unstaged => {
                    engine.discard_file_changes_os(item.os_path(), item.os_old_path())
                }
                StatusSection::Untracked => engine.discard_untracked_file_os(item.os_path()),
                _ => Ok(()),
            };
            match res {
                Ok(()) => {
                    refresh_status_report_and_views(app, visible_height);
                    crate::app::dispatch::sync_split_status_diff_if_open(app);
                }
                Err(e) => {
                    app.ui.status_message = Some(format!("Revert failed: {e}"));
                }
            }
        }
    } else if app.active_view() == Some(ViewKind::Diff) {
        let action_res = {
            let Some(diff) = app.views.diff() else {
                return Flow::Continue;
            };
            let Some(status_item) = diff.status_item().cloned() else {
                app.ui.status_message =
                    Some("Cannot revert in commit diff (open from Status view)".to_string());
                return Flow::Continue;
            };
            let selected = diff.selected_hunk().map(|(f, h)| (f.clone(), h.clone()));
            let Some(ref engine) = app.engine else {
                return Flow::Continue;
            };
            let res = match status_item.section {
                StatusSection::Unstaged | StatusSection::Unmerged => {
                    if let Some((ref file, ref hunk)) = selected {
                        engine.discard_hunk(file, hunk)
                    } else {
                        app.ui.status_message = Some("No diff hunk selected".to_string());
                        return Flow::Continue;
                    }
                }
                StatusSection::Untracked => {
                    if selected.is_some() {
                        engine.discard_untracked_file_os(status_item.os_path())
                    } else {
                        app.ui.status_message = Some("No diff hunk selected".to_string());
                        return Flow::Continue;
                    }
                }
                StatusSection::Staged => {
                    app.ui.status_message =
                        Some("Cannot revert staged changes (press 'u' to unstage)".to_string());
                    return Flow::Continue;
                }
            };
            Some(res.map(|()| status_item))
        };

        match action_res {
            Some(Ok(status_item)) => {
                if status_item.section == StatusSection::Untracked {
                    app.pop_active_view();
                    refresh_status_report_and_views(app, visible_height);
                    crate::app::dispatch::sync_split_status_diff_if_open(app);
                } else if let Some(engine) = app.engine.clone() {
                    if let Ok(new_diff_data) = engine.compute_status_item_diff(&status_item) {
                        apply_updated_status_diff(app, new_diff_data, status_item, visible_height);
                    } else {
                        refresh_status_report_and_views(app, visible_height);
                        crate::app::dispatch::sync_split_status_diff_if_open(app);
                    }
                }
            }
            Some(Err(e)) => {
                app.ui.status_message = Some(format!("Revert failed: {e}"));
            }
            None => {}
        }
    }
    Flow::Continue
}
