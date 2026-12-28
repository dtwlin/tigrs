// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Staging, hunk management, and reverting action handlers.

use crate::app::layout::ViewKind;
use crate::app::{AppState, Flow};
use std::sync::Arc;
use tigrs_core::cancel::CancellationToken;
use tigrs_git::{CommitDiff, DiffHunk, DiffLineKind, FileDiff, StatusItem, StatusSection};

fn refresh_status_report_and_views(app: &mut AppState, visible_height: usize) {
    app.tasks.cancels.status_cancel.cancel();
    app.tasks.cancels.changes_warmup_cancel.cancel();
    app.tasks.refresh_task.cancel_in_flight();
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    app.tasks.diff_task.cancel_in_flight();
    if let Some(ref engine) = app.engine {
        let (_src, token) = CancellationToken::new();
        if let Ok(report) = engine.load_status(&token) {
            app.set_changes_report(report.clone());
            let _ = app.apply_changes_rows();
            let status_visible = app.visible_height_for(ViewKind::Status, visible_height);
            let show_status = app.is_view_visible(ViewKind::Status);
            app.refresh_status_view(report.clone());
            if show_status && let Some(status) = app.views.status_mut() {
                let cur = status.cursor_index();
                status.set_cursor(cur, status_visible);
            }
            crate::app::actions::view_switch::sync_split_file_blob_if_open(app, ViewKind::Status);
            if app.active_view() != Some(ViewKind::Diff)
                && app.split_views() != Some((ViewKind::Status, ViewKind::Diff))
                && app
                    .views
                    .diff()
                    .is_some_and(|d| d.status_item().is_some() || d.diff().synthetic_kind.is_some())
            {
                let diff_vis = app.visible_height_for(ViewKind::Diff, visible_height);
                let _ = crate::app::dispatch::reconcile_open_diff_after_status_refresh(
                    app,
                    Some(&report),
                    diff_vis,
                );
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
    app.tasks.pending_diff_target = None;
    app.tasks.pending_diff_armed_gen = None;
    app.tasks.diff_task.cancel_in_flight();
    let is_empty_diff = diff_data.files.is_empty()
        || diff_data.files.iter().all(|f| {
            f.hunks.is_empty()
                && !f.is_binary
                && f.old_mode == f.new_mode
                && f.old_id.is_none()
                && f.new_id.is_none()
                && matches!(f.status, tigrs_git::FileChangeStatus::Modified)
        });
    if is_empty_diff {
        app.close_or_empty_diff_view(visible_height);
        if app.active_view() == Some(ViewKind::Diff)
            && let Some(dv) = app.views.diff_mut()
        {
            dv.set_status_item(Some(status_item));
        }
        refresh_status_report_and_views(app, visible_height);
        crate::app::dispatch::sync_split_status_diff_if_open(app);
        return;
    }

    let target_section = status_item.section;
    let target_os_path = status_item.os_path().to_os_string();
    let effective_opts = app.effective_diff_options();
    if let Some(diff_view) = app.views.diff_mut() {
        let diff_arc = Arc::new(diff_data);
        let is_wt = matches!(
            status_item.section,
            StatusSection::Unstaged | StatusSection::Untracked | StatusSection::Unmerged
        );
        let cur_gen = app.engine.as_ref().map(tigrs_git::GitEngine::generation);
        crate::app::with_engine_diff_blob_source(app.engine.as_ref(), is_wt, |source| {
            diff_view.replace_status_diff_preserving_state_with_source(
                diff_arc,
                status_item,
                &effective_opts,
                &app.config.caps,
                source,
                visible_height,
            );
        });
        diff_view.set_source_generation(cur_gen);
    } else {
        let new_view = app.create_status_diff_view(diff_data, status_item);
        app.views.set_diff(new_view);
    }
    refresh_status_report_and_views(app, visible_height);
    let status_visible = app.visible_height_for(ViewKind::Status, visible_height);
    if let Some(status) = app.views.status_mut() {
        let _ = status.select_item(target_section, &target_os_path, status_visible);
    }
}

fn diff_is_atomic_typechange(diff: &crate::view::DiffView, status_item: &StatusItem) -> bool {
    status_item.status_code == 'T'
        || diff.diff().files.len() > 1
        || diff
            .diff()
            .files
            .iter()
            .any(|f| f.status == tigrs_git::FileChangeStatus::TypeChanged)
}

fn diff_has_symlink(diff: &crate::view::DiffView) -> bool {
    diff.diff()
        .files
        .iter()
        .any(|f| f.old_mode == Some(0o120_000) || f.new_mode == Some(0o120_000))
}

fn diff_has_submodule(diff: &crate::view::DiffView) -> bool {
    diff.diff()
        .files
        .iter()
        .any(|f| f.old_mode == Some(0o160_000) || f.new_mode == Some(0o160_000))
}

/// Exact, strongly-typed mutation operation resolved once from the live view and verified
/// before any Git engine write executes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CheckedMutationOp {
    /// Stage one explicitly named file from `StatusView` or an atomic/zero-hunk/untracked `DiffView`.
    StageFile {
        /// Status item metadata for post-write diff refresh when invoked from `DiffView`.
        status_item: StatusItem,
        /// Whether invoked from `DiffView` (requires updating the open diff view).
        from_diff: bool,
    },
    /// Unstage one explicitly named file from `StatusView` or an atomic/zero-hunk `DiffView`.
    UnstageFile {
        /// Status item metadata.
        status_item: StatusItem,
        /// Whether invoked from `DiffView`.
        from_diff: bool,
    },
    /// Stage one verified hunk from a tracked unstaged `DiffView`.
    StageHunk {
        /// Status item metadata.
        status_item: StatusItem,
        /// Exact reviewed file diff.
        file: FileDiff,
        /// Exact reviewed hunk.
        hunk: DiffHunk,
    },
    /// Unstage one verified hunk from a tracked staged `DiffView`.
    UnstageHunk {
        /// Status item metadata.
        status_item: StatusItem,
        /// Exact reviewed file diff.
        file: FileDiff,
        /// Exact reviewed hunk.
        hunk: DiffHunk,
    },
    /// Stage one or two (paired side-by-side) verified added/deleted lines from a `DiffView`.
    StageLines {
        /// Status item metadata.
        status_item: StatusItem,
        /// Exact reviewed file diff.
        file: FileDiff,
        /// Exact reviewed hunk.
        hunk: DiffHunk,
        /// Sorted 0-based line indices within `hunk.lines` (all Added/Deleted).
        line_indices: Vec<usize>,
    },
    /// Unstage one or two (paired side-by-side) verified added/deleted lines from a staged `DiffView`.
    UnstageLines {
        /// Status item metadata.
        status_item: StatusItem,
        /// Exact reviewed file diff.
        file: FileDiff,
        /// Exact reviewed hunk.
        hunk: DiffHunk,
        /// Sorted 0-based line indices within `hunk.lines` (all Added/Deleted).
        line_indices: Vec<usize>,
    },
    /// Discard unstaged worktree changes for one verified regular tracked file.
    DiscardFile {
        /// Status item metadata.
        status_item: StatusItem,
        /// Whether invoked from `DiffView`.
        from_diff: bool,
    },
    /// Discard one verified unstaged hunk from a tracked regular file.
    DiscardHunk {
        /// Status item metadata.
        status_item: StatusItem,
        /// Exact reviewed file diff.
        file: FileDiff,
        /// Exact reviewed hunk.
        hunk: DiffHunk,
    },
    /// Delete one explicitly named untracked regular file from the working tree.
    DeleteUntrackedFile {
        /// Status item metadata.
        status_item: StatusItem,
        /// Whether invoked from `DiffView`.
        from_diff: bool,
    },
}

impl CheckedMutationOp {
    /// Returns the underlying [`StatusItem`] targeted by this mutation.
    #[must_use]
    pub(crate) fn status_item(&self) -> &StatusItem {
        match self {
            Self::StageFile { status_item, .. }
            | Self::UnstageFile { status_item, .. }
            | Self::StageHunk { status_item, .. }
            | Self::UnstageHunk { status_item, .. }
            | Self::StageLines { status_item, .. }
            | Self::UnstageLines { status_item, .. }
            | Self::DiscardFile { status_item, .. }
            | Self::DiscardHunk { status_item, .. }
            | Self::DeleteUntrackedFile { status_item, .. } => status_item,
        }
    }

    /// Returns the human-readable localized menu action label matching the exact scope of this operation.
    #[must_use]
    pub(crate) fn menu_label_localized(&self, locale: tigrs_core::Locale) -> &'static str {
        let cm = &crate::i18n::catalog(locale).context_menu;
        match self {
            Self::StageFile { .. } => cm.stage_file,
            Self::UnstageFile { .. } => cm.unstage_file,
            Self::StageHunk { .. } => cm.stage_hunk,
            Self::UnstageHunk { .. } => cm.unstage_hunk,
            Self::StageLines { line_indices, .. } => {
                if line_indices.len() > 1 {
                    cm.stage_both_lines
                } else {
                    cm.stage_line
                }
            }
            Self::UnstageLines { line_indices, .. } => {
                if line_indices.len() > 1 {
                    cm.unstage_both_lines
                } else {
                    cm.unstage_line
                }
            }
            Self::DiscardFile { .. } => cm.discard_file,
            Self::DiscardHunk { .. } => cm.discard_hunk,
            Self::DeleteUntrackedFile { .. } => cm.delete_untracked_file,
        }
    }

    /// Returns the matching [`crate::keymap::Action`] used to resolve live shortcut hints.
    #[must_use]
    pub(crate) const fn keymap_action(&self) -> crate::keymap::Action {
        match self {
            Self::StageFile { .. }
            | Self::UnstageFile { .. }
            | Self::StageHunk { .. }
            | Self::UnstageHunk { .. } => crate::keymap::Action::StatusUpdate,
            Self::StageLines { .. } | Self::UnstageLines { .. } => {
                crate::keymap::Action::StageUpdateLine
            }
            Self::DiscardFile { .. }
            | Self::DiscardHunk { .. }
            | Self::DeleteUntrackedFile { .. } => crate::keymap::Action::StatusRevert,
        }
    }
}

/// Complete set of eligible staging/discard operations resolved for the current selection.
#[derive(Clone, Debug, Default)]
pub(crate) struct StagingCapabilities {
    /// Eligible file- or hunk-level stage/unstage operation (`StatusUpdate`).
    pub primary_toggle: Option<CheckedMutationOp>,
    /// Eligible single- or paired-line stage/unstage operation (`StageUpdateLine`).
    pub line_toggle: Option<CheckedMutationOp>,
    /// Eligible destructive discard/delete operation (`StatusRevert`, gated by `ConfirmDiscard`).
    pub discard: Option<CheckedMutationOp>,
}

/// Fast metadata-only check verifying that a status item refers to a regular file eligible
/// for worktree discard/deletion (never a submodule, symlink, typechange, FIFO, directory, or
/// file over 50 MiB). Performs zero file-body reads, zero hashing, and zero `.git/index` parsing
/// on the UI thread; full cryptographic content + index-stage verification runs asynchronously
/// in the context-menu preparation and validation workers before any confirmation or write.
fn status_item_is_verified_regular_file(
    engine: Option<&tigrs_git::GitEngine>,
    item: &StatusItem,
) -> bool {
    if item.status_code == 'T' {
        return false;
    }
    let Some(engine) = engine else {
        return false;
    };
    if engine.info().is_bare {
        return false;
    }
    let Some(work_dir) = engine.info().work_dir.as_deref() else {
        return false;
    };
    if tigrs_git::stage::is_checked_out_submodule_os(work_dir, item.os_path()) {
        return false;
    }
    match item.section {
        StatusSection::Untracked => engine.is_worktree_regular_file_fast_os(item.os_path(), false),
        StatusSection::Unstaged => {
            engine.is_worktree_regular_file_fast_os(item.os_path(), item.status_code == 'D')
        }
        StatusSection::Staged | StatusSection::Unmerged => false,
    }
}

/// Single shared eligibility resolver for context menu construction and checked execution.
///
/// Shares all file-type, symlink, submodule, unmerged, and zero-hunk rules with the
/// keyboard handlers while strictly disallowing bulk directory mutations, staged discards,
/// context-line staging, external-formatter mutations, and narrow-fallback writes.
#[must_use]
pub(crate) fn resolve_context_menu_staging_capabilities(
    app: &AppState,
    kind: ViewKind,
    is_fallback_diff: bool,
) -> StagingCapabilities {
    let mut caps = StagingCapabilities::default();
    if app.engine.is_none() {
        return caps;
    }

    match kind {
        ViewKind::Status => {
            let Some(item) = app.views.status().and_then(|s| s.selected_item().cloned()) else {
                return caps;
            };
            // Collapsed untracked directories and unmerged paths never receive context-menu mutations.
            if crate::app::dispatch::untracked_dir_items(app, &item).is_some()
                || item.section == StatusSection::Unmerged
            {
                return caps;
            }
            caps.primary_toggle = match item.section {
                StatusSection::Staged => Some(CheckedMutationOp::UnstageFile {
                    status_item: item.clone(),
                    from_diff: false,
                }),
                StatusSection::Unstaged | StatusSection::Untracked => {
                    Some(CheckedMutationOp::StageFile {
                        status_item: item.clone(),
                        from_diff: false,
                    })
                }
                StatusSection::Unmerged => None,
            };
            if status_item_is_verified_regular_file(app.engine.as_ref(), &item) {
                caps.discard = match item.section {
                    StatusSection::Unstaged => Some(CheckedMutationOp::DiscardFile {
                        status_item: item,
                        from_diff: false,
                    }),
                    StatusSection::Untracked => Some(CheckedMutationOp::DeleteUntrackedFile {
                        status_item: item,
                        from_diff: false,
                    }),
                    StatusSection::Staged | StatusSection::Unmerged => None,
                };
            }
        }
        ViewKind::Diff => {
            if is_fallback_diff {
                return caps;
            }
            let Some(diff) = app.views.diff() else {
                return caps;
            };
            if diff.is_external_formatter() || diff.diff().files.is_empty() {
                return caps;
            }
            let Some(status_item) = diff.status_item().cloned() else {
                return caps;
            };
            if status_item.section == StatusSection::Unmerged {
                return caps;
            }
            let is_atomic = diff_is_atomic_typechange(diff, &status_item);
            let has_symlink = diff_has_symlink(diff);
            let has_submodule = diff_has_submodule(diff);

            if is_atomic || has_symlink || has_submodule {
                // Unsupported symlinks, type changes, or submodules: file-level stage/unstage only,
                // omitting line/hunk and discard actions.
                caps.primary_toggle = match status_item.section {
                    StatusSection::Staged => Some(CheckedMutationOp::UnstageFile {
                        status_item,
                        from_diff: true,
                    }),
                    StatusSection::Unstaged | StatusSection::Untracked => {
                        Some(CheckedMutationOp::StageFile {
                            status_item,
                            from_diff: true,
                        })
                    }
                    StatusSection::Unmerged => None,
                };
                return caps;
            }

            // Eligible line-level action ONLY on added/deleted hunk anchors (never unchanged context).
            if let Some((file, hunk, line_indices)) = diff.selected_lines()
                && !line_indices.is_empty()
                && line_indices.iter().all(|&idx| {
                    matches!(
                        hunk.lines.get(idx).map(|l| l.kind),
                        Some(DiffLineKind::Add | DiffLineKind::Remove)
                    )
                })
            {
                caps.line_toggle = Some(if status_item.section == StatusSection::Staged {
                    CheckedMutationOp::UnstageLines {
                        status_item: status_item.clone(),
                        file: file.clone(),
                        hunk: hunk.clone(),
                        line_indices,
                    }
                } else {
                    CheckedMutationOp::StageLines {
                        status_item: status_item.clone(),
                        file: file.clone(),
                        hunk: hunk.clone(),
                        line_indices,
                    }
                });
            }

            let has_zero_hunks = diff.diff().files.iter().all(|f| f.hunks.is_empty());
            match status_item.section {
                StatusSection::Untracked => {
                    // Untracked `StatusUpdate` stages the entire file; label explicitly as Stage file.
                    caps.primary_toggle = Some(CheckedMutationOp::StageFile {
                        status_item: status_item.clone(),
                        from_diff: true,
                    });
                    if status_item_is_verified_regular_file(app.engine.as_ref(), &status_item) {
                        caps.discard = Some(CheckedMutationOp::DeleteUntrackedFile {
                            status_item,
                            from_diff: true,
                        });
                    }
                }
                StatusSection::Staged => {
                    if let Some((file, hunk)) = diff.selected_hunk() {
                        caps.primary_toggle = Some(CheckedMutationOp::UnstageHunk {
                            status_item,
                            file: file.clone(),
                            hunk: hunk.clone(),
                        });
                    } else if has_zero_hunks {
                        caps.primary_toggle = Some(CheckedMutationOp::UnstageFile {
                            status_item,
                            from_diff: true,
                        });
                    }
                }
                StatusSection::Unstaged => {
                    let regular_ok =
                        status_item_is_verified_regular_file(app.engine.as_ref(), &status_item);
                    if let Some((file, hunk)) = diff.selected_hunk() {
                        caps.primary_toggle = Some(CheckedMutationOp::StageHunk {
                            status_item: status_item.clone(),
                            file: file.clone(),
                            hunk: hunk.clone(),
                        });
                        if regular_ok {
                            caps.discard = Some(CheckedMutationOp::DiscardHunk {
                                status_item,
                                file: file.clone(),
                                hunk: hunk.clone(),
                            });
                        }
                    } else if has_zero_hunks {
                        caps.primary_toggle = Some(CheckedMutationOp::StageFile {
                            status_item: status_item.clone(),
                            from_diff: true,
                        });
                        if regular_ok {
                            caps.discard = Some(CheckedMutationOp::DiscardFile {
                                status_item,
                                from_diff: true,
                            });
                        }
                    }
                }
                StatusSection::Unmerged => {}
            }
        }
        _ => {}
    }

    caps
}

/// Executes one pre-validated [`CheckedMutationOp`] without ever broadening hunk scope to
/// whole-file or iterating directories, separating write errors from post-write refresh errors.
pub(crate) fn execute_checked_mutation(
    app: &mut AppState,
    op: &CheckedMutationOp,
    visible_height: usize,
) -> Flow {
    let gate_name = match op {
        CheckedMutationOp::StageFile { .. }
        | CheckedMutationOp::UnstageFile { .. }
        | CheckedMutationOp::StageHunk { .. }
        | CheckedMutationOp::UnstageHunk { .. } => "status-update",
        CheckedMutationOp::StageLines { .. } | CheckedMutationOp::UnstageLines { .. } => {
            "stage-update-line"
        }
        CheckedMutationOp::DiscardFile { .. }
        | CheckedMutationOp::DiscardHunk { .. }
        | CheckedMutationOp::DeleteUntrackedFile { .. } => "status-revert",
    };
    if app.check_read_only_blocked(gate_name) {
        return Flow::Continue;
    }

    let Some(engine) = app.engine.clone() else {
        return Flow::Continue;
    };
    if let Err(err) = engine.ensure_writable(gate_name) {
        app.ui.status_message = Some(format!("Action blocked: {err}"));
        return Flow::Continue;
    }

    match op {
        CheckedMutationOp::StageFile {
            status_item,
            from_diff,
        } => {
            if let Err(err) = engine.stage_file_os(status_item.os_path(), status_item.os_old_path())
            {
                app.ui.status_message = Some(format!("Staging failed: {err}"));
                return Flow::Continue;
            }
            if *from_diff {
                let mut refreshed = status_item.clone();
                if refreshed.section == StatusSection::Untracked {
                    refreshed.section = StatusSection::Unstaged;
                    refreshed.status_code = 'M';
                }
                match engine.compute_status_item_diff(&refreshed) {
                    Ok(diff_data) => {
                        apply_updated_status_diff(app, diff_data, refreshed, visible_height);
                    }
                    Err(err) => {
                        refresh_status_report_and_views(app, visible_height);
                        app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                    }
                }
            } else {
                refresh_status_report_and_views(app, visible_height);
                crate::app::dispatch::sync_split_status_diff_if_open(app);
            }
        }
        CheckedMutationOp::UnstageFile {
            status_item,
            from_diff,
        } => {
            if let Err(err) =
                engine.unstage_file_os(status_item.os_path(), status_item.os_old_path())
            {
                app.ui.status_message = Some(format!("Unstaging failed: {err}"));
                return Flow::Continue;
            }
            if *from_diff {
                match engine.compute_status_item_diff(status_item) {
                    Ok(diff_data) => {
                        apply_updated_status_diff(
                            app,
                            diff_data,
                            status_item.clone(),
                            visible_height,
                        );
                    }
                    Err(err) => {
                        refresh_status_report_and_views(app, visible_height);
                        app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                    }
                }
            } else {
                refresh_status_report_and_views(app, visible_height);
                crate::app::dispatch::sync_split_status_diff_if_open(app);
            }
        }
        CheckedMutationOp::StageHunk {
            status_item,
            file,
            hunk,
        } => {
            if let Err(err) = engine.stage_hunk(file, hunk) {
                app.ui.status_message = Some(format!("Stage hunk failed: {err}"));
                return Flow::Continue;
            }
            match engine.compute_status_item_diff(status_item) {
                Ok(diff_data) => {
                    apply_updated_status_diff(app, diff_data, status_item.clone(), visible_height);
                }
                Err(err) => {
                    refresh_status_report_and_views(app, visible_height);
                    app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                }
            }
        }
        CheckedMutationOp::UnstageHunk {
            status_item,
            file,
            hunk,
        } => {
            if let Err(err) = engine.unstage_hunk(file, hunk) {
                app.ui.status_message = Some(format!("Unstage hunk failed: {err}"));
                return Flow::Continue;
            }
            match engine.compute_status_item_diff(status_item) {
                Ok(diff_data) => {
                    apply_updated_status_diff(app, diff_data, status_item.clone(), visible_height);
                }
                Err(err) => {
                    refresh_status_report_and_views(app, visible_height);
                    app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                }
            }
        }
        CheckedMutationOp::StageLines {
            status_item,
            file,
            hunk,
            line_indices,
        } => {
            if let Err(err) = engine.stage_lines(file, hunk, line_indices) {
                app.ui.status_message = Some(format!("Stage line failed: {err}"));
                return Flow::Continue;
            }
            let mut refreshed = status_item.clone();
            if refreshed.section == StatusSection::Untracked {
                refreshed.section = StatusSection::Unstaged;
                refreshed.status_code = 'M';
            }
            match engine.compute_status_item_diff(&refreshed) {
                Ok(diff_data) => {
                    apply_updated_status_diff(app, diff_data, refreshed, visible_height);
                }
                Err(err) => {
                    refresh_status_report_and_views(app, visible_height);
                    app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                }
            }
        }
        CheckedMutationOp::UnstageLines {
            status_item,
            file,
            hunk,
            line_indices,
        } => {
            if let Err(err) = engine.unstage_lines(file, hunk, line_indices) {
                app.ui.status_message = Some(format!("Unstage line failed: {err}"));
                return Flow::Continue;
            }
            match engine.compute_status_item_diff(status_item) {
                Ok(diff_data) => {
                    apply_updated_status_diff(app, diff_data, status_item.clone(), visible_height);
                }
                Err(err) => {
                    refresh_status_report_and_views(app, visible_height);
                    app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                }
            }
        }
        CheckedMutationOp::DiscardFile {
            status_item,
            from_diff,
        } => {
            if let Err(err) =
                engine.discard_file_changes_os(status_item.os_path(), status_item.os_old_path())
            {
                app.ui.status_message = Some(format!("Revert failed: {err}"));
                return Flow::Continue;
            }
            if *from_diff {
                match engine.compute_status_item_diff(status_item) {
                    Ok(diff_data) => {
                        apply_updated_status_diff(
                            app,
                            diff_data,
                            status_item.clone(),
                            visible_height,
                        );
                    }
                    Err(err) => {
                        refresh_status_report_and_views(app, visible_height);
                        crate::app::dispatch::sync_split_status_diff_if_open(app);
                        app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                    }
                }
            } else {
                refresh_status_report_and_views(app, visible_height);
                crate::app::dispatch::sync_split_status_diff_if_open(app);
            }
        }
        CheckedMutationOp::DiscardHunk {
            status_item,
            file,
            hunk,
        } => {
            if let Err(err) = engine.discard_hunk(file, hunk) {
                app.ui.status_message = Some(format!("Revert failed: {err}"));
                return Flow::Continue;
            }
            match engine.compute_status_item_diff(status_item) {
                Ok(diff_data) => {
                    apply_updated_status_diff(app, diff_data, status_item.clone(), visible_height);
                }
                Err(err) => {
                    refresh_status_report_and_views(app, visible_height);
                    crate::app::dispatch::sync_split_status_diff_if_open(app);
                    app.ui.status_message = Some(format!("Failed to refresh diff: {err}"));
                }
            }
        }
        CheckedMutationOp::DeleteUntrackedFile {
            status_item,
            from_diff,
        } => {
            if let Err(err) = engine.discard_untracked_file_os(status_item.os_path()) {
                app.ui.status_message = Some(format!("Revert failed: {err}"));
                return Flow::Continue;
            }
            if *from_diff {
                app.close_or_empty_diff_view(visible_height);
            }
            refresh_status_report_and_views(app, visible_height);
            crate::app::dispatch::sync_split_status_diff_if_open(app);
        }
    }

    Flow::Continue
}

/// Handles the `StatusUpdate` action: stages/unstages the selected file in `StatusView`
/// or the selected hunk in `DiffView`.
pub fn handle_status_update(app: &mut AppState, visible_height: usize) -> Flow {
    match app.active_view() {
        Some(ViewKind::Status) => {
            let item = app.views.status().and_then(|s| s.selected_item().cloned());
            let dir_items = item
                .as_ref()
                .and_then(|it| crate::app::dispatch::untracked_dir_items(app, it));
            if let (Some(item), Some(engine)) = (item, &app.engine) {
                let mut any_succeeded = false;
                let res = match item.section {
                    StatusSection::Staged => {
                        engine.unstage_file_os(item.os_path(), item.os_old_path())
                    }
                    StatusSection::Untracked if dir_items.is_some() => {
                        let mut res = Ok(());
                        for child in dir_items.unwrap_or_default() {
                            if let Err(err) =
                                engine.stage_file_os(child.os_path(), child.os_old_path())
                            {
                                res = Err(err);
                                break;
                            }
                            any_succeeded = true;
                        }
                        res
                    }
                    StatusSection::Unstaged
                    | StatusSection::Untracked
                    | StatusSection::Unmerged => {
                        engine.stage_file_os(item.os_path(), item.os_old_path())
                    }
                };
                match res {
                    Ok(()) => {
                        refresh_status_report_and_views(app, visible_height);
                        crate::app::dispatch::sync_split_status_diff_if_open(app);
                    }
                    Err(e) => {
                        if any_succeeded {
                            refresh_status_report_and_views(app, visible_height);
                            crate::app::dispatch::sync_split_status_diff_if_open(app);
                        }
                        app.ui.status_message = Some(format!("Staging failed: {e}"));
                    }
                }
            }
        }
        Some(ViewKind::Diff) => {
            let action = app.views.diff().and_then(|diff| {
                let status_item = diff.status_item()?.clone();
                if diff.diff().files.is_empty() {
                    return None;
                }
                if status_item.section == StatusSection::Unmerged
                    || diff_is_atomic_typechange(diff, &status_item)
                    || diff_has_symlink(diff)
                    || diff_has_submodule(diff)
                {
                    // Unmerged combined diffs (`diff --cc`), typechange pairs (`D` + `A` or `T`),
                    // symlinks (`120000`), and submodules (`160000`) are atomic entries; stage or
                    // unstage the whole path directly instead of applying a hunk patch.
                    Some((status_item, None))
                } else if let Some((file, hunk)) = diff.selected_hunk() {
                    Some((status_item, Some((file.clone(), hunk.clone()))))
                } else if diff.diff().files.iter().all(|f| f.hunks.is_empty()) {
                    // Empty new files, binary files, mode-only changes, and 100% renames have
                    // 0 hunks; fall back to whole-file staging/unstaging.
                    Some((status_item, None))
                } else {
                    None
                }
            });
            if let Some((mut status_item, selected_hunk)) = action {
                let outcome = app.engine.as_ref().map(|engine| {
                    let res = match (status_item.section, selected_hunk) {
                        (StatusSection::Staged, Some((ref file, ref hunk))) => {
                            engine.unstage_hunk(file, hunk)
                        }
                        (StatusSection::Staged, None) => {
                            engine.unstage_file_os(status_item.os_path(), status_item.os_old_path())
                        }
                        (StatusSection::Untracked, _) => {
                            let r = engine
                                .stage_file_os(status_item.os_path(), status_item.os_old_path());
                            if r.is_ok() {
                                status_item.section = StatusSection::Unstaged;
                                status_item.status_code = 'M';
                            }
                            r
                        }
                        (StatusSection::Unmerged, _) | (StatusSection::Unstaged, None) => {
                            engine.stage_file_os(status_item.os_path(), status_item.os_old_path())
                        }
                        (StatusSection::Unstaged, Some((ref file, ref hunk))) => {
                            engine.stage_hunk(file, hunk)
                        }
                    };
                    res.map(|()| engine.compute_status_item_diff(&status_item))
                });
                match outcome {
                    Some(Ok(Ok(diff_data))) => {
                        apply_updated_status_diff(app, diff_data, status_item, visible_height);
                    }
                    Some(Ok(Err(e))) => {
                        refresh_status_report_and_views(app, visible_height);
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
    if app.active_view() != Some(ViewKind::Diff) {
        return Flow::Continue;
    }
    if let Some(diff) = app.views.diff()
        && let Some(status_item) = diff.status_item()
    {
        if status_item.section == StatusSection::Unmerged {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.stage_line_unmerged_blocked.to_string());
            return Flow::Continue;
        }
        if diff_is_atomic_typechange(diff, status_item) {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.stage_line_typechange_blocked.to_string());
            return Flow::Continue;
        }
        if diff_has_symlink(diff) {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.stage_line_symlink_blocked.to_string());
            return Flow::Continue;
        }
        if diff_has_submodule(diff) {
            let cat = crate::i18n::catalog(app.config.options.locale());
            app.ui.status_message = Some(cat.notices.stage_line_submodule_blocked.to_string());
            return Flow::Continue;
        }
    }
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
                refresh_status_report_and_views(app, visible_height);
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
        let dir_items = item
            .as_ref()
            .and_then(|it| crate::app::dispatch::untracked_dir_items(app, it));
        if let (Some(item), Some(engine)) = (item, &app.engine) {
            if item.section == StatusSection::Unstaged
                && item.status_code == 'M'
                && engine.info().work_dir.as_deref().is_some_and(|wd| {
                    tigrs_git::stage::is_checked_out_submodule_os(wd, item.os_path())
                })
            {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.revert_submodule_blocked.to_string());
                return Flow::Continue;
            }
            if item.section == StatusSection::Staged {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.revert_staged_blocked.to_string());
                return Flow::Continue;
            }
            if item.section == StatusSection::Unmerged {
                let cat = crate::i18n::catalog(app.config.options.locale());
                app.ui.status_message = Some(cat.notices.revert_unmerged_blocked.to_string());
                return Flow::Continue;
            }
            let mut any_succeeded = false;
            let res = match item.section {
                StatusSection::Unstaged => {
                    engine.discard_file_changes_os(item.os_path(), item.os_old_path())
                }
                StatusSection::Untracked if dir_items.is_some() => {
                    let mut res = Ok(());
                    for child in dir_items.unwrap_or_default() {
                        if let Err(err) = engine.discard_untracked_file_os(child.os_path()) {
                            res = Err(err);
                            break;
                        }
                        any_succeeded = true;
                    }
                    res
                }
                StatusSection::Untracked => engine.discard_untracked_file_os(item.os_path()),
                StatusSection::Staged | StatusSection::Unmerged => return Flow::Continue,
            };
            match res {
                Ok(()) => {
                    refresh_status_report_and_views(app, visible_height);
                    crate::app::dispatch::sync_split_status_diff_if_open(app);
                }
                Err(e) => {
                    if any_succeeded {
                        refresh_status_report_and_views(app, visible_height);
                        crate::app::dispatch::sync_split_status_diff_if_open(app);
                    }
                    app.ui.status_message = Some(format!("Revert failed: {e}"));
                }
            }
        }
    } else if app.active_view() == Some(ViewKind::Diff) {
        let action_res = {
            let Some(diff) = app.views.diff() else {
                return Flow::Continue;
            };
            let cat = crate::i18n::catalog(app.config.options.locale());
            let Some(status_item) = diff.status_item().cloned() else {
                let msg = if diff.diff().synthetic_kind.is_some() {
                    cat.notices.revert_section_diff_blocked
                } else {
                    cat.notices.revert_commit_diff_blocked
                };
                app.ui.status_message = Some(msg.to_string());
                return Flow::Continue;
            };
            if diff.diff().files.is_empty() {
                app.ui.status_message = Some(cat.notices.no_diff_hunk_selected.to_string());
                return Flow::Continue;
            }
            let selected = diff.selected_hunk().map(|(f, h)| (f.clone(), h.clone()));
            let is_atomic_typechange = diff_is_atomic_typechange(diff, &status_item);
            let has_symlink = diff_has_symlink(diff);
            let has_submodule = diff_has_submodule(diff);
            let has_zero_hunks = !diff.diff().files.is_empty()
                && diff.diff().files.iter().all(|f| f.hunks.is_empty());
            let Some(ref engine) = app.engine else {
                return Flow::Continue;
            };
            let res = match status_item.section {
                StatusSection::Unstaged => {
                    if has_submodule {
                        app.ui.status_message =
                            Some(cat.notices.revert_submodule_blocked.to_string());
                        return Flow::Continue;
                    } else if is_atomic_typechange
                        || has_symlink
                        || (selected.is_none() && has_zero_hunks)
                    {
                        engine.discard_file_changes_os(
                            status_item.os_path(),
                            status_item.os_old_path(),
                        )
                    } else if let Some((ref file, ref hunk)) = selected {
                        engine.discard_hunk(file, hunk)
                    } else {
                        app.ui.status_message = Some(cat.notices.no_diff_hunk_selected.to_string());
                        return Flow::Continue;
                    }
                }
                StatusSection::Unmerged => {
                    app.ui.status_message = Some(cat.notices.revert_unmerged_blocked.to_string());
                    return Flow::Continue;
                }
                StatusSection::Untracked => {
                    if selected.is_some() || has_zero_hunks {
                        engine.discard_untracked_file_os(status_item.os_path())
                    } else {
                        app.ui.status_message = Some(cat.notices.no_diff_hunk_selected.to_string());
                        return Flow::Continue;
                    }
                }
                StatusSection::Staged => {
                    app.ui.status_message = Some(cat.notices.revert_staged_blocked.to_string());
                    return Flow::Continue;
                }
            };
            Some(res.map(|()| status_item))
        };

        match action_res {
            Some(Ok(status_item)) => {
                if status_item.section == StatusSection::Untracked {
                    app.close_or_empty_diff_view(visible_height);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{DiffView, MainView, StatusRow, StatusView};
    use tigrs_git::{
        DiffSummaryStats, FileChangeStatus, GitEngine, HunkLine, ObjectId, StatusReport,
    };

    fn stage_run_git(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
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
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn make_staging_repo() -> (tempfile::TempDir, GitEngine) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        stage_run_git(root, &["init", "-b", "main"]);
        std::fs::write(root.join("file.txt"), "l1\nl2\nl3\nl4\nl5\nl6\n").unwrap();
        std::fs::write(root.join("other.txt"), "o1\n").unwrap();
        stage_run_git(root, &["add", "."]);
        stage_run_git(root, &["commit", "-m", "init"]);
        let eng = GitEngine::open(Some(root)).expect("open repo");
        (tmp, eng)
    }

    fn synth_diff(files: Vec<FileDiff>) -> CommitDiff {
        CommitDiff {
            commit_id: ObjectId::from_bytes_or_panic(&[3u8; 20]),
            parent_ids: Vec::new(),
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: String::new(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: String::new(),
            title: Arc::from("synth"),
            body: None,
            files,
            stats: DiffSummaryStats::default(),
            is_shallow: false,
            synthetic_kind: None,
        }
    }

    #[test]
    fn test_checked_mutation_op_metadata_and_staging_capabilities_matrix() {
        let item_u = StatusItem::new('M', StatusSection::Unstaged, "file.txt", None);
        let item_s = StatusItem::new('M', StatusSection::Staged, "file.txt", None);
        let item_q = StatusItem::new('?', StatusSection::Untracked, "new.txt", None);
        let dummy_file = FileDiff {
            path: "file.txt".to_string(),
            status: FileChangeStatus::Modified,
            ..FileDiff::default()
        };
        let dummy_hunk = DiffHunk {
            old_start: 1,
            old_len: 1,
            new_start: 1,
            new_len: 2,
            func_context: None,
            lines: vec![HunkLine {
                kind: DiffLineKind::Add,
                content: "x".to_string(),
                no_newline_at_eof: false,
            }],
            raw_lines: Vec::new(),
        };
        let ops = [
            CheckedMutationOp::StageFile {
                status_item: item_u.clone(),
                from_diff: false,
            },
            CheckedMutationOp::UnstageFile {
                status_item: item_s.clone(),
                from_diff: false,
            },
            CheckedMutationOp::StageHunk {
                status_item: item_u.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
            },
            CheckedMutationOp::UnstageHunk {
                status_item: item_s.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
            },
            CheckedMutationOp::StageLines {
                status_item: item_u.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
                line_indices: vec![0],
            },
            CheckedMutationOp::StageLines {
                status_item: item_u.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
                line_indices: vec![0, 1],
            },
            CheckedMutationOp::UnstageLines {
                status_item: item_s.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
                line_indices: vec![0],
            },
            CheckedMutationOp::UnstageLines {
                status_item: item_s.clone(),
                file: dummy_file.clone(),
                hunk: dummy_hunk.clone(),
                line_indices: vec![0, 1],
            },
            CheckedMutationOp::DiscardFile {
                status_item: item_u.clone(),
                from_diff: false,
            },
            CheckedMutationOp::DiscardHunk {
                status_item: item_u.clone(),
                file: dummy_file,
                hunk: dummy_hunk,
            },
            CheckedMutationOp::DeleteUntrackedFile {
                status_item: item_q.clone(),
                from_diff: false,
            },
        ];
        for op in &ops {
            assert!(!op.status_item().path.is_empty());
            assert!(!op.menu_label_localized(tigrs_core::Locale::En).is_empty());
            let _ = op.keymap_action();
        }
        let cm = &crate::i18n::catalog(tigrs_core::Locale::En).context_menu;
        assert_eq!(
            ops[4].menu_label_localized(tigrs_core::Locale::En),
            cm.stage_line
        );
        assert_eq!(
            ops[5].menu_label_localized(tigrs_core::Locale::En),
            cm.stage_both_lines
        );
        assert_eq!(
            ops[6].menu_label_localized(tigrs_core::Locale::En),
            cm.unstage_line
        );
        assert_eq!(
            ops[7].menu_label_localized(tigrs_core::Locale::En),
            cm.unstage_both_lines
        );

        // No engine -> empty capabilities; bare repo -> not verified regular file.
        let bare_tmp = tempfile::tempdir().expect("bare tmp");
        stage_run_git(bare_tmp.path(), &["init", "--bare"]);
        let bare_eng = GitEngine::open(Some(bare_tmp.path())).expect("open bare");
        assert!(!status_item_is_verified_regular_file(None, &item_u));
        assert!(!status_item_is_verified_regular_file(
            Some(&bare_eng),
            &item_u
        ));
        assert!(!status_item_is_verified_regular_file(
            Some(&bare_eng),
            &StatusItem::new('T', StatusSection::Unstaged, "file.txt", None)
        ));

        let no_eng_app = AppState::default();
        assert!(
            resolve_context_menu_staging_capabilities(&no_eng_app, ViewKind::Status, false)
                .primary_toggle
                .is_none()
        );

        let (tmp, eng) = make_staging_repo();
        let root = tmp.path();
        std::fs::write(root.join("file.txt"), "l1_new\nl2\nl3\nl4\nl5\nl6\n").unwrap();
        std::fs::write(root.join("empty_new.txt"), "").unwrap();
        std::fs::remove_file(root.join("other.txt")).unwrap();
        let (_s, tok) = CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.views.open_main(MainView::new("main".to_string()));
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Main, false)
                .primary_toggle
                .is_none()
        );
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Status, false)
                .primary_toggle
                .is_none()
        );

        // Deleted unstaged file is eligible for discard; staged item is not.
        assert!(status_item_is_verified_regular_file(
            Some(&eng),
            &StatusItem::new('D', StatusSection::Unstaged, "other.txt", None)
        ));
        assert!(!status_item_is_verified_regular_file(Some(&eng), &item_s));

        // StatusView: unmerged row yields no capabilities; header row yields no capabilities.
        let unmerged_item = StatusItem::new('U', StatusSection::Unmerged, "file.txt", None);
        app.views.open_status(StatusView::new(StatusReport {
            unmerged: vec![unmerged_item.clone()],
            ..report.clone()
        }));
        let unmerged_row = {
            let sv = app.views.status().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    matches!(
                        sv.row_at(i),
                        Some(StatusRow::Item(it)) if it.section == StatusSection::Unmerged
                    )
                })
                .expect("unmerged row")
        };
        app.views.status_mut().unwrap().set_cursor(0, 20);
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Status, false)
                .primary_toggle
                .is_none()
        );
        app.views.status_mut().unwrap().set_cursor(unmerged_row, 20);
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Status, false)
                .primary_toggle
                .is_none()
        );

        // DiffView: absent, fallback, external formatter, empty, commit diff, unmerged -> all empty.
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false)
                .primary_toggle
                .is_none()
        );
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, true)
                .primary_toggle
                .is_none()
        );
        let file_item = report
            .unstaged
            .iter()
            .find(|i| i.path == "file.txt")
            .unwrap()
            .clone();
        let file_diff = Arc::new(eng.compute_status_item_diff(&file_item).unwrap());
        let ext_dv = DiffView::from_arc_and_document(
            Arc::clone(&file_diff),
            Arc::new(crate::diff::DiffDocument::default()),
            Some(file_item.clone()),
            true,
            &app.config.options,
        );
        app.views.open_diff(ext_dv);
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false)
                .primary_toggle
                .is_none()
        );
        app.views.open_diff(DiffView::new_status(
            synth_diff(Vec::new()),
            file_item.clone(),
        ));
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false)
                .primary_toggle
                .is_none()
        );
        app.views.open_diff(DiffView::new((*file_diff).clone()));
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false)
                .primary_toggle
                .is_none()
        );
        app.views
            .open_diff(DiffView::new_status((*file_diff).clone(), unmerged_item));
        assert!(
            resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false)
                .primary_toggle
                .is_none()
        );

        // Symlink, submodule, and atomic typechange -> file-level toggle only (no line_toggle or discard).
        for (mode, section, code) in [
            (0o120_000, StatusSection::Unstaged, 'M'),
            (0o160_000, StatusSection::Staged, 'M'),
            (0o100_644, StatusSection::Untracked, 'T'),
        ] {
            let it = StatusItem::new(code, section, "file.txt", None);
            let mut f = FileDiff {
                path: "file.txt".to_string(),
                status: FileChangeStatus::Modified,
                old_mode: Some(mode),
                new_mode: Some(mode),
                ..FileDiff::default()
            };
            if code == 'T' {
                f.status = FileChangeStatus::TypeChanged;
            }
            app.views
                .open_diff(DiffView::new_status(synth_diff(vec![f]), it));
            let caps = resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false);
            assert!(caps.primary_toggle.is_some());
            assert!(caps.line_toggle.is_none());
            assert!(caps.discard.is_none());
        }

        // Zero-hunk staged & unstaged & untracked diffs -> file-level primary_toggle (+ discard for unstaged/untracked).
        let zero_file = FileDiff {
            path: "file.txt".to_string(),
            status: FileChangeStatus::Modified,
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_755),
            ..FileDiff::default()
        };
        app.views.open_diff(DiffView::new_status(
            synth_diff(vec![zero_file.clone()]),
            item_s,
        ));
        let sc = resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false);
        assert!(matches!(
            sc.primary_toggle,
            Some(CheckedMutationOp::UnstageFile {
                from_diff: true,
                ..
            })
        ));
        assert!(sc.discard.is_none());

        app.views
            .open_diff(DiffView::new_status(synth_diff(vec![zero_file]), file_item));
        let uc = resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false);
        assert!(matches!(
            uc.primary_toggle,
            Some(CheckedMutationOp::StageFile {
                from_diff: true,
                ..
            })
        ));
        assert!(matches!(
            uc.discard,
            Some(CheckedMutationOp::DiscardFile {
                from_diff: true,
                ..
            })
        ));

        let empty_item = StatusItem::new('?', StatusSection::Untracked, "empty_new.txt", None);
        let empty_diff = eng.compute_status_item_diff(&empty_item).unwrap();
        app.views
            .open_diff(DiffView::new_status(empty_diff, empty_item));
        let qc = resolve_context_menu_staging_capabilities(&app, ViewKind::Diff, false);
        assert!(matches!(
            qc.primary_toggle,
            Some(CheckedMutationOp::StageFile {
                from_diff: true,
                ..
            })
        ));
        assert!(matches!(
            qc.discard,
            Some(CheckedMutationOp::DeleteUntrackedFile {
                from_diff: true,
                ..
            })
        ));
    }

    #[test]
    fn test_execute_checked_mutation_all_variants_and_error_guards() {
        let (tmp, eng) = make_staging_repo();
        let root = tmp.path();
        std::fs::write(root.join("file.txt"), "l1_edit\nl2\nl3\nl4\nl5\nl6\n").unwrap();
        std::fs::write(root.join("u1.txt"), "alpha\nbeta\n").unwrap();
        std::fs::write(root.join("u2.txt"), "del\n").unwrap();

        let item_f = StatusItem::new('M', StatusSection::Unstaged, "file.txt", None);
        let item_f_staged = StatusItem::new('M', StatusSection::Staged, "file.txt", None);
        let item_u1 = StatusItem::new('?', StatusSection::Untracked, "u1.txt", None);
        let item_u2 = StatusItem::new('?', StatusSection::Untracked, "u2.txt", None);
        let bad_item = StatusItem::new('M', StatusSection::Unstaged, ".git/evil", None);
        let bad_untracked = StatusItem::new('?', StatusSection::Untracked, ".git/evil_u", None);

        // Read-only UI gate, engine == None, and engine.ensure_writable gate.
        let mut app = AppState::default();
        app.config.options.read_only = true;
        let sf = CheckedMutationOp::StageFile {
            status_item: item_f.clone(),
            from_diff: false,
        };
        execute_checked_mutation(&mut app, &sf, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(crate::app::READ_ONLY_WARNING_MSG)
        );
        app.config.options.read_only = false;
        execute_checked_mutation(&mut app, &sf, 20); // engine == None

        eng.set_read_only(true);
        app.engine = Some(eng.clone());
        execute_checked_mutation(&mut app, &sf, 20);
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Action blocked:"))
        );
        eng.set_read_only(false);

        let (_s, tok) = CancellationToken::new();
        app.views
            .open_status(StatusView::new(eng.load_status(&tok).unwrap()));

        // StageFile from_diff: true (untracked u1.txt -> becomes unstaged on refresh), then UnstageFile from_diff: true.
        app.views.open_diff(DiffView::new_status(
            eng.compute_status_item_diff(&item_u1).unwrap(),
            item_u1.clone(),
        ));
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::StageFile {
                status_item: item_u1.clone(),
                from_diff: true,
            },
            20,
        );
        let item_u1_staged = StatusItem::new('A', StatusSection::Staged, "u1.txt", None);
        app.views.open_diff(DiffView::new_status(
            eng.compute_status_item_diff(&item_u1_staged).unwrap(),
            item_u1_staged.clone(),
        ));
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::UnstageFile {
                status_item: item_u1_staged,
                from_diff: true,
            },
            20,
        );

        // StageLines on untracked u1.txt (line 0), then UnstageLines, then StageFile error.
        let u1_diff = eng.compute_status_item_diff(&item_u1).unwrap();
        let u1_file = u1_diff.files[0].clone();
        let u1_hunk = u1_file.hunks[0].clone();
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::StageLines {
                status_item: item_u1,
                file: u1_file,
                hunk: u1_hunk,
                line_indices: vec![0],
            },
            20,
        );

        // StageHunk + UnstageHunk + UnstageLines on file.txt.
        let f_diff = eng.compute_status_item_diff(&item_f).unwrap();
        let f_file = f_diff.files[0].clone();
        let f_hunk = f_file.hunks[0].clone();
        app.views
            .open_diff(DiffView::new_status(f_diff, item_f.clone()));
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::StageHunk {
                status_item: item_f.clone(),
                file: f_file.clone(),
                hunk: f_hunk.clone(),
            },
            20,
        );
        let staged_diff = eng.compute_status_item_diff(&item_f_staged).unwrap();
        let staged_file = staged_diff.files[0].clone();
        let staged_hunk = staged_file.hunks[0].clone();
        let add_idx = staged_hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Add)
            .unwrap();
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::UnstageLines {
                status_item: item_f_staged.clone(),
                file: staged_file,
                hunk: staged_hunk,
                line_indices: vec![add_idx],
            },
            20,
        );
        // Re-stage file and UnstageHunk.
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::StageFile {
                status_item: item_f.clone(),
                from_diff: false,
            },
            20,
        );
        let staged_diff2 = eng.compute_status_item_diff(&item_f_staged).unwrap();
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::UnstageHunk {
                status_item: item_f_staged,
                file: staged_diff2.files[0].clone(),
                hunk: staged_diff2.files[0].hunks[0].clone(),
            },
            20,
        );

        // DiscardFile from_diff: true restores file.txt; DeleteUntrackedFile from_diff: true removes u2.txt.
        app.views.open_diff(DiffView::new_status(
            eng.compute_status_item_diff(&item_f).unwrap(),
            item_f.clone(),
        ));
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::DiscardFile {
                status_item: item_f.clone(),
                from_diff: true,
            },
            20,
        );
        assert!(
            std::fs::read_to_string(root.join("file.txt"))
                .unwrap()
                .starts_with("l1\n")
        );

        app.views.open_diff(DiffView::new_status(
            eng.compute_status_item_diff(&item_u2).unwrap(),
            item_u2.clone(),
        ));
        execute_checked_mutation(
            &mut app,
            &CheckedMutationOp::DeleteUntrackedFile {
                status_item: item_u2,
                from_diff: true,
            },
            20,
        );
        assert!(!root.join("u2.txt").exists());

        // Write-error branches for StageFile/UnstageFile/StageHunk/UnstageHunk/StageLines/UnstageLines/DiscardFile/DiscardHunk/DeleteUntrackedFile.
        let bad_file = FileDiff {
            path: ".git/evil".to_string(),
            status: FileChangeStatus::Modified,
            ..FileDiff::default()
        };
        let bad_hunk = f_hunk;
        for op in [
            CheckedMutationOp::StageFile {
                status_item: bad_item.clone(),
                from_diff: false,
            },
            CheckedMutationOp::UnstageFile {
                status_item: bad_item.clone(),
                from_diff: false,
            },
            CheckedMutationOp::StageHunk {
                status_item: bad_item.clone(),
                file: bad_file.clone(),
                hunk: bad_hunk.clone(),
            },
            CheckedMutationOp::UnstageHunk {
                status_item: bad_item.clone(),
                file: bad_file.clone(),
                hunk: bad_hunk.clone(),
            },
            CheckedMutationOp::StageLines {
                status_item: bad_item.clone(),
                file: bad_file.clone(),
                hunk: bad_hunk.clone(),
                line_indices: vec![0],
            },
            CheckedMutationOp::UnstageLines {
                status_item: bad_item.clone(),
                file: bad_file.clone(),
                hunk: bad_hunk.clone(),
                line_indices: vec![0],
            },
            CheckedMutationOp::DiscardFile {
                status_item: bad_item.clone(),
                from_diff: false,
            },
            CheckedMutationOp::DiscardHunk {
                status_item: bad_item,
                file: bad_file,
                hunk: bad_hunk,
            },
            CheckedMutationOp::DeleteUntrackedFile {
                status_item: bad_untracked,
                from_diff: false,
            },
        ] {
            app.ui.status_message = None;
            execute_checked_mutation(&mut app, &op, 20);
        }
        assert!(app.ui.status_message.is_some());

        // DiffView guard notices for handle_stage_update_line and handle_status_revert.
        let mut sec_diff = synth_diff(vec![f_file]);
        sec_diff.synthetic_kind = Some(tigrs_git::SyntheticDiffKind::UnstagedSection);
        app.views.open_diff(DiffView::new(sec_diff));
        let cat = crate::i18n::catalog(app.config.options.locale());
        handle_status_revert(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.revert_section_diff_blocked)
        );

        // Partial failure mid-loop on collapsed untracked directory (1 valid + 1 forbidden `.git` path).
        std::fs::create_dir_all(root.join("pdir")).unwrap();
        std::fs::write(root.join("pdir/ok.txt"), "ok\n").unwrap();
        let partial_report = StatusReport {
            untracked: vec![
                StatusItem::new('?', StatusSection::Untracked, "pdir/ok.txt", None),
                StatusItem::new('?', StatusSection::Untracked, "pdir/z/.git", None),
            ],
            ..StatusReport::default()
        };
        app.views
            .open_status(StatusView::new_with_options(partial_report, true, false));
        let pdir_row = {
            let sv = app.views.status().unwrap();
            (0..sv.line_count())
                .find(|&i| matches!(sv.row_at(i), Some(StatusRow::Item(_))))
                .expect("collapsed dir row")
        };
        app.views.status_mut().unwrap().set_cursor(pdir_row, 20);
        handle_status_update(&mut app, 20);
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Staging failed:"))
        );

        std::fs::write(root.join("pdir/ok2.txt"), "ok2\n").unwrap();
        let partial_report2 = StatusReport {
            untracked: vec![
                StatusItem::new('?', StatusSection::Untracked, "pdir/ok2.txt", None),
                StatusItem::new('?', StatusSection::Untracked, "pdir/z/.git", None),
            ],
            ..StatusReport::default()
        };
        app.views
            .open_status(StatusView::new_with_options(partial_report2, true, false));
        app.views.status_mut().unwrap().set_cursor(pdir_row, 20);
        handle_status_revert(&mut app, 20);
        assert!(!root.join("pdir/ok2.txt").exists());
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Revert failed:"))
        );

        // handle_stage_update_line when active != Diff is a no-op; DiffView handle_status_update on header with hunks.
        handle_stage_update_line(&mut app, 20);
        assert_eq!(app.active_view(), Some(ViewKind::Status));

        // StatusView revert blocked on Unmerged & Staged; DiffView StageUpdateLine blocked on Unmerged/TypeChanged/symlink/submodule.
        app.views.open_status(StatusView::new(StatusReport {
            unmerged: vec![StatusItem::new(
                'U',
                StatusSection::Unmerged,
                "file.txt",
                None,
            )],
            ..StatusReport::default()
        }));
        app.views.status_mut().unwrap().set_cursor(1, 20);
        handle_status_revert(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.revert_unmerged_blocked)
        );

        let non_empty_file = FileDiff {
            path: "file.txt".to_string(),
            status: FileChangeStatus::Modified,
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            ..FileDiff::default()
        };
        app.views.open_diff(DiffView::new_status(
            synth_diff(vec![non_empty_file.clone()]),
            StatusItem::new('U', StatusSection::Unmerged, "file.txt", None),
        ));
        handle_stage_update_line(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.stage_line_unmerged_blocked)
        );
        handle_status_revert(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.revert_unmerged_blocked)
        );

        let mut sym_file = non_empty_file.clone();
        sym_file.new_mode = Some(0o120_000);
        app.views.open_diff(DiffView::new_status(
            synth_diff(vec![sym_file]),
            item_f.clone(),
        ));
        handle_stage_update_line(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.stage_line_symlink_blocked)
        );

        let mut sub_file = non_empty_file;
        sub_file.new_mode = Some(0o160_000);
        app.views
            .open_diff(DiffView::new_status(synth_diff(vec![sub_file]), item_f));
        handle_stage_update_line(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.stage_line_submodule_blocked)
        );
        handle_status_revert(&mut app, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.revert_submodule_blocked)
        );
    }
}
