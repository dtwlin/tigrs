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
