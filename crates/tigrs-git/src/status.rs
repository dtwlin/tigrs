// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Working tree and index status inspection.
//!
//! Provides two-tier status scanning:
//! - Tier 1: In-process `gix` status (`repo.status()`) on standard repositories.
//! - Tier 2: `git status --porcelain=v2 -z` on reftable repositories or on fallback.
//!
//! Includes parsing of porcelain v2 status records and on-demand diff computation
//! for individual status entries.

use crate::diff::{
    CommitDiff, DiffHunk, DiffLineKind, DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine,
};
use crate::types::RepoInfo;
use gix::ObjectId;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tigrs_core::ansi::sanitize_string;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::{Result, TigError};

/// Git working-tree status section classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusSection {
    /// Changes staged in the index ready to be committed.
    Staged,
    /// Tracked files modified in the working tree but not staged.
    Unstaged,
    /// Files present in the working tree not tracked by Git.
    Untracked,
    /// Merge conflict entries.
    Unmerged,
}

impl StatusSection {
    /// User-visible title for the section in Tig status view.
    pub fn title(self) -> &'static str {
        match self {
            Self::Staged => "Changes to be committed",
            Self::Unstaged => "Changes not staged for commit",
            Self::Untracked => "Untracked files",
            Self::Unmerged => "Unmerged paths",
        }
    }
}

/// A single file entry in the status report.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatusItem {
    /// Repository-relative path to the file (sanitized for terminal display).
    pub path: String,
    /// Raw repository-relative path bytes for git and filesystem operations.
    pub raw_path: Vec<u8>,
    /// Single-character status code ('M', 'A', 'D', 'R', 'C', 'U', '?').
    pub status_code: char,
    /// The section this item belongs to.
    pub section: StatusSection,
    /// Original path if this item represents a rename or copy (sanitized for terminal display).
    pub old_path: Option<String>,
    /// Raw original path bytes if this item represents a rename or copy.
    pub raw_old_path: Option<Vec<u8>>,
}

/// Four status buckets: (staged, unstaged, untracked, unmerged).
pub type StatusBuckets = (
    Vec<StatusItem>,
    Vec<StatusItem>,
    Vec<StatusItem>,
    Vec<StatusItem>,
);

impl StatusItem {
    /// Creates a new `StatusItem`, automatically sanitizing paths of ANSI control characters.
    pub fn new(
        status_code: char,
        section: StatusSection,
        path: impl Into<String>,
        old_path: Option<String>,
    ) -> Self {
        let raw_str = path.into();
        let raw_path = raw_str.as_bytes().to_vec();
        let raw_old_path = old_path.as_ref().map(|s| s.as_bytes().to_vec());
        Self {
            path: sanitize_string(raw_str),
            raw_path,
            status_code,
            section,
            old_path: old_path.map(sanitize_string),
            raw_old_path,
        }
    }

    /// Creates a new `StatusItem` from raw byte slices, preserving exact bytes in `raw_path`
    /// while sanitizing `path` for terminal display.
    #[must_use]
    pub fn from_raw_bytes(
        status_code: char,
        section: StatusSection,
        raw_path: Vec<u8>,
        raw_old_path: Option<Vec<u8>>,
    ) -> Self {
        let path = sanitize_string(String::from_utf8_lossy(&raw_path).into_owned());
        let old_path = raw_old_path
            .as_ref()
            .map(|b| sanitize_string(String::from_utf8_lossy(b).into_owned()));
        Self {
            path,
            raw_path,
            status_code,
            section,
            old_path,
            raw_old_path,
        }
    }

    /// Returns the raw repository-relative path as an [`std::ffi::OsStr`].
    #[must_use]
    pub fn os_path(&self) -> &std::ffi::OsStr {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            if !self.raw_path.is_empty() {
                return std::ffi::OsStr::from_bytes(&self.raw_path);
            }
        }
        std::ffi::OsStr::new(&self.path)
    }

    /// Returns the raw original path (for renames/copies) as an `Option<&OsStr>`.
    #[must_use]
    pub fn os_old_path(&self) -> Option<&std::ffi::OsStr> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            if let Some(ref b) = self.raw_old_path {
                return Some(std::ffi::OsStr::from_bytes(b));
            }
        }
        self.old_path.as_deref().map(std::ffi::OsStr::new)
    }

    /// Returns the raw repository-relative path bytes.
    #[must_use]
    pub fn raw_path_bytes(&self) -> &[u8] {
        if self.raw_path.is_empty() {
            self.path.as_bytes()
        } else {
            &self.raw_path
        }
    }

    /// Returns a descriptive status label like "modified", "new file", "deleted".
    pub fn label(&self) -> &'static str {
        match self.status_code {
            'A' => "new file",
            'D' => "deleted",
            'R' => "renamed",
            'C' => "copied",
            'T' => "typechange",
            'U' => "unmerged",
            '?' => "untracked",
            _ => "modified",
        }
    }
}

/// Aggregated working tree status report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusReport {
    /// Staged changes.
    pub staged: Vec<StatusItem>,
    /// Unstaged changes.
    pub unstaged: Vec<StatusItem>,
    /// Untracked files.
    pub untracked: Vec<StatusItem>,
    /// Unmerged / conflicted files.
    pub unmerged: Vec<StatusItem>,
    /// Current checked out branch name or symbolic ref.
    pub branch: String,
    /// Commit ID pointed to by HEAD, if resolved.
    pub head_commit: Option<ObjectId>,
}

impl StatusReport {
    /// Returns the total number of items across all status sections.
    pub fn total_count(&self) -> usize {
        self.staged.len() + self.unstaged.len() + self.untracked.len() + self.unmerged.len()
    }

    /// Returns `true` if the working tree and index are completely clean.
    pub fn is_empty(&self) -> bool {
        self.total_count() == 0
    }
}

/// Scans repository status using Tier-1 in-process gix or Tier-2 CLI fallback.
pub fn scan_status(
    repo: &gix::Repository,
    info: &RepoInfo,
    branch: String,
    head_commit: Option<ObjectId>,
    cancel: &CancellationToken,
) -> Result<StatusReport> {
    cancel.check_cancelled()?;

    let work_dir = info.work_dir.as_deref().unwrap_or(&info.git_dir);

    let (mut staged, mut unstaged, mut untracked, mut unmerged) = if info.is_reftable {
        crate::path_security::verify_git_index_and_shared_indexes_nonblocking(repo.git_dir())?;
        let idx = repo.open_index().ok();
        crate::path_security::verify_worktree_status_files_nonblocking(work_dir, idx.as_ref())?;
        // Full-scope `safe_git_command` inside `scan_status_cli_inner` validates the current
        // on-disk `HEAD^{tree}` DAG (and revalidates whenever `reftable/` mutates) via a
        // short-lived ODB handle, avoiding permanently pinning or double-mmapping large pack
        // `.idx` files inside `repo`.
        scan_status_cli_inner(work_dir, false, cancel)?
    } else {
        match scan_status_gix(repo, cancel) {
            Ok(res) => res,
            Err(err @ TigError::Security(_)) => return Err(err),
            Err(_) => {
                cancel.check_cancelled()?;
                crate::path_security::verify_git_index_and_shared_indexes_nonblocking(
                    repo.git_dir(),
                )?;
                let idx = repo.open_index().ok();
                crate::path_security::verify_worktree_status_files_nonblocking(
                    work_dir,
                    idx.as_ref(),
                )?;
                if let Some(ref i) = idx {
                    crate::path_security::verify_index_sparse_trees_bounded_in_repo(
                        repo, i, None, cancel,
                    )?;
                }
                let fallback_head_tree = head_commit
                    .and_then(|cid| {
                        crate::path_security::peel_object_to_kind_bounded(
                            repo,
                            cid,
                            gix::objs::Kind::Commit,
                        )
                        .ok()
                    })
                    .and_then(|o| o.try_into_commit().ok())
                    .and_then(|c| c.tree_id().ok())
                    .map(gix::Id::detach)
                    .or_else(|| {
                        let dirs = crate::path_security::verify_objects_and_alternates_nonblocking(
                            repo.git_dir(),
                            repo.common_dir(),
                        )
                        .ok()?;
                        let cid =
                            crate::path_security::resolve_head_commit_oid_nonblocking(repo, &dirs)
                                .ok()??;
                        repo.find_commit(cid)
                            .ok()
                            .and_then(|c| c.tree_id().ok())
                            .map(gix::Id::detach)
                    });
                let head_tree_validated = if let Some(tid) = fallback_head_tree {
                    crate::path_security::verify_tree_dag_bounded_in_repo(repo, tid, None, cancel)?;
                    true
                } else {
                    false
                };
                scan_status_cli_inner(work_dir, !head_tree_validated, cancel)?
            }
        }
    };

    staged.sort_by(|a, b| a.raw_path.cmp(&b.raw_path));
    unstaged.sort_by(|a, b| a.raw_path.cmp(&b.raw_path));
    untracked.sort_by(|a, b| a.raw_path.cmp(&b.raw_path));
    unmerged.sort_by(|a, b| a.raw_path.cmp(&b.raw_path));

    Ok(StatusReport {
        staged,
        unstaged,
        untracked,
        unmerged,
        branch,
        head_commit,
    })
}

/// Processes a single `gix::status::index_worktree::Item` into the appropriate status bucket.
fn record_index_worktree_item(
    item: &gix::status::index_worktree::Item,
    unstaged: &mut Vec<StatusItem>,
    untracked: &mut Vec<StatusItem>,
    unmerged: &mut Vec<StatusItem>,
) {
    use gix::status::index_worktree::iter::Summary;
    let Some(summary) = item.summary() else {
        return;
    };
    let raw_slice: &[u8] = item.rela_path().as_ref();
    let raw_bytes: Vec<u8> = raw_slice.to_vec();
    match summary {
        Summary::Modified => {
            unstaged.push(StatusItem::from_raw_bytes(
                'M',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::Removed => {
            unstaged.push(StatusItem::from_raw_bytes(
                'D',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::TypeChange => {
            unstaged.push(StatusItem::from_raw_bytes(
                'T',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::Renamed => {
            unstaged.push(StatusItem::from_raw_bytes(
                'R',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::Copied => {
            unstaged.push(StatusItem::from_raw_bytes(
                'C',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::Conflict => {
            unmerged.push(StatusItem::from_raw_bytes(
                'U',
                StatusSection::Unmerged,
                raw_bytes,
                None,
            ));
        }
        Summary::IntentToAdd => {
            unstaged.push(StatusItem::from_raw_bytes(
                'A',
                StatusSection::Unstaged,
                raw_bytes,
                None,
            ));
        }
        Summary::Added => untracked.push(StatusItem::from_raw_bytes(
            '?',
            StatusSection::Untracked,
            raw_bytes,
            None,
        )),
    }
}

/// Returns `true` when `.git/index` carries a valid root `TREE` (`cache-tree`) extension whose
/// cryptographic hash equals `HEAD^{tree}` and covers all index entries with no unmerged or
/// intent-to-add flags (meaning `HEAD^{tree}` and `.git/index` are identical and `staged` is empty).
fn index_matches_head_tree(index: &gix::index::State, head_tree_id: Option<ObjectId>) -> bool {
    match (head_tree_id, index.tree()) {
        (Some(head_tree), Some(cache_tree)) => {
            cache_tree.name.is_empty()
                && cache_tree.id == head_tree
                && cache_tree
                    .num_entries
                    .is_some_and(|n| n as usize == index.entries().len())
                && index.entries().iter().all(|e| {
                    e.stage() == gix::index::entry::Stage::Unconflicted
                        && !e.flags.intersects(
                            gix::index::entry::Flags::INTENT_TO_ADD
                                | gix::index::entry::Flags::REMOVE,
                        )
                })
        }
        _ => false,
    }
}

/// Maps a `gix::status` error into [`TigError`], preserving any wrapped [`TigError::Security`]
/// raised by `guard_related_repository` across the full `gix::Error` cause chain so `scan_status`
/// fails closed instead of falling back to CLI `git status`.
fn map_gix_status_err(context: &str, err: &(dyn std::error::Error + 'static)) -> TigError {
    let full_chain = format!("{err:#}");
    if full_chain.contains("Security error:") {
        return TigError::Security(full_chain);
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let s = format!("{e:#}");
        if s.contains("Security error:") {
            return TigError::Security(s);
        }
        cur = e.source();
    }
    TigError::Git(format!("{context}: {full_chain}"))
}

/// Scans repository status in-process via `gix::Repository::status`.
pub(crate) fn scan_status_gix(
    repo: &gix::Repository,
    cancel: &CancellationToken,
) -> Result<StatusBuckets> {
    // Validate `git_dir` metadata (including `index`, `sharedindex.*`, `shallow`, `info/*`,
    // `HEAD` symrefs, `objects/pack/*`, and `alternates`) BEFORE loading `.git/index`.
    let obj_dirs = crate::path_security::verify_status_pre_index_nonblocking(repo)?;
    let index = repo
        .index_or_empty()
        .map_err(|err| TigError::Git(format!("Failed to load git index: {err}")))?;
    // Validate `HEAD` loose commit/tree, `.gitmodules`, and every `160000` gitlink's nested `.git`
    // non-blockingly BEFORE `gix::Repository::status` runs.
    crate::path_security::verify_status_prerequisites_nonblocking(repo, &index, &obj_dirs)?;
    crate::path_security::verify_index_sparse_trees_bounded_in_repo(
        repo,
        &index,
        Some(&obj_dirs),
        cancel,
    )?;
    let head_tree_id: Option<ObjectId> =
        match crate::path_security::resolve_head_commit_oid_nonblocking(repo, &obj_dirs)? {
            Some(cid) => repo
                .find_commit(cid)
                .ok()
                .and_then(|c| c.tree_id().ok())
                .map(gix::Id::detach),
            None => Some(ObjectId::empty_tree(repo.object_hash())),
        };

    // Fast path: when `.git/index` carries a valid root `TREE` (`cache-tree`) extension whose
    // cryptographic hash equals `HEAD^{tree}` and covers all index entries with no unmerged or
    // intent-to-add flags, `HEAD^{tree}` and `.git/index` are identical (`staged` is empty).
    // Skipping `TreeIndex` avoids `gix::Repository::index_from_tree`, which otherwise inflates
    // every tree object in `HEAD^{tree}` (~220 MB RSS and ~180 ms on a Linux kernel worktree).
    let is_clean_index = index_matches_head_tree(&index, head_tree_id);

    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();
    let mut unmerged = Vec::new();

    if !is_clean_index && let Some(tid) = head_tree_id {
        crate::path_security::verify_tree_dag_bounded_in_repo(repo, tid, Some(&obj_dirs), cancel)?;
        let tree_index: gix::index::State = repo
            .index_from_tree(&tid)
            .map_err(|err| map_gix_status_err("Failed to build HEAD tree index", &err))?
            .into();
        let empty_index = gix::index::State::new(repo.object_hash());
        let search_root = repo.workdir().unwrap_or_else(|| repo.git_dir());
        let mut pathspec_search =
            gix::pathspec::Search::from_specs(std::iter::empty(), None, search_root)
                .map_err(|err| map_gix_status_err("Failed to initialize status pathspec", &err))?;

        let record_tree_index_change =
            |change: gix::diff::index::ChangeRef<'_, '_>, out: &mut Vec<StatusItem>| {
                let (status_code, old_path) = match &change {
                    gix::diff::index::ChangeRef::Addition { .. } => ('A', None),
                    gix::diff::index::ChangeRef::Deletion { .. } => ('D', None),
                    gix::diff::index::ChangeRef::Modification {
                        previous_entry_mode,
                        entry_mode,
                        ..
                    } => {
                        let code = if (previous_entry_mode.bits() & 0o170_000)
                            == (entry_mode.bits() & 0o170_000)
                        {
                            'M'
                        } else {
                            'T'
                        };
                        (code, None)
                    }
                    gix::diff::index::ChangeRef::Rewrite {
                        source_location,
                        copy,
                        ..
                    } => {
                        let code = if *copy { 'C' } else { 'R' };
                        let src_bytes: &[u8] = source_location.as_ref();
                        (code, Some(src_bytes.to_vec()))
                    }
                };
                let loc_bytes: &[u8] = change.location().as_ref();
                out.push(StatusItem::from_raw_bytes(
                    status_code,
                    StatusSection::Staged,
                    loc_bytes.to_vec(),
                    old_path,
                ));
            };

        // Pass 1: pure in-memory index-to-index diff with rewrite tracking disabled to collect
        // changes and bound similarity rename tracking before `gix-diff` can allocate per-item
        // `Signature` tables (whose basename loop bypasses `renameLimit`).
        let mut raw_staged = Vec::new();
        let mut del_count = 0usize;
        let mut add_count = 0usize;
        let mut candidate_bytes = 0u64;
        let mut over_similarity_budget = false;
        let mut sec_err: Option<TigError> = None;
        let mut cancelled_flag = false;

        gix::diff::index(
            &tree_index,
            &index,
            |change| {
                use gix::objs::FindHeader as _;
                if cancel.is_cancelled() {
                    cancelled_flag = true;
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                let is_blob_mode = |m: gix::index::entry::Mode| {
                    matches!(
                        m,
                        gix::index::entry::Mode::FILE
                            | gix::index::entry::Mode::FILE_EXECUTABLE
                            | gix::index::entry::Mode::SYMLINK
                    )
                };
                let candidate_blob = match &change {
                    gix::diff::index::ChangeRef::Addition { entry_mode, id, .. }
                        if is_blob_mode(*entry_mode) =>
                    {
                        add_count += 1;
                        Some(id.as_ref().to_owned())
                    }
                    gix::diff::index::ChangeRef::Deletion { entry_mode, id, .. }
                        if is_blob_mode(*entry_mode) =>
                    {
                        del_count += 1;
                        Some(id.as_ref().to_owned())
                    }
                    _ => None,
                };
                if let Some(oid) = candidate_blob
                    && !over_similarity_budget
                {
                    if del_count.saturating_add(add_count)
                        > crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                    {
                        over_similarity_budget = true;
                    } else if let Err(msg) =
                        crate::path_security::verify_loose_object_nonblocking(&obj_dirs, oid)
                    {
                        sec_err = Some(TigError::Security(msg));
                        return Ok(std::ops::ControlFlow::Break(()));
                    } else {
                        match repo.objects.try_header(&oid) {
                            Ok(Some(hdr))
                                if hdr.size <= crate::diff::MAX_SIMILARITY_SINGLE_BLOB_BYTES =>
                            {
                                candidate_bytes = candidate_bytes.saturating_add(hdr.size);
                                if candidate_bytes > crate::diff::MAX_SIMILARITY_TOTAL_BLOB_BYTES {
                                    over_similarity_budget = true;
                                }
                            }
                            _ => over_similarity_budget = true,
                        }
                    }
                }
                record_tree_index_change(change, &mut raw_staged);
                Ok(std::ops::ControlFlow::Continue(()))
            },
            None::<gix::diff::index::RewriteOptions<'_, gix::Repository>>,
            &mut pathspec_search,
            &mut |_, _, _, _| false,
        )
        .map_err(|err| map_gix_status_err("Failed to diff HEAD tree against index", &err))?;

        if let Some(err) = sec_err {
            return Err(err);
        }
        if cancelled_flag || cancel.is_cancelled() {
            return Err(TigError::Cancelled);
        }

        if del_count == 0 || add_count == 0 {
            staged = raw_staged;
        } else {
            let rewrites = if over_similarity_budget {
                gix::diff::Rewrites {
                    copies: None,
                    percentage: None,
                    limit: 0,
                    track_empty: false,
                }
            } else {
                gix::diff::Rewrites {
                    copies: None,
                    percentage: Some(0.5),
                    limit: crate::diff::MAX_SIMILARITY_RENAME_ITEMS,
                    track_empty: false,
                }
            };
            let attr_stack = repo
                .attributes_only(
                    &empty_index,
                    gix::worktree::stack::state::attributes::Source::IdMapping,
                )
                .map_err(|err| {
                    map_gix_status_err("Failed to build status rewrite attributes", &err)
                })?;
            let mut resource_cache = gix::diff::resource_cache(
                repo,
                gix::diff::blob::pipeline::Mode::ToGit,
                attr_stack.detach(),
                gix::diff::blob::pipeline::WorktreeRoots::default(),
            )
            .map_err(|err| {
                map_gix_status_err("Failed to build status rewrite resource cache", &err)
            })?;

            gix::diff::index(
                &tree_index,
                &index,
                |change| {
                    if cancel.is_cancelled() {
                        cancelled_flag = true;
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                    record_tree_index_change(change, &mut staged);
                    Ok(std::ops::ControlFlow::Continue(()))
                },
                Some(gix::diff::index::RewriteOptions {
                    resource_cache: &mut resource_cache,
                    find: repo,
                    rewrites,
                }),
                &mut pathspec_search,
                &mut |_, _, _, _| false,
            )
            .map_err(|err| {
                map_gix_status_err("Failed to compute staged renames against HEAD tree", &err)
            })?;
            if cancelled_flag || cancel.is_cancelled() {
                return Err(TigError::Cancelled);
            }
        }
    }

    let platform = repo
        .status(gix::progress::Discard)
        .map_err(|err| map_gix_status_err("Failed to initialize gix status", &err))?
        .index(gix::worktree::IndexPersistedOrInMemory::Persisted(index))
        .index_worktree_submodules(gix::status::Submodule::Given {
            ignore: gix::submodule::config::Ignore::Dirty,
            check_dirty: true,
        })
        .index_worktree_options_mut(|opts| {
            if opts.dirwalk_options.is_none() {
                opts.dirwalk_options = repo.dirwalk_options().ok();
            }
        })
        .untracked_files(gix::status::UntrackedFiles::Files)
        .should_interrupt_owned(cancel.clone_flag());

    let iter = platform
        .into_index_worktree_iter(Vec::<gix::bstr::BString>::new())
        .map_err(|err| {
            map_gix_status_err("Failed to run gix status into_index_worktree_iter", &err)
        })?;
    for item in iter {
        cancel.check_cancelled()?;
        let item = item.map_err(|err| map_gix_status_err("Error reading status item", &err))?;
        record_index_worktree_item(&item, &mut unstaged, &mut untracked, &mut unmerged);
    }

    Ok((staged, unstaged, untracked, unmerged))
}

/// Best-effort attempt to expand a pipe buffer to 1 MiB (`F_SETPIPE_SZ`) on Linux.
/// Reduces context-switching when streaming large diffs/patches or blame porcelain.
#[cfg(target_os = "linux")]
pub(crate) fn try_set_pipe_size_1mb<Fd: rustix::fd::AsFd>(fd: Fd) {
    let _ = rustix::pipe::fcntl_setpipe_size(fd, 1_048_576);
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn try_set_pipe_size_1mb<Fd>(_fd: Fd) {}

/// Executes `cmd` cooperatively polling `cancel`. Kills child process group on cancellation.
pub(crate) fn run_command_cancellable(
    cmd: &mut Command,
    cancel: &CancellationToken,
) -> Result<std::process::Output> {
    cancel.check_cancelled()?;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| TigError::Git(format!("Failed to spawn git subprocess: {err}")))?;

    let kill_child_pgrp = |child: &mut std::process::Child| {
        #[cfg(unix)]
        {
            let pid = child.id() as i32;
            if let Some(p) = rustix::process::Pid::from_raw(pid) {
                let _ = rustix::process::kill_process_group(p, rustix::process::Signal::KILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let stdout_pipe = child.stdout.take();
    if let Some(ref pipe) = stdout_pipe {
        try_set_pipe_size_1mb(pipe);
    }
    let stderr_pipe = child.stderr.take();
    if let Some(ref pipe) = stderr_pipe {
        try_set_pipe_size_1mb(pipe);
    }

    let stdout_overflowed = std::sync::atomic::AtomicBool::new(false);
    let overflow_ref = &stdout_overflowed;
    std::thread::scope(|s| {
        let stderr_handle = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let mut bounded = std::io::Read::take(&mut err, 65_536);
                let _ = std::io::Read::read_to_end(&mut bounded, &mut buf);
                // Drop `err` immediately instead of draining unbounded stderr into a sink.
            }
            buf
        });

        let max_stdout = crate::diff::MAX_DIFF_BLOB_BYTES;

        // Fast path: when the token cannot be cancelled by any external source,
        // read stdout directly on the caller thread and reap via `child.wait()`
        // (woken immediately by the kernel on SIGCHLD with zero polling delay).
        // If stdout exceeds `MAX_DIFF_BLOB_BYTES`, immediately drop the pipe and
        // kill the child process group instead of draining gigabytes to a sink.
        if cancel.is_never_cancelled() {
            let mut stdout = Vec::new();
            let mut overflowed = false;
            if let Some(mut out) = stdout_pipe {
                let mut bounded = std::io::Read::take(&mut out, max_stdout as u64 + 1);
                let _ = std::io::Read::read_to_end(&mut bounded, &mut stdout);
                if stdout.len() > max_stdout {
                    stdout.truncate(max_stdout);
                    overflowed = true;
                }
            }
            if overflowed {
                kill_child_pgrp(&mut child);
                let _ = stderr_handle.join();
                return Err(TigError::Security(format!(
                    "Git subprocess output exceeded maximum safe limit ({max_stdout} bytes)"
                )));
            }
            let stderr = stderr_handle.join().unwrap_or_default();
            let status = child
                .wait()
                .map_err(|err| TigError::Git(format!("Failed to wait on git subprocess: {err}")))?;
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            });
        }

        let stdout_handle = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let mut bounded = std::io::Read::take(&mut out, max_stdout as u64 + 1);
                let _ = std::io::Read::read_to_end(&mut bounded, &mut buf);
                if buf.len() > max_stdout {
                    buf.truncate(max_stdout);
                    overflow_ref.store(true, std::sync::atomic::Ordering::Release);
                }
            }
            buf
        });

        let mut sleep_us: u64 = 100;
        let wait_res = loop {
            if cancel.is_cancelled() {
                kill_child_pgrp(&mut child);
                break Err(TigError::Cancelled);
            }
            if stdout_overflowed.load(std::sync::atomic::Ordering::Acquire) {
                kill_child_pgrp(&mut child);
                break Err(TigError::Security(format!(
                    "Git subprocess output exceeded maximum safe limit ({max_stdout} bytes)"
                )));
            }
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    std::thread::sleep(std::time::Duration::from_micros(sleep_us));
                    sleep_us = (sleep_us * 2).min(2_000);
                }
                Err(err) => {
                    kill_child_pgrp(&mut child);
                    break Err(TigError::Git(format!(
                        "Failed to poll git subprocess: {err}"
                    )));
                }
            }
        };

        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();
        if stdout_overflowed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(TigError::Security(format!(
                "Git subprocess output exceeded maximum safe limit ({max_stdout} bytes)"
            )));
        }

        wait_res.map(|status| std::process::Output {
            status,
            stdout,
            stderr,
        })
    })
}

/// Checks whether a set of C Git CLI rename candidates (ODB hex OIDs and/or worktree relative
/// paths) fits within our strict similarity rename budget (`MAX_SIMILARITY_RENAME_ITEMS = 256`,
/// `MAX_SIMILARITY_SINGLE_BLOB_BYTES = 2 MiB`, `MAX_SIMILARITY_TOTAL_BLOB_BYTES = 16 MiB`) so
/// `git status --renames` and `git diff -M` cannot allocate multi-GiB `spanhash_table` matrices.
fn cli_candidates_within_similarity_budget(
    work_dir: &Path,
    oids: &[String],
    worktree_paths: &[Vec<u8>],
    cancel: &CancellationToken,
) -> Result<bool> {
    use std::io::Write as _;
    cancel.check_cancelled()?;
    let total_candidates = oids.len().saturating_add(worktree_paths.len());
    if total_candidates == 0 {
        return Ok(false);
    }
    if total_candidates > crate::diff::MAX_SIMILARITY_RENAME_ITEMS {
        return Ok(false);
    }
    let mut total_bytes = 0u64;
    for raw_rel in worktree_paths {
        let Ok(clean) = crate::path_security::RepoRelOsPath::from_bytes(raw_rel) else {
            return Ok(false);
        };
        if clean.verify_parent_in_worktree(work_dir).is_err() {
            return Ok(false);
        }
        let Ok(meta) = std::fs::symlink_metadata(work_dir.join(clean.as_path())) else {
            return Ok(false);
        };
        if !meta.is_file() || meta.len() > crate::diff::MAX_SIMILARITY_SINGLE_BLOB_BYTES {
            return Ok(false);
        }
        total_bytes = total_bytes.saturating_add(meta.len());
        if total_bytes > crate::diff::MAX_SIMILARITY_TOTAL_BLOB_BYTES {
            return Ok(false);
        }
    }
    if oids.is_empty() {
        return Ok(true);
    }

    // Query at most 256 OIDs in a single `git cat-file --batch-check`. The stdin payload is at
    // most 256 * 65 = 16,640 bytes, well below POSIX's 64 KiB pipe buffer, so writing and
    // closing stdin before waiting cannot deadlock.
    let mut unique_oids: Vec<&str> = Vec::with_capacity(oids.len());
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for oid in oids {
        if seen.insert(oid.as_str()) {
            unique_oids.push(oid.as_str());
        }
    }
    crate::path_security::verify_loose_object_hexes_for_dir_nonblocking(work_dir, &unique_oids)?;
    let mut input = String::with_capacity(unique_oids.len() * 65);
    for oid in &unique_oids {
        input.push_str(oid);
        input.push('\n');
    }
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args(["cat-file", "--batch-check=%(objecttype) %(objectsize)"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|err| {
        TigError::Git(format!("Failed to spawn git cat-file --batch-check: {err}"))
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let mut stdout = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let mut bounded = std::io::Read::take(&mut out, 65_536);
        let _ = std::io::Read::read_to_end(&mut bounded, &mut stdout);
    }
    let status = child.wait().map_err(|err| {
        TigError::Git(format!(
            "Failed waiting for git cat-file --batch-check: {err}"
        ))
    })?;
    if !status.success() {
        return Ok(false);
    }
    let mut sizes: std::collections::HashMap<&str, u64> =
        std::collections::HashMap::with_capacity(unique_oids.len());
    let stdout_str = String::from_utf8_lossy(&stdout);
    let mut lines = stdout_str.lines();
    for oid in &unique_oids {
        let Some(line) = lines.next() else {
            return Ok(false);
        };
        let mut parts = line.split_ascii_whitespace();
        let Some(kind) = parts.next() else {
            return Ok(false);
        };
        let Some(sz_str) = parts.next() else {
            return Ok(false);
        };
        if kind != "blob" {
            return Ok(false);
        }
        let Ok(sz) = sz_str.parse::<u64>() else {
            return Ok(false);
        };
        if sz > crate::diff::MAX_SIMILARITY_SINGLE_BLOB_BYTES {
            return Ok(false);
        }
        sizes.insert(*oid, sz);
    }
    // Bill every candidate path occurrence (C Git allocates a `spanhash_table` per path item).
    for oid in oids {
        let Some(&sz) = sizes.get(oid.as_str()) else {
            return Ok(false);
        };
        total_bytes = total_bytes.saturating_add(sz);
        if total_bytes > crate::diff::MAX_SIMILARITY_TOTAL_BLOB_BYTES {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Folds 100%-identical exact-OID staged `(D, A)` pairs into `R` items in `O(N)` when similarity
/// rename scoring is skipped due to budget caps.
fn fold_exact_oid_staged_renames(no_rename_porcelain: &[u8], staged: &mut Vec<StatusItem>) {
    let mut deleted_by_key: std::collections::HashMap<
        (bool, Vec<u8>),
        std::collections::VecDeque<Vec<u8>>,
    > = std::collections::HashMap::new();
    let mut added_key_by_path: std::collections::HashMap<Vec<u8>, (bool, Vec<u8>)> =
        std::collections::HashMap::new();

    for record in no_rename_porcelain.split(|&b| b == 0) {
        if record.first() != Some(&b'1') {
            continue;
        }
        if let Some(meta) = parse_ordinary_staged_meta(record) {
            if meta.x == b'D'
                && matches!(meta.mode_head, b"100644" | b"100755" | b"120000")
                && meta.oid_head.iter().any(|&b| b != b'0')
            {
                let is_symlink = meta.mode_head == b"120000";
                deleted_by_key
                    .entry((is_symlink, meta.oid_head.to_vec()))
                    .or_default()
                    .push_back(meta.path.to_vec());
            } else if meta.x == b'A'
                && matches!(meta.mode_index, b"100644" | b"100755" | b"120000")
                && meta.oid_index.iter().any(|&b| b != b'0')
            {
                let is_symlink = meta.mode_index == b"120000";
                added_key_by_path.insert(meta.path.to_vec(), (is_symlink, meta.oid_index.to_vec()));
            }
        }
    }
    if deleted_by_key.is_empty() || added_key_by_path.is_empty() {
        return;
    }

    let mut matched_deleted: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut renamed_added: std::collections::HashMap<Vec<u8>, Vec<u8>> =
        std::collections::HashMap::new();
    for item in staged.iter() {
        if item.status_code == 'A'
            && let Some(key) = added_key_by_path.get(&item.raw_path)
            && let Some(queue) = deleted_by_key.get_mut(key)
            && let Some(old_path) = queue.pop_front()
        {
            matched_deleted.insert(old_path.clone());
            renamed_added.insert(item.raw_path.clone(), old_path);
        }
    }
    if renamed_added.is_empty() {
        return;
    }
    let old_items = std::mem::take(staged);
    for item in old_items {
        if item.status_code == 'D' && matched_deleted.contains(&item.raw_path) {
            continue;
        }
        if item.status_code == 'A'
            && let Some(old_path) = renamed_added.remove(&item.raw_path)
        {
            staged.push(StatusItem::from_raw_bytes(
                'R',
                StatusSection::Staged,
                item.raw_path,
                Some(old_path),
            ));
            continue;
        }
        staged.push(item);
    }
}

struct OrdinaryStagedMeta<'a> {
    x: u8,
    mode_head: &'a [u8],
    mode_index: &'a [u8],
    oid_head: &'a [u8],
    oid_index: &'a [u8],
    path: &'a [u8],
}

/// Extracts staged status, modes, OIDs, and path from a porcelain v2 ordinary (`1 ...`) record.
fn parse_ordinary_staged_meta(record: &[u8]) -> Option<OrdinaryStagedMeta<'_>> {
    let mut sp = [0usize; 8];
    let mut found = 0usize;
    for (idx, &b) in record.iter().enumerate() {
        if b == b' ' {
            sp[found] = idx;
            found += 1;
            if found == 8 {
                break;
            }
        }
    }
    if found < 8 {
        return None;
    }
    let xy = &record[sp[0] + 1..sp[1]];
    if xy.len() < 2 {
        return None;
    }
    Some(OrdinaryStagedMeta {
        x: xy[0],
        mode_head: &record[sp[2] + 1..sp[3]],
        mode_index: &record[sp[3] + 1..sp[4]],
        oid_head: &record[sp[5] + 1..sp[6]],
        oid_index: &record[sp[6] + 1..sp[7]],
        path: &record[sp[7] + 1..],
    })
}

/// Scans repository status via Git CLI `git status --porcelain=v2 -z -uall`, validating
/// `HEAD^{tree}` DAG bounds up front and bounding rename similarity checks to prevent C Git
/// `diffcore_rename` multi-GiB `spanhash_table` OOM bombs.
#[cfg(test)]
pub(crate) fn scan_status_cli(
    work_dir: &Path,
    cancel: &CancellationToken,
) -> Result<StatusBuckets> {
    scan_status_cli_inner(work_dir, true, cancel)
}

fn scan_status_cli_inner(
    work_dir: &Path,
    validate_head_tree: bool,
    cancel: &CancellationToken,
) -> Result<StatusBuckets> {
    if validate_head_tree {
        crate::path_security::verify_head_tree_dag_for_dir_nonblocking(work_dir, cancel)?;
    }
    let mut cmd = crate::path_security::safe_git_command(work_dir)?;
    cmd.args([
        "status",
        "--porcelain=v2",
        "-z",
        "-uall",
        "--no-renames",
        "--ignore-submodules=dirty",
    ]);
    let output = run_command_cancellable(&mut cmd, cancel)?;

    if !output.status.success() {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let stderr = tigrs_core::ansi::strip_control_chars(&stderr_raw).into_owned();
        return Err(TigError::Git(format!("git status failed: {stderr}")));
    }

    cancel.check_cancelled()?;

    let mut del_count = 0usize;
    let mut add_count = 0usize;
    let mut cand_oids: Vec<String> = Vec::new();
    for record in output.stdout.split(|&b| b == 0) {
        if record.first() != Some(&b'1') {
            continue;
        }
        if let Some(meta) = parse_ordinary_staged_meta(record) {
            if meta.x == b'D' && matches!(meta.mode_head, b"100644" | b"100755" | b"120000") {
                del_count += 1;
                if cand_oids.len() <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                    && meta.oid_head.iter().any(|&b| b != b'0')
                    && let Ok(s) = std::str::from_utf8(meta.oid_head)
                {
                    cand_oids.push(s.to_string());
                }
            } else if meta.x == b'A' && matches!(meta.mode_index, b"100644" | b"100755" | b"120000")
            {
                add_count += 1;
                if cand_oids.len() <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                    && meta.oid_index.iter().any(|&b| b != b'0')
                    && let Ok(s) = std::str::from_utf8(meta.oid_index)
                {
                    cand_oids.push(s.to_string());
                }
            }
        }
    }

    if del_count > 0 && add_count > 0 {
        if del_count.saturating_add(add_count) <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
            && cli_candidates_within_similarity_budget(work_dir, &cand_oids, &[], cancel)?
        {
            let mut ren_cmd = crate::path_security::safe_git_command(work_dir)?;
            ren_cmd.args([
                "-c",
                &format!(
                    "status.renameLimit={}",
                    crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                ),
                "status",
                "--porcelain=v2",
                "-z",
                "-uall",
                "--renames",
                "--ignore-submodules=dirty",
            ]);
            let ren_out = run_command_cancellable(&mut ren_cmd, cancel)?;
            if !ren_out.status.success() {
                let stderr_raw = String::from_utf8_lossy(&ren_out.stderr);
                let stderr = tigrs_core::ansi::strip_control_chars(&stderr_raw).into_owned();
                return Err(TigError::Git(format!("git status failed: {stderr}")));
            }
            cancel.check_cancelled()?;
            return Ok(parse_porcelain_v2(&ren_out.stdout));
        }
        let mut buckets = parse_porcelain_v2(&output.stdout);
        fold_exact_oid_staged_renames(&output.stdout, &mut buckets.0);
        return Ok(buckets);
    }

    Ok(parse_porcelain_v2(&output.stdout))
}

/// Parses raw NUL-delimited output from `git status --porcelain=v2 -z`.
pub(crate) fn parse_porcelain_v2(bytes: &[u8]) -> StatusBuckets {
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();
    let mut unmerged = Vec::new();

    let mut iter = bytes.split(|&b| b == 0);
    while let Some(record) = iter.next() {
        if record.is_empty() {
            continue;
        }

        match record[0] {
            b'1' => {
                // Ordinary changed entry:
                // 1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
                if let Some((xy, path_bytes)) = parse_ordinary_record_bytes(record) {
                    let x = xy[0] as char;
                    let y = xy[1] as char;
                    if x != '.' {
                        staged.push(StatusItem::from_raw_bytes(
                            x,
                            StatusSection::Staged,
                            path_bytes.clone(),
                            None,
                        ));
                    }
                    if y != '.' {
                        unstaged.push(StatusItem::from_raw_bytes(
                            y,
                            StatusSection::Unstaged,
                            path_bytes,
                            None,
                        ));
                    }
                }
            }
            b'2' => {
                // Renamed or copied entry:
                // 2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\0<origPath>
                if let Some((xy, path_bytes)) = parse_renamed_record_bytes(record) {
                    let orig_path = iter.next().map(<[u8]>::to_vec);

                    let x = xy[0] as char;
                    let y = xy[1] as char;
                    if x != '.' {
                        let staged_orig = if matches!(x, 'R' | 'C') {
                            orig_path.clone()
                        } else {
                            None
                        };
                        staged.push(StatusItem::from_raw_bytes(
                            x,
                            StatusSection::Staged,
                            path_bytes.clone(),
                            staged_orig,
                        ));
                    }
                    if y != '.' {
                        let unstaged_orig = if matches!(y, 'R' | 'C') {
                            orig_path
                        } else {
                            None
                        };
                        unstaged.push(StatusItem::from_raw_bytes(
                            y,
                            StatusSection::Unstaged,
                            path_bytes,
                            unstaged_orig,
                        ));
                    }
                }
            }
            b'u' => {
                // Unmerged entry:
                // u <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>
                if let Some(path_bytes) = parse_unmerged_record_bytes(record) {
                    unmerged.push(StatusItem::from_raw_bytes(
                        'U',
                        StatusSection::Unmerged,
                        path_bytes,
                        None,
                    ));
                }
            }
            b'?' if record.len() >= 2 && record[1] == b' ' => {
                // Untracked entry:
                // ? <path>
                untracked.push(StatusItem::from_raw_bytes(
                    '?',
                    StatusSection::Untracked,
                    record[2..].to_vec(),
                    None,
                ));
            }
            _ => {}
        }
    }

    (staged, unstaged, untracked, unmerged)
}

/// Finds the index immediately following the `n`-th space in `bytes`.
fn skip_n_spaces(bytes: &[u8], n: usize) -> Option<usize> {
    let mut count = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' {
            count += 1;
            if count == n {
                return Some(i + 1);
            }
        }
    }
    None
}

/// Extracts `<XY>` and raw `<path>` bytes from an ordinary changed entry (`1 ...`).
fn parse_ordinary_record_bytes(record: &[u8]) -> Option<([u8; 2], Vec<u8>)> {
    if record.len() < 4 || record[1] != b' ' {
        return None;
    }
    let xy = [record[2], record[3]];
    let path_start = skip_n_spaces(record, 8)?;
    Some((xy, record[path_start..].to_vec()))
}

/// Extracts `<XY>` and raw `<path>` bytes from a rename/copy entry (`2 ...`).
fn parse_renamed_record_bytes(record: &[u8]) -> Option<([u8; 2], Vec<u8>)> {
    if record.len() < 4 || record[1] != b' ' {
        return None;
    }
    let xy = [record[2], record[3]];
    let path_start = skip_n_spaces(record, 9)?;
    Some((xy, record[path_start..].to_vec()))
}

/// Extracts raw `<path>` bytes from an unmerged entry (`u ...`).
fn parse_unmerged_record_bytes(record: &[u8]) -> Option<Vec<u8>> {
    let path_start = skip_n_spaces(record, 10)?;
    Some(record[path_start..].to_vec())
}

/// Maximum number of diff lines parsed or synthesized for a single status diff.
const MAX_STATUS_DIFF_LINES: usize = 100_000;

/// Computes a viewable [`CommitDiff`] for a selected [`StatusItem`].
pub fn compute_status_item_diff(work_dir: &Path, item: &StatusItem) -> Result<CommitDiff> {
    compute_status_item_diff_cancellable(work_dir, item, &CancellationToken::none())
}

/// Cancellable variant of [`compute_status_item_diff`].
pub fn compute_status_item_diff_cancellable(
    work_dir: &Path,
    item: &StatusItem,
    cancel: &CancellationToken,
) -> Result<CommitDiff> {
    cancel.check_cancelled()?;
    let clean_path = crate::path_security::RepoRelOsPath::parse(item.os_path())?;
    clean_path.verify_parent_in_worktree(work_dir)?;
    let clean_old = if let Some(old_os) = item.os_old_path() {
        let clean = crate::path_security::RepoRelOsPath::parse(old_os)?;
        clean.verify_parent_in_worktree(work_dir)?;
        Some(clean)
    } else {
        None
    };
    let clean_raw_bytes = clean_path.to_raw_bytes();

    match item.section {
        StatusSection::Staged => {
            crate::path_security::verify_head_tree_dag_for_dir_nonblocking(work_dir, cancel)?;
            let mut cmd = crate::path_security::safe_git_command(work_dir)?;
            let rename_arg = if clean_old.is_some() {
                "-M"
            } else {
                "--no-renames"
            };
            cmd.args([
                "-c",
                &format!(
                    "diff.renameLimit={}",
                    crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                ),
                "diff",
                "-O/dev/null",
                "-U3",
                "--inter-hunk-context=0",
                "--submodule=short",
                "--ignore-submodules=dirty",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--full-index",
                rename_arg,
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--cached",
                "--",
            ]);
            if let Some(ref old_os) = clean_old {
                cmd.arg(old_os.as_os_str()).arg(clean_path.as_os_str());
            } else {
                cmd.arg(clean_path.as_os_str());
            }
            let output = run_command_cancellable(&mut cmd, cancel).map_err(|err| match err {
                TigError::Cancelled => TigError::Cancelled,
                TigError::Security(msg) => TigError::Security(msg),
                other => TigError::Git(format!("Failed to run git diff --cached: {other}")),
            })?;
            if !output.status.success() {
                let stderr =
                    tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&output.stderr))
                        .into_owned();
                return Err(TigError::Git(format!(
                    "git diff --cached failed: {}",
                    stderr.trim()
                )));
            }
            let files = parse_unified_diff_bytes_inner(
                &output.stdout,
                &clean_raw_bytes,
                &FileChangeStatus::Modified,
                false,
            );
            Ok(wrap_status_diff(
                crate::diff::SyntheticDiffKind::StagedFile(item.path.clone()),
                files,
            ))
        }
        StatusSection::Unstaged | StatusSection::Unmerged => {
            let mut cmd = crate::path_security::safe_git_command(work_dir)?;
            cmd.args([
                "diff",
                "-O/dev/null",
                "-U3",
                "--inter-hunk-context=0",
                "--submodule=short",
                "--ignore-submodules=dirty",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--full-index",
                "-M",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--",
            ]);
            if let Some(ref old_os) = clean_old {
                cmd.arg(old_os.as_os_str()).arg(clean_path.as_os_str());
            } else {
                cmd.arg(clean_path.as_os_str());
            }
            let output = run_command_cancellable(&mut cmd, cancel).map_err(|err| match err {
                TigError::Cancelled => TigError::Cancelled,
                TigError::Security(msg) => TigError::Security(msg),
                other => TigError::Git(format!("Failed to run git diff: {other}")),
            })?;
            if !output.status.success() {
                let stderr =
                    tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&output.stderr))
                        .into_owned();
                return Err(TigError::Git(format!("git diff failed: {}", stderr.trim())));
            }
            let files = parse_unified_diff_bytes_inner(
                &output.stdout,
                &clean_raw_bytes,
                &FileChangeStatus::Modified,
                item.section == StatusSection::Unmerged,
            );
            let kind = if item.section == StatusSection::Unmerged {
                crate::diff::SyntheticDiffKind::UnmergedFile(item.path.clone())
            } else {
                crate::diff::SyntheticDiffKind::UnstagedFile(item.path.clone())
            };
            Ok(wrap_status_diff(kind, files))
        }
        StatusSection::Untracked => {
            if !work_dir.join(clean_path.as_path()).is_symlink() {
                clean_path.verify_in_worktree(work_dir)?;
            }
            let file_diff = untracked_file_diff_bytes(work_dir, &clean_raw_bytes);
            Ok(wrap_status_diff(
                crate::diff::SyntheticDiffKind::UntrackedFile(item.path.clone()),
                vec![file_diff],
            ))
        }
    }
}

fn sanitize_diff_line_preserving_cr(line: &str) -> String {
    if let Some(without_cr) = line.strip_suffix('\r') {
        let mut clean = tigrs_core::ansi::strip_control_chars(without_cr).into_owned();
        clean.push('\r');
        clean
    } else {
        tigrs_core::ansi::strip_control_chars(line).into_owned()
    }
}

/// Synthesizes a whole-file addition diff for an untracked path.
///
/// Untracked files are unknown to `git diff`, so their contents are rendered as
/// a single all-additions hunk. Protects against FIFOs, symlinks, intermediate directory
/// symlinks escaping the worktree, and large files.
/// Maximum cumulative rendered lines across an entire untracked status section diff.
const MAX_STATUS_DIFF_TOTAL_LINES: usize = 200_000;
/// Maximum cumulative rendered text bytes across an entire untracked status section diff (64 MiB).
const MAX_STATUS_DIFF_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Builds a synthetic `Added` [`FileDiff`] for an untracked worktree entry, bounded by
/// cumulative line and byte budgets so many large untracked files cannot exhaust memory.
fn untracked_file_diff_bytes(work_dir: &Path, raw_path: &[u8]) -> FileDiff {
    let mut rem_lines = MAX_STATUS_DIFF_LINES;
    let mut rem_bytes = MAX_STATUS_DIFF_TOTAL_BYTES;
    untracked_file_diff_bytes_bounded(work_dir, raw_path, &mut rem_lines, &mut rem_bytes)
}

fn untracked_file_diff_bytes_bounded(
    work_dir: &Path,
    raw_path: &[u8],
    remaining_lines: &mut usize,
    remaining_bytes: &mut usize,
) -> FileDiff {
    let display_path =
        tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(raw_path)).into_owned();
    let raw_path_opt =
        (raw_path != display_path.as_bytes()).then(|| raw_path.to_vec().into_boxed_slice());
    let empty_diff = || FileDiff {
        path: display_path.clone(),
        raw_path: raw_path_opt.clone(),
        raw_old_path: None,
        status: FileChangeStatus::Added,
        old_id: None,
        new_id: None,
        old_mode: None,
        new_mode: Some(0o100_644),
        is_binary: false,
        is_generated: false,
        additions: 0,
        deletions: 0,
        hunks: Vec::new(),
    };

    if *remaining_lines == 0 || *remaining_bytes == 0 {
        return empty_diff();
    }

    let Ok(clean_path) = crate::path_security::RepoRelOsPath::from_bytes(raw_path) else {
        return empty_diff();
    };
    if clean_path.verify_parent_in_worktree(work_dir).is_err() {
        return empty_diff();
    }

    let full_path = work_dir.join(clean_path.as_path());
    let Ok(meta) = std::fs::symlink_metadata(&full_path) else {
        return empty_diff();
    };

    let file_type = meta.file_type();
    let (content, mode, is_binary) = if file_type.is_symlink() {
        let target = std::fs::read_link(&full_path)
            .map(|p| {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStringExt as _;
                    p.into_os_string().into_vec()
                }
                #[cfg(not(unix))]
                {
                    p.to_string_lossy().into_owned().into_bytes()
                }
            })
            .unwrap_or_default();
        (target, 0o120_000, false)
    } else if !file_type.is_file() || meta.len() > crate::diff::MAX_DIFF_BLOB_BYTES as u64 {
        // Reject FIFOs, sockets, device nodes, and files > 50 MiB
        (Vec::new(), 0o100_644, true)
    } else if let Ok(safe_path) = clean_path.verify_in_worktree(work_dir) {
        use std::io::Read as _;
        if let Ok(file) = crate::path_security::open_readonly_nonblocking(safe_path.as_path())
            && let Ok(fd_meta) = file.metadata()
            && fd_meta.is_file()
            && fd_meta.len() <= crate::diff::MAX_DIFF_BLOB_BYTES as u64
        {
            let mut bytes = Vec::with_capacity(fd_meta.len().min(65_536) as usize);
            if file
                .take(crate::diff::MAX_DIFF_BLOB_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .is_ok()
                && bytes.len() <= crate::diff::MAX_DIFF_BLOB_BYTES
            {
                let bin = bytes.iter().take(8000).any(|&b| b == 0);
                #[cfg(unix)]
                let file_mode = {
                    use std::os::unix::fs::PermissionsExt;
                    if fd_meta.permissions().mode() & 0o100 != 0 {
                        0o100_755
                    } else {
                        0o100_644
                    }
                };
                #[cfg(not(unix))]
                let file_mode = 0o100_644;
                (bytes, file_mode, bin)
            } else {
                (Vec::new(), 0o100_644, true)
            }
        } else {
            (Vec::new(), 0o100_644, true)
        }
    } else {
        (Vec::new(), 0o100_644, false)
    };

    let hunks = if is_binary || content.is_empty() || *remaining_lines == 0 || *remaining_bytes == 0
    {
        Vec::new()
    } else {
        let trimmed = content.strip_suffix(b"\n").unwrap_or(&content);
        let lacks_nl = !content.ends_with(b"\n");
        let line_limit = MAX_STATUS_DIFF_LINES.min(*remaining_lines);
        let mut raw_slices: Vec<&[u8]> = trimmed
            .split(|&b| b == b'\n')
            .take(line_limit.saturating_add(1))
            .collect();
        let mut consumed_all = raw_slices.len() <= line_limit;
        raw_slices.truncate(line_limit);
        let mut hunk = DiffHunk {
            old_start: 0,
            old_len: 0,
            new_start: 1,
            new_len: 0,
            func_context: None,
            lines: Vec::with_capacity(raw_slices.len().min(4_096)),
            raw_lines: Vec::new(),
        };
        for (line_idx, raw) in raw_slices.into_iter().enumerate() {
            if *remaining_lines == 0 || *remaining_bytes == 0 {
                consumed_all = false;
                break;
            }
            let text = String::from_utf8_lossy(raw);
            let clean = sanitize_diff_line_preserving_cr(&text);
            let approx_bytes = clean.len().saturating_add(if clean.as_bytes() == raw {
                0
            } else {
                raw.len()
            });
            if approx_bytes > *remaining_bytes {
                *remaining_bytes = 0;
                consumed_all = false;
                break;
            }
            *remaining_bytes = remaining_bytes.saturating_sub(approx_bytes);
            *remaining_lines = remaining_lines.saturating_sub(1);
            hunk.record_raw_line(line_idx, &clean, raw);
            hunk.lines.push(HunkLine {
                kind: DiffLineKind::Add,
                content: clean,
                no_newline_at_eof: false,
            });
        }
        hunk.new_len = u32::try_from(hunk.lines.len()).unwrap_or(u32::MAX);
        if consumed_all
            && lacks_nl
            && let Some(last) = hunk.lines.last_mut()
        {
            last.no_newline_at_eof = true;
        }
        if hunk.lines.is_empty() {
            Vec::new()
        } else {
            vec![hunk]
        }
    };

    let clean_raw_path = clean_path.to_raw_bytes();
    let final_raw_path = (clean_raw_path.as_slice() != display_path.as_bytes())
        .then(|| clean_raw_path.into_boxed_slice());

    let additions = hunks.iter().map(|h| h.lines.len()).sum();
    FileDiff {
        path: display_path,
        raw_path: final_raw_path,
        raw_old_path: None,
        status: FileChangeStatus::Added,
        old_id: None,
        new_id: None,
        old_mode: None,
        new_mode: Some(mode),
        is_binary,
        is_generated: false,
        additions,
        deletions: 0,
        hunks,
    }
}

/// Computes a viewable [`CommitDiff`] covering an entire worktree section.
///
/// This backs the synthetic "Staged changes" / "Unstaged changes" /
/// "Untracked changes" rows of the main view. Tracked sections are produced by a
/// single `git diff` invocation covering every path, rather than one process per
/// file.
pub fn compute_status_section_diff(
    work_dir: &Path,
    section: StatusSection,
    items: &[StatusItem],
) -> Result<CommitDiff> {
    compute_status_section_diff_cancellable(work_dir, section, items, &CancellationToken::none())
}

/// Cancellable variant of [`compute_status_section_diff`].
pub fn compute_status_section_diff_cancellable(
    work_dir: &Path,
    section: StatusSection,
    items: &[StatusItem],
    cancel: &CancellationToken,
) -> Result<CommitDiff> {
    cancel.check_cancelled()?;
    match section {
        StatusSection::Untracked => {
            let mut files = Vec::with_capacity(items.len());
            let mut remaining_lines = MAX_STATUS_DIFF_TOTAL_LINES;
            let mut remaining_bytes = MAX_STATUS_DIFF_TOTAL_BYTES;
            for (idx, item) in items.iter().enumerate() {
                if idx % 64 == 0 {
                    cancel.check_cancelled()?;
                }
                files.push(untracked_file_diff_bytes_bounded(
                    work_dir,
                    item.raw_path_bytes(),
                    &mut remaining_lines,
                    &mut remaining_bytes,
                ));
            }
            Ok(wrap_status_diff(
                crate::diff::SyntheticDiffKind::UntrackedSection,
                files,
            ))
        }
        StatusSection::Unmerged => {
            if items.is_empty() {
                return Ok(wrap_status_diff(
                    crate::diff::SyntheticDiffKind::UnmergedSection,
                    Vec::new(),
                ));
            }
            let mut clean_paths = Vec::with_capacity(items.len());
            for item in items {
                let clean = crate::path_security::RepoRelOsPath::parse(item.os_path())?;
                clean.verify_parent_in_worktree(work_dir)?;
                clean_paths.push(clean);
            }
            let mut cmd = crate::path_security::safe_git_command(work_dir)?;
            cmd.args([
                "diff",
                "-O/dev/null",
                "-U3",
                "--inter-hunk-context=0",
                "--submodule=short",
                "--ignore-submodules=dirty",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--full-index",
                "--no-renames",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--",
            ]);
            for clean in &clean_paths {
                cmd.arg(clean.as_os_str());
            }
            let output = run_command_cancellable(&mut cmd, cancel)?;
            if !output.status.success() {
                let stderr =
                    tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&output.stderr))
                        .into_owned();
                return Err(TigError::Git(format!("git diff failed: {}", stderr.trim())));
            }
            let files = if output.stdout.iter().all(u8::is_ascii_whitespace) {
                Vec::new()
            } else {
                parse_unified_diff_bytes_inner(
                    &output.stdout,
                    b"",
                    &FileChangeStatus::Modified,
                    true,
                )
            };
            Ok(wrap_status_diff(
                crate::diff::SyntheticDiffKind::UnmergedSection,
                files,
            ))
        }
        StatusSection::Staged | StatusSection::Unstaged => {
            const MAX_SCOPED_DIFF_ARGS: usize = 4_096;
            let staged = section == StatusSection::Staged;
            if staged {
                crate::path_security::verify_head_tree_dag_for_dir_nonblocking(work_dir, cancel)?;
            }

            // When scoping an `Unstaged` section diff with a bounded item list, pass the exact
            // validated worktree paths after `--` so `git diff` skips unrelated `UU`/`AA`/`UD`/`AU`
            // unmerged paths (preventing large conflicts from starving `MAX_STATUS_DIFF_LINES` and
            // preventing `UD`/`AU` conflicts from leaking into `Unstaged`).
            let mut scoped_unstaged_paths: Vec<crate::path_security::RepoRelOsPath> = Vec::new();
            if !staged && !items.is_empty() {
                let total_args: usize = items
                    .iter()
                    .map(|item| 1 + usize::from(item.os_old_path().is_some()))
                    .sum();
                if total_args <= MAX_SCOPED_DIFF_ARGS {
                    scoped_unstaged_paths.reserve(total_args);
                    for item in items {
                        if let Some(old_os) = item.os_old_path() {
                            let clean_old = crate::path_security::RepoRelOsPath::parse(old_os)?;
                            clean_old.verify_parent_in_worktree(work_dir)?;
                            scoped_unstaged_paths.push(clean_old);
                        }
                        let clean = crate::path_security::RepoRelOsPath::parse(item.os_path())?;
                        clean.verify_parent_in_worktree(work_dir)?;
                        scoped_unstaged_paths.push(clean);
                    }
                }
            }

            // Pre-check candidate additions/deletions via zero-blob-inflation `--raw --no-renames`
            // so `git diff -M` only enables similarity scoring when candidate counts and blob sizes
            // stay within R30 P0-2's strict memory/CPU budget (degrading to `-M100%` exact-OID
            // matching otherwise).
            let mut raw_cmd = crate::path_security::safe_git_command(work_dir)?;
            raw_cmd.args([
                "diff",
                "--raw",
                "--no-renames",
                "-z",
                "--ignore-submodules=dirty",
            ]);
            if staged {
                raw_cmd.args(["--cached", "--diff-filter=u"]);
            } else if !scoped_unstaged_paths.is_empty() {
                raw_cmd.arg("--");
                for clean in &scoped_unstaged_paths {
                    raw_cmd.arg(clean.as_os_str());
                }
            }
            let raw_out = run_command_cancellable(&mut raw_cmd, cancel)?;
            let rename_flag = if raw_out.status.success() {
                let mut del_count = 0usize;
                let mut add_count = 0usize;
                let mut cand_oids: Vec<String> = Vec::new();
                let mut cand_wt_paths: Vec<Vec<u8>> = Vec::new();
                let mut tokens = raw_out.stdout.split(|&b| b == 0);
                while let Some(meta_tok) = tokens.next() {
                    if meta_tok.is_empty() {
                        continue;
                    }
                    let Some(path_tok) = tokens.next() else {
                        break;
                    };
                    if let Some(rest) = meta_tok.strip_prefix(b":") {
                        let fields: Vec<&[u8]> = rest.split(|&b| b == b' ' || b == b'\t').collect();
                        if fields.len() >= 5 {
                            let old_mode = fields[0];
                            let new_mode = fields[1];
                            let old_oid = fields[2];
                            let new_oid = fields[3];
                            let st = fields[4];
                            if st == b"D" && matches!(old_mode, b"100644" | b"100755" | b"120000") {
                                del_count += 1;
                                if cand_oids.len() + cand_wt_paths.len()
                                    <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                                    && old_oid.iter().any(|&b| b != b'0')
                                    && let Ok(s) = std::str::from_utf8(old_oid)
                                {
                                    cand_oids.push(s.to_string());
                                }
                            } else if st == b"A"
                                && matches!(new_mode, b"100644" | b"100755" | b"120000")
                            {
                                add_count += 1;
                                if cand_oids.len() + cand_wt_paths.len()
                                    <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                                {
                                    if new_oid.iter().any(|&b| b != b'0')
                                        && let Ok(s) = std::str::from_utf8(new_oid)
                                    {
                                        cand_oids.push(s.to_string());
                                    } else {
                                        cand_wt_paths.push(path_tok.to_vec());
                                    }
                                }
                            }
                        }
                    }
                }
                if del_count == 0 || add_count == 0 {
                    "--no-renames"
                } else if del_count.saturating_add(add_count)
                    <= crate::diff::MAX_SIMILARITY_RENAME_ITEMS
                    && cli_candidates_within_similarity_budget(
                        work_dir,
                        &cand_oids,
                        &cand_wt_paths,
                        cancel,
                    )?
                {
                    "-M"
                } else {
                    "-M100%"
                }
            } else {
                "-M100%"
            };

            let limit_cfg = format!(
                "diff.renameLimit={}",
                crate::diff::MAX_SIMILARITY_RENAME_ITEMS
            );
            let mut args = vec![
                "-c",
                limit_cfg.as_str(),
                "diff",
                "-O/dev/null",
                "-U3",
                "--inter-hunk-context=0",
                "--submodule=short",
                "--ignore-submodules=dirty",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--full-index",
                rename_flag,
                "--src-prefix=a/",
                "--dst-prefix=b/",
            ];
            if staged {
                args.push("--cached");
                args.push("--diff-filter=u");
            }
            let mut cmd = crate::path_security::safe_git_command(work_dir)?;
            cmd.args(&args);
            if !scoped_unstaged_paths.is_empty() {
                cmd.arg("--");
                for clean in &scoped_unstaged_paths {
                    cmd.arg(clean.as_os_str());
                }
            }
            let output = run_command_cancellable(&mut cmd, cancel)?;
            if !output.status.success() {
                let stderr =
                    tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&output.stderr))
                        .into_owned();
                return Err(TigError::Git(format!("git diff failed: {}", stderr.trim())));
            }

            let files = if output.stdout.iter().all(u8::is_ascii_whitespace) {
                // `parse_unified_diff_bytes` synthesizes a placeholder entry for empty
                // input so single-file callers always get a `FileDiff`. For a
                // whole section that placeholder would be a phantom file.
                Vec::new()
            } else {
                // Exclude unmerged combined diffs (`diff --cc` / `* Unmerged path `) from
                // `Staged` and `Unstaged` section views; conflicts belong under `Unmerged`.
                parse_unified_diff_bytes_inner(
                    &output.stdout,
                    b"",
                    &FileChangeStatus::Modified,
                    false,
                )
            };

            let kind = if staged {
                crate::diff::SyntheticDiffKind::StagedSection
            } else {
                crate::diff::SyntheticDiffKind::UnstagedSection
            };
            Ok(wrap_status_diff(kind, files))
        }
    }
}

/// Packages one or more [`FileDiff`] items into a [`CommitDiff`] structure for [`DiffView`].
fn wrap_status_diff(kind: crate::diff::SyntheticDiffKind, files: Vec<FileDiff>) -> CommitDiff {
    let mut additions = 0;
    let mut deletions = 0;
    let mut unique_paths = std::collections::HashSet::with_capacity(files.len());
    for f in &files {
        additions += f.additions;
        deletions += f.deletions;
        unique_paths.insert(f.raw_path_bytes());
    }
    let files_changed = unique_paths.len();

    let title = kind.canonical_title();
    CommitDiff {
        commit_id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
        parent_ids: Vec::new(),
        author_name: Arc::from("Working Tree"),
        author_email: Arc::from("worktree@local"),
        author_date: String::new(),
        committer_name: Arc::from("Working Tree"),
        committer_email: Arc::from("worktree@local"),
        committer_date: String::new(),
        title: Arc::from(title),
        body: None,
        stats: DiffSummaryStats {
            files_changed,
            insertions: additions,
            deletions,
        },
        files,
        is_shallow: false,
        synthetic_kind: Some(kind),
    }
}

fn sanitize_header_path_bytes(raw: &[u8]) -> String {
    let unquoted = crate::patch::unquote_c_path_bytes(raw, false);
    tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&unquoted)).into_owned()
}

/// Parses unified diff output into a list of [`FileDiff`] entries (UTF-8 convenience wrapper).
#[cfg(test)]
pub(crate) fn parse_unified_diff(
    diff_text: &str,
    default_path: &str,
    default_status: &FileChangeStatus,
) -> Vec<FileDiff> {
    parse_unified_diff_bytes(
        diff_text.as_bytes(),
        default_path.as_bytes(),
        default_status,
    )
}

/// Extracts the destination (`b/...`) path bytes from the portion of a `diff --git `
/// header line following `"diff --git "`, handling both C-quoted paths and unquoted paths
/// containing embedded `" b/"` substrings.
fn parse_diff_git_b_path(rest: &[u8]) -> Option<Vec<u8>> {
    if rest.starts_with(b"\"") {
        // First token is C-quoted (`"a/..."`); scan to its closing unescaped quote.
        let mut i = 1usize;
        let mut escaped = false;
        let mut end_a = None;
        while i < rest.len() {
            let b = rest[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                end_a = Some(i);
                break;
            }
            i += 1;
        }
        let close_a = end_a?;
        let after_a = rest.get(close_a + 1..)?.strip_prefix(b" ")?;
        if after_a.starts_with(b"\"b/") {
            return Some(crate::patch::unquote_c_path_bytes(after_a, true));
        }
        if let Some(stripped) = after_a.strip_prefix(b"b/") {
            return Some(crate::patch::unquote_c_path_bytes(stripped, false));
        }
        return None;
    }

    if let Some(after_a_prefix) = rest.strip_prefix(b"a/") {
        // Common non-rename case: `a/<P> b/<P>` — exact midpoint match disambiguates
        // paths that literally contain `" b/"`.
        if rest.len() >= 5 && (rest.len() - 5).is_multiple_of(2) {
            let half = (rest.len() - 5) / 2;
            if rest.get(2 + half..5 + half) == Some(b" b/") && rest[2..2 + half] == rest[5 + half..]
            {
                return Some(crate::patch::unquote_c_path_bytes(&rest[5 + half..], false));
            }
        }
        // Unquoted `a/...` followed by C-quoted `"b/..."`: unquoted `a/...` cannot
        // contain `"`, so the first ` "b/` boundary is exact.
        if rest.ends_with(b"\"")
            && let Some(pos) = after_a_prefix.windows(4).position(|w| w == b" \"b/")
        {
            return Some(crate::patch::unquote_c_path_bytes(
                &after_a_prefix[pos + 1..],
                true,
            ));
        }
    }

    if let Some(pos) = rest.windows(4).rposition(|w| w == b" \"b/") {
        Some(crate::patch::unquote_c_path_bytes(&rest[pos + 1..], true))
    } else {
        rest.windows(3)
            .rposition(|w| w == b" b/")
            .map(|pos| crate::patch::unquote_c_path_bytes(&rest[pos + 3..], false))
    }
}

/// Parses raw unified diff bytes into a list of [`FileDiff`] entries while recording raw hunk line bytes.
#[cfg(test)]
pub(crate) fn parse_unified_diff_bytes(
    diff_bytes: &[u8],
    default_path_bytes: &[u8],
    default_status: &FileChangeStatus,
) -> Vec<FileDiff> {
    parse_unified_diff_bytes_inner(diff_bytes, default_path_bytes, default_status, true)
}

fn parse_unified_diff_bytes_inner(
    diff_bytes: &[u8],
    default_path_bytes: &[u8],
    default_status: &FileChangeStatus,
    include_combined: bool,
) -> Vec<FileDiff> {
    enum HeaderAction {
        Unified(Option<Vec<u8>>),
        Combined { path: Vec<u8>, is_placeholder: bool },
        SkipCombined,
    }

    let mut files = Vec::new();
    let mut current_hunks = Vec::new();
    let default_path =
        tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(default_path_bytes))
            .into_owned();
    let mut current_raw_path = default_path_bytes.to_vec();
    let mut current_raw_old_path: Option<Box<[u8]>> = None;
    let mut current_minus_raw: Option<Vec<u8>> = None;
    let mut current_path = default_path;
    let mut current_status = default_status.clone();
    let mut current_old_id: Option<ObjectId> = None;
    let mut current_new_id: Option<ObjectId> = None;
    let mut current_old_mode: Option<u32> = None;
    let mut current_new_mode: Option<u32> = None;
    let mut current_similarity: u32 = 100;
    let mut is_binary = false;
    let mut in_hunk = false;
    let mut combined_prefix_cols: usize = 0;
    let mut skipping_combined = false;
    let mut current_is_unmerged_placeholder = false;
    let mut skipped_unmerged_paths: std::collections::HashSet<Vec<u8>> =
        std::collections::HashSet::new();
    let mut has_file = false;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut kept_lines = 0usize;
    let mut truncated_on_header = false;
    let mut truncated_mid_file = false;

    // Split strictly on b'\n' so trailing b'\r' on CRLF hunk lines is preserved verbatim.
    // Enforce `MAX_STATUS_DIFF_LINES` on non-skipped lines so skipped combined diffs (e.g. a
    // large conflicted `Cargo.lock` ahead of real unstaged edits) cannot starve real entries.
    let trimmed_diff = diff_bytes.strip_suffix(b"\n").unwrap_or(diff_bytes);
    for raw_line in trimmed_diff.split(|&b| b == b'\n') {
        let header_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let header_action: Option<HeaderAction> =
            if let Some(rest) = header_bytes.strip_prefix(b"diff --git ") {
                let parsed = parse_diff_git_b_path(rest);
                if !include_combined
                    && let Some(ref p) = parsed
                    && skipped_unmerged_paths.contains(p)
                {
                    // For `UD`/`AU` conflicts modified in the worktree, C Git emits
                    // `* Unmerged path <p>` immediately followed by `diff --git a/<p> b/<p>`.
                    // Suppress the follow-up unified diff from `Staged`/`Unstaged` sections.
                    Some(HeaderAction::SkipCombined)
                } else {
                    Some(HeaderAction::Unified(parsed))
                }
            } else if let Some(rest) = header_bytes
                .strip_prefix(b"diff --cc ")
                .or_else(|| header_bytes.strip_prefix(b"diff --combined "))
            {
                if include_combined {
                    Some(HeaderAction::Combined {
                        path: crate::patch::unquote_c_path_bytes(rest, false),
                        is_placeholder: false,
                    })
                } else {
                    Some(HeaderAction::SkipCombined)
                }
            } else if let Some(rest) = header_bytes.strip_prefix(b"* Unmerged path ") {
                // C Git emits `* Unmerged path <raw>` verbatim without C-quoting regardless of
                // `core.quotePath`, so do not run `unquote_c_path_bytes` (which splits on `\t`
                // and strips surrounding quotes).
                if include_combined {
                    Some(HeaderAction::Combined {
                        path: rest.to_vec(),
                        is_placeholder: true,
                    })
                } else {
                    skipped_unmerged_paths.insert(rest.to_vec());
                    Some(HeaderAction::SkipCombined)
                }
            } else {
                None
            };

        if let Some(action) = header_action {
            // When C Git prints `* Unmerged path <p>` followed immediately by `diff --git a/<p> b/<p>`
            // (for `UD`/`AU` conflicts edited in the worktree), fold them into a single `FileDiff`
            // instead of emitting a duplicate empty placeholder before the real diff.
            let replaces_empty_placeholder = matches!(
                action,
                HeaderAction::Unified(Some(ref p))
                    if has_file
                        && current_is_unmerged_placeholder
                        && current_hunks.is_empty()
                        && current_hunk.is_none()
                        && !is_binary
                        && current_raw_path == *p
            );
            if !replaces_empty_placeholder {
                if let Some(hunk) = current_hunk.take() {
                    current_hunks.push(hunk);
                }
                if has_file {
                    let additions = current_hunks
                        .iter()
                        .map(|h: &DiffHunk| {
                            h.lines
                                .iter()
                                .filter(|l| l.kind == DiffLineKind::Add)
                                .count()
                        })
                        .sum();
                    let deletions = current_hunks
                        .iter()
                        .map(|h: &DiffHunk| {
                            h.lines
                                .iter()
                                .filter(|l| l.kind == DiffLineKind::Remove)
                                .count()
                        })
                        .sum();

                    let raw_path = (current_raw_path.as_slice() != current_path.as_bytes())
                        .then(|| current_raw_path.clone().into_boxed_slice());

                    files.push(FileDiff {
                        path: current_path.clone(),
                        raw_path,
                        raw_old_path: current_raw_old_path.take(),
                        status: current_status.clone(),
                        old_id: current_old_id.take(),
                        new_id: current_new_id.take(),
                        old_mode: current_old_mode.take(),
                        new_mode: current_new_mode.take(),
                        is_binary,
                        is_generated: false,
                        additions,
                        deletions,
                        hunks: std::mem::take(&mut current_hunks),
                    });
                }
            }
            current_raw_old_path = None;
            current_minus_raw = None;
            current_status = default_status.clone();
            current_old_id = None;
            current_new_id = None;
            current_old_mode = None;
            current_new_mode = None;
            current_similarity = 100;
            in_hunk = false;
            combined_prefix_cols = 0;
            is_binary = false;
            match action {
                HeaderAction::SkipCombined => {
                    has_file = false;
                    skipping_combined = true;
                    current_is_unmerged_placeholder = false;
                }
                HeaderAction::Unified(parsed_path_opt) => {
                    kept_lines += 1;
                    if kept_lines >= MAX_STATUS_DIFF_LINES {
                        has_file = false;
                        truncated_on_header = true;
                        break;
                    }
                    has_file = true;
                    skipping_combined = false;
                    current_is_unmerged_placeholder = false;
                    if let Some(parsed_b) = parsed_path_opt {
                        current_raw_path.clone_from(&parsed_b);
                        current_path = tigrs_core::ansi::strip_control_chars(
                            &String::from_utf8_lossy(&parsed_b),
                        )
                        .into_owned();
                    }
                }
                HeaderAction::Combined {
                    path: parsed_b,
                    is_placeholder,
                } => {
                    kept_lines += 1;
                    if kept_lines >= MAX_STATUS_DIFF_LINES {
                        has_file = false;
                        truncated_on_header = true;
                        break;
                    }
                    has_file = true;
                    skipping_combined = false;
                    current_is_unmerged_placeholder = is_placeholder;
                    current_raw_path.clone_from(&parsed_b);
                    current_path =
                        tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&parsed_b))
                            .into_owned();
                }
            }
        } else if skipping_combined {
            // Skip combined/unmerged sections when parsing Staged or Unstaged diffs.
        } else {
            kept_lines += 1;
            if kept_lines > MAX_STATUS_DIFF_LINES {
                truncated_mid_file = true;
                break;
            }
            if !in_hunk && let Some(mode_bytes) = header_bytes.strip_prefix(b"new file mode ") {
                current_status = FileChangeStatus::Added;
                current_new_mode = std::str::from_utf8(mode_bytes)
                    .ok()
                    .and_then(|s| u32::from_str_radix(s.trim(), 8).ok());
            } else if !in_hunk
                && let Some(mode_bytes) = header_bytes.strip_prefix(b"deleted file mode ")
            {
                current_status = FileChangeStatus::Deleted;
                current_old_mode = std::str::from_utf8(mode_bytes)
                    .ok()
                    .and_then(|s| u32::from_str_radix(s.trim(), 8).ok());
            } else if !in_hunk && let Some(mode_bytes) = header_bytes.strip_prefix(b"old mode ") {
                current_old_mode = std::str::from_utf8(mode_bytes)
                    .ok()
                    .and_then(|s| u32::from_str_radix(s.trim(), 8).ok());
            } else if !in_hunk && let Some(mode_bytes) = header_bytes.strip_prefix(b"new mode ") {
                current_new_mode = std::str::from_utf8(mode_bytes)
                    .ok()
                    .and_then(|s| u32::from_str_radix(s.trim(), 8).ok());
            } else if !in_hunk
                && let Some(sim_bytes) = header_bytes.strip_prefix(b"similarity index ")
            {
                if let Some(pct_str) = std::str::from_utf8(sim_bytes)
                    .ok()
                    .and_then(|s| s.trim().strip_suffix('%'))
                    && let Ok(pct) = pct_str.parse::<u32>()
                {
                    current_similarity = pct;
                }
            } else if !in_hunk && let Some(src) = header_bytes.strip_prefix(b"rename from ") {
                let raw_src = crate::patch::unquote_c_path_bytes(src, false);
                let safe_src = sanitize_header_path_bytes(src);
                current_raw_old_path =
                    (raw_src.as_slice() != safe_src.as_bytes()).then(|| raw_src.into_boxed_slice());
                current_status = FileChangeStatus::Renamed {
                    source_path: safe_src,
                    similarity_pct: current_similarity,
                };
            } else if !in_hunk && let Some(dest) = header_bytes.strip_prefix(b"rename to ") {
                current_raw_path = crate::patch::unquote_c_path_bytes(dest, false);
                current_path = sanitize_header_path_bytes(dest);
                if let FileChangeStatus::Renamed { similarity_pct, .. } = &mut current_status {
                    *similarity_pct = current_similarity;
                } else {
                    current_status = FileChangeStatus::Renamed {
                        source_path: String::new(),
                        similarity_pct: current_similarity,
                    };
                }
            } else if !in_hunk && let Some(src) = header_bytes.strip_prefix(b"copy from ") {
                let raw_src = crate::patch::unquote_c_path_bytes(src, false);
                let safe_src = sanitize_header_path_bytes(src);
                current_raw_old_path =
                    (raw_src.as_slice() != safe_src.as_bytes()).then(|| raw_src.into_boxed_slice());
                current_status = FileChangeStatus::Copied {
                    source_path: safe_src,
                    similarity_pct: current_similarity,
                };
            } else if !in_hunk && let Some(dest) = header_bytes.strip_prefix(b"copy to ") {
                current_raw_path = crate::patch::unquote_c_path_bytes(dest, false);
                current_path = sanitize_header_path_bytes(dest);
                if let FileChangeStatus::Copied { similarity_pct, .. } = &mut current_status {
                    *similarity_pct = current_similarity;
                } else {
                    current_status = FileChangeStatus::Copied {
                        source_path: String::new(),
                        similarity_pct: current_similarity,
                    };
                }
            } else if !in_hunk && let Some(idx_bytes) = header_bytes.strip_prefix(b"index ") {
                if let Ok(idx_str) = std::str::from_utf8(idx_bytes) {
                    let mut parts = idx_str.split_whitespace();
                    if let Some(range_str) = parts.next()
                        && let Some((old_hex, new_hex)) = range_str.split_once("..")
                    {
                        current_old_id = ObjectId::from_hex(old_hex.as_bytes())
                            .ok()
                            .filter(|oid| !oid.is_null());
                        current_new_id = ObjectId::from_hex(new_hex.as_bytes())
                            .ok()
                            .filter(|oid| !oid.is_null());
                    }
                    if let Some(mode_str) = parts.next()
                        && let Ok(mode) = u32::from_str_radix(mode_str, 8)
                    {
                        if current_old_mode.is_none() && current_status != FileChangeStatus::Added {
                            current_old_mode = Some(mode);
                        }
                        if current_new_mode.is_none() && current_status != FileChangeStatus::Deleted
                        {
                            current_new_mode = Some(mode);
                        }
                    }
                }
            } else if !in_hunk && let Some(plus_rest) = header_bytes.strip_prefix(b"+++ ") {
                let unquoted = crate::patch::unquote_c_path_bytes(plus_rest, true);
                if unquoted != b"/dev/null" {
                    current_raw_path.clone_from(&unquoted);
                    current_path =
                        tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&unquoted))
                            .into_owned();
                } else if let Some(ref minus_raw) = current_minus_raw {
                    current_raw_path.clone_from(minus_raw);
                    current_path =
                        tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(minus_raw))
                            .into_owned();
                }
            } else if !in_hunk && header_bytes.starts_with(b"Binary files ") {
                is_binary = true;
            } else if !in_hunk && let Some(minus_rest) = header_bytes.strip_prefix(b"--- ") {
                let unquoted = crate::patch::unquote_c_path_bytes(minus_rest, true);
                if unquoted != b"/dev/null" {
                    current_minus_raw = Some(unquoted);
                }
            } else if !in_hunk && let Some(mode_bytes) = header_bytes.strip_prefix(b"mode ") {
                // Combined diff mode header, e.g. `mode 100644,100644..100644`.
                if let Ok(mode_str) = std::str::from_utf8(mode_bytes)
                    && let Some((old_modes, new_mode_str)) = mode_str.trim().split_once("..")
                {
                    if let Some(first_old) = old_modes.split(',').next()
                        && let Ok(mode) = u32::from_str_radix(first_old, 8)
                    {
                        current_old_mode = Some(mode);
                    }
                    if let Ok(mode) = u32::from_str_radix(new_mode_str, 8) {
                        current_new_mode = Some(mode);
                    }
                }
            } else if header_bytes.starts_with(b"@@ ") {
                if let Some(hunk) = current_hunk.take() {
                    current_hunks.push(hunk);
                }
                in_hunk = true;
                combined_prefix_cols = 1;
                let header_str = String::from_utf8_lossy(header_bytes);
                if let Some(hunk) = parse_hunk_header(&header_str) {
                    current_hunk = Some(hunk);
                }
            } else if let Some((prefix_cols, hunk)) = parse_combined_hunk_header_bytes(header_bytes)
            {
                if let Some(prev) = current_hunk.take() {
                    current_hunks.push(prev);
                }
                in_hunk = true;
                combined_prefix_cols = prefix_cols;
                current_hunk = Some(hunk);
            } else if in_hunk && let Some(ref mut hunk) = current_hunk {
                if header_bytes.starts_with(b"\\ No newline at end of file") {
                    if let Some(last) = hunk.lines.last_mut() {
                        last.no_newline_at_eof = true;
                    }
                } else if combined_prefix_cols >= 2 {
                    if raw_line.len() >= combined_prefix_cols
                        && raw_line[..combined_prefix_cols]
                            .iter()
                            .all(|&b| matches!(b, b' ' | b'+' | b'-'))
                    {
                        let prefix = &raw_line[..combined_prefix_cols];
                        let raw_rest = &raw_line[combined_prefix_cols..];
                        let kind = if prefix.contains(&b'+') {
                            DiffLineKind::Add
                        } else if prefix.contains(&b'-') {
                            DiffLineKind::Remove
                        } else {
                            DiffLineKind::Context
                        };
                        let text = String::from_utf8_lossy(raw_rest);
                        let content = sanitize_diff_line_preserving_cr(&text);
                        let line_idx = hunk.lines.len();
                        hunk.record_raw_line(line_idx, &content, raw_rest);
                        hunk.lines.push(HunkLine {
                            kind,
                            content,
                            no_newline_at_eof: false,
                        });
                    } else if raw_line.iter().all(|&b| b == b' ' || b == b'\r') {
                        let raw_rest: &[u8] = if raw_line.ends_with(b"\r") {
                            b"\r"
                        } else {
                            b""
                        };
                        let text = String::from_utf8_lossy(raw_rest);
                        let content = sanitize_diff_line_preserving_cr(&text);
                        let line_idx = hunk.lines.len();
                        hunk.record_raw_line(line_idx, &content, raw_rest);
                        hunk.lines.push(HunkLine {
                            kind: DiffLineKind::Context,
                            content,
                            no_newline_at_eof: false,
                        });
                    }
                } else if let Some(raw_rest) = raw_line.strip_prefix(b"+") {
                    let text = String::from_utf8_lossy(raw_rest);
                    let content = sanitize_diff_line_preserving_cr(&text);
                    let line_idx = hunk.lines.len();
                    hunk.record_raw_line(line_idx, &content, raw_rest);
                    hunk.lines.push(HunkLine {
                        kind: DiffLineKind::Add,
                        content,
                        no_newline_at_eof: false,
                    });
                } else if let Some(raw_rest) = raw_line.strip_prefix(b"-") {
                    let text = String::from_utf8_lossy(raw_rest);
                    let content = sanitize_diff_line_preserving_cr(&text);
                    let line_idx = hunk.lines.len();
                    hunk.record_raw_line(line_idx, &content, raw_rest);
                    hunk.lines.push(HunkLine {
                        kind: DiffLineKind::Remove,
                        content,
                        no_newline_at_eof: false,
                    });
                } else if let Some(raw_rest) = raw_line.strip_prefix(b" ") {
                    let text = String::from_utf8_lossy(raw_rest);
                    let content = sanitize_diff_line_preserving_cr(&text);
                    let line_idx = hunk.lines.len();
                    hunk.record_raw_line(line_idx, &content, raw_rest);
                    hunk.lines.push(HunkLine {
                        kind: DiffLineKind::Context,
                        content,
                        no_newline_at_eof: false,
                    });
                } else if raw_line.is_empty() || raw_line == b"\r" {
                    let text = String::from_utf8_lossy(raw_line);
                    let content = sanitize_diff_line_preserving_cr(&text);
                    let line_idx = hunk.lines.len();
                    hunk.record_raw_line(line_idx, &content, raw_line);
                    hunk.lines.push(HunkLine {
                        kind: DiffLineKind::Context,
                        content,
                        no_newline_at_eof: false,
                    });
                }
            }
        }
    }

    if let Some(mut hunk) = current_hunk.take() {
        // Normalize the trailing unified hunk so diffs truncated mid-hunk (by
        // `MAX_STATUS_DIFF_LINES` or `MAX_STATUS_DIFF_OUTPUT_BYTES`) never retain
        // stale `old_len`/`new_len` counts or empty headers that `git apply` rejects.
        if combined_prefix_cols <= 1 {
            if !hunk.lines.is_empty() {
                hunk.old_len = u32::try_from(
                    hunk.lines
                        .iter()
                        .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Remove))
                        .count(),
                )
                .unwrap_or(u32::MAX);
                hunk.new_len = u32::try_from(
                    hunk.lines
                        .iter()
                        .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Add))
                        .count(),
                )
                .unwrap_or(u32::MAX);
                current_hunks.push(hunk);
            }
        } else if !hunk.lines.is_empty() {
            current_hunks.push(hunk);
        }
    }
    let drop_truncated_stub = truncated_on_header
        || (truncated_mid_file
            && current_hunks.is_empty()
            && !is_binary
            && !current_is_unmerged_placeholder);
    if !drop_truncated_stub
        && (has_file
            || !current_hunks.is_empty()
            || is_binary
            || (files.is_empty() && !default_path_bytes.is_empty()))
    {
        let additions = current_hunks
            .iter()
            .map(|h: &DiffHunk| {
                h.lines
                    .iter()
                    .filter(|l| l.kind == DiffLineKind::Add)
                    .count()
            })
            .sum();
        let deletions = current_hunks
            .iter()
            .map(|h: &DiffHunk| {
                h.lines
                    .iter()
                    .filter(|l| l.kind == DiffLineKind::Remove)
                    .count()
            })
            .sum();

        let raw_path = (current_raw_path.as_slice() != current_path.as_bytes())
            .then(|| current_raw_path.into_boxed_slice());

        files.push(FileDiff {
            path: current_path,
            raw_path,
            raw_old_path: current_raw_old_path,
            status: current_status,
            old_id: current_old_id,
            new_id: current_new_id,
            old_mode: current_old_mode,
            new_mode: current_new_mode,
            is_binary,
            is_generated: false,
            additions,
            deletions,
            hunks: current_hunks,
        });
    }

    files
}

/// Parses a combined diff hunk header such as `@@@ -1,3 -1,3 +1,7 @@@ optional context`,
/// returning `(parent_prefix_cols, DiffHunk)`.
fn parse_combined_hunk_header_bytes(header_bytes: &[u8]) -> Option<(usize, DiffHunk)> {
    let at_count = header_bytes.iter().take_while(|&&b| b == b'@').count();
    if at_count < 3 || header_bytes.get(at_count) != Some(&b' ') {
        return None;
    }
    let line = String::from_utf8_lossy(header_bytes);
    let after_open = &line[at_count + 1..];
    let closing = format!(" {}", "@".repeat(at_count));
    let close_idx = after_open.find(&closing)?;
    let ranges_part = after_open[..close_idx].trim();
    let func_raw = after_open[close_idx + closing.len()..].trim();
    let func_context = if func_raw.is_empty() {
        None
    } else {
        Some(tigrs_core::ansi::strip_control_chars(func_raw).into_owned())
    };

    let mut first_old: Option<(u32, u32)> = None;
    let mut new_range: Option<(u32, u32)> = None;
    for tok in ranges_part.split_whitespace() {
        if let Some(old_str) = tok.strip_prefix('-') {
            if first_old.is_none() {
                first_old = parse_range(old_str);
            }
        } else if let Some(new_str) = tok.strip_prefix('+') {
            new_range = parse_range(new_str);
        }
    }
    let (raw_old_start, old_len) = first_old?;
    let (raw_new_start, new_len) = new_range?;
    let old_start = if old_len == 0 && raw_old_start > 0 {
        raw_old_start.saturating_add(1)
    } else {
        raw_old_start
    };
    let new_start = if new_len == 0 && raw_new_start > 0 {
        raw_new_start.saturating_add(1)
    } else {
        raw_new_start
    };

    Some((
        at_count - 1,
        DiffHunk {
            old_start,
            old_len,
            new_start,
            new_len,
            func_context,
            lines: Vec::new(),
            raw_lines: Vec::new(),
        },
    ))
}

/// Parses a hunk header line like `@@ -1,5 +1,6 @@ optional context`.
fn parse_hunk_header(line: &str) -> Option<DiffHunk> {
    let trimmed = line.strip_prefix("@@ -")?;
    let at_idx = trimmed.find(" @@")?;
    let ranges_part = &trimmed[..at_idx];
    let func_context = trimmed[at_idx + 3..].trim();
    let func_context = if func_context.is_empty() {
        None
    } else {
        Some(tigrs_core::ansi::strip_control_chars(func_context).into_owned())
    };

    let mut parts = ranges_part.split(' ');
    let old_part = parts.next()?;
    let new_part = parts.next()?.strip_prefix('+')?;

    let (raw_old_start, old_len) = parse_range(old_part)?;
    let (raw_new_start, new_len) = parse_range(new_part)?;
    // Git anchors non-zero empty ranges (`len == 0`) to the line before the
    // insertion/deletion point (`-5,0` after line 5). `patch::range` decrements
    // `start` for `len == 0` to match `gix`'s convention, so convert non-zero
    // anchors once here to prevent double-decrementing (`-5,0` -> `-4,0`),
    // while keeping whole-file `0,0` unchanged for `stage.rs` add/delete checks.
    let old_start = if old_len == 0 && raw_old_start > 0 {
        raw_old_start.saturating_add(1)
    } else {
        raw_old_start
    };
    let new_start = if new_len == 0 && raw_new_start > 0 {
        raw_new_start.saturating_add(1)
    } else {
        raw_new_start
    };

    Some(DiffHunk {
        old_start,
        old_len,
        new_start,
        new_len,
        func_context,
        lines: Vec::new(),
        raw_lines: Vec::new(),
    })
}

/// Parses a `start,len` or `start` range.
fn parse_range(s: &str) -> Option<(u32, u32)> {
    if let Some((start, len)) = s.split_once(',') {
        Some((start.parse().ok()?, len.parse().ok()?))
    } else {
        Some((s.parse().ok()?, 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_porcelain_v2_ordinary_and_untracked() {
        let input = b"1 .M N... 100644 100644 100644 93aee31 93aee31 src/lib.rs\0\
                      1 M. N... 100644 100644 100644 93aee31 93aee31 src/staged.rs\0\
                      1 MM N... 100644 100644 100644 93aee31 93aee31 src/both.rs\0\
                      ? untracked_file.txt\0";

        let (staged, unstaged, untracked, unmerged) = parse_porcelain_v2(input);

        assert_eq!(staged.len(), 2);
        assert_eq!(staged[0].path, "src/staged.rs");
        assert_eq!(staged[0].status_code, 'M');
        assert_eq!(staged[1].path, "src/both.rs");
        assert_eq!(staged[1].status_code, 'M');

        assert_eq!(unstaged.len(), 2);
        assert_eq!(unstaged[0].path, "src/lib.rs");
        assert_eq!(unstaged[0].status_code, 'M');
        assert_eq!(unstaged[1].path, "src/both.rs");
        assert_eq!(unstaged[1].status_code, 'M');

        assert_eq!(untracked.len(), 1);
        assert_eq!(untracked[0].path, "untracked_file.txt");
        assert_eq!(untracked[0].status_code, '?');

        assert!(unmerged.is_empty());
    }

    #[test]
    fn test_parse_porcelain_v2_renamed() {
        let input =
            b"2 R. N... 100644 100644 100644 93aee31 93aee31 R100 new_name.rs\0old_name.rs\0";
        let (staged, unstaged, untracked, unmerged) = parse_porcelain_v2(input);

        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].path, "new_name.rs");
        assert_eq!(staged[0].status_code, 'R');
        assert_eq!(staged[0].old_path.as_deref(), Some("old_name.rs"));

        assert!(unstaged.is_empty());
        assert!(untracked.is_empty());
        assert!(unmerged.is_empty());
    }

    #[test]
    fn test_parse_porcelain_v2_with_spaces_in_path() {
        let input = b"1 .M N... 100644 100644 100644 93aee31 93aee31 a path with spaces.txt\0\
                      ? another path with spaces.txt\0";
        let (staged, unstaged, untracked, _) = parse_porcelain_v2(input);

        assert!(staged.is_empty());
        assert_eq!(unstaged.len(), 1);
        assert_eq!(unstaged[0].path, "a path with spaces.txt");
        assert_eq!(untracked.len(), 1);
        assert_eq!(untracked[0].path, "another path with spaces.txt");
    }

    #[test]
    fn test_parse_unified_diff_hunk() {
        let diff = r"diff --git a/foo.rs b/foo.rs
index 1234567..89abcde 100644
--- a/foo.rs
+++ b/foo.rs
@@ -1,2 +1,3 @@ fn main()
 line1
+line2
 line3
\ No newline at end of file
";

        let files = parse_unified_diff(diff, "foo.rs", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "foo.rs");
        assert_eq!(files[0].hunks.len(), 1);

        let hunk = &files[0].hunks[0];
        assert_eq!(hunk.old_start, 1);
        assert_eq!(hunk.old_len, 2);
        assert_eq!(hunk.new_start, 1);
        assert_eq!(hunk.new_len, 3);
        assert_eq!(hunk.func_context.as_deref(), Some("fn main()"));
        assert_eq!(hunk.lines.len(), 3);
        assert_eq!(hunk.lines[0].kind, DiffLineKind::Context);
        assert_eq!(hunk.lines[1].kind, DiffLineKind::Add);
        assert_eq!(hunk.lines[2].kind, DiffLineKind::Context);
        assert!(hunk.lines[2].no_newline_at_eof);
    }

    #[test]
    fn test_scan_status_real_repo_and_diffs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path();

        let run = |args: &[&str]| {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("git status");
            assert!(st.success());
        };

        run(&["init"]);
        run(&["config", "user.name", "Tester"]);
        run(&["config", "user.email", "tester@test.com"]);

        // 1. Base commit with tracked.txt
        std::fs::write(path.join("tracked.txt"), "line 1\nline 2\n").expect("write");
        run(&["add", "tracked.txt"]);
        run(&["commit", "-m", "initial"]);

        // 2. Modify tracked.txt (unstaged)
        std::fs::write(path.join("tracked.txt"), "line 1\nline 2 modified\n").expect("write");

        // 3. Add staged.txt (staged)
        std::fs::write(path.join("staged.txt"), "new file content\n").expect("write");
        run(&["add", "staged.txt"]);

        // 4. Add untracked.txt (untracked)
        std::fs::write(path.join("untracked.txt"), "hello untracked\n").expect("write");

        let engine = crate::GitEngine::open(Some(path)).expect("open engine");
        let (_src, token) = CancellationToken::new();

        let report = engine.load_status(&token).expect("load status");
        assert_eq!(report.staged.len(), 1);
        assert_eq!(report.staged[0].path, "staged.txt");
        assert_eq!(report.staged[0].status_code, 'A');
        assert_eq!(report.staged[0].section, StatusSection::Staged);

        assert_eq!(report.unstaged.len(), 1);
        assert_eq!(report.unstaged[0].path, "tracked.txt");
        assert_eq!(report.unstaged[0].status_code, 'M');
        assert_eq!(report.unstaged[0].section, StatusSection::Unstaged);

        assert_eq!(report.untracked.len(), 1);
        assert_eq!(report.untracked[0].path, "untracked.txt");
        assert_eq!(report.untracked[0].status_code, '?');
        assert_eq!(report.untracked[0].section, StatusSection::Untracked);

        assert_eq!(report.total_count(), 3);
        assert!(!report.is_empty());

        // Test diff computation for each section
        let staged_diff = engine
            .compute_status_item_diff(&report.staged[0])
            .expect("staged diff");
        assert_eq!(staged_diff.files.len(), 1);
        assert_eq!(staged_diff.files[0].path, "staged.txt");

        let unstaged_diff = engine
            .compute_status_item_diff(&report.unstaged[0])
            .expect("unstaged diff");
        assert_eq!(unstaged_diff.files.len(), 1);
        assert_eq!(unstaged_diff.files[0].path, "tracked.txt");

        let untracked_diff = engine
            .compute_status_item_diff(&report.untracked[0])
            .expect("untracked diff");
        assert_eq!(untracked_diff.files.len(), 1);
        assert_eq!(untracked_diff.files[0].path, "untracked.txt");
        assert_eq!(untracked_diff.files[0].status, FileChangeStatus::Added);
        assert_eq!(untracked_diff.files[0].additions, 1);
    }

    #[test]
    fn test_status_section_and_item_descriptions() {
        assert_eq!(StatusSection::Staged.title(), "Changes to be committed");
        assert_eq!(
            StatusSection::Unstaged.title(),
            "Changes not staged for commit"
        );
        assert_eq!(StatusSection::Untracked.title(), "Untracked files");
        assert_eq!(StatusSection::Unmerged.title(), "Unmerged paths");

        let check_desc = |code: char, expected: &str| {
            let item = StatusItem::new(code, StatusSection::Staged, "file.txt", None);
            assert_eq!(item.label(), expected);
        };

        check_desc('M', "modified");
        check_desc('A', "new file");
        check_desc('D', "deleted");
        check_desc('R', "renamed");
        check_desc('C', "copied");
        check_desc('T', "typechange");
        check_desc('U', "unmerged");
        check_desc('?', "untracked");
        check_desc('Z', "modified");
    }

    #[test]
    fn test_parse_porcelain_v2_unmerged_and_edge_cases() {
        // u <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>
        // 10 spaces precede the path
        let input = b"u UU N... 100644 100644 100644 100644 1111111 2222222 3333333 conflict.txt\0\
                      2 RM N... 100644 100644 100644 93aee31 93aee31 R100 dest.txt\0src.txt\0\
                      1 \0\
                      2 \0\
                      u \0\
                      # branch.oid 123456\0";

        let (staged, unstaged, untracked, unmerged) = parse_porcelain_v2(input);
        assert_eq!(unmerged.len(), 1);
        assert_eq!(unmerged[0].path, "conflict.txt");
        assert_eq!(unmerged[0].section, StatusSection::Unmerged);
        assert_eq!(unmerged[0].status_code, 'U');

        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].path, "dest.txt");
        assert_eq!(staged[0].old_path.as_deref(), Some("src.txt"));
        assert_eq!(staged[0].status_code, 'R');

        assert_eq!(unstaged.len(), 1);
        assert_eq!(unstaged[0].path, "dest.txt");
        assert_eq!(unstaged[0].old_path, None);
        assert_eq!(unstaged[0].status_code, 'M');

        assert!(untracked.is_empty());
    }

    #[test]
    fn test_parse_unified_diff_multiple_files_deleted_and_binary() {
        let diff = r"diff --git a/binary.bin b/binary.bin
index 1234567..89abcde 100644
Binary files a/binary.bin and b/binary.bin differ
diff --git a/deleted.txt b/deleted.txt
deleted file mode 100644
index 1234567..0000000
--- a/deleted.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-del1
-del2
";
        let files = parse_unified_diff(diff, "binary.bin", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 2);

        assert_eq!(files[0].path, "binary.bin");
        assert!(files[0].is_binary);

        assert_eq!(files[1].path, "deleted.txt");
        assert_eq!(files[1].status, FileChangeStatus::Deleted);
        assert_eq!(files[1].deletions, 2);
        assert_eq!(files[1].additions, 0);
    }

    #[test]
    fn test_scan_status_gix_pure_files_repo() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path();

        let run = |args: &[&str]| {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("git status");
            assert!(st.success());
        };

        let init_files = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "--ref-format=files"])
            .current_dir(path)
            .status()
            .expect("git init");
        if !init_files.success() {
            run(&["init"]);
        }
        run(&["config", "user.name", "Tester"]);
        run(&["config", "user.email", "tester@test.com"]);

        // Commit initial files
        std::fs::write(path.join("to_modify.txt"), "line 1\n").expect("write");
        std::fs::write(path.join("to_delete.txt"), "line 1\n").expect("write");
        std::fs::write(path.join("unstaged_mod.txt"), "line 1\n").expect("write");
        std::fs::write(path.join("unstaged_del.txt"), "line 1\n").expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);

        // Staged changes:
        // 1. Modify to_modify.txt
        std::fs::write(path.join("to_modify.txt"), "line 1\nline 2\n").expect("write");
        run(&["add", "to_modify.txt"]);

        // 2. Delete to_delete.txt
        run(&["rm", "to_delete.txt"]);

        // 3. Add new staged file
        std::fs::write(path.join("staged_add.txt"), "staged\n").expect("write");
        run(&["add", "staged_add.txt"]);

        // Unstaged changes:
        // 4. Modify unstaged_mod.txt
        std::fs::write(path.join("unstaged_mod.txt"), "modified\n").expect("write");

        // 5. Delete unstaged_del.txt
        std::fs::remove_file(path.join("unstaged_del.txt")).expect("remove");

        // 6. Untracked file
        std::fs::write(path.join("untracked.txt"), "untracked\n").expect("write");

        let repo = gix::open(path).expect("open gix repo");
        let (cancel_src, cancel) = CancellationToken::new();

        let (staged, unstaged, untracked, _unmerged) =
            scan_status_gix(&repo, &cancel).expect("scan_status_gix");

        assert!(
            staged
                .iter()
                .any(|i| i.path == "staged_add.txt" && i.status_code == 'A')
        );
        assert!(
            staged
                .iter()
                .any(|i| i.path == "to_delete.txt" && i.status_code == 'D')
        );
        assert!(
            staged
                .iter()
                .any(|i| i.path == "to_modify.txt" && i.status_code == 'M')
        );

        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "unstaged_mod.txt" && i.status_code == 'M')
        );
        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "unstaged_del.txt" && i.status_code == 'D')
        );

        assert!(
            untracked
                .iter()
                .any(|i| i.path == "untracked.txt" && i.status_code == '?')
        );

        // Test cancellation
        cancel_src.cancel();
        let err = scan_status_gix(&repo, &cancel);
        assert!(err.is_err());
    }

    #[test]
    fn test_status_diff_edge_cases_and_cli_errors() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path();

        let (_src, token) = CancellationToken::new();

        // Calling scan_status_cli on non-git dir should fail
        let err = scan_status_cli(path, &token);
        assert!(err.is_err());

        // Test untracked diff with empty file, binary file, and file with no trailing newline
        std::fs::write(path.join("empty.txt"), b"").expect("write");
        std::fs::write(path.join("binary.bin"), b"hello\0world").expect("write");
        std::fs::write(path.join("no_newline.txt"), b"one line").expect("write");

        let empty_item = StatusItem::new('?', StatusSection::Untracked, "empty.txt", None);
        let bin_item = StatusItem::new('?', StatusSection::Untracked, "binary.bin", None);
        let no_nl_item = StatusItem::new('?', StatusSection::Untracked, "no_newline.txt", None);

        let empty_diff = compute_status_item_diff(path, &empty_item).expect("empty diff");
        assert_eq!(empty_diff.files[0].hunks.len(), 0);

        let bin_diff = compute_status_item_diff(path, &bin_item).expect("bin diff");
        assert!(bin_diff.files[0].is_binary);
        assert_eq!(bin_diff.files[0].hunks.len(), 0);

        let no_nl_diff = compute_status_item_diff(path, &no_nl_item).expect("no nl diff");
        assert_eq!(no_nl_diff.files[0].hunks.len(), 1);
        assert!(no_nl_diff.files[0].hunks[0].lines[0].no_newline_at_eof);

        // Test compute_status_section_diff for Untracked
        let section_diff = compute_status_section_diff(
            path,
            StatusSection::Untracked,
            &[empty_item, bin_item, no_nl_item],
        )
        .expect("section diff");
        assert_eq!(section_diff.files.len(), 3);
        assert_eq!(section_diff.title.as_ref(), "Untracked changes");
    }

    #[test]
    fn test_scan_status_gix_cache_tree_fast_path_and_invalidation() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path();

        let init = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main", "--ref-format=files"])
            .current_dir(path)
            .output()
            .expect("git init");
        if !init.status.success() {
            return;
        }

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("git cmd");
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);

        std::fs::write(path.join("tracked_a.txt"), "alpha\n").unwrap();
        std::fs::write(path.join("tracked_b.txt"), "beta\n").unwrap();
        run(&["add", "tracked_a.txt", "tracked_b.txt"]);
        run(&["commit", "-m", "initial commit"]);

        let repo = gix::open(path).expect("open gix repo");
        let head_tree_id = repo
            .head_commit()
            .expect("head commit")
            .tree_id()
            .expect("tree id")
            .detach();

        // Phase 1: Immediately after `git commit`, `.git/index` has a valid root `cache-tree`
        // matching `HEAD^{tree}`. Modify worktree files without staging: `index_matches_head_tree`
        // must return `true` (fast path taken), and `scan_status_gix` must still report all
        // unstaged modifications/deletions and untracked files while `staged` is empty.
        std::fs::write(path.join("tracked_a.txt"), "alpha modified in worktree\n").unwrap();
        std::fs::remove_file(path.join("tracked_b.txt")).unwrap();
        std::fs::write(path.join("untracked_new.txt"), "untracked\n").unwrap();

        {
            let index = repo.index_or_empty().expect("index");
            assert!(
                index_matches_head_tree(&index, Some(head_tree_id)),
                "Clean index after git commit must take the cache-tree fast path"
            );
        }

        let (_src, cancel) = CancellationToken::new();
        let (staged, unstaged, untracked, _unmerged) =
            scan_status_gix(&repo, &cancel).expect("scan phase 1");
        assert!(
            staged.is_empty(),
            "Fast path must report zero staged items, got: {staged:?}"
        );
        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "tracked_a.txt" && i.status_code == 'M')
        );
        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "tracked_b.txt" && i.status_code == 'D')
        );
        assert!(
            untracked
                .iter()
                .any(|i| i.path == "untracked_new.txt" && i.status_code == '?')
        );

        // Phase 2: `git add -N` (`INTENT_TO_ADD`) must invalidate the `cache-tree` fast path.
        run(&["checkout", "--", "tracked_b.txt"]);
        run(&["add", "-N", "untracked_new.txt"]);
        {
            let repo_reopened = gix::open(path).expect("reopen gix repo");
            let index = repo_reopened.index_or_empty().expect("index");
            assert!(
                !index_matches_head_tree(&index, Some(head_tree_id)),
                "git add -N (INTENT_TO_ADD) must bypass the cache-tree fast path"
            );
        }

        // Phase 3: Staging a modification and then modifying the same file again in the worktree (`MM`)
        // must bypass the fast path and report `tracked_a.txt` in BOTH `staged` and `unstaged`.
        run(&["add", "tracked_a.txt"]);
        std::fs::write(
            path.join("tracked_a.txt"),
            "alpha modified again after staging\n",
        )
        .unwrap();
        let repo_mm = gix::open(path).expect("reopen gix repo for MM");
        {
            let index = repo_mm.index_or_empty().expect("index");
            assert!(
                !index_matches_head_tree(&index, Some(head_tree_id)),
                "Staged modification must invalidate cache-tree fast path"
            );
        }
        let (staged_mm, unstaged_mm, _untracked_mm, _unmerged_mm) =
            scan_status_gix(&repo_mm, &cancel).expect("scan MM");
        assert!(
            staged_mm
                .iter()
                .any(|i| i.path == "tracked_a.txt" && i.status_code == 'M'),
            "Expected tracked_a.txt in staged items, got: {staged_mm:?}"
        );
        assert!(
            unstaged_mm
                .iter()
                .any(|i| i.path == "tracked_a.txt" && i.status_code == 'M'),
            "Expected tracked_a.txt in unstaged items, got: {unstaged_mm:?}"
        );
    }

    #[test]
    fn test_parse_empty_range_hunk_roundtrips_without_double_decrement() {
        // Pure insertion after line 5 (`@@ -5,0 +6 @@`) and pure deletion of line 6 (`@@ -6 +5,0 @@`)
        let ins_diff = "\
diff --git a/lines.txt b/lines.txt
index 1111111..2222222 100644
--- a/lines.txt
+++ b/lines.txt
@@ -5,0 +6 @@
+inserted_after_5
";
        let files = parse_unified_diff(ins_diff, "lines.txt", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].hunks.len(), 1);
        let ins_patch = crate::stage::synthesize_hunk_patch(&files[0], &files[0].hunks[0]);
        assert!(
            ins_patch.contains("@@ -5,0 +6 @@"),
            "parsed empty-range insertion hunk must not double-decrement `-5,0` to `-4,0`, got:\n{ins_patch}"
        );

        let del_diff = "\
diff --git a/lines.txt b/lines.txt
index 2222222..1111111 100644
--- a/lines.txt
+++ b/lines.txt
@@ -6 +5,0 @@
-deleted_line_6
";
        let del_files = parse_unified_diff(del_diff, "lines.txt", &FileChangeStatus::Modified);
        let del_patch = crate::stage::synthesize_hunk_patch(&del_files[0], &del_files[0].hunks[0]);
        assert!(
            del_patch.contains("@@ -6 +5,0 @@"),
            "parsed empty-range deletion hunk must not double-decrement `+5,0` to `+4,0`, got:\n{del_patch}"
        );

        // Whole-file addition (`@@ -0,0 +1,2 @@`) and deletion (`@@ -1,2 +0,0 @@`) must stay `0,0`.
        let add_diff = "\
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+one
+two
";
        let add_files = parse_unified_diff(add_diff, "new.txt", &FileChangeStatus::Added);
        let add_patch = crate::stage::synthesize_hunk_patch(&add_files[0], &add_files[0].hunks[0]);
        assert!(
            add_patch.contains("@@ -0,0 +1,2 @@") && add_patch.contains("--- /dev/null"),
            "new file hunk must preserve -0,0 and /dev/null, got:\n{add_patch}"
        );
    }

    #[test]
    fn test_status_diff_pins_u3_context_despite_diff_context_zero() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("run git");
            assert!(st.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        // Simulate a user having `diff.context = 0` configured.
        run(&["config", "diff.context", "0"]);

        let mut base = String::new();
        let mut modified = String::new();
        for i in 1..=12 {
            use std::fmt::Write as _;
            let _ = writeln!(base, "line {i}");
            if i == 6 {
                let _ = writeln!(modified, "line 6 modified");
            } else {
                let _ = writeln!(modified, "line {i}");
            }
        }
        std::fs::write(path.join("sample.txt"), &base).unwrap();
        run(&["add", "sample.txt"]);
        run(&["commit", "-m", "initial"]);

        std::fs::write(path.join("sample.txt"), &modified).unwrap();

        let item = StatusItem::new('M', StatusSection::Unstaged, "sample.txt", None);
        let cancel = tigrs_core::CancellationToken::none();
        let diff =
            compute_status_item_diff_cancellable(path, &item, &cancel).expect("load unstaged diff");
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].hunks.len(), 1);
        assert_eq!(
            diff.files[0].hunks[0].old_len, 7,
            "subprocess git diff must pin -U3 context (3 above + 1 changed + 3 below = 7)"
        );

        let sec_diff =
            compute_status_section_diff_cancellable(path, StatusSection::Unstaged, &[], &cancel)
                .expect("load section diff");
        assert_eq!(sec_diff.files[0].hunks[0].old_len, 7);
    }

    #[cfg(unix)]
    #[test]
    fn test_untracked_diff_blocks_symlink_dotdot_traversal_via_unnormalized_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let outside = dir.path().join("outside");
        let outside_sub = outside.join("sub");
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&outside_sub).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(outside.join("secret.txt"), "TOP_SECRET_OUTSIDE_DATA\n").unwrap();

        std::os::unix::fs::symlink(&outside_sub, repo.join("link_out")).unwrap();

        // If `status.rs` normalizes `link_out/../secret.txt` -> `secret.txt` only during
        // validation and then discards the normalized path, `repo.join("link_out/../secret.txt")`
        // lets the OS follow `link_out` first and read `outside/secret.txt`!
        let item = StatusItem::new(
            '?',
            StatusSection::Untracked,
            "link_out/../secret.txt",
            None,
        );
        let cancel = tigrs_core::CancellationToken::none();
        let res = compute_status_item_diff_cancellable(&repo, &item, &cancel);
        if let Ok(diff) = res {
            let leaked = diff.files.iter().any(|f| {
                f.hunks.iter().any(|h| {
                    h.lines
                        .iter()
                        .any(|l| l.content.contains("TOP_SECRET_OUTSIDE_DATA"))
                })
            });
            assert!(
                !leaked,
                "untracked item diff must never read outside worktree via symlink + .."
            );
            panic!("expected Security error for repo-supplied path containing `..`");
        }
    }

    #[test]
    fn test_scan_status_cli_expands_untracked_subdirectories_with_uall() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("run git");
            assert!(st.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("README.md"), "hello\n").unwrap();
        run(&["add", "README.md"]);
        run(&["commit", "-m", "initial"]);

        std::fs::create_dir_all(path.join("untracked_dir/nested")).unwrap();
        std::fs::write(path.join("untracked_dir/a.txt"), "a\n").unwrap();
        std::fs::write(path.join("untracked_dir/nested/b.txt"), "b\n").unwrap();

        let (_staged, _unstaged, untracked, _unmerged) =
            scan_status_cli(path, &CancellationToken::none()).expect("scan_status_cli");
        let paths: Vec<&str> = untracked.iter().map(|i| i.path.as_str()).collect();
        assert!(
            paths.contains(&"untracked_dir/a.txt") && paths.contains(&"untracked_dir/nested/b.txt"),
            "Tier-2 scan_status_cli must pass -uall to expand untracked dirs; got {paths:?}"
        );
    }

    #[test]
    fn test_parse_porcelain_v2_staged_rename_plus_unstaged_edit_omits_orig_path_on_unstaged() {
        // Record `2 RM`: staged rename (`old.txt` -> `new.txt`) with an unstaged edit on `new.txt`.
        let input = b"2 RM N... 100644 100644 100644 0000000000000000000000000000000000000001 0000000000000000000000000000000000000002 R100 new.txt\0old.txt\0";
        let (staged, unstaged, untracked, unmerged) = parse_porcelain_v2(input);
        assert!(untracked.is_empty());
        assert!(unmerged.is_empty());
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].status_code, 'R');
        assert_eq!(staged[0].path, "new.txt");
        assert_eq!(staged[0].old_path.as_deref(), Some("old.txt"));

        assert_eq!(unstaged.len(), 1);
        assert_eq!(unstaged[0].status_code, 'M');
        assert_eq!(unstaged[0].path, "new.txt");
        assert_eq!(
            unstaged[0].old_path, None,
            "unstaged modification in `2 RM` must not inherit staged rename orig_path"
        );
    }

    #[test]
    fn test_compute_status_item_diff_preserves_cancelled_error_variant() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("run git");
            assert!(st.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);

        // Create a sizeable diff so `git diff` runs long enough to cancel mid-execution.
        let mut v1 = String::with_capacity(1024 * 1024);
        let mut v2 = String::with_capacity(1024 * 1024);
        for i in 0..30_000usize {
            use std::fmt::Write as _;
            let _ = writeln!(v1, "line_{i:05}_old_content_alpha");
            let _ = writeln!(v2, "line_{i:05}_new_content_beta");
        }
        std::fs::write(path.join("large.txt"), &v1).unwrap();
        run(&["add", "large.txt"]);
        run(&["commit", "-m", "v1"]);

        // Stage v2 for Staged test, and modify again for Unstaged test.
        std::fs::write(path.join("large.txt"), &v2).unwrap();
        run(&["add", "large.txt"]);
        std::fs::write(path.join("large.txt"), &v1).unwrap();

        for section in [StatusSection::Staged, StatusSection::Unstaged] {
            let item = StatusItem::new('M', section, "large.txt", None);
            let mut saw_cancelled = false;
            for delay_ms in [1u64, 2, 5, 10, 20, 40, 0] {
                let (src, token) = tigrs_core::CancellationToken::new();
                let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
                let barrier_bg = std::sync::Arc::clone(&barrier);
                let handle = std::thread::spawn(move || {
                    barrier_bg.wait();
                    if delay_ms > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    }
                    src.cancel();
                });
                barrier.wait();
                let res = compute_status_item_diff_cancellable(path, &item, &token);
                let _ = handle.join();
                match res {
                    Err(TigError::Cancelled) => {
                        saw_cancelled = true;
                        break;
                    }
                    Err(other) => {
                        panic!(
                            "mid-flight cancellation for {section:?} must return TigError::Cancelled, not {other:?}"
                        );
                    }
                    Ok(_) => {}
                }
            }
            assert!(
                saw_cancelled,
                "expected to observe cancellation during {section:?} diff"
            );
        }
    }

    #[test]
    fn test_parse_unified_diff_bytes_handles_embedded_b_slash_and_quoted_paths() {
        // Unquoted path literally containing " b/" on a binary/empty file (no +++ header).
        let unquoted = b"diff --git a/foo b/bar.bin b/foo b/bar.bin\nBinary files a/foo b/bar.bin and b/foo b/bar.bin differ\n";
        let files = parse_unified_diff_bytes(unquoted, b"fallback", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "foo b/bar.bin");
        assert_eq!(files[0].raw_path_bytes(), b"foo b/bar.bin");

        // C-quoted path containing UTF-8 octal escapes AND " b/".
        let quoted = b"diff --git \"a/caf\\303\\251 b/x.bin\" \"b/caf\\303\\251 b/x.bin\"\nBinary files \"a/caf\\303\\251 b/x.bin\" and \"b/caf\\303\\251 b/x.bin\" differ\n";
        let files = parse_unified_diff_bytes(quoted, b"fallback", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "caf\u{00e9} b/x.bin");

        // Deleted file where `+++ /dev/null` falls back to `--- a/...`.
        let deleted = b"diff --git a/dir b/old.txt b/dir b/old.txt\ndeleted file mode 100644\n--- a/dir b/old.txt\t\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n";
        let files = parse_unified_diff_bytes(deleted, b"fallback", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "dir b/old.txt");
    }

    #[test]
    fn test_map_gix_status_err_preserves_wrapped_security_error() {
        use gix::error::ResultExt as _;
        let inner: gix::Error =
            gix::error::Message::new(TigError::Security("blocked FIFO".to_string()).to_string())
                .into();
        let wrapped = Err::<(), gix::Error>(inner)
            .or_raise(|| {
                gix::error::Message::new("Could not determine status for submodule at \"sub\"")
            })
            .unwrap_err();
        assert!(
            !wrapped.to_string().contains("Security error:"),
            "sanity check: plain Display omits inner cause"
        );
        let mapped = map_gix_status_err("status", &wrapped);
        assert!(
            matches!(mapped, TigError::Security(ref msg) if msg.contains("blocked FIFO")),
            "wrapped guard_related_repository Security error must survive map_gix_status_err, got: {mapped:?}"
        );
    }

    #[test]
    fn test_unmerged_conflict_item_and_section_diffs_parse_combined_hunks() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git")
        };

        assert!(run(&["init", "-b", "main"]).status.success());
        assert!(
            run(&["config", "user.name", "Alice Developer"])
                .status
                .success()
        );
        assert!(
            run(&["config", "user.email", "alice@example.com"])
                .status
                .success()
        );

        std::fs::write(path.join("conflict.txt"), "top\nbase\nbottom\n").unwrap();
        std::fs::write(path.join("other.txt"), "unchanged\n").unwrap();
        assert!(run(&["add", "."]).status.success());
        assert!(run(&["commit", "-m", "base"]).status.success());

        assert!(run(&["checkout", "-b", "side"]).status.success());
        std::fs::write(path.join("conflict.txt"), "top\nside-line\nbottom\n").unwrap();
        assert!(run(&["commit", "-am", "side change"]).status.success());

        assert!(run(&["checkout", "main"]).status.success());
        std::fs::write(path.join("conflict.txt"), "top\nmain-line\nbottom\n").unwrap();
        assert!(run(&["commit", "-am", "main change"]).status.success());

        // Trigger a real merge conflict on `conflict.txt`, plus an unrelated unstaged change on `other.txt`.
        let merge_out = run(&["merge", "side"]);
        assert!(!merge_out.status.success(), "expected merge conflict");
        std::fs::write(path.join("other.txt"), "unstaged edit\n").unwrap();

        let eng = crate::engine::GitEngine::open(Some(path)).unwrap();
        let report = eng.load_status(&CancellationToken::none()).unwrap();
        assert_eq!(report.unmerged.len(), 1);
        assert_eq!(report.unmerged[0].path, "conflict.txt");

        // Single unmerged item diff must parse `diff --cc` and `@@@` hunks cleanly.
        let item_diff = compute_status_item_diff(path, &report.unmerged[0]).unwrap();
        assert_eq!(item_diff.files.len(), 1);
        assert_eq!(item_diff.files[0].path, "conflict.txt");
        assert!(
            !item_diff.files[0].hunks.is_empty(),
            "unmerged combined diff must produce hunks"
        );
        let all_text: String = item_diff.files[0].hunks[0]
            .lines
            .iter()
            .map(|l| l.content.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            all_text.contains("main-line") && all_text.contains("side-line"),
            "combined diff hunks must contain both conflict sides, got:\n{all_text}"
        );

        // Unmerged section diff must ONLY include unmerged paths (NOT `other.txt`, no phantom `""`).
        let sec_diff =
            compute_status_section_diff(path, StatusSection::Unmerged, &report.unmerged).unwrap();
        assert_eq!(sec_diff.files.len(), 1);
        assert_eq!(sec_diff.files[0].path, "conflict.txt");
        assert!(!sec_diff.files[0].hunks.is_empty());

        // Empty unmerged section must return 0 files (never unfiltered unstaged diff).
        let empty_sec = compute_status_section_diff(path, StatusSection::Unmerged, &[]).unwrap();
        assert!(empty_sec.files.is_empty());

        // Also unit-test 3-parent `@@@@` combined hunks and `* Unmerged path` notices.
        let combined_3p = b"\
diff --combined multi.txt
index 1111111,2222222,3333333..0000000
mode 100644,100644,100644..100644
--- a/multi.txt
+++ b/multi.txt
@@@@ -1,2 -1,2 -1,2 +1,3 @@@@ fn_ctx
   shared
+++added_all
---removed_all
* Unmerged path del_mod.txt
";
        let parsed = parse_unified_diff_bytes(combined_3p, b"", &FileChangeStatus::Modified);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "multi.txt");
        assert_eq!(parsed[0].hunks.len(), 1);
        assert_eq!(parsed[0].hunks[0].func_context.as_deref(), Some("fn_ctx"));
        assert_eq!(parsed[0].hunks[0].lines.len(), 3);
        assert_eq!(parsed[0].hunks[0].lines[0].kind, DiffLineKind::Context);
        assert_eq!(parsed[0].hunks[0].lines[0].content, "shared");
        assert_eq!(parsed[0].hunks[0].lines[1].kind, DiffLineKind::Add);
        assert_eq!(parsed[0].hunks[0].lines[1].content, "added_all");
        assert_eq!(parsed[0].hunks[0].lines[2].kind, DiffLineKind::Remove);
        assert_eq!(parsed[0].hunks[0].lines[2].content, "removed_all");
        assert_eq!(parsed[1].path, "del_mod.txt");

        // `* Unmerged path ` lines are emitted raw/unquoted by C Git (preserving `\t` and `"`).
        let raw_unmerged = b"* Unmerged path has\ttab del.txt\n* Unmerged path \"quoted\"\n";
        let raw_parsed = parse_unified_diff_bytes(raw_unmerged, b"", &FileChangeStatus::Modified);
        assert_eq!(raw_parsed.len(), 2);
        assert_eq!(raw_parsed[0].raw_path_bytes(), b"has\ttab del.txt");
        assert_eq!(raw_parsed[1].path, "\"quoted\"");
        assert_eq!(raw_parsed[1].raw_path_bytes(), b"\"quoted\"");

        // Staged and Unstaged section diffs must NOT be polluted by unmerged conflicts.
        let staged_empty = compute_status_section_diff(path, StatusSection::Staged, &[]).unwrap();
        assert!(
            staged_empty.files.is_empty(),
            "Staged section diff must exclude unmerged conflicts, got: {:?}",
            staged_empty.files
        );
        let unstaged_only =
            compute_status_section_diff(path, StatusSection::Unstaged, &report.unstaged).unwrap();
        assert_eq!(
            unstaged_only.files.len(),
            1,
            "Unstaged section diff must contain only other.txt (not conflict.txt), got: {:?}",
            unstaged_only.files
        );
        assert_eq!(unstaged_only.files[0].path, "other.txt");

        // UD (modify/delete) conflict edited in worktree must NOT leak into Unstaged
        // and must NOT duplicate inside Unmerged item/section diffs.
        let ud_dir = tempfile::TempDir::new().unwrap();
        let ud_path = ud_dir.path();
        let ud_run = |args: &[&str]| {
            std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(ud_path)
                .output()
                .expect("run git")
        };
        assert!(ud_run(&["init", "-b", "main"]).status.success());
        assert!(
            ud_run(&["config", "user.name", "Alice Developer"])
                .status
                .success()
        );
        assert!(
            ud_run(&["config", "user.email", "alice@example.com"])
                .status
                .success()
        );
        std::fs::write(ud_path.join("keep_or_del.rs"), "fn a() {}\n").unwrap();
        assert!(ud_run(&["add", "."]).status.success());
        assert!(ud_run(&["commit", "-m", "base"]).status.success());
        assert!(ud_run(&["checkout", "-b", "del_branch"]).status.success());
        assert!(ud_run(&["rm", "keep_or_del.rs"]).status.success());
        assert!(ud_run(&["commit", "-m", "delete file"]).status.success());
        assert!(ud_run(&["checkout", "main"]).status.success());
        std::fs::write(ud_path.join("keep_or_del.rs"), "fn a() { 1 }\n").unwrap();
        assert!(ud_run(&["commit", "-am", "edit file"]).status.success());
        assert!(!ud_run(&["merge", "del_branch"]).status.success());
        // Normal resolution workflow: user edits the UD-conflicted file in the worktree.
        std::fs::write(ud_path.join("keep_or_del.rs"), "fn a() { 2 }\n").unwrap();

        let ud_eng = crate::engine::GitEngine::open(Some(ud_path)).unwrap();
        let ud_report = ud_eng.load_status(&CancellationToken::none()).unwrap();
        assert!(ud_report.unstaged.is_empty());
        assert_eq!(ud_report.unmerged.len(), 1);

        let ud_unstaged =
            compute_status_section_diff(ud_path, StatusSection::Unstaged, &ud_report.unstaged)
                .unwrap();
        assert!(
            ud_unstaged.files.is_empty(),
            "edited UD conflict must not leak into empty Unstaged section diff: {:?}",
            ud_unstaged.files
        );
        let ud_unmerged_sec =
            compute_status_section_diff(ud_path, StatusSection::Unmerged, &ud_report.unmerged)
                .unwrap();
        assert_eq!(
            ud_unmerged_sec.files.len(),
            1,
            "edited UD conflict must not duplicate in Unmerged section diff: {:?}",
            ud_unmerged_sec.files
        );
        assert_eq!(ud_unmerged_sec.files[0].hunks.len(), 1);
        let ud_item = compute_status_item_diff(ud_path, &ud_report.unmerged[0]).unwrap();
        assert_eq!(
            ud_item.files.len(),
            1,
            "edited UD conflict must not duplicate in single-item Unmerged diff: {:?}",
            ud_item.files
        );
        assert_eq!(ud_item.files[0].hunks.len(), 1);

        // Large skipped `diff --cc` (105,000 lines > MAX_STATUS_DIFF_LINES) ahead of a real
        // `diff --git` entry must NOT starve the real entry when `include_combined = false`.
        let mut huge_combined = Vec::with_capacity(1_200_000);
        huge_combined
            .extend_from_slice(b"diff --cc Cargo.lock\n@@@ -1,105000 -1,105000 +1,105000 @@@\n");
        for _ in 0..105_000 {
            huge_combined.extend_from_slice(b"++line\n");
        }
        huge_combined.extend_from_slice(
            b"diff --git a/src/main.rs b/src/main.rs\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1 @@\n-old\n+new\n",
        );
        let filtered =
            parse_unified_diff_bytes_inner(&huge_combined, b"", &FileChangeStatus::Modified, false);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].path, "src/main.rs");
        assert_eq!(filtered[0].hunks.len(), 1);

        // Worktree rename (`2 .R` with `old_path: Some(...)`) must include `old_path` in scoped
        // Unstaged section diffs so rename detection matches `compute_status_item_diff`.
        let ren_dir = tempfile::TempDir::new().unwrap();
        let ren_path = ren_dir.path();
        let ren_run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(ren_path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        ren_run(&["init", "--ref-format=reftable", "-b", "main"]);
        ren_run(&["config", "user.name", "Alice Developer"]);
        ren_run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(ren_path.join("s1.txt"), "staged\ncontent\nline3\n").unwrap();
        std::fs::write(ren_path.join("w1.txt"), "worktree\ncontent\nline3\n").unwrap();
        ren_run(&["add", "."]);
        ren_run(&["commit", "-m", "init"]);
        ren_run(&["mv", "s1.txt", "s2.txt"]);
        std::fs::remove_file(ren_path.join("w1.txt")).unwrap();
        std::fs::write(ren_path.join("w2.txt"), "worktree\ncontent\nline3\n").unwrap();
        ren_run(&["add", "-N", "w2.txt"]);

        let ren_eng = crate::engine::GitEngine::open(Some(ren_path)).unwrap();
        let ren_report = ren_eng.load_status(&CancellationToken::none()).unwrap();
        assert_eq!(ren_report.unstaged.len(), 1);
        assert_eq!(ren_report.unstaged[0].status_code, 'R');
        assert_eq!(ren_report.unstaged[0].old_path.as_deref(), Some("w1.txt"));

        let sec_ren =
            compute_status_section_diff(ren_path, StatusSection::Unstaged, &ren_report.unstaged)
                .unwrap();
        assert_eq!(sec_ren.files.len(), 1);
        assert_eq!(sec_ren.files[0].path, "w2.txt");
        assert!(
            matches!(
                sec_ren.files[0].status,
                FileChangeStatus::Renamed {
                    ref source_path,
                    ..
                } if source_path == "w1.txt"
            ),
            "scoped Unstaged section diff must preserve worktree rename old_path, got: {:?}",
            sec_ren.files
        );
    }

    #[test]
    fn test_tier1_status_lists_untracked_files_despite_show_untracked_files_no() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("tracked.txt"), "base\n").unwrap();
        run(&["add", "tracked.txt"]);
        run(&["commit", "-m", "init"]);
        run(&["config", "status.showUntrackedFiles", "no"]);

        std::fs::write(path.join("untracked_a.txt"), "a\n").unwrap();
        std::fs::create_dir_all(path.join("untracked_dir")).unwrap();
        std::fs::write(path.join("untracked_dir/b.txt"), "b\n").unwrap();

        let cancel = CancellationToken::none();
        // 1. Hardened `GitEngine::open` path
        let eng = crate::engine::GitEngine::open(Some(path)).unwrap();
        let report = eng.load_status(&cancel).unwrap();
        let paths: Vec<&str> = report.untracked.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["untracked_a.txt", "untracked_dir/b.txt"],
            "GitEngine::load_status must list untracked files despite status.showUntrackedFiles=no"
        );

        // 2. Direct raw `gix::open` -> `scan_status_gix` path
        let raw_repo = gix::open(path).unwrap();
        let (_, _, raw_untracked, _) = scan_status_gix(&raw_repo, &cancel).unwrap();
        let mut raw_paths: Vec<&str> = raw_untracked.iter().map(|i| i.path.as_str()).collect();
        raw_paths.sort_unstable();
        assert_eq!(
            raw_paths,
            vec!["untracked_a.txt", "untracked_dir/b.txt"],
            "scan_status_gix must populate dirwalk_options even when repo config sets status.showUntrackedFiles=no"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_staged_typechange_and_symlink_rename_parity_across_tiers() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("swap.txt"), "regular\n").unwrap();
        std::os::unix::fs::symlink("swap.txt", path.join("link_a")).unwrap();
        run(&["add", "swap.txt", "link_a"]);
        run(&["commit", "-m", "initial"]);

        // 1. Staged regular-file -> symlink typechange must be 'T' in both Tier-1 gix and Tier-2 CLI.
        std::fs::remove_file(path.join("swap.txt")).unwrap();
        std::os::unix::fs::symlink("target.txt", path.join("swap.txt")).unwrap();
        run(&["add", "swap.txt"]);

        // 2. Staged symlink rename (`git mv link_a link_b`) must be 'R' in both Tier-1 and Tier-2.
        run(&["mv", "link_a", "link_b"]);

        let cancel = CancellationToken::none();
        let repo = gix::open(path).unwrap();
        let (staged_gix, _, _, _) = scan_status_gix(&repo, &cancel).unwrap();
        let (staged_cli, _, _, _) = scan_status_cli(path, &cancel).unwrap();

        for (label, staged) in [("Tier-1 gix", &staged_gix), ("Tier-2 cli", &staged_cli)] {
            let swap = staged
                .iter()
                .find(|i| i.path == "swap.txt")
                .unwrap_or_else(|| panic!("{label}: missing swap.txt in {staged:?}"));
            assert_eq!(
                swap.status_code, 'T',
                "{label}: staged typechange must be 'T', got {:?}",
                swap.status_code
            );
            let ren = staged
                .iter()
                .find(|i| i.path == "link_b")
                .unwrap_or_else(|| panic!("{label}: missing link_b in {staged:?}"));
            assert_eq!(
                ren.status_code, 'R',
                "{label}: staged symlink rename must be 'R', got {staged:?}"
            );
            assert_eq!(ren.old_path.as_deref(), Some("link_a"));
        }

        // Exact-OID folding helper must also fold `120000` symlink renames without matching `100644`.
        let porcelain = b"1 D. N... 120000 000000 000000 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0000000000000000000000000000000000000000 link_a\0\
                          1 A. N... 120000 120000 120000 0000000000000000000000000000000000000000 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa link_b\0\
                          1 A. N... 100644 100644 100644 0000000000000000000000000000000000000000 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa reg_same_oid\0";
        let mut folded = vec![
            StatusItem::new('D', StatusSection::Staged, "link_a", None),
            StatusItem::new('A', StatusSection::Staged, "reg_same_oid", None),
            StatusItem::new('A', StatusSection::Staged, "link_b", None),
        ];
        fold_exact_oid_staged_renames(porcelain, &mut folded);
        assert!(
            folded.iter().any(|i| i.path == "link_b"
                && i.status_code == 'R'
                && i.old_path.as_deref() == Some("link_a")),
            "exact-OID folding must match symlink-to-symlink rename: {folded:?}"
        );
        assert!(
            folded
                .iter()
                .any(|i| i.path == "reg_same_oid" && i.status_code == 'A'),
            "exact-OID folding must not cross-match symlink with regular file: {folded:?}"
        );

        // Section diff on Staged must detect the symlink rename (`-M`) instead of `--no-renames`.
        let sec = compute_status_section_diff(path, StatusSection::Staged, &staged_gix).unwrap();
        assert!(
            sec.files.iter().any(|f| {
                f.path == "link_b"
                    && matches!(
                        f.status,
                        FileChangeStatus::Renamed {
                            ref source_path,
                            ..
                        } if source_path == "link_a"
                    )
            }),
            "Staged section diff must preserve symlink rename: {:?}",
            sec.files
        );
    }

    #[test]
    fn test_round16_untracked_truncated_no_newline_and_raw_path_files_changed() {
        // 1. P1-5: Untracked file lacking trailing `\n` exceeding `remaining_lines` must NOT mark
        //    the mid-file truncation boundary line as `no_newline_at_eof`.
        let dir = tempfile::TempDir::new().unwrap();
        let file_path = dir.path().join("many_no_nl.txt");
        std::fs::write(&file_path, "line1\nline2\nline3\nline4\nline5_no_nl").unwrap();
        let mut remaining_lines = 3usize;
        let mut remaining_bytes = 64 * 1024;
        let fd = untracked_file_diff_bytes_bounded(
            dir.path(),
            b"many_no_nl.txt",
            &mut remaining_lines,
            &mut remaining_bytes,
        );
        assert_eq!(fd.hunks.len(), 1);
        assert_eq!(fd.hunks[0].lines.len(), 3);
        assert!(
            !fd.hunks[0].lines.last().unwrap().no_newline_at_eof,
            "mid-file truncation boundary must NOT be marked no_newline_at_eof"
        );

        // When NOT truncated, the actual EOF line without `\n` IS marked `no_newline_at_eof`.
        let mut remaining_lines_full = 10usize;
        let mut remaining_bytes_full = 64 * 1024;
        let fd_full = untracked_file_diff_bytes_bounded(
            dir.path(),
            b"many_no_nl.txt",
            &mut remaining_lines_full,
            &mut remaining_bytes_full,
        );
        assert_eq!(fd_full.hunks[0].lines.len(), 5);
        assert!(fd_full.hunks[0].lines.last().unwrap().no_newline_at_eof);

        // 2. P1-4: `wrap_status_diff` deduplicates on `raw_path_bytes()`, not lossy UTF-8 `path`.
        let make_fd = |raw: &[u8]| FileDiff {
            path: "foo\u{FFFD}.txt".to_string(),
            raw_path: Some(raw.to_vec().into_boxed_slice()),
            raw_old_path: None,
            status: FileChangeStatus::Added,
            additions: 1,
            deletions: 0,
            is_binary: false,
            is_generated: false,
            old_mode: None,
            new_mode: Some(0o100_644),
            old_id: None,
            new_id: None,
            hunks: Vec::new(),
        };
        let wrapped = wrap_status_diff(
            crate::diff::SyntheticDiffKind::UntrackedSection,
            vec![make_fd(b"foo\x80.txt"), make_fd(b"foo\x81.txt")],
        );
        assert_eq!(
            wrapped.stats.files_changed, 2,
            "distinct non-UTF-8 raw paths collapsing to same lossy display name must count as 2 files"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round20_untracked_non_utf8_symlink_target_preserves_raw_bytes() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let raw_target = std::ffi::OsStr::from_bytes(b"target_\xff_raw");
        symlink(raw_target, dir.path().join("raw_link")).expect("create non-utf8 symlink");

        let mut remaining_lines = 100usize;
        let mut remaining_bytes = 64 * 1024;
        let fd = untracked_file_diff_bytes_bounded(
            dir.path(),
            b"raw_link",
            &mut remaining_lines,
            &mut remaining_bytes,
        );
        assert_eq!(fd.new_mode, Some(0o120_000));
        assert!(!fd.is_binary);
        assert_eq!(fd.hunks.len(), 1);
        assert_eq!(
            fd.hunks[0].raw_lines[0].1.as_ref(),
            &b"target_\xff_raw"[..],
            "untracked symlink diff must preserve raw non-UTF-8 target bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round21_untracked_owner_exec_bit() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();

        // Owner execute bit (`0o100`), not group/other (`0o011`), determines 100755 vs 100644.
        std::fs::write(path.join("grp_exec.txt"), "hi\n").unwrap();
        std::fs::set_permissions(
            path.join("grp_exec.txt"),
            std::fs::Permissions::from_mode(0o655),
        )
        .unwrap();
        std::fs::write(path.join("usr_exec.txt"), "hi\n").unwrap();
        std::fs::set_permissions(
            path.join("usr_exec.txt"),
            std::fs::Permissions::from_mode(0o744),
        )
        .unwrap();

        let mut rem_l = 100usize;
        let mut rem_b = 64 * 1024;
        let fd_grp =
            untracked_file_diff_bytes_bounded(path, b"grp_exec.txt", &mut rem_l, &mut rem_b);
        let fd_usr =
            untracked_file_diff_bytes_bounded(path, b"usr_exec.txt", &mut rem_l, &mut rem_b);
        assert_eq!(fd_grp.new_mode, Some(0o100_644));
        assert_eq!(fd_usr.new_mode, Some(0o100_755));
    }

    #[test]
    fn test_parse_unified_diff_copy_combined_placeholder_folding_and_b_path_variants() {
        // 1. `parse_diff_git_b_path`: quoted a/ + unquoted b/, unquoted a/ + quoted b/, embedded " b/".
        assert_eq!(
            parse_diff_git_b_path(br#""a/caf\303\251.txt" b/plain.txt"#).as_deref(),
            Some(&b"plain.txt"[..])
        );
        assert_eq!(
            parse_diff_git_b_path(br#"a/plain.txt "b/caf\303\251.txt""#).as_deref(),
            Some("caf\u{00e9}.txt".as_bytes())
        );
        assert_eq!(
            parse_diff_git_b_path(br#""a/old\"quote" "b/new\"quote""#).as_deref(),
            Some(&b"new\"quote"[..])
        );
        assert_eq!(
            parse_diff_git_b_path(b"a/dir b/file.txt b/dir b/file.txt").as_deref(),
            Some(&b"dir b/file.txt"[..])
        );
        assert_eq!(parse_diff_git_b_path(br#""a/unclosed"#), None);

        // 2. Copy header, mode headers, empty context lines, CR-only lines, and `+++ /dev/null`.
        let copy_and_del = concat!(
            "diff --git a/src.txt b/dst.txt\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "similarity index 88%\n",
            "copy from src.txt\n",
            "copy to dst.txt\n",
            "index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222\n",
            "--- a/src.txt\n",
            "+++ b/dst.txt\n",
            "@@ -1,3 +1,4 @@ fn demo()\n",
            " keep\n",
            "\n",
            "\r\n",
            "+added\n",
            "\\ No newline at end of file\n",
            "diff --git a/deleted.txt b/deleted.txt\n",
            "deleted file mode 100644\n",
            "--- a/deleted.txt\n",
            "+++ /dev/null\n",
            "@@ -1 +0,0 @@\n",
            "-bye\n",
        );
        let parsed = parse_unified_diff(copy_and_del, "fallback.txt", &FileChangeStatus::Modified);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "dst.txt");
        assert_eq!(parsed[0].old_mode, Some(0o100_644));
        assert_eq!(parsed[0].new_mode, Some(0o100_755));
        assert_eq!(
            parsed[0].status,
            FileChangeStatus::Copied {
                source_path: "src.txt".to_string(),
                similarity_pct: 88
            }
        );
        assert_eq!(
            parsed[0].hunks[0].func_context.as_deref(),
            Some("fn demo()")
        );
        assert_eq!(parsed[0].hunks[0].lines.len(), 4);
        assert_eq!(parsed[0].hunks[0].lines[1].kind, DiffLineKind::Context);
        assert_eq!(parsed[0].hunks[0].lines[1].content, "");
        assert_eq!(parsed[0].hunks[0].lines[2].content, "\r");
        assert!(parsed[0].hunks[0].lines[3].no_newline_at_eof);
        assert_eq!(parsed[1].path, "deleted.txt");
        assert_eq!(parsed[1].status, FileChangeStatus::Deleted);

        // 3. `* Unmerged path <p>` followed by `diff --git a/<p> b/<p>` folds into 1 file when
        //    `include_combined == true`, and skips both when `include_combined == false` while
        //    preserving subsequent ordinary diffs!
        let combined_and_ordinary = concat!(
            "* Unmerged path conflict.txt\n",
            "diff --git a/conflict.txt b/conflict.txt\n",
            "--- a/conflict.txt\n",
            "+++ b/conflict.txt\n",
            "@@ -1 +1 @@\n",
            "-ours\n",
            "+edited\n",
            "diff --combined multi.txt\n",
            "mode 100644,100755..100755\n",
            "@@@ -1,2 -1,2 +1,3 @@@ fn merge()\n",
            "  shared\n",
            " \n",
            "++added_both\n",
            "diff --git a/clean_unstaged.txt b/clean_unstaged.txt\n",
            "--- a/clean_unstaged.txt\n",
            "+++ b/clean_unstaged.txt\n",
            "@@ -1 +1 @@\n",
            "-old\n",
            "+new\n",
        );

        let with_combined = parse_unified_diff_bytes_inner(
            combined_and_ordinary.as_bytes(),
            b"",
            &FileChangeStatus::Modified,
            true,
        );
        assert_eq!(with_combined.len(), 3);
        assert_eq!(with_combined[0].path, "conflict.txt");
        assert_eq!(with_combined[0].hunks.len(), 1);
        assert_eq!(with_combined[1].path, "multi.txt");
        assert_eq!(with_combined[1].old_mode, Some(0o100_644));
        assert_eq!(with_combined[1].new_mode, Some(0o100_755));
        assert_eq!(
            with_combined[1].hunks[0].func_context.as_deref(),
            Some("fn merge()")
        );
        assert_eq!(with_combined[1].additions, 1);
        assert_eq!(with_combined[2].path, "clean_unstaged.txt");

        let without_combined = parse_unified_diff_bytes_inner(
            combined_and_ordinary.as_bytes(),
            b"",
            &FileChangeStatus::Modified,
            false,
        );
        assert_eq!(without_combined.len(), 1);
        assert_eq!(without_combined[0].path, "clean_unstaged.txt");
    }

    #[test]
    fn test_cli_candidates_within_similarity_budget_and_cancellable_command() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .output()
                .expect("git");
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Status Tester"]);
        run(&["config", "user.email", "status@example.com"]);
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("a.txt"), "hello world\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-m", "init"]);

        let blob_oid = run(&["rev-parse", "HEAD:a.txt"]);
        let tree_oid = run(&["rev-parse", "HEAD^{tree}"]);
        let tok = CancellationToken::none();

        // Empty candidates -> false.
        assert!(!cli_candidates_within_similarity_budget(root, &[], &[], &tok).unwrap());

        // Over item cap (> 256) -> false.
        let too_many: Vec<String> =
            vec![blob_oid.clone(); crate::diff::MAX_SIMILARITY_RENAME_ITEMS + 1];
        assert!(!cli_candidates_within_similarity_budget(root, &too_many, &[], &tok).unwrap());

        // Valid worktree file + valid blob OID (including duplicates) -> true.
        assert!(
            cli_candidates_within_similarity_budget(
                root,
                &[blob_oid.clone(), blob_oid.clone()],
                &[b"a.txt".to_vec()],
                &tok
            )
            .unwrap()
        );

        // Worktree path that is a directory, missing, or traversal -> false.
        assert!(
            !cli_candidates_within_similarity_budget(root, &[], &[b"subdir".to_vec()], &tok)
                .unwrap()
        );
        assert!(
            !cli_candidates_within_similarity_budget(root, &[], &[b"missing.txt".to_vec()], &tok)
                .unwrap()
        );
        assert!(
            !cli_candidates_within_similarity_budget(root, &[], &[b"../esc".to_vec()], &tok)
                .unwrap()
        );

        // Non-blob OID (tree) -> false.
        assert!(!cli_candidates_within_similarity_budget(root, &[tree_oid], &[], &tok).unwrap());

        // `run_command_cancellable`: pre-cancelled fails immediately with TigError::Cancelled.
        let (src, cancel_tok) = CancellationToken::new();
        src.cancel();
        let mut cmd = Command::new("git");
        cmd.arg("--version");
        assert!(matches!(
            run_command_cancellable(&mut cmd, &cancel_tok),
            Err(TigError::Cancelled)
        ));

        // Active cancellable token succeeds for normal fast command (exercises non-never-cancelled loop).
        let (_src2, live_tok) = CancellationToken::new();
        let mut ok_cmd = Command::new("git");
        ok_cmd.arg("--version");
        let out = run_command_cancellable(&mut ok_cmd, &live_tok).expect("git --version");
        assert!(out.status.success());

        // Mid-execution cancellation kills child process cleanly with TigError::Cancelled.
        #[cfg(unix)]
        {
            let (kill_src, kill_tok) = CancellationToken::new();
            let killer = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(30));
                kill_src.cancel();
            });
            let mut slow_cmd = Command::new("sleep");
            slow_cmd.arg("30");
            let res = run_command_cancellable(&mut slow_cmd, &kill_tok);
            killer.join().unwrap();
            assert!(
                matches!(res, Err(TigError::Cancelled)),
                "expected Cancelled, got: {res:?}"
            );
        }
    }

    #[test]
    fn test_scan_status_gix_intent_to_add_deleted_and_staged_rename_item_diff() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Status Tester"]);
        run(&["config", "user.email", "status@example.com"]);
        std::fs::write(root.join("keep.txt"), "line1\nline2\nline3\nline4\n").unwrap();
        std::fs::write(root.join("drop.txt"), "will be deleted\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        // Staged rename with minor edit + unstaged deletion + intent-to-add (`git add -N`).
        run(&["mv", "keep.txt", "moved.txt"]);
        std::fs::write(root.join("moved.txt"), "line1\nLINE2\nline3\nline4\n").unwrap();
        run(&["add", "moved.txt"]);
        std::fs::remove_file(root.join("drop.txt")).unwrap();
        std::fs::write(root.join("intent.txt"), "intent content\n").unwrap();
        run(&["add", "-N", "intent.txt"]);

        let (repo, _info) = crate::discovery::discover_repository(Some(root)).unwrap();
        let (staged, unstaged, _untracked, _unmerged) =
            scan_status_gix(&repo, &CancellationToken::none()).expect("scan_status_gix");

        let renamed = staged
            .iter()
            .find(|i| i.path == "moved.txt")
            .expect("staged rename");
        assert_eq!(renamed.status_code, 'R');
        assert_eq!(renamed.old_path.as_deref(), Some("keep.txt"));

        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "drop.txt" && i.status_code == 'D'),
            "expected unstaged deletion: {unstaged:?}"
        );
        assert!(
            unstaged
                .iter()
                .any(|i| i.path == "intent.txt" && i.status_code == 'A'),
            "expected intent-to-add in unstaged: {unstaged:?}"
        );

        // Staged rename item diff uses `-M` with both old_path and new_path.
        let ren_diff = compute_status_item_diff(root, renamed).expect("rename item diff");
        assert_eq!(ren_diff.files.len(), 1);
        assert!(matches!(
            ren_diff.files[0].status,
            FileChangeStatus::Renamed { .. }
        ));
    }

    #[test]
    fn test_round2_truncated_unified_diff_normalizes_hunk_counts_and_skips_phantom_stub() {
        // 1. Mid-hunk truncation (e.g. byte cap) recomputes `old_len`/`new_len` from kept lines
        //    and drops empty trailing hunks.
        let mid_hunk = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1,10 +1,12 @@
 ctx1
-old1
+new1
+new2
";
        let files = parse_unified_diff(mid_hunk, "a.txt", &FileChangeStatus::Modified);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].hunks.len(), 1);
        assert_eq!(files[0].hunks[0].old_len, 2);
        assert_eq!(files[0].hunks[0].new_len, 3);

        let empty_trailing_hunk = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1,2 +1,2 @@
-old
+new
@@ -20,5 +20,6 @@
";
        let files2 = parse_unified_diff(empty_trailing_hunk, "a.txt", &FileChangeStatus::Modified);
        assert_eq!(files2.len(), 1);
        assert_eq!(
            files2[0].hunks.len(),
            1,
            "trailing empty hunk truncated right after @@ must be dropped"
        );

        // 2. Hitting `MAX_STATUS_DIFF_LINES` exactly on a new `diff --git` header must NOT push a
        //    phantom unparsed stub `FileDiff`.
        let mut exact_cap = Vec::with_capacity(1_000_000);
        exact_cap.extend_from_slice(
            b"diff --git a/first.txt b/first.txt\n--- a/first.txt\n+++ b/first.txt\n@@ -1,1 +1,99996 @@\n",
        );
        // Header above consumes 4 kept lines; add 99,995 body lines -> kept_lines == 99,999.
        for _ in 0..(MAX_STATUS_DIFF_LINES - 5) {
            exact_cap.extend_from_slice(b"+x\n");
        }
        // Next `diff --git` header is kept_line 100,000 == MAX_STATUS_DIFF_LINES.
        exact_cap.extend_from_slice(
            b"diff --git a/unparsed_stub.bin b/unparsed_stub.bin\nnew file mode 100644\nBinary files /dev/null and b/unparsed_stub.bin differ\n",
        );
        let parsed =
            parse_unified_diff_bytes_inner(&exact_cap, b"", &FileChangeStatus::Modified, false);
        assert_eq!(
            parsed.len(),
            1,
            "second file whose header hits MAX_STATUS_DIFF_LINES must not be emitted as a phantom stub"
        );
        assert_eq!(parsed[0].path, "first.txt");
    }

    #[test]
    fn test_round4_truncated_mid_header_drops_phantom_stub_and_empty_combined_hunk() {
        // 1. Binary file truncated mid-header (`Binary files` falls on line 100,001 > cap) must
        //    NOT be emitted as a phantom non-binary 0-hunk `FileDiff`.
        let mut mid_bin = Vec::with_capacity(1_000_000);
        mid_bin.extend_from_slice(
            b"diff --git a/first.txt b/first.txt\n--- a/first.txt\n+++ b/first.txt\n@@ -1,1 +1,99993 @@\n",
        );
        // Header (4) + 99,993 body lines = 99,997 kept lines.
        for _ in 0..(MAX_STATUS_DIFF_LINES - 7) {
            mid_bin.extend_from_slice(b"+x\n");
        }
        // File 2 consumes 99,998 (`diff --git`), 99,999 (`new file mode`), 100,000 (`index`),
        // and breaks on 100,001 (`Binary files ...`).
        mid_bin.extend_from_slice(
            b"diff --git a/img.png b/img.png\nnew file mode 100644\nindex 0000000..1111111\nBinary files /dev/null and b/img.png differ\n",
        );
        let parsed_bin =
            parse_unified_diff_bytes_inner(&mid_bin, b"", &FileChangeStatus::Modified, false);
        assert_eq!(
            parsed_bin.len(),
            1,
            "binary file truncated before Binary marker must not emit phantom non-binary stub: {parsed_bin:?}"
        );
        assert_eq!(parsed_bin[0].path, "first.txt");

        // 2. Text file truncated right after `@@` at line 100,000 must NOT emit a 0-hunk stub.
        let mut mid_txt = Vec::with_capacity(1_000_000);
        mid_txt.extend_from_slice(
            b"diff --git a/first.txt b/first.txt\n--- a/first.txt\n+++ b/first.txt\n@@ -1,1 +1,99991 @@\n",
        );
        // Header (4) + 99,991 body lines = 99,995 kept lines.
        for _ in 0..(MAX_STATUS_DIFF_LINES - 9) {
            mid_txt.extend_from_slice(b"+x\n");
        }
        // File 2 consumes 99,996..=100,000 (`diff --git`, `index`, `---`, `+++`, `@@`),
        // and breaks on 100,001 (`+body`).
        mid_txt.extend_from_slice(
            b"diff --git a/second.txt b/second.txt\nindex 1111111..2222222 100644\n--- a/second.txt\n+++ b/second.txt\n@@ -1,2 +1,2 @@\n+body\n",
        );
        let parsed_txt =
            parse_unified_diff_bytes_inner(&mid_txt, b"", &FileChangeStatus::Modified, false);
        assert_eq!(
            parsed_txt.len(),
            1,
            "text file truncated right after @@ must not emit 0-hunk phantom stub: {parsed_txt:?}"
        );
        assert_eq!(parsed_txt[0].path, "first.txt");

        // 3. Empty trailing combined hunk truncated right after `@@@ ... @@@` is dropped.
        let empty_combined = b"\
diff --cc conflict.txt
index 1111111,2222222..0000000
--- a/conflict.txt
+++ b/conflict.txt
@@@ -1,2 -1,2 +1,3 @@@
  ctx
++added
@@@ -20,2 -20,2 +21,3 @@@
";
        let parsed_cc =
            parse_unified_diff_bytes_inner(empty_combined, b"", &FileChangeStatus::Modified, true);
        assert_eq!(parsed_cc.len(), 1);
        assert_eq!(
            parsed_cc[0].hunks.len(),
            1,
            "empty trailing combined hunk truncated right after @@@ must be dropped"
        );
    }

    #[test]
    fn test_status_empty_raw_path_folding_and_parser_edge_cases() {
        let manual = StatusItem {
            path: "fallback.txt".to_string(),
            raw_path: Vec::new(),
            status_code: 'M',
            section: StatusSection::Unstaged,
            old_path: None,
            raw_old_path: None,
        };
        assert_eq!(manual.os_path(), std::ffi::OsStr::new("fallback.txt"));
        assert_eq!(manual.raw_path_bytes(), b"fallback.txt");

        assert!(parse_ordinary_staged_meta(b"1 M. N... short").is_none());
        assert!(parse_ordinary_staged_meta(b"1 M N... 1 2 3 4 5 p").is_none());

        let mut no_del = vec![StatusItem::new('A', StatusSection::Staged, "a.txt", None)];
        fold_exact_oid_staged_renames(
            b"1 A. N... 000000 100644 100644 0000000 1111111 a.txt\0",
            &mut no_del,
        );
        assert_eq!(no_del.len(), 1);
        assert_eq!(no_del[0].status_code, 'A');

        let mut mismatch = vec![
            StatusItem::new('D', StatusSection::Staged, "old.txt", None),
            StatusItem::new('A', StatusSection::Staged, "new.txt", None),
        ];
        fold_exact_oid_staged_renames(
            b"1 D. N... 100644 000000 000000 1111111 0000000 old.txt\0\
              1 A. N... 000000 100644 100644 0000000 2222222 new.txt\0",
            &mut mismatch,
        );
        assert_eq!(mismatch.len(), 2);

        // `2 MR` record: staged `M` has `old_path = None`, unstaged `R` keeps `old.txt`.
        let (staged, unstaged, _, _) = parse_porcelain_v2(
            b"2 MR N... 100644 100644 100644 1111111 2222222 R100 new.txt\0old.txt\0",
        );
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].old_path, None);
        assert_eq!(unstaged.len(), 1);
        assert_eq!(unstaged[0].old_path.as_deref(), Some("old.txt"));

        // `rename to` / `copy to` without preceding `rename from` / `copy from`.
        let orphan_ren = parse_unified_diff_bytes_inner(
            b"diff --git a/x b/dst.txt\nrename to dst.txt\n",
            b"",
            &FileChangeStatus::Modified,
            false,
        );
        assert!(matches!(
            &orphan_ren[0].status,
            FileChangeStatus::Renamed { source_path, .. } if source_path.is_empty()
        ));
        let orphan_cp = parse_unified_diff_bytes_inner(
            b"diff --git a/x b/dst.txt\ncopy to dst.txt\n",
            b"",
            &FileChangeStatus::Modified,
            false,
        );
        assert!(matches!(
            &orphan_cp[0].status,
            FileChangeStatus::Copied { source_path, .. } if source_path.is_empty()
        ));

        // Combined hunk header with zero-length non-zero-anchored ranges.
        let (cols, chunk) =
            parse_combined_hunk_header_bytes(b"@@@ -5,0 -5,0 +8,0 @@@").expect("combined hdr");
        assert_eq!(cols, 2);
        assert_eq!((chunk.old_start, chunk.old_len), (6, 0));
        assert_eq!((chunk.new_start, chunk.new_len), (9, 0));

        // Combined hunk bare CR whitespace line preserves `\r`.
        let cr_cc = parse_unified_diff_bytes_inner(
            b"diff --cc c.txt\n--- a/c.txt\n+++ b/c.txt\n@@@ -1,1 -1,1 +1,1 @@@\n \r\n",
            b"",
            &FileChangeStatus::Modified,
            true,
        );
        assert_eq!(cr_cc[0].hunks[0].lines[0].kind, DiffLineKind::Context);
        assert_eq!(cr_cc[0].hunks[0].lines[0].content, "\r");
    }

    #[test]
    fn test_status_gix_fallback_similarity_budget_and_untracked_bounds() {
        use std::fmt::Write as _;
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::none();
        let run_in = |cwd: &Path, args: &[&str], stdin_data: Option<&[u8]>| -> String {
            let mut cmd = Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            if stdin_data.is_some() {
                cmd.stdin(std::process::Stdio::piped());
            } else {
                cmd.stdin(std::process::Stdio::null());
            }
            let mut child = cmd.spawn().expect("spawn git");
            if let Some(bytes) = stdin_data {
                child.stdin.take().unwrap().write_all(bytes).unwrap();
            }
            let out = child.wait_with_output().expect("wait git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        let root = dir.path().join("main");
        std::fs::create_dir_all(root.join("sub_dir")).unwrap();
        run_in(&root, &["init", "-b", "main"], None);
        run_in(&root, &["config", "user.name", "Alice Developer"], None);
        run_in(&root, &["config", "user.email", "alice@example.com"], None);
        std::fs::write(root.join("base.txt"), b"base\n").unwrap();
        run_in(&root, &["add", "base.txt"], None);
        run_in(&root, &["commit", "-m", "init"], None);
        let head_hex = run_in(&root, &["rev-parse", "HEAD"], None);

        // 1. `untracked_file_diff_bytes_bounded` edge cases.
        let mut rl = 10usize;
        let mut rb = 1024usize;
        assert!(
            untracked_file_diff_bytes_bounded(&root, b"../escape", &mut rl, &mut rb)
                .hunks
                .is_empty()
        );
        assert!(untracked_file_diff_bytes_bounded(&root, b"sub_dir", &mut rl, &mut rb).is_binary);
        std::fs::write(root.join("multi.txt"), b"12345\n12345\n12345\n").unwrap();
        let mut tiny_rb = 2usize;
        assert!(
            untracked_file_diff_bytes_bounded(&root, b"multi.txt", &mut rl, &mut tiny_rb)
                .hunks
                .is_empty()
        );
        assert_eq!(tiny_rb, 0);
        let mut exact_rb = 5usize;
        let one_line =
            untracked_file_diff_bytes_bounded(&root, b"multi.txt", &mut rl, &mut exact_rb);
        assert_eq!(one_line.hunks[0].lines.len(), 1);
        assert_eq!(exact_rb, 0);

        // 2. `cli_candidates_within_similarity_budget` branches.
        std::fs::write(root.join("small.txt"), b"hi\n").unwrap();
        assert!(
            cli_candidates_within_similarity_budget(&root, &[], &[b"small.txt".to_vec()], &cancel)
                .unwrap()
        );
        let mut sparse_paths = Vec::new();
        for i in 0..9 {
            let name = format!("sp_{i}.bin");
            let f = std::fs::File::create(root.join(&name)).unwrap();
            f.set_len(crate::diff::MAX_SIMILARITY_SINGLE_BLOB_BYTES)
                .unwrap();
            sparse_paths.push(name.into_bytes());
        }
        assert!(
            !cli_candidates_within_similarity_budget(&root, &[], &sparse_paths, &cancel).unwrap()
        );
        // Non-blob OID (commit) returns false.
        assert!(
            !cli_candidates_within_similarity_budget(&root, &[head_hex], &[], &cancel).unwrap()
        );
        // Single blob > 2 MiB returns false.
        let over_single =
            vec![b'x'; usize::try_from(crate::diff::MAX_SIMILARITY_SINGLE_BLOB_BYTES).unwrap() + 1];
        let over_single_oid = run_in(&root, &["hash-object", "-w", "--stdin"], Some(&over_single));
        assert!(
            !cli_candidates_within_similarity_budget(&root, &[over_single_oid], &[], &cancel)
                .unwrap()
        );
        // Duplicate-OID billing exceeding 16 MiB total returns false.
        let one_mib = vec![b'y'; 1024 * 1024 + 1];
        let one_mib_oid = run_in(&root, &["hash-object", "-w", "--stdin"], Some(&one_mib));
        let repeated = vec![one_mib_oid; 17];
        assert!(!cli_candidates_within_similarity_budget(&root, &repeated, &[], &cancel).unwrap());

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("esc_dir")).unwrap();
            assert!(
                !cli_candidates_within_similarity_budget(
                    &root,
                    &[],
                    &[b"esc_dir/file".to_vec()],
                    &cancel
                )
                .unwrap()
            );
        }

        // 3. `compute_status_item_diff_cancellable`: Unstaged with `old_path`, plus bare repo errors.
        let unstaged_with_old = StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "base.txt",
            Some("base.txt".to_string()),
        );
        assert!(compute_status_item_diff_cancellable(&root, &unstaged_with_old, &cancel).is_ok());

        let not_git = dir.path().join("not_git");
        std::fs::create_dir_all(&not_git).unwrap();
        let staged_item = StatusItem::new('M', StatusSection::Staged, "base.txt", None);
        let staged_err = compute_status_item_diff_cancellable(&not_git, &staged_item, &cancel);
        assert!(
            matches!(staged_err, Err(TigError::Git(ref msg)) if msg.contains("git diff --cached failed:")),
            "{staged_err:?}"
        );

        let bare = dir.path().join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_in(&bare, &["init", "--bare", "-b", "main"], None);
        let unstaged_err = compute_status_item_diff_cancellable(&bare, &unstaged_with_old, &cancel);
        assert!(
            matches!(unstaged_err, Err(TigError::Git(ref msg)) if msg.contains("git diff failed:")),
            "{unstaged_err:?}"
        );

        // A corrupt `index` fails closed with `TigError::Security` inside `safe_git_command`'s
        // locked index probe instead of spawning `git diff --cached` without scanning staged entries.
        let bare_corrupt = dir.path().join("bare_corrupt.git");
        std::fs::create_dir_all(&bare_corrupt).unwrap();
        run_in(&bare_corrupt, &["init", "--bare", "-b", "main"], None);
        std::fs::write(bare_corrupt.join("index"), b"NOT_DIRC").unwrap();
        let corrupt_err =
            compute_status_item_diff_cancellable(&bare_corrupt, &staged_item, &cancel);
        assert!(
            matches!(corrupt_err, Err(TigError::Security(_))),
            "{corrupt_err:?}"
        );

        // 4. `scan_status` Tier-1 -> Tier-2 CLI fallback via unmerged icase gitlink/file conflict
        //    with `head_commit = None`, `Some(head)`, and `is_reftable = true`.
        let fb = dir.path().join("fb");
        std::fs::create_dir_all(&fb).unwrap();
        run_in(&fb, &["init", "-b", "main"], None);
        run_in(&fb, &["config", "user.name", "Alice Developer"], None);
        run_in(&fb, &["config", "user.email", "alice@example.com"], None);
        run_in(&fb, &["config", "core.ignoreCase", "true"], None);
        std::fs::write(fb.join("a.txt"), b"a\n").unwrap();
        run_in(&fb, &["add", "a.txt"], None);
        run_in(&fb, &["commit", "-m", "init"], None);
        let fb_head_hex = run_in(&fb, &["rev-parse", "HEAD"], None);
        let fb_head = ObjectId::from_hex(fb_head_hex.as_bytes()).unwrap();
        let fb_blob = run_in(&fb, &["rev-parse", "HEAD:a.txt"], None);
        let conflict_spec =
            format!("160000 {fb_head_hex} 2\tconflict_sub\n100644 {fb_blob} 3\tconflict_sub\n");
        run_in(
            &fb,
            &["update-index", "--index-info"],
            Some(conflict_spec.as_bytes()),
        );
        let (fb_repo, fb_info) = crate::discovery::discover_repository(Some(&fb)).unwrap();
        assert!(matches!(
            scan_status_gix(&fb_repo, &cancel),
            Err(TigError::Git(_))
        ));
        let rep_none = scan_status(&fb_repo, &fb_info, "main".to_string(), None, &cancel).unwrap();
        assert!(rep_none.unmerged.iter().any(|it| it.path == "conflict_sub"));
        let rep_some = scan_status(
            &fb_repo,
            &fb_info,
            "main".to_string(),
            Some(fb_head),
            &cancel,
        )
        .unwrap();
        assert!(rep_some.unmerged.iter().any(|it| it.path == "conflict_sub"));

        let rt_info = RepoInfo {
            is_reftable: true,
            ..fb_info
        };
        let rep_rt = scan_status(
            &fb_repo,
            &rt_info,
            "main".to_string(),
            Some(fb_head),
            &cancel,
        )
        .unwrap();
        assert!(rep_rt.unmerged.iter().any(|it| it.path == "conflict_sub"));

        // 5. `scan_status_gix` Pass 1 `over_similarity_budget` (> 256 staged adds+deletes).
        let many = dir.path().join("many");
        std::fs::create_dir_all(&many).unwrap();
        run_in(&many, &["init", "-b", "main"], None);
        let b_old = run_in(&many, &["hash-object", "-w", "--stdin"], Some(b"old\n"));
        let b_new = run_in(&many, &["hash-object", "-w", "--stdin"], Some(b"new\n"));
        let mut t_old_spec = String::new();
        let mut t_new_spec = String::new();
        for i in 0..=(crate::diff::MAX_SIMILARITY_RENAME_ITEMS / 2) {
            let _ = writeln!(t_old_spec, "100644 blob {b_old}\td_{i:03}.txt");
            let _ = writeln!(t_new_spec, "100644 blob {b_new}\ta_{i:03}.txt");
        }
        let t_old = run_in(&many, &["mktree"], Some(t_old_spec.as_bytes()));
        let t_new = run_in(&many, &["mktree"], Some(t_new_spec.as_bytes()));
        run_in(&many, &["config", "user.name", "Alice Developer"], None);
        run_in(&many, &["config", "user.email", "alice@example.com"], None);
        let c_old = run_in(&many, &["commit-tree", &t_old, "-m", "many"], None);
        run_in(&many, &["update-ref", "refs/heads/main", &c_old], None);
        run_in(&many, &["read-tree", &t_new], None);
        let (many_repo, _) = crate::discovery::discover_repository(Some(&many)).unwrap();
        let (many_staged, _, _, _) = scan_status_gix(&many_repo, &cancel).unwrap();
        assert!(!many_staged.is_empty());

        // 6. Unix-only: FIFO staged loose blob propagates `TigError::Security` (no CLI fallback).
        #[cfg(unix)]
        {
            let sec_dir = dir.path().join("sec");
            std::fs::create_dir_all(&sec_dir).unwrap();
            run_in(&sec_dir, &["init", "-b", "main"], None);
            run_in(&sec_dir, &["config", "user.name", "Alice Developer"], None);
            run_in(
                &sec_dir,
                &["config", "user.email", "alice@example.com"],
                None,
            );
            std::fs::write(sec_dir.join("k.txt"), b"keep\n").unwrap();
            run_in(&sec_dir, &["add", "k.txt"], None);
            run_in(&sec_dir, &["commit", "-m", "init"], None);
            std::fs::write(sec_dir.join("n.txt"), b"new_fifo_blob\n").unwrap();
            run_in(&sec_dir, &["add", "n.txt"], None);
            let n_blob = run_in(&sec_dir, &["rev-parse", ":n.txt"], None);
            let n_obj = sec_dir
                .join(".git/objects")
                .join(&n_blob[..2])
                .join(&n_blob[2..]);
            let (sec_repo, sec_info) =
                crate::discovery::discover_repository(Some(&sec_dir)).unwrap();
            std::fs::remove_file(&n_obj).unwrap();
            assert!(
                Command::new("mkfifo")
                    .arg(&n_obj)
                    .status()
                    .unwrap()
                    .success()
            );
            let scan_sec_err = scan_status(&sec_repo, &sec_info, "main".to_string(), None, &cancel);
            assert!(
                matches!(scan_sec_err, Err(TigError::Security(_))),
                "{scan_sec_err:?}"
            );
            let _ = std::fs::remove_file(&n_obj);
        }
    }
}
