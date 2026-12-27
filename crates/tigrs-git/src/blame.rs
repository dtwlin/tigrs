// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Incremental file annotation and blame engine using in-process `gix`
//! with automatic Tier-2 `git blame --line-porcelain` fallback.

use crate::tree::{decode_blob_lines, is_binary_data};
use gix::ObjectId;
use gix::bstr::ByteSlice;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tigrs_core::ansi::strip_control_chars;
use tigrs_core::error::{Result, TigError};

/// Number of hex characters shown in the blame view's abbreviated commit column.
const SHORT_COMMIT_ID_LEN: usize = 8;

/// Formats a Unix epoch timestamp (seconds) into a `YYYY-MM-DD` civil date string.
#[inline]
pub fn format_epoch_date(secs: i64) -> String {
    let mut buf = [0u8; 10];
    crate::types::format_epoch_date_buf(secs, &mut buf).to_string()
}

/// A single blamed line in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameLine {
    /// 1-based line number in the blamed file.
    pub line_number: usize,
    /// The commit ID that introduced or last modified this line.
    pub commit_id: ObjectId,
    /// 8-character short commit hash.
    pub short_commit_id: Arc<str>,
    /// Author name of the commit.
    pub author: Arc<str>,
    /// Author timestamp formatted as YYYY-MM-DD.
    pub author_date: Arc<str>,
    /// One-line commit summary / title.
    pub summary: Arc<str>,
    /// The text content of the line.
    pub content: String,
    /// True if this line is the start of a hunk from this commit.
    pub is_hunk_start: bool,
    /// The parent commit ID of `commit_id`, if one exists (for `,` navigation).
    pub parent_commit_id: Option<ObjectId>,
    /// Sanitized original file path in the source commit (if renamed) for terminal display.
    pub source_path: Option<String>,
    /// Original unsanitized raw source path bytes when they differ from `source_path`.
    pub raw_source_path: Option<Box<[u8]>>,
    /// 1-based line number in the source commit.
    pub source_line_number: usize,
}

impl BlameLine {
    /// Returns the exact raw repository-relative source path bytes, if a source path was recorded.
    #[must_use]
    pub fn raw_source_path_bytes(&self) -> Option<&[u8]> {
        self.raw_source_path
            .as_deref()
            .or_else(|| self.source_path.as_deref().map(str::as_bytes))
    }

    /// Returns the exact source path as UTF-8, or `None` if absent or non-UTF-8.
    #[must_use]
    pub fn exact_utf8_source_path(&self) -> Option<&str> {
        self.raw_source_path_bytes()
            .and_then(|b| std::str::from_utf8(b).ok())
    }

    /// Returns `true` when [`Self::source_path`] is present, byte-exact, and free of
    /// terminal control or `BiDi` override characters.
    #[must_use]
    pub fn has_exact_display_source_path(&self) -> bool {
        self.source_path
            .as_deref()
            .is_some_and(|s| self.raw_source_path.is_none() && strip_control_chars(s) == s)
    }
}

/// The result of blaming a file.
#[derive(Debug, Clone)]
pub struct BlameResult {
    /// The commit ID at which the blame was computed.
    pub commit_id: ObjectId,
    /// The path of the file blamed.
    pub path: String,
    /// Whether the file is binary (cannot be blamed/annotated).
    pub is_binary: bool,
    /// All blamed lines in order (1..=N).
    pub lines: Vec<BlameLine>,
}

/// Computes blame annotation for `path` at `commit_oid` using in-process `gix`,
/// falling back to `git blame --line-porcelain` if necessary.
pub fn compute_blame(
    repo: &gix::Repository,
    work_dir: Option<&Path>,
    commit_oid: ObjectId,
    path: &str,
) -> Result<BlameResult> {
    compute_blame_cancellable(
        repo,
        work_dir,
        commit_oid,
        path,
        &tigrs_core::CancellationToken::none(),
    )
}

/// Cancellable variant of [`compute_blame`].
pub fn compute_blame_cancellable(
    repo: &gix::Repository,
    work_dir: Option<&Path>,
    commit_oid: ObjectId,
    path: &str,
    cancel: &tigrs_core::CancellationToken,
) -> Result<BlameResult> {
    cancel.check_cancelled()?;
    // Peel annotated tag OIDs boundedly up front so cyclic tags fail closed and valid tags run
    // directly in hardened Tier-1 `gix` without falling back to CLI `git blame`.
    let target_commit_oid = match crate::path_security::peel_object_to_kind_bounded(
        repo,
        commit_oid,
        gix::objs::Kind::Commit,
    ) {
        Ok(obj) => obj.id,
        Err(err @ TigError::Security(_)) => return Err(err),
        Err(_) => commit_oid,
    };
    match compute_blame_gix_cancellable(repo, target_commit_oid, path, cancel) {
        Ok(result) => Ok(result),
        Err(TigError::Cancelled) => Err(TigError::Cancelled),
        Err(TigError::Security(msg)) => Err(TigError::Security(msg)),
        Err(_err) => {
            let fallback_dir = work_dir
                .or_else(|| repo.workdir())
                .or_else(|| Some(repo.git_dir()));
            compute_blame_via_cli_cancellable(fallback_dir, Some(target_commit_oid), path, cancel)
        }
    }
}

#[derive(Clone)]
struct CommitMeta {
    short_id: Arc<str>,
    author: Arc<str>,
    date: Arc<str>,
    summary: Arc<str>,
    parent_ids: Vec<ObjectId>,
}

/// In-process blame via `gix`.
pub fn compute_blame_gix(
    repo: &gix::Repository,
    commit_oid: ObjectId,
    path: &str,
) -> Result<BlameResult> {
    compute_blame_gix_cancellable(
        repo,
        commit_oid,
        path,
        &tigrs_core::CancellationToken::none(),
    )
}

/// Maximum total tree object fetches permitted inside a single `gix::blame::file` traversal.
/// Sized to accommodate multi-million-commit monorepos (e.g., Linux kernel deep subdirectories)
/// while per-step budgets bound individual tree-diff steps.
const MAX_BLAME_TREE_FETCHES: usize = 20_000_000;
/// Maximum cumulative raw tree object bytes served across an entire `gix::blame::file` traversal
/// (32 GiB of transient reused decode-buffer reads; `gix-blame` does not retain historical trees).
const MAX_BLAME_TREE_BYTES_SERVED: u64 = 32 * 1024 * 1024 * 1024;
/// Maximum tree object fetches permitted within a single blame commit step (reset on every
/// `Commit` or depth-0 root tree lookup).
const MAX_BLAME_STEP_TREE_FETCHES: usize = 65_536;
/// Maximum cumulative raw tree bytes served within a single blame commit step (64 MiB).
const MAX_BLAME_STEP_TREE_BYTES: u64 = 64 * 1024 * 1024;
/// Upper cap on `dag_memo` and `tree_depth` entries before clearing at a root-tree boundary so
/// 100k-commit legitimate blame walks stay bounded in RAM.
const BLAME_DAG_MEMO_MAX_ENTRIES: usize = 250_000;
/// Maximum blobs loaded within a single blame commit step while similarity rename tracking is
/// active (strictly bounds `gix-diff`'s per-item `Signature` memory in `find_file_renames`).
const MAX_BLAME_RENAME_STEP_BLOBS: usize = 128;
/// Maximum cumulative blob bytes decoded within a single blame commit step while similarity
/// rename tracking is active (16 MiB).
const MAX_BLAME_RENAME_STEP_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum cumulative rename-similarity blob lookups across an entire `gix::blame::file` run.
const MAX_BLAME_RENAME_TOTAL_BLOBS: usize = 1_024;
/// Maximum cumulative rename-similarity blob bytes across an entire `gix::blame::file` run (64 MiB).
const MAX_BLAME_RENAME_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum `try_header` lookups within a single blame commit step while similarity rename tracking
/// is active (guards against header-only unique-basename CPU loops).
const MAX_BLAME_RENAME_STEP_HEADERS: usize = 1_024;
/// Maximum lines in any single blob decoded during in-process blame (guards against 49M-`\n`
/// blobs expanding into multi-GiB `BlameLine` vectors).
const MAX_BLAME_BLOB_LINES: usize = 500_000;

struct BlameOdbGuardState {
    tree_fetches: usize,
    total_tree_bytes: u64,
    per_step_tree_fetches: usize,
    per_step_tree_bytes: u64,
    /// Maps known child subtree OIDs (`depth >= 1`) to `(depth, path_bytes)` observed along
    /// traversed parent trees so deep non-repeated chains are caught in O(1) without expanding
    /// unrelated sibling subtrees.
    tree_depth: HashMap<ObjectId, (u16, u32)>,
    /// Subtrees (`depth >= 1`) already visited within the current root-tree step; cleared when a
    /// `Commit` or depth-0 root tree is fetched so true in-step diamond DAGs trigger targeted
    /// validation while straight-line history walks incur zero recursive tree validation.
    step_seen_subtrees: std::collections::HashSet<ObjectId>,
    /// Reusable per-tree scratch set for detecting duplicate child subtree OIDs within a single
    /// tree object without allocating per fetch.
    scratch_child_trees: std::collections::HashSet<ObjectId>,
    dag_memo: crate::path_security::TreeDagMemo,
    rename_similarity_active: bool,
    per_step_blob_finds: usize,
    per_step_blob_bytes: u64,
    per_step_header_calls: usize,
    total_rename_blob_finds: usize,
    total_rename_blob_bytes: u64,
    rename_budget_exceeded: bool,
    security_error: Option<String>,
}

impl BlameOdbGuardState {
    fn new(rename_similarity_active: bool) -> Self {
        Self {
            tree_fetches: 0,
            total_tree_bytes: 0,
            per_step_tree_fetches: 0,
            per_step_tree_bytes: 0,
            tree_depth: HashMap::new(),
            step_seen_subtrees: std::collections::HashSet::new(),
            scratch_child_trees: std::collections::HashSet::new(),
            dag_memo: crate::path_security::TreeDagMemo::new(),
            rename_similarity_active,
            per_step_blob_finds: 0,
            per_step_blob_bytes: 0,
            per_step_header_calls: 0,
            total_rename_blob_finds: 0,
            total_rename_blob_bytes: 0,
            rename_budget_exceeded: false,
            security_error: None,
        }
    }
}

/// Thin ODB wrapper that aborts `gix::blame::file` promptly on cancellation, oversized objects,
/// loose-object FIFOs, or exponential / deep-path tree-DAG bombs (both with and without
/// `commit-graph`, and whether or not tree OIDs repeat).
struct CancellableOdb<'a, O> {
    inner: &'a O,
    repo: &'a gix::Repository,
    obj_dirs: Vec<std::path::PathBuf>,
    /// Pre-scanned fanout bitset (`0x00..=0xff`) of loose-object buckets that actually exist on
    /// disk across `obj_dirs`. On fully-packed repositories (all `false`), `verify_loose` becomes
    /// a single O(1) array check with zero filesystem syscalls per object lookup.
    has_loose_bucket: [bool; 256],
    cancel: &'a tigrs_core::CancellationToken,
    state: Arc<parking_lot::Mutex<BlameOdbGuardState>>,
}

/// Scans `obj_dirs` once to determine which two-hex-digit loose-object fanout directories
/// (`00`..`ff`) exist on disk. If `obj_dirs` is empty or unreadable, conservatively marks all
/// 256 buckets present so every lookup still performs loose-object checks.
pub(crate) fn scan_loose_object_buckets(obj_dirs: &[std::path::PathBuf]) -> [bool; 256] {
    if obj_dirs.is_empty() {
        return [true; 256];
    }
    let mut buckets = [false; 256];
    for dir in obj_dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return [true; 256];
        };
        for entry in rd {
            let Ok(entry) = entry else {
                return [true; 256];
            };
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.len() == 2
                && let Ok(byte) = u8::from_str_radix(s, 16)
            {
                buckets[usize::from(byte)] = true;
            }
        }
    }
    buckets
}

impl<O: gix::objs::Find + gix::objs::FindHeader> CancellableOdb<'_, O> {
    #[inline]
    fn verify_loose(&self, oid: ObjectId) -> std::result::Result<(), String> {
        if !self.has_loose_bucket[usize::from(oid.as_bytes()[0])] {
            return Ok(());
        }
        if self.obj_dirs.is_empty() {
            crate::path_security::verify_loose_object_in_repo_nonblocking(self.repo, oid)
        } else {
            crate::path_security::verify_loose_object_nonblocking(&self.obj_dirs, oid)
        }
    }

    fn validate_tree(&self, tid: ObjectId, state: &mut BlameOdbGuardState) -> gix::Result<()> {
        if state.dag_memo.contains_key(&(None, Some(tid))) {
            return Ok(());
        }
        if state.dag_memo.len() > BLAME_DAG_MEMO_MAX_ENTRIES {
            state.dag_memo.clear();
        }
        let mut batch_cum_bytes = 0u64;
        let dirs_opt = (!self.obj_dirs.is_empty()).then_some(self.obj_dirs.as_slice());
        match crate::path_security::verify_tree_diff_dag_bounded_with_odb(
            self.inner,
            Some(self.repo),
            dirs_opt,
            None,
            Some(tid),
            &mut state.dag_memo,
            &mut batch_cum_bytes,
            self.cancel,
        ) {
            Ok(_) => Ok(()),
            Err(TigError::Security(msg)) => {
                state.security_error = Some(msg);
                Err(gix::error::message("blame security violation").into())
            }
            Err(TigError::Cancelled) => Err(gix::error::message("blame cancelled").into()),
            Err(_) => Err(gix::error::message("blame tree validation failed").into()),
        }
    }
}

impl<O: gix::objs::Find + gix::objs::FindHeader> gix::objs::Find for CancellableOdb<'_, O> {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> gix::Result<Option<gix::objs::Data<'a>>> {
        if self.cancel.is_cancelled() {
            return Err(gix::error::message("blame cancelled").into());
        }
        {
            let mut guard = self.state.lock();
            if guard.security_error.is_some() {
                return Err(gix::error::message("blame security violation").into());
            }
            if guard.rename_similarity_active {
                guard.per_step_header_calls = guard.per_step_header_calls.saturating_add(1);
                if guard.per_step_header_calls > MAX_BLAME_RENAME_STEP_HEADERS {
                    guard.rename_budget_exceeded = true;
                    return Err(
                        gix::error::message("blame rename similarity budget exceeded").into(),
                    );
                }
            }
        }
        let oid = id.to_owned();
        if let Err(msg) = self.verify_loose(oid) {
            self.state.lock().security_error = Some(msg);
            return Err(gix::error::message("blame security violation").into());
        }
        if let Ok(Some(hdr)) = self.inner.try_header(id) {
            if hdr.kind == gix::objs::Kind::Tree
                && hdr.size > crate::path_security::MAX_SINGLE_TREE_OBJECT_BYTES
            {
                let msg = format!(
                    "Untrusted repository tree object {oid} exceeds maximum safe size ({} bytes)",
                    crate::path_security::MAX_SINGLE_TREE_OBJECT_BYTES
                );
                self.state.lock().security_error = Some(msg);
                return Err(gix::error::message("blame security violation").into());
            }
            if hdr.kind == gix::objs::Kind::Blob {
                if hdr.size > crate::diff::MAX_DIFF_BLOB_BYTES as u64 {
                    let mut guard = self.state.lock();
                    if guard.rename_similarity_active {
                        guard.rename_budget_exceeded = true;
                        return Err(
                            gix::error::message("blame rename similarity budget exceeded").into(),
                        );
                    }
                    let msg = format!(
                        "Untrusted repository blob object {oid} exceeds maximum safe size ({} bytes)",
                        crate::diff::MAX_DIFF_BLOB_BYTES
                    );
                    guard.security_error = Some(msg);
                    return Err(gix::error::message("blame security violation").into());
                }
                let mut guard = self.state.lock();
                if guard.rename_similarity_active && guard.per_step_blob_finds >= 2 {
                    let next_step_finds = guard.per_step_blob_finds.saturating_add(1);
                    let next_step_bytes = guard.per_step_blob_bytes.saturating_add(hdr.size);
                    let next_total_finds = guard.total_rename_blob_finds.saturating_add(1);
                    let next_total_bytes = guard.total_rename_blob_bytes.saturating_add(hdr.size);
                    if next_step_finds > MAX_BLAME_RENAME_STEP_BLOBS
                        || next_step_bytes > MAX_BLAME_RENAME_STEP_BYTES
                        || next_total_finds > MAX_BLAME_RENAME_TOTAL_BLOBS
                        || next_total_bytes > MAX_BLAME_RENAME_TOTAL_BYTES
                    {
                        guard.rename_budget_exceeded = true;
                        return Err(
                            gix::error::message("blame rename similarity budget exceeded").into(),
                        );
                    }
                }
            }
        }
        if self.cancel.is_cancelled() {
            return Err(gix::error::message("blame cancelled").into());
        }

        let found = self.inner.try_find(id, buffer)?;
        if let Some(ref d) = found {
            match d.kind {
                gix::objs::Kind::Commit => {
                    let mut guard = self.state.lock();
                    guard.per_step_blob_finds = 0;
                    guard.per_step_blob_bytes = 0;
                    guard.per_step_header_calls = 0;
                    guard.per_step_tree_fetches = 0;
                    guard.per_step_tree_bytes = 0;
                    guard.step_seen_subtrees.clear();
                }
                gix::objs::Kind::Blob => {
                    let len = d.data.len() as u64;
                    let mut guard = self.state.lock();
                    guard.per_step_blob_finds = guard.per_step_blob_finds.saturating_add(1);
                    guard.per_step_blob_bytes = guard.per_step_blob_bytes.saturating_add(len);
                    if guard.per_step_blob_finds > 2 {
                        guard.total_rename_blob_finds =
                            guard.total_rename_blob_finds.saturating_add(1);
                        guard.total_rename_blob_bytes =
                            guard.total_rename_blob_bytes.saturating_add(len);
                    }
                    let rename_active = guard.rename_similarity_active;
                    drop(guard);
                    if memchr::memchr_iter(b'\n', d.data)
                        .take(MAX_BLAME_BLOB_LINES + 1)
                        .count()
                        > MAX_BLAME_BLOB_LINES
                    {
                        let mut guard = self.state.lock();
                        if rename_active {
                            guard.rename_budget_exceeded = true;
                            return Err(gix::error::message(
                                "blame rename similarity budget exceeded",
                            )
                            .into());
                        }
                        let msg = format!(
                            "Untrusted repository blame blob object {oid} exceeds maximum safe line count ({MAX_BLAME_BLOB_LINES})"
                        );
                        guard.security_error = Some(msg);
                        return Err(gix::error::message("blame security violation").into());
                    }
                }
                _ => {}
            }
        }
        if let Some(ref d) = found
            && d.kind == gix::objs::Kind::Tree
        {
            if let Err(msg) = crate::path_security::verify_tree_entries_sorted(d.data, oid.kind()) {
                self.state.lock().security_error = Some(msg);
                return Err(gix::error::message("blame security violation").into());
            }
            let len = d.data.len() as u64;
            let mut guard = self.state.lock();
            guard.per_step_blob_finds = 0;
            guard.per_step_blob_bytes = 0;
            guard.per_step_header_calls = 0;
            guard.tree_fetches += 1;
            guard.total_tree_bytes = guard.total_tree_bytes.saturating_add(len);
            if guard.tree_fetches > MAX_BLAME_TREE_FETCHES
                || guard.total_tree_bytes > MAX_BLAME_TREE_BYTES_SERVED
            {
                let msg = format!(
                    "Untrusted repository blame tree traversal exceeded safe budget ({MAX_BLAME_TREE_FETCHES} trees / {MAX_BLAME_TREE_BYTES_SERVED} bytes)"
                );
                guard.security_error = Some(msg);
                return Err(gix::error::message("blame security violation").into());
            }

            let (depth, path_bytes) = guard.tree_depth.get(&oid).copied().unwrap_or((0, 0));
            if usize::from(depth) > crate::path_security::MAX_TREE_DAG_DEPTH {
                let msg = format!(
                    "Untrusted repository blame tree traversal exceeds maximum safe nesting depth ({})",
                    crate::path_security::MAX_TREE_DAG_DEPTH
                );
                guard.security_error = Some(msg);
                return Err(gix::error::message("blame security violation").into());
            }

            let mut to_validate: Vec<ObjectId> = Vec::new();
            if depth == 0 {
                guard.per_step_tree_fetches = 0;
                guard.per_step_tree_bytes = 0;
                guard.step_seen_subtrees.clear();
                if guard.tree_depth.len() > BLAME_DAG_MEMO_MAX_ENTRIES {
                    guard.tree_depth.clear();
                }
            } else if !guard.step_seen_subtrees.insert(oid) {
                // Same child subtree visited more than once inside a single step: validate
                // this subtree's DAG (targeted, never expanding unrelated root siblings).
                to_validate.push(oid);
            }

            guard.per_step_tree_fetches = guard.per_step_tree_fetches.saturating_add(1);
            guard.per_step_tree_bytes = guard.per_step_tree_bytes.saturating_add(len);
            if guard.per_step_tree_fetches > MAX_BLAME_STEP_TREE_FETCHES
                || guard.per_step_tree_bytes > MAX_BLAME_STEP_TREE_BYTES
            {
                let msg = format!(
                    "Untrusted repository blame single-step tree traversal exceeded safe budget ({MAX_BLAME_STEP_TREE_FETCHES} trees / {MAX_BLAME_STEP_TREE_BYTES} bytes)"
                );
                guard.security_error = Some(msg);
                return Err(gix::error::message("blame security violation").into());
            }

            guard.scratch_child_trees.clear();
            let child_depth = depth.saturating_add(1);
            for entry in gix::objs::TreeRefIter::from_bytes(d.data, oid.kind()).flatten() {
                if !entry.mode.is_tree() {
                    continue;
                }
                let child_oid = entry.oid.to_owned();
                if child_oid.is_empty_tree() {
                    continue;
                }
                if !guard.scratch_child_trees.insert(child_oid) {
                    to_validate.push(child_oid);
                }
                let name_len = u32::try_from(entry.filename.len()).unwrap_or(u32::MAX);
                let child_path_bytes = path_bytes.saturating_add(name_len).saturating_add(1);
                guard
                    .tree_depth
                    .entry(child_oid)
                    .and_modify(|e| {
                        e.0 = e.0.max(child_depth);
                        e.1 = e.1.max(child_path_bytes);
                    })
                    .or_insert((child_depth, child_path_bytes));
            }

            if !to_validate.is_empty() {
                let state = &mut *guard;
                for tid in to_validate {
                    self.validate_tree(tid, state)?;
                }
            }
        }
        Ok(found)
    }
}

impl<O: gix::objs::FindHeader> gix::objs::FindHeader for CancellableOdb<'_, O> {
    fn try_header(&self, id: &gix::hash::oid) -> gix::Result<Option<gix::objs::Header>> {
        if self.cancel.is_cancelled() {
            return Err(gix::error::message("blame cancelled").into());
        }
        {
            let mut guard = self.state.lock();
            if guard.security_error.is_some() {
                return Err(gix::error::message("blame security violation").into());
            }
            if guard.rename_similarity_active {
                guard.per_step_header_calls = guard.per_step_header_calls.saturating_add(1);
                if guard.per_step_header_calls > MAX_BLAME_RENAME_STEP_HEADERS {
                    guard.rename_budget_exceeded = true;
                    return Err(
                        gix::error::message("blame rename similarity budget exceeded").into(),
                    );
                }
            }
        }
        let oid = id.to_owned();
        if self.has_loose_bucket[usize::from(oid.as_bytes()[0])]
            && let Err(msg) = if self.obj_dirs.is_empty() {
                crate::path_security::verify_loose_object_in_repo_nonblocking(self.repo, oid)
            } else {
                crate::path_security::verify_loose_object_nonblocking(&self.obj_dirs, oid)
            }
        {
            self.state.lock().security_error = Some(msg);
            return Err(gix::error::message("blame security violation").into());
        }
        self.inner.try_header(id)
    }
}

fn preflight_blame_target_binary(
    repo: &gix::Repository,
    obj_dirs: &[std::path::PathBuf],
    has_loose_bucket: &[bool; 256],
    commit_oid: ObjectId,
    clean_path: &str,
) -> Result<Option<BlameResult>> {
    let verify_oid = |oid: ObjectId| -> Result<()> {
        if !has_loose_bucket[usize::from(oid.as_bytes()[0])] {
            return Ok(());
        }
        let res = if obj_dirs.is_empty() {
            crate::path_security::verify_loose_object_in_repo_nonblocking(repo, oid)
        } else {
            crate::path_security::verify_loose_object_nonblocking(obj_dirs, oid)
        };
        res.map_err(TigError::Security)
    };

    verify_oid(commit_oid)?;
    let Ok(commit_obj) = crate::path_security::peel_object_to_kind_bounded(
        repo,
        commit_oid,
        gix::objs::Kind::Commit,
    ) else {
        return Ok(None);
    };
    let Ok(commit) = commit_obj.try_into_commit() else {
        return Ok(None);
    };
    let Ok(root_tree_id) = commit.tree_id() else {
        return Ok(None);
    };

    let mut current_id = root_tree_id.detach();
    let mut parts = clean_path.split('/').peekable();
    while let Some(part) = parts.next() {
        verify_oid(current_id)?;
        let Ok(hdr) = repo.find_header(current_id) else {
            return Ok(None);
        };
        if hdr.kind() != gix::objs::Kind::Tree
            || hdr.size() > crate::path_security::MAX_SINGLE_TREE_OBJECT_BYTES
        {
            return Ok(None);
        }
        let Ok(tree_obj) = repo.find_object(current_id) else {
            return Ok(None);
        };
        if tree_obj.kind != gix::objs::Kind::Tree {
            return Ok(None);
        }
        if let Err(msg) =
            crate::path_security::verify_tree_entries_sorted(&tree_obj.data, current_id.kind())
        {
            return Err(TigError::Security(msg));
        }

        let mut matched = None;
        for entry_res in gix::objs::TreeRefIter::from_bytes(&tree_obj.data, current_id.kind()) {
            let Ok(entry) = entry_res else {
                return Ok(None);
            };
            if entry.filename == part.as_bytes() {
                matched = Some((entry.mode, entry.oid.to_owned()));
                break;
            }
        }
        let Some((mode, next_id)) = matched else {
            return Ok(None);
        };
        let is_last = parts.peek().is_none();
        if is_last {
            if !mode.is_blob() {
                return Ok(None);
            }
            verify_oid(next_id)?;
            let Ok(blob_hdr) = repo.find_header(next_id) else {
                return Ok(None);
            };
            if blob_hdr.kind() != gix::objs::Kind::Blob {
                return Ok(None);
            }
            if blob_hdr.size() > crate::diff::MAX_DIFF_BLOB_BYTES as u64 {
                return Ok(Some(BlameResult {
                    commit_id: commit_oid,
                    path: clean_path.to_string(),
                    is_binary: true,
                    lines: Vec::new(),
                }));
            }
            if let Ok(blob_obj) = repo.find_object(next_id)
                && is_binary_data(&blob_obj.data)
            {
                return Ok(Some(BlameResult {
                    commit_id: commit_oid,
                    path: clean_path.to_string(),
                    is_binary: true,
                    lines: Vec::new(),
                }));
            }
            return Ok(None);
        } else if !mode.is_tree() {
            return Ok(None);
        }
        current_id = next_id;
    }

    Ok(None)
}

/// Cancellable in-process blame via `gix`.
pub fn compute_blame_gix_cancellable(
    repo: &gix::Repository,
    commit_oid: ObjectId,
    path: &str,
    cancel: &tigrs_core::CancellationToken,
) -> Result<BlameResult> {
    let clean_rel = crate::path_security::RepoRelPath::parse(path)?;
    let obj_dirs = crate::path_security::verify_objects_and_alternates_nonblocking(
        repo.git_dir(),
        repo.common_dir(),
    )
    .map_err(TigError::Security)?;
    let has_loose_bucket = scan_loose_object_buckets(&obj_dirs);
    if let Some(binary_res) = preflight_blame_target_binary(
        repo,
        &obj_dirs,
        &has_loose_bucket,
        commit_oid,
        clean_rel.as_str(),
    )? {
        return Ok(binary_res);
    }
    let guard_state = Arc::new(parking_lot::Mutex::new(BlameOdbGuardState::new(true)));
    let odb = CancellableOdb {
        inner: &repo.objects,
        repo,
        obj_dirs: obj_dirs.clone(),
        has_loose_bucket,
        cancel,
        state: Arc::clone(&guard_state),
    };
    let similarity_rewrites = Some(gix::diff::Rewrites {
        copies: None,
        percentage: Some(0.5),
        limit: crate::diff::MAX_SIMILARITY_RENAME_ITEMS,
        track_empty: false,
    });
    match compute_blame_gix_with_odb(repo, odb, commit_oid, path, similarity_rewrites, cancel) {
        Ok(res) => Ok(res),
        Err(err) => {
            let (sec_err, exceeded) = {
                let mut g = guard_state.lock();
                (g.security_error.take(), g.rename_budget_exceeded)
            };
            if let Some(msg) = sec_err {
                return Err(TigError::Security(msg));
            }
            if exceeded && !cancel.is_cancelled() {
                // Retry once in-process with exact-OID renames only (`percentage: None`) so
                // large refactor commits or adversarial unique-basename rename bombs finish
                // cleanly with zero `Signature` allocations and without invoking CLI fallback.
                let retry_state = Arc::new(parking_lot::Mutex::new(BlameOdbGuardState::new(false)));
                let retry_odb = CancellableOdb {
                    inner: &repo.objects,
                    repo,
                    obj_dirs,
                    has_loose_bucket,
                    cancel,
                    state: Arc::clone(&retry_state),
                };
                let exact_rewrites = Some(gix::diff::Rewrites {
                    copies: None,
                    percentage: None,
                    limit: 0,
                    track_empty: false,
                });
                return match compute_blame_gix_with_odb(
                    repo,
                    retry_odb,
                    commit_oid,
                    path,
                    exact_rewrites,
                    cancel,
                ) {
                    Ok(res) => Ok(res),
                    Err(retry_err) => {
                        if let Some(msg) = retry_state.lock().security_error.take() {
                            return Err(TigError::Security(msg));
                        }
                        Err(retry_err)
                    }
                };
            }
            Err(err)
        }
    }
}

fn compute_blame_gix_with_odb<O>(
    repo: &gix::Repository,
    odb: O,
    commit_oid: ObjectId,
    path: &str,
    rewrites: Option<gix::diff::Rewrites>,
    cancel: &tigrs_core::CancellationToken,
) -> Result<BlameResult>
where
    O: gix::objs::Find + gix::objs::FindHeader,
{
    cancel.check_cancelled()?;
    let clean_rel = crate::path_security::RepoRelPath::parse(path)?;
    let clean_path = clean_rel.as_str().to_string();
    let bpath = clean_path.as_bytes().as_bstr();

    crate::path_security::verify_git_index_and_shared_indexes_nonblocking(repo.git_dir())?;
    // Ignore corrupt `commit-graph` files instead of failing Tier-1 blame into CLI fallback.
    let cache = repo.commit_graph_if_enabled().ok().flatten();
    let index = repo
        .index_or_empty()
        .map_err(|e| TigError::Git(format!("gix blame index failed: {e}")))?;
    let attr_stack = repo
        .attributes_only(
            &index,
            gix::worktree::stack::state::attributes::Source::IdMapping,
        )
        .map_err(|e| TigError::Git(format!("gix blame attributes failed: {e}")))?;
    let mut resource_cache = gix::diff::resource_cache(
        repo,
        gix::diff::blob::pipeline::Mode::ToGit,
        attr_stack.detach(),
        gix::diff::blob::pipeline::WorktreeRoots::default(),
    )
    .map_err(|e| TigError::Git(format!("gix blame resource cache failed: {e}")))?;
    let diff_algorithm = repo
        .diff_algorithm()
        .map_err(|e| TigError::Git(format!("gix blame diff algorithm failed: {e}")))?;
    let options = gix::blame::Options {
        diff_algorithm,
        ranges: gix::blame::BlameRanges::default(),
        since: None,
        rewrites,
        debug_track_path: false,
    };

    // Guard against upstream `gix-blame` debug panic on merged unrelated histories
    // (multiple root commits where a newer root is popped while an older root stays queued),
    // converting a panic into a recoverable error so `compute_blame_cancellable` falls back to CLI.
    let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        gix::blame::file(
            odb,
            gix::blame::Start::Commit(commit_oid),
            cache,
            &mut resource_cache,
            bpath,
            options,
        )
    })) {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_e)) if cancel.is_cancelled() => return Err(TigError::Cancelled),
        Ok(Err(e)) => return Err(TigError::Git(format!("gix blame failed: {e}"))),
        Err(_) => {
            return Err(TigError::Git(
                "gix blame panicked on multi-root history; falling back to CLI".to_string(),
            ));
        }
    };
    cancel.check_cancelled()?;

    if is_binary_data(&outcome.blob) {
        return Ok(BlameResult {
            commit_id: commit_oid,
            path: clean_path.clone(),
            is_binary: true,
            lines: Vec::new(),
        });
    }

    let (_, text_lines) = decode_blob_lines(&outcome.blob);
    if text_lines.is_empty() {
        return Ok(BlameResult {
            commit_id: commit_oid,
            path: clean_path.clone(),
            is_binary: false,
            lines: Vec::new(),
        });
    }

    let mut commit_cache: HashMap<ObjectId, CommitMeta> = HashMap::new();

    let shallow_commits = repo.shallow_commits().ok().flatten();
    let mut get_meta = |cid: ObjectId| -> CommitMeta {
        if let Some(m) = commit_cache.get(&cid) {
            return m.clone();
        }

        let hex = cid.to_hex().to_string();
        let short_id: Arc<str> = Arc::from(&hex[..SHORT_COMMIT_ID_LEN.min(hex.len())]);

        let (author, date, summary, parent_ids) =
            match crate::path_security::peel_object_to_kind_bounded(
                repo,
                cid,
                gix::objs::Kind::Commit,
            )
            .ok()
            .and_then(|obj| obj.try_into_commit().ok())
            {
                Some(commit) => {
                    let author_name: Arc<str> = commit.author().map_or_else(
                        |_| Arc::from("<unknown>"),
                        |a| Arc::from(&*strip_control_chars(&a.name.to_str_lossy())),
                    );
                    let time_secs = commit
                        .author()
                        .ok()
                        .and_then(|a| a.time().ok())
                        .map_or(0, |t| t.seconds);
                    let date_str: Arc<str> = Arc::from(format_epoch_date(time_secs).as_str());
                    let title: Arc<str> = commit.message().map_or_else(
                        |_| Arc::from(""),
                        |m| Arc::from(&*strip_control_chars(&m.summary().to_str_lossy())),
                    );
                    // Defensive future-proofing: upstream `gix-blame` currently errors out on
                    // shallow boundaries (causing `compute_blame` to fall back to `git blame`),
                    // so strip parents here too in case `gix-blame` gains shallow support.
                    let is_shallow = shallow_commits
                        .as_ref()
                        .is_some_and(|commits| commits.binary_search(&cid).is_ok());
                    let parent_ids = if is_shallow {
                        Vec::new()
                    } else {
                        commit.parent_ids().map(gix::Id::detach).collect()
                    };
                    (author_name, date_str, title, parent_ids)
                }
                None => (
                    Arc::from("<unknown>"),
                    Arc::from("1970-01-01"),
                    Arc::from(""),
                    Vec::new(),
                ),
            };

        let meta = CommitMeta {
            short_id,
            author,
            date,
            summary,
            parent_ids,
        };
        commit_cache.insert(cid, meta.clone());
        meta
    };

    let mut merge_parent_cache: HashMap<(ObjectId, Box<[u8]>), Option<ObjectId>> = HashMap::new();
    let mut resolve_parent_for_entry = |cid: ObjectId,
                                        parent_ids: &[ObjectId],
                                        effective_path: &[u8]|
     -> Option<ObjectId> {
        if parent_ids.len() <= 1 {
            return parent_ids.first().copied();
        }
        if let Some(&cached) = merge_parent_cache.get(&(cid, effective_path.into())) {
            return cached;
        }
        let mut chosen = None;
        if !effective_path.is_empty() {
            for &pid in parent_ids {
                if let Ok(parent_obj) = crate::path_security::peel_object_to_kind_bounded(
                    repo,
                    pid,
                    gix::objs::Kind::Commit,
                ) && let Ok(parent_commit) = parent_obj.try_into_commit()
                    && let Ok(parent_tree) = parent_commit.tree()
                    && matches!(
                        parent_tree.lookup_entry(effective_path.split(|&b| b == b'/')),
                        Ok(Some(entry)) if entry.mode().is_blob() || entry.mode().is_link()
                    )
                {
                    chosen = Some(pid);
                    break;
                }
            }
            if chosen.is_none()
                && let Ok(path_str) = std::str::from_utf8(effective_path)
            {
                for &pid in parent_ids {
                    if crate::diff::resolve_rename_source_between_commits(repo, pid, cid, path_str)
                        .is_some()
                    {
                        chosen = Some(pid);
                        break;
                    }
                }
            }
        }
        let chosen = chosen.or_else(|| parent_ids.first().copied());
        merge_parent_cache.insert((cid, effective_path.into()), chosen);
        chosen
    };

    let mut lines = Vec::with_capacity(text_lines.len());
    let mut current_entry_idx = 0;

    for (line_idx, content) in text_lines.into_iter().enumerate() {
        if line_idx % 256 == 0 {
            cancel.check_cancelled()?;
        }
        let line_num_0 = line_idx as u32;

        while current_entry_idx < outcome.entries.len() {
            let entry = &outcome.entries[current_entry_idx];
            let entry_end = entry.start_in_blamed_file + entry.len.get();
            if line_num_0 < entry.start_in_blamed_file {
                break;
            }
            if line_num_0 < entry_end {
                break;
            }
            current_entry_idx += 1;
        }

        if let Some(entry) = outcome.entries.get(current_entry_idx)
            && line_num_0 >= entry.start_in_blamed_file
            && line_num_0 < entry.start_in_blamed_file + entry.len.get()
        {
            let offset = line_num_0 - entry.start_in_blamed_file;
            let is_hunk_start = offset == 0;
            let source_line = (entry.start_in_source_file + offset + 1) as usize;
            let meta = get_meta(entry.commit_id);
            let effective_path_bytes: &[u8] = entry
                .source_file_name
                .as_ref()
                .map_or(clean_path.as_bytes(), |name| name.as_ref());
            let parent_commit_id =
                resolve_parent_for_entry(entry.commit_id, &meta.parent_ids, effective_path_bytes);

            let (source_path, raw_source_path) = match entry.source_file_name.as_ref() {
                Some(name) => {
                    let raw_bytes: &[u8] = name.as_ref();
                    let clean = strip_control_chars(&name.to_str_lossy()).into_owned();
                    let raw_opt =
                        (raw_bytes != clean.as_bytes()).then(|| Box::<[u8]>::from(raw_bytes));
                    (Some(clean), raw_opt)
                }
                None => (None, None),
            };

            lines.push(BlameLine {
                line_number: line_idx + 1,
                commit_id: entry.commit_id,
                short_commit_id: meta.short_id,
                author: meta.author,
                author_date: meta.date,
                summary: meta.summary,
                content: content.to_string(),
                is_hunk_start,
                parent_commit_id,
                source_path,
                raw_source_path,
                source_line_number: source_line,
            });
            continue;
        }

        // Never fabricate `<unknown>` / `HEAD` blame lines when `gix::blame::file` returns
        // incomplete coverage (e.g. release builds on merged unrelated histories where
        // `gix-blame`'s debug_assert is compiled out); surface an error so Tier-2 CLI takes over.
        return Err(TigError::Git(format!(
            "gix blame returned incomplete line coverage at line {}",
            line_idx + 1
        )));
    }

    Ok(BlameResult {
        commit_id: commit_oid,
        path: clean_path.clone(),
        is_binary: false,
        lines,
    })
}

/// Fallback blame via `git blame --line-porcelain`.
pub fn compute_blame_via_cli(
    work_dir: Option<&Path>,
    commit_oid: Option<ObjectId>,
    path: &str,
) -> Result<BlameResult> {
    compute_blame_via_cli_cancellable(
        work_dir,
        commit_oid,
        path,
        &tigrs_core::CancellationToken::none(),
    )
}

/// Cancellable fallback blame via `git blame --line-porcelain`.
pub fn compute_blame_via_cli_cancellable(
    work_dir: Option<&Path>,
    commit_oid: Option<ObjectId>,
    path: &str,
    cancel: &tigrs_core::CancellationToken,
) -> Result<BlameResult> {
    cancel.check_cancelled()?;
    let clean_rel = crate::path_security::RepoRelPath::parse(path)?;
    let clean_path = clean_rel.as_str().to_string();
    let Some(cwd) = work_dir else {
        return Err(TigError::Git(
            "Repository directory is required for git blame".to_string(),
        ));
    };
    if commit_oid.is_none() {
        crate::path_security::verify_worktree_file_nonblocking(cwd, &clean_rel)?;
    }
    crate::path_security::verify_blame_cli_history_tree_dags_nonblocking(
        cwd,
        commit_oid,
        &clean_path,
        cancel,
    )?;
    let mut cmd = crate::path_security::safe_git_command(cwd)?;
    // `--porcelain` repeats a commit's header block only once, unlike
    // `--line-porcelain` which repeats it for every annotated line. On a file
    // with many lines per commit that is an order of magnitude less output to
    // pipe and parse; `parse_line_porcelain_blame` understands both.
    // `-c core.quotePath=false` prevents octal quoting of non-ASCII filenames.
    cmd.args(["-c", "core.quotePath=false"]);
    cmd.args(["blame", "--no-textconv", "--porcelain"]);
    if let Some(cid) = commit_oid {
        cmd.arg(cid.to_hex().to_string());
    }
    cmd.arg("--").arg(&clean_path);

    let output = crate::status::run_command_cancellable(&mut cmd, cancel)?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!("git blame failed: {err}")));
    }

    parse_line_porcelain_blame(
        &output.stdout,
        commit_oid.unwrap_or_else(|| ObjectId::null(gix::hash::Kind::Sha1)),
        &clean_path,
    )
}

/// Commit-scoped metadata from a `git blame` porcelain header block.
///
/// Held behind [`Arc`] handles so each blamed line attributed to the commit
/// shares one allocation per field instead of reallocating per line.
#[derive(Clone)]
struct PorcelainCommitMeta {
    short_id: Arc<str>,
    author: Arc<str>,
    date: Arc<str>,
    summary: Arc<str>,
    parent_id: Option<ObjectId>,
    source_path: Option<String>,
    raw_source_path: Option<Box<[u8]>>,
}

impl PorcelainCommitMeta {
    fn new(commit_id: ObjectId) -> Self {
        let hex = commit_id.to_hex().to_string();
        Self {
            short_id: Arc::from(&hex[..SHORT_COMMIT_ID_LEN.min(hex.len())]),
            author: Arc::from(""),
            date: Arc::from(""),
            summary: Arc::from(""),
            parent_id: None,
            source_path: None,
            raw_source_path: None,
        }
    }
}

/// Recognizes a porcelain group header and returns its commit, source line, and whether it starts a new hunk group.
///
/// The format is `<sha> <source-lno> <result-lno> [<num-lines>]`. `git blame`
/// emits the four-field form for the first line of a group and a three-field
/// form for every subsequent line in that group, so both must be accepted.
fn parse_porcelain_group_header(line: &str) -> Option<(ObjectId, usize, bool)> {
    let mut parts = line.split_whitespace();
    let hex = parts.next()?;
    let hex = hex.strip_prefix('^').unwrap_or(hex);
    let commit_id = ObjectId::from_hex(hex.as_bytes()).ok()?;
    let source_line = parts.next()?.parse::<usize>().ok()?;
    // Reject anything without the result line number; `previous <sha> <path>`
    // is already handled above, but this keeps the discriminator strict.
    parts.next()?.parse::<usize>().ok()?;
    let is_group_start = parts.next().and_then(|n| n.parse::<usize>().ok()).is_some();
    Some((commit_id, source_line, is_group_start))
}

/// Parses the output of `git blame --porcelain` or `git blame --line-porcelain`.
///
/// Both formats are accepted. `--porcelain` emits a commit's header block only
/// the first time that commit is seen, so metadata is accumulated per commit
/// rather than in running scalars; otherwise a later group belonging to an
/// earlier commit silently inherits the preceding commit's author, date,
/// summary, parent, and source path. `--line-porcelain` repeats every block,
/// which simply overwrites the same entry.
pub fn parse_line_porcelain_blame(
    raw_output: &[u8],
    fallback_commit_id: ObjectId,
    path: &str,
) -> Result<BlameResult> {
    // Git blame porcelain headers never contain NUL bytes; any NUL byte anywhere
    // in the stream indicates binary file content.
    if memchr::memchr(0, raw_output).is_some() {
        return Ok(BlameResult {
            commit_id: fallback_commit_id,
            path: path.to_string(),
            is_binary: true,
            lines: Vec::new(),
        });
    }

    let mut lines: Vec<BlameLine> = Vec::new();
    let mut commits: HashMap<ObjectId, PorcelainCommitMeta> = HashMap::new();

    let mut current_id = fallback_commit_id;
    let mut current_source_line = 1usize;
    let mut last_commit_id: Option<ObjectId> = None;
    let mut current_is_group_start = false;
    let mut current_parent_id: Option<ObjectId> = None;
    let mut current_source_path: Option<String> = None;
    let mut current_raw_source_path: Option<Box<[u8]>> = None;

    for raw_line in raw_output.split(|&b| b == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        // Content lines are the only ones prefixed with a tab, and every one of
        // them is preceded by a group header naming its commit and source line.
        if let Some(content_bytes) = raw_line.strip_prefix(b"\t") {
            let content = String::from_utf8_lossy(content_bytes);
            let meta = commits
                .entry(current_id)
                .or_insert_with(|| PorcelainCommitMeta::new(current_id));

            let is_hunk_start = current_is_group_start || last_commit_id != Some(current_id);
            current_is_group_start = false;
            last_commit_id = Some(current_id);

            let (source_path, raw_source_path) = if current_source_path.is_some() {
                (current_source_path.clone(), current_raw_source_path.clone())
            } else {
                (meta.source_path.clone(), meta.raw_source_path.clone())
            };

            lines.push(BlameLine {
                line_number: lines.len() + 1,
                commit_id: current_id,
                short_commit_id: Arc::clone(&meta.short_id),
                author: Arc::clone(&meta.author),
                author_date: Arc::clone(&meta.date),
                summary: Arc::clone(&meta.summary),
                content: strip_control_chars(&content).into_owned(),
                is_hunk_start,
                parent_commit_id: current_parent_id.or(meta.parent_id),
                source_path,
                raw_source_path,
                source_line_number: current_source_line,
            });
            continue;
        }

        if let Ok(line_str) = std::str::from_utf8(raw_line)
            && let Some((commit_id, source_line, is_group_start)) =
                parse_porcelain_group_header(line_str)
        {
            current_id = commit_id;
            current_source_line = source_line;
            if is_group_start {
                current_is_group_start = true;
            }
            let meta = commits
                .entry(current_id)
                .or_insert_with(|| PorcelainCommitMeta::new(current_id));
            current_parent_id = meta.parent_id;
            current_source_path.clone_from(&meta.source_path);
            current_raw_source_path.clone_from(&meta.raw_source_path);
            continue;
        }

        // Remaining lines are header fields describing the commit/hunk named by the
        // most recent group header.
        let Some(meta) = commits.get_mut(&current_id) else {
            continue;
        };

        if let Some(author_bytes) = raw_line.strip_prefix(b"author ") {
            let author = String::from_utf8_lossy(author_bytes);
            meta.author = Arc::from(&*strip_control_chars(author.trim()));
        } else if let Some(time_bytes) = raw_line.strip_prefix(b"author-time ") {
            if let Ok(time_str) = std::str::from_utf8(time_bytes)
                && let Ok(secs) = time_str.trim().parse::<i64>()
            {
                meta.date = Arc::from(format_epoch_date(secs).as_str());
            }
        } else if let Some(summary_bytes) = raw_line.strip_prefix(b"summary ") {
            let summary = String::from_utf8_lossy(summary_bytes);
            meta.summary = Arc::from(&*strip_control_chars(summary.trim()));
        } else if let Some(prev_bytes) = raw_line.strip_prefix(b"previous ") {
            // Format: previous <sha> <filename>
            let pid = prev_bytes
                .split(|&b| b.is_ascii_whitespace())
                .find(|part| !part.is_empty())
                .and_then(|sha| ObjectId::from_hex(sha).ok());
            meta.parent_id = pid;
            current_parent_id = pid;
        } else if let Some(fname_bytes) = raw_line.strip_prefix(b"filename ") {
            let raw_bytes = if fname_bytes.len() >= 2
                && fname_bytes.starts_with(b"\"")
                && fname_bytes.ends_with(b"\"")
            {
                crate::patch::unquote_c_path_bytes(fname_bytes, false)
            } else {
                fname_bytes.to_vec()
            };
            let decoded = String::from_utf8_lossy(&raw_bytes);
            let clean_fname = strip_control_chars(&decoded).into_owned();
            let raw_opt = (raw_bytes.as_slice() != clean_fname.as_bytes())
                .then(|| raw_bytes.into_boxed_slice());
            meta.source_path = Some(clean_fname.clone());
            meta.raw_source_path.clone_from(&raw_opt);
            current_source_path = Some(clean_fname);
            current_raw_source_path = raw_opt;
        }
    }

    Ok(BlameResult {
        commit_id: fallback_commit_id,
        path: path.to_string(),
        is_binary: false,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::process::Command;
    use tempfile::TempDir;

    fn create_test_repo_with_history() -> (TempDir, gix::Repository, ObjectId) {
        let dir = TempDir::new().unwrap();
        let path = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(path)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .status()
                .unwrap();
            assert!(status.success(), "Command failed: git {args:?}");
        };

        run(&["init"]);
        run(&["config", "user.name", "Blame Author"]);
        run(&["config", "user.email", "blame@example.com"]);

        // Commit 1: Add hello.txt
        let file_path = path.join("hello.txt");
        let mut f = File::create(&file_path).unwrap();
        writeln!(f, "Line 1 - Initial").unwrap();
        writeln!(f, "Line 2 - Initial").unwrap();
        drop(f);

        run(&["add", "hello.txt"]);
        run(&["commit", "-m", "Initial commit"]);

        // Commit 2: Modify Line 2, add Line 3
        let mut f = File::create(&file_path).unwrap();
        writeln!(f, "Line 1 - Initial").unwrap();
        writeln!(f, "Line 2 - Modified").unwrap();
        writeln!(f, "Line 3 - New").unwrap();
        drop(f);

        run(&["add", "hello.txt"]);
        run(&["commit", "-m", "Second commit"]);

        let output = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let head_hex = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let head_oid = ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        (dir, repo, head_oid)
    }

    #[test]
    fn test_format_epoch_date() {
        assert_eq!(format_epoch_date(0), "1970-01-01");
        assert_eq!(format_epoch_date(1_789_286_400), "2026-09-13");
        assert_eq!(format_epoch_date(-500), "1969-12-31");
    }

    #[test]
    fn test_compute_blame_gix_nonexistent_file() {
        let (_dir, repo, head_oid) = create_test_repo_with_history();
        let err = compute_blame_gix(&repo, head_oid, "nonexistent.txt");
        assert!(err.is_err());
    }

    #[test]
    fn test_parse_line_porcelain_blame_empty() {
        let res =
            parse_line_porcelain_blame(b"", ObjectId::null(gix::hash::Kind::Sha1), "empty.txt")
                .unwrap();
        assert_eq!(res.lines.len(), 0);
        assert!(!res.is_binary);
    }

    #[test]
    fn test_compute_blame_gix_and_cli_parity() {
        let (_dir, repo, head_oid) = create_test_repo_with_history();

        let blame_res = compute_blame_gix(&repo, head_oid, "hello.txt").unwrap();
        assert_eq!(blame_res.lines.len(), 3);
        assert!(!blame_res.is_binary);

        assert_eq!(blame_res.lines[0].line_number, 1);
        assert_eq!(blame_res.lines[0].content, "Line 1 - Initial");
        assert_eq!(&*blame_res.lines[0].author, "Blame Author");
        assert_eq!(&*blame_res.lines[0].summary, "Initial commit");

        assert_eq!(blame_res.lines[1].line_number, 2);
        assert_eq!(blame_res.lines[1].content, "Line 2 - Modified");
        assert_eq!(&*blame_res.lines[1].summary, "Second commit");
        assert!(blame_res.lines[1].parent_commit_id.is_some());

        assert_eq!(blame_res.lines[2].line_number, 3);
        assert_eq!(blame_res.lines[2].content, "Line 3 - New");
        assert_eq!(&*blame_res.lines[2].summary, "Second commit");
    }

    #[test]
    fn test_parse_line_porcelain_blame() {
        let raw = b"456a973123456789abcdef0123456789abcdef01 1 1 1\nauthor Alice\nauthor-time 1789286400\nsummary My Test Commit\nfilename test.txt\n\tHello World\n";
        let res =
            parse_line_porcelain_blame(raw, ObjectId::null(gix::hash::Kind::Sha1), "test.txt")
                .unwrap();
        assert_eq!(res.lines.len(), 1);
        assert_eq!(&*res.lines[0].author, "Alice");
        assert_eq!(&*res.lines[0].author_date, "2026-09-13");
        assert_eq!(&*res.lines[0].summary, "My Test Commit");
        assert_eq!(res.lines[0].content, "Hello World");
    }

    #[test]
    fn test_compute_blame_via_cli() {
        let (dir, _repo, head_oid) = create_test_repo_with_history();
        let path = dir.path();

        let res = compute_blame_via_cli(Some(path), Some(head_oid), "hello.txt").unwrap();
        assert_eq!(res.lines.len(), 3);
        assert!(!res.is_binary);
        assert_eq!(res.lines[0].content, "Line 1 - Initial");

        // Without specifying commit_oid (blaming HEAD via CLI)
        let res_head = compute_blame_via_cli(Some(path), None, "hello.txt").unwrap();
        assert_eq!(res_head.lines.len(), 3);

        // Nonexistent file should error
        let err = compute_blame_via_cli(Some(path), Some(head_oid), "nonexistent.txt");
        assert!(err.is_err());
    }

    #[test]
    fn test_compute_blame_binary_and_empty_file() {
        let (dir, repo, _head_oid) = create_test_repo_with_history();
        let path = dir.path();

        // Create empty file and binary file, then commit them
        std::fs::write(path.join("empty.txt"), b"").unwrap();
        std::fs::write(path.join("binary.bin"), b"binary\0content\n").unwrap();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success());
        };
        run(&["add", "empty.txt", "binary.bin"]);
        run(&["commit", "-m", "Add empty and binary"]);

        let output = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let head_hex = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let new_head = ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        // Blame empty file
        let empty_blame = compute_blame_gix(&repo, new_head, "empty.txt").unwrap();
        assert_eq!(empty_blame.lines.len(), 0);
        assert!(!empty_blame.is_binary);

        // Blame binary file
        let bin_blame = compute_blame_gix(&repo, new_head, "binary.bin").unwrap();
        assert_eq!(bin_blame.lines.len(), 0);
        assert!(bin_blame.is_binary);

        // Top level compute_blame helper
        let top_blame = compute_blame(&repo, Some(path), new_head, "hello.txt").unwrap();
        assert_eq!(top_blame.lines.len(), 3);
    }

    #[test]
    fn test_parse_line_porcelain_with_previous_and_binary() {
        let raw = b"456a973123456789abcdef0123456789abcdef01 1 1 1\n\
author Bob\n\
author-time 1789286400\n\
summary Commit With Parent\n\
previous 1111222233334444555566667777888899990000 prev_file.txt\n\
filename current_file.txt\n\
\tHello with previous\n";
        let res = parse_line_porcelain_blame(
            raw,
            ObjectId::null(gix::hash::Kind::Sha1),
            "current_file.txt",
        )
        .unwrap();
        assert_eq!(res.lines.len(), 1);
        assert!(res.lines[0].parent_commit_id.is_some());
        assert_eq!(
            res.lines[0].source_path.as_deref(),
            Some("current_file.txt")
        );

        // Binary content in raw porcelain
        let bin_raw = b"binary\0content";
        let res_bin =
            parse_line_porcelain_blame(bin_raw, ObjectId::null(gix::hash::Kind::Sha1), "bin.dat")
                .unwrap();
        assert!(res_bin.is_binary);
    }

    #[test]
    fn test_parse_porcelain_repeat_commit_keeps_own_metadata() {
        const FIRST: &str = "1111111111111111111111111111111111111111";
        const SECOND: &str = "2222222222222222222222222222222222222222";
        const PARENT: &str = "3333333333333333333333333333333333333333";

        // Abbreviated `git blame --porcelain` output: the header block is
        // emitted only the first time a commit appears, line 3 repeats FIRST
        // with a bare header, and line 4 is a 3-field continuation of line 3's
        // group.
        let raw = format!(
            "{FIRST} 1 1 1\n\
             author Alice\n\
             author-time 0\n\
             summary First commit\n\
             filename a.txt\n\
             \ta1\n\
             {SECOND} 2 2 1\n\
             author Bob\n\
             author-time 86400\n\
             summary Second commit\n\
             previous {PARENT} a.txt\n\
             filename a.txt\n\
             \tb2\n\
             {FIRST} 3 3 2\n\
             \ta3\n\
             {FIRST} 4 4\n\
             \ta4\n"
        );

        let res = parse_line_porcelain_blame(
            raw.as_bytes(),
            ObjectId::null(gix::hash::Kind::Sha1),
            "a.txt",
        )
        .unwrap();

        assert_eq!(res.lines.len(), 4);

        let first_id = ObjectId::from_hex(FIRST.as_bytes()).unwrap();
        let second_id = ObjectId::from_hex(SECOND.as_bytes()).unwrap();
        let parent_id = ObjectId::from_hex(PARENT.as_bytes()).unwrap();

        // Line 2 is the only line belonging to the second commit.
        assert_eq!(res.lines[1].commit_id, second_id);
        assert_eq!(&*res.lines[1].author, "Bob");
        assert_eq!(res.lines[1].parent_commit_id, Some(parent_id));

        // Lines 3 and 4 repeat the first commit with no header block. They must
        // recover its metadata rather than inherit the second commit's.
        for line in &res.lines[2..] {
            assert_eq!(line.commit_id, first_id);
            assert_eq!(
                &*line.author, "Alice",
                "repeat group inherited wrong author"
            );
            assert_eq!(&*line.summary, "First commit");
            assert_eq!(&*line.author_date, "1970-01-01");
            assert_eq!(line.source_path.as_deref(), Some("a.txt"));
            assert_eq!(
                line.parent_commit_id, None,
                "repeat group inherited the other commit's parent"
            );
        }

        // The 3-field continuation header still advances the source line.
        assert_eq!(res.lines[2].source_line_number, 3);
        assert_eq!(res.lines[3].source_line_number, 4);

        // Hunk starts follow commit transitions, not line positions.
        assert!(res.lines[0].is_hunk_start);
        assert!(res.lines[1].is_hunk_start);
        assert!(res.lines[2].is_hunk_start);
        assert!(!res.lines[3].is_hunk_start);
    }

    #[test]
    fn test_cli_blame_reports_correct_author_for_interleaved_commits() {
        let (dir, _repo, _head) = create_test_repo_with_history();
        let path = dir.path();

        // `interleaved.txt` ends up with line 1 and line 3 from the first
        // commit and line 2 from the second, so the first commit's group is
        // emitted twice in `--porcelain` output.
        std::fs::write(path.join("interleaved.txt"), "x1\nx2\nx3\n").unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["add", "interleaved.txt"]);
        run(&[
            "-c",
            "user.email=a@e.com",
            "-c",
            "user.name=Author One",
            "commit",
            "-qm",
            "base",
        ]);

        std::fs::write(path.join("interleaved.txt"), "x1\nCHANGED\nx3\n").unwrap();
        run(&["add", "interleaved.txt"]);
        run(&[
            "-c",
            "user.email=b@e.com",
            "-c",
            "user.name=Author Two",
            "commit",
            "-qm",
            "edit",
        ]);

        let res = compute_blame_via_cli_cancellable(
            Some(path),
            None,
            "interleaved.txt",
            &tigrs_core::CancellationToken::none(),
        )
        .unwrap();

        assert_eq!(res.lines.len(), 3);
        assert_eq!(&*res.lines[0].author, "Author One");
        assert_eq!(&*res.lines[1].author, "Author Two");
        assert_eq!(
            &*res.lines[2].author, "Author One",
            "third line inherited the preceding group's author"
        );
        assert_eq!(res.lines[0].commit_id, res.lines[2].commit_id);
        assert_ne!(res.lines[1].commit_id, res.lines[0].commit_id);
    }

    #[test]
    fn test_parse_porcelain_group_header_boundary_commit_caret() {
        let oid_hex = "0123456789abcdef0123456789abcdef01234567";
        let header_normal = format!("{oid_hex} 1 1 5");
        let header_caret = format!("^{oid_hex} 1 1 5");

        let parsed_normal = parse_porcelain_group_header(&header_normal);
        let parsed_caret = parse_porcelain_group_header(&header_caret);

        assert!(parsed_normal.is_some());
        assert!(parsed_caret.is_some());
        assert_eq!(parsed_normal, parsed_caret);
    }

    #[test]
    fn test_blame_binary_and_empty_file_and_rename_tracking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);

        std::fs::write(path.join("bin.dat"), b"\x00\x01\x02binary\x00").unwrap();
        std::fs::write(path.join("empty.txt"), b"").unwrap();
        std::fs::write(
            path.join("old_name.txt"),
            "unchanged_line_1\nunchanged_line_2\nunchanged_line_3\nunchanged_line_4\nline_5\n",
        )
        .unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "initial files"]);

        run(&["mv", "old_name.txt", "new_name.txt"]);
        std::fs::write(
            path.join("new_name.txt"),
            "unchanged_line_1\nunchanged_line_2\nunchanged_line_3\nunchanged_line_4\nline_5_modified\n",
        )
        .unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "rename and edit"]);

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();

        let bin_blame = compute_blame(&repo, Some(path), head, "bin.dat").unwrap();
        assert!(bin_blame.is_binary);
        assert!(bin_blame.lines.is_empty());

        let empty_blame = compute_blame(&repo, Some(path), head, "empty.txt").unwrap();
        assert!(!empty_blame.is_binary);
        assert!(empty_blame.lines.is_empty());

        let renamed_blame = compute_blame(&repo, Some(path), head, "new_name.txt").unwrap();
        assert_eq!(renamed_blame.lines.len(), 5);
        assert_eq!(renamed_blame.lines[0].content, "unchanged_line_1");
        assert_eq!(renamed_blame.lines[4].content, "line_5_modified");
        assert!(renamed_blame.lines[4].parent_commit_id.is_some());

        let cli_renamed = compute_blame_via_cli(Some(path), Some(head), "new_name.txt").unwrap();
        assert_eq!(cli_renamed.lines.len(), 5);
        assert!(cli_renamed.lines[0].parent_commit_id.is_none());
        assert!(cli_renamed.lines[4].parent_commit_id.is_some());
        assert_eq!(
            cli_renamed.lines[0].source_path.as_deref(),
            Some("old_name.txt")
        );
    }

    #[test]
    fn test_tier1_blame_sanitizes_control_chars_in_source_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);

        // Original filename contains an ANSI escape sequence; later renamed to a normal file.
        let evil_name = "evil\x1b[31mred.txt";
        std::fs::write(
            path.join(evil_name),
            "line1\nline2\nline3\nline4\nline5\nline6\n",
        )
        .unwrap();
        run(&["add", "--", evil_name]);
        run(&["commit", "-qm", "add evil filename"]);

        run(&["mv", "--", evil_name, "clean.txt"]);
        run(&["commit", "-qm", "rename to clean"]);

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();
        let blame = compute_blame_gix(&repo, head, "clean.txt").expect("tier-1 blame");
        assert_eq!(blame.lines.len(), 6);
        let src = blame.lines[0]
            .source_path
            .as_deref()
            .expect("renamed file must record source_path");
        assert!(
            !src.contains('\x1b'),
            "Tier-1 blame source_path must strip terminal control chars; got {src:?}"
        );
    }

    #[test]
    fn test_tier2_blame_requires_explicit_work_dir_and_unquotes_non_ascii_paths() {
        // 1. Passing `work_dir = None` must not silently run `git blame` in the process CWD.
        let none_res = compute_blame_via_cli(None, None, "Cargo.toml");
        assert!(
            none_res.is_err(),
            "compute_blame_via_cli(None, ...) must not blame process CWD"
        );

        // 2. Non-ASCII filename must not be octal-quoted in Tier-2 porcelain output.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);
        // Explicitly enable core.quotePath=true in repo config so Tier-2 must override it.
        run(&["config", "core.quotePath", "true"]);

        let utf8_name = "caf\u{00e9}.txt";
        std::fs::write(path.join(utf8_name), "bonjour\n").unwrap();
        run(&["add", "--", utf8_name]);
        run(&["commit", "-qm", "add non-ascii file"]);

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();
        let res = compute_blame_via_cli(Some(path), Some(head), utf8_name).expect("cli blame");
        assert_eq!(res.lines.len(), 1);
        assert_eq!(
            res.lines[0].source_path.as_deref(),
            Some(utf8_name),
            "Tier-2 blame must pass -c core.quotePath=false so non-ASCII filenames are not quoted"
        );
    }

    #[test]
    fn test_tier1_blame_propagates_cancellation_mid_walk() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingCancellingOdb<'a, O> {
            inner: &'a O,
            calls: &'a AtomicUsize,
            cancel_on_call: Option<(usize, &'a tigrs_core::cancel::CancellationSource)>,
        }

        impl<O: gix::objs::Find> gix::objs::Find for CountingCancellingOdb<'_, O> {
            fn try_find<'a>(
                &self,
                id: &gix::hash::oid,
                buffer: &'a mut Vec<u8>,
            ) -> gix::Result<Option<gix::objs::Data<'a>>> {
                let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                if let Some((threshold, src)) = self.cancel_on_call
                    && n >= threshold
                {
                    src.cancel();
                }
                self.inner.try_find(id, buffer)
            }
        }

        impl<O: gix::objs::FindHeader> gix::objs::FindHeader for CountingCancellingOdb<'_, O> {
            fn try_header(&self, id: &gix::hash::oid) -> gix::Result<Option<gix::objs::Header>> {
                let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                if let Some((threshold, src)) = self.cancel_on_call
                    && n >= threshold
                {
                    src.cancel();
                }
                self.inner.try_header(id)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);

        // Build 60 commits modifying one line each via `git fast-import` so a full blame
        // requires many ODB lookups and cancelling at lookup 5 deterministically aborts mid-walk.
        let mut import_stream = String::with_capacity(64 * 1024);
        let mut lines: Vec<String> = (0..60).map(|i| format!("initial line {i}\n")).collect();
        for commit_idx in 0..60usize {
            use std::fmt::Write as _;
            lines[commit_idx] = format!("modified in commit {commit_idx}\n");
            let body: String = lines.concat();
            let ts = 1_700_000_000 + commit_idx as i64;
            let _ = writeln!(import_stream, "commit refs/heads/main");
            let _ = writeln!(
                import_stream,
                "committer Alice Developer <alice@example.com> {ts} +0000"
            );
            let msg = format!("commit {commit_idx}");
            let _ = writeln!(import_stream, "data {}\n{msg}", msg.len());
            let _ = writeln!(import_stream, "M 100644 inline history.txt");
            let _ = writeln!(import_stream, "data {}", body.len());
            import_stream.push_str(&body);
        }

        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fast-import", "--quiet"])
            .current_dir(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(import_stream.as_bytes())?;
                child.wait_with_output()
            })
            .expect("fast-import");
        assert!(
            out.status.success(),
            "fast-import failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();

        // Measure total ODB lookups for an uncancelled blame walk.
        let full_calls = AtomicUsize::new(0);
        let none_token = tigrs_core::CancellationToken::none();
        let full_counting = CountingCancellingOdb {
            inner: &repo.objects,
            calls: &full_calls,
            cancel_on_call: None,
        };
        let full = compute_blame_gix_with_odb(
            &repo,
            CancellableOdb {
                inner: &full_counting,
                repo: &repo,
                obj_dirs: Vec::new(),
                has_loose_bucket: [true; 256],
                cancel: &none_token,
                state: Arc::new(parking_lot::Mutex::new(BlameOdbGuardState::new(true))),
            },
            head,
            "history.txt",
            Some(gix::diff::Rewrites::default()),
            &none_token,
        )
        .expect("full tier-1 blame");
        assert_eq!(full.lines.len(), 60);
        let total_full_calls = full_calls.load(Ordering::Acquire);
        assert!(
            total_full_calls > 50,
            "expected >50 ODB lookups for 60-commit blame, got {total_full_calls}"
        );

        // Now trigger cancellation deterministically on the 5th ODB lookup and verify
        // `CancellableOdb` stops further lookups immediately and returns `TigError::Cancelled`.
        let cancel_calls = AtomicUsize::new(0);
        let (src, token) = tigrs_core::CancellationToken::new();
        let cancelling_odb = CountingCancellingOdb {
            inner: &repo.objects,
            calls: &cancel_calls,
            cancel_on_call: Some((5, &src)),
        };
        let res = compute_blame_gix_with_odb(
            &repo,
            CancellableOdb {
                inner: &cancelling_odb,
                repo: &repo,
                obj_dirs: Vec::new(),
                has_loose_bucket: [true; 256],
                cancel: &token,
                state: Arc::new(parking_lot::Mutex::new(BlameOdbGuardState::new(true))),
            },
            head,
            "history.txt",
            Some(gix::diff::Rewrites::default()),
            &token,
        );
        let observed_calls = cancel_calls.load(Ordering::Acquire);
        assert!(
            matches!(res, Err(TigError::Cancelled)),
            "cancelled Tier-1 blame must return TigError::Cancelled, got {res:?}"
        );
        assert_eq!(
            observed_calls, 5,
            "CancellableOdb must stop delegating to inner ODB immediately once cancelled (full={total_full_calls})"
        );
    }

    #[test]
    fn test_tier1_blame_catches_diamond_tree_dag_bomb_without_expanding_clean_siblings() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run_git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(path)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let run_git_stdin = |args: &[&str], stdin_bytes: &[u8]| -> String {
            let mut child = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(path)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn git");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_bytes)
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let write_raw_tree = |entries: &[(&str, &str, &str)]| -> String {
            let mut raw = Vec::new();
            for &(mode, name, hex_oid) in entries {
                raw.extend_from_slice(mode.as_bytes());
                raw.push(b' ');
                raw.extend_from_slice(name.as_bytes());
                raw.push(0);
                for pair in hex_oid.as_bytes().as_chunks::<2>().0 {
                    let s = std::str::from_utf8(pair).unwrap();
                    raw.push(u8::from_str_radix(s, 16).unwrap());
                }
            }
            run_git_stdin(
                &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
                &raw,
            )
        };

        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("base.txt"), "base\n").unwrap();
        run_git(&["add", "base.txt"]);
        run_git(&["commit", "-m", "base"]);
        let c0 = run_git(&["rev-parse", "HEAD"]);

        // Build a diamond DAG where no single tree contains duplicate child OIDs:
        // level_{k} -> { l: left_{k-1}, r: right_{k-1} } where left/right have distinct wrapper dirs
        // pointing to level_{k-1} (2^26 paths, zero duplicate children inside any single tree!).
        let leaf_blob = run_git_stdin(&["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(&[("100644", "f", &leaf_blob)]);
        for k in 0..26 {
            let left = write_raw_tree(&[("40000", &format!("l_{k}"), &cur)]);
            let right = write_raw_tree(&[("40000", &format!("r_{k}"), &cur)]);
            cur = write_raw_tree(&[("40000", "a", &left), ("40000", "b", &right)]);
        }
        let target_blob = run_git_stdin(&["hash-object", "-w", "--stdin"], b"hello\n");
        let root_tree = write_raw_tree(&[
            ("40000", "diamond", &cur),
            ("100644", "target.txt", &target_blob),
        ]);
        let c1 = run_git(&["commit-tree", &root_tree, "-p", &c0, "-m", "diamond bomb"]);
        let c1_oid = ObjectId::from_hex(c1.as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let t0 = std::time::Instant::now();
        let res = compute_blame_cancellable(
            &repo,
            Some(path),
            c1_oid,
            "target.txt",
            &tigrs_core::CancellationToken::none(),
        );
        assert!(
            matches!(res, Err(TigError::Security(_))),
            "diamond tree-DAG bomb without duplicate siblings must fail closed, got: {res:?}"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "diamond tree-DAG bomb check took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn test_parse_line_porcelain_preserves_leading_and_trailing_spaces_in_filename() {
        let sha = "1111111111111111111111111111111111111111";
        let porcelain = format!(
            "{sha} 1 1 1\nauthor Alice\nauthor-time 1700000000\nsummary init\nfilename  padded .txt \n\thello\n"
        );
        let fallback = ObjectId::from_hex(sha.as_bytes()).unwrap();
        let res =
            parse_line_porcelain_blame(porcelain.as_bytes(), fallback, " padded .txt ").unwrap();
        assert_eq!(res.lines.len(), 1);
        assert_eq!(res.lines[0].source_path.as_deref(), Some(" padded .txt "));

        // C-quoted porcelain filename (emitted by C Git for `"`, `\`, `\t` even with quotePath=false).
        let quoted_porcelain = format!(
            "{sha} 1 1 1\nauthor Alice\nauthor-time 1700000000\nsummary init\nfilename \"has\\\"quote.txt\"\n\thello\n"
        );
        let qres =
            parse_line_porcelain_blame(quoted_porcelain.as_bytes(), fallback, "has\"quote.txt")
                .unwrap();
        assert_eq!(qres.lines[0].source_path.as_deref(), Some("has\"quote.txt"));
    }

    #[test]
    fn test_round23_p0_6_blame_target_binary_and_unrelated_overlong_rename_candidate() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(path)
                .args(args)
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

        // C1: add target source, a binary blob, and an unrelated >500k-line file.
        std::fs::write(
            path.join("orig_src.rs"),
            "fn one() {}\nfn two() {}\nfn three() {}\nfn four() {}\n",
        )
        .unwrap();
        std::fs::write(path.join("bin.dat"), b"ELF\x00\x01\x02binary\x00").unwrap();
        std::fs::write(path.join("huge_unrelated.txt"), "x\n".repeat(520_000)).unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "initial"]);

        // C2: delete the >500k-line unrelated file while moving/tweaking orig_src.rs -> moved_src.rs
        // (and adding an unrelated destination so similarity search inspects huge_unrelated.txt).
        std::fs::remove_file(path.join("huge_unrelated.txt")).unwrap();
        std::fs::remove_file(path.join("orig_src.rs")).unwrap();
        std::fs::write(
            path.join("moved_src.rs"),
            "fn one() {}\nfn two_modified() {}\nfn three() {}\nfn four() {}\n",
        )
        .unwrap();
        std::fs::write(path.join("other_new.txt"), "different\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-qm", "move with huge unrelated deletion"]);

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();
        let tok = tigrs_core::CancellationToken::none();

        // 1. Target binary blob returns Ok(BlameResult { is_binary: true, lines: [] }).
        let bin_res = compute_blame_cancellable(&repo, Some(path), head, "bin.dat", &tok)
            .expect("binary blame must not error");
        assert!(bin_res.is_binary);
        assert!(bin_res.lines.is_empty());

        // 2. Blaming moved_src.rs succeeds even though huge_unrelated.txt (>500k lines)
        //    participated as a deleted rename candidate in C2.
        let txt_res = compute_blame_cancellable(&repo, Some(path), head, "moved_src.rs", &tok)
            .expect(
                "blame must fall back cleanly when unrelated rename candidate exceeds line cap",
            );
        assert!(!txt_res.is_binary);
        assert_eq!(txt_res.lines.len(), 4);
    }

    #[test]
    fn test_blame_merged_unrelated_histories_falls_back_cleanly_without_panic_or_unknown() {
        for (obj_fmt, ref_fmt) in [
            ("sha1", "files"),
            ("sha256", "files"),
            ("sha256", "reftable"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path();
            let spawn_git = |args: &[&str], author: &str, date: &str| -> std::process::Output {
                // Force `user.useConfigOnly=true` so tests can never silently rely on a
                // workstation's GECOS full name (which is absent on CI runners).
                std::process::Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
                    .env("GIT_CONFIG_VALUE_0", "true")
                    .env("GIT_AUTHOR_NAME", author)
                    .env("GIT_AUTHOR_EMAIL", "author@example.com")
                    .env("GIT_COMMITTER_NAME", author)
                    .env("GIT_COMMITTER_EMAIL", "author@example.com")
                    .env("GIT_AUTHOR_DATE", date)
                    .env("GIT_COMMITTER_DATE", date)
                    .current_dir(path)
                    .args(args)
                    .output()
                    .expect("spawn git")
            };
            let init_out = spawn_git(
                &[
                    "init",
                    "-b",
                    "main",
                    &format!("--object-format={obj_fmt}"),
                    &format!("--ref-format={ref_fmt}"),
                ],
                "Root One",
                "1700000100 +0000",
            );
            if !init_out.status.success() {
                assert!(
                    !(obj_fmt == "sha1" && ref_fmt == "files"),
                    "git init failed: {}",
                    String::from_utf8_lossy(&init_out.stderr)
                );
                eprintln!(
                    "git does not support --object-format={obj_fmt} --ref-format={ref_fmt}, skipping"
                );
                continue;
            }
            let run = |args: &[&str], author: &str, date: &str| -> String {
                let out = spawn_git(args, author, date);
                assert!(
                    out.status.success(),
                    "({obj_fmt}/{ref_fmt}) git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8_lossy(&out.stdout).to_string()
            };

            std::fs::write(path.join("file.txt"), "line from root1\n").unwrap();
            run(&["add", "file.txt"], "Root One", "1700000100 +0000");
            run(&["commit", "-m", "root1"], "Root One", "1700000100 +0000");
            let root1 = ObjectId::from_hex(
                run(&["rev-parse", "HEAD"], "Root One", "1700000100 +0000")
                    .trim()
                    .as_bytes(),
            )
            .unwrap();

            run(
                &["checkout", "--orphan", "other"],
                "Root Two",
                "1700000200 +0000",
            );
            run(&["rm", "-rf", "."], "Root Two", "1700000200 +0000");
            std::fs::write(path.join("file.txt"), "line from root2\n").unwrap();
            run(&["add", "file.txt"], "Root Two", "1700000200 +0000");
            run(&["commit", "-m", "root2"], "Root Two", "1700000200 +0000");
            let root2 = ObjectId::from_hex(
                run(&["rev-parse", "HEAD"], "Root Two", "1700000200 +0000")
                    .trim()
                    .as_bytes(),
            )
            .unwrap();

            run(&["checkout", "main"], "Merger", "1700000300 +0000");
            let merge_out = spawn_git(
                &["merge", "--allow-unrelated-histories", "other"],
                "Merger",
                "1700000300 +0000",
            );
            assert_eq!(
                merge_out.status.code(),
                Some(1),
                "({obj_fmt}/{ref_fmt}) expected add/add merge conflict (exit 1), got status={:?}, stdout={:?}, stderr={:?}",
                merge_out.status,
                String::from_utf8_lossy(&merge_out.stdout),
                String::from_utf8_lossy(&merge_out.stderr),
            );
            assert!(
                path.join(".git/MERGE_HEAD").is_file(),
                "({obj_fmt}/{ref_fmt}) git merge must write .git/MERGE_HEAD so commit produces a true 2-parent merge"
            );
            std::fs::write(path.join("file.txt"), "line from root1\nline from root2\n").unwrap();
            run(&["add", "file.txt"], "Merger", "1700000300 +0000");
            run(
                &["commit", "-m", "merge unrelated"],
                "Merger",
                "1700000300 +0000",
            );

            let head = ObjectId::from_hex(
                run(&["rev-parse", "HEAD"], "Merger", "1700000300 +0000")
                    .trim()
                    .as_bytes(),
            )
            .unwrap();
            let repo = gix::open(path).unwrap();
            let parents: Vec<ObjectId> = repo
                .find_commit(head)
                .unwrap()
                .parent_ids()
                .map(gix::Id::detach)
                .collect();
            assert_eq!(
                parents,
                vec![root1, root2],
                "({obj_fmt}/{ref_fmt}) HEAD must be a 2-parent merge of the two unrelated roots"
            );
            let tok = tigrs_core::CancellationToken::none();

            // Tier-1 `gix` must NOT panic in debug or fabricate `<unknown>` lines in release.
            let gix_res = compute_blame_gix_cancellable(&repo, head, "file.txt", &tok);
            assert!(
                gix_res.is_err(),
                "({obj_fmt}/{ref_fmt}) gix-blame incomplete/panicking multi-root result must surface as Err for CLI fallback, got: {gix_res:?}"
            );

            // Full `compute_blame_cancellable` falls back to Tier-2 CLI and blames both roots accurately.
            let res = compute_blame_cancellable(&repo, Some(path), head, "file.txt", &tok)
                .expect("compute_blame_cancellable must succeed on merged unrelated histories");
            assert!(!res.is_binary);
            assert_eq!(res.lines.len(), 2);
            assert_eq!(res.lines[0].commit_id, root1);
            assert_eq!(res.lines[0].author.as_ref(), "Root One");
            assert_eq!(res.lines[0].summary.as_ref(), "root1");
            assert_eq!(res.lines[0].content, "line from root1");
            assert_eq!(res.lines[1].commit_id, root2);
            assert_eq!(res.lines[1].author.as_ref(), "Root Two");
            assert_eq!(res.lines[1].summary.as_ref(), "root2");
            assert_eq!(res.lines[1].content, "line from root2");
        }
    }

    #[test]
    fn test_scan_loose_object_buckets_and_preflight_edge_cases() {
        // Empty obj_dirs or nonexistent dir conservatively enables all 256 buckets.
        assert_eq!(scan_loose_object_buckets(&[]), [true; 256]);
        assert_eq!(
            scan_loose_object_buckets(&[std::path::PathBuf::from("/nonexistent/obj/dir")]),
            [true; 256]
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("pack")).unwrap();
        std::fs::create_dir(dir.path().join("info")).unwrap();
        assert_eq!(
            scan_loose_object_buckets(&[dir.path().to_path_buf()]),
            [false; 256]
        );
        std::fs::create_dir(dir.path().join("ab")).unwrap();
        std::fs::create_dir(dir.path().join("0f")).unwrap();
        let buckets = scan_loose_object_buckets(&[dir.path().to_path_buf()]);
        assert!(buckets[0xab]);
        assert!(buckets[0x0f]);
        assert!(!buckets[0x00]);
        assert!(!buckets[0xff]);

        // Preflight on nested binary path, non-tree intermediate component, and missing path.
        let (repo_dir, repo, head_oid) = create_test_repo_with_history();
        let run = |args: &[&str]| {
            let ok = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_dir.path())
                .status()
                .expect("git")
                .success();
            assert!(ok, "git {args:?} failed");
        };
        std::fs::create_dir_all(repo_dir.path().join("deep/sub")).unwrap();
        std::fs::write(repo_dir.path().join("deep/sub/data.bin"), b"bin\0payload").unwrap();
        run(&["add", "deep/sub/data.bin"]);
        run(&["commit", "-m", "add nested binary"]);
        let new_head_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo_dir.path())
            .output()
            .unwrap();
        let new_head = ObjectId::from_hex(
            String::from_utf8(new_head_out.stdout)
                .unwrap()
                .trim()
                .as_bytes(),
        )
        .unwrap();
        let fresh_repo = gix::open(repo_dir.path()).unwrap();
        let all_buckets = [true; 256];
        let bin_hit = preflight_blame_target_binary(
            &fresh_repo,
            &[],
            &all_buckets,
            new_head,
            "deep/sub/data.bin",
        )
        .expect("preflight binary")
        .expect("nested binary must trigger preflight");
        assert!(bin_hit.is_binary);
        assert!(bin_hit.lines.is_empty());

        // Intermediate path component is a regular blob (`hello.txt/child`) -> Ok(None).
        assert!(
            preflight_blame_target_binary(&repo, &[], &all_buckets, head_oid, "hello.txt/child")
                .unwrap()
                .is_none()
        );
        // Nonexistent file -> Ok(None).
        assert!(
            preflight_blame_target_binary(&repo, &[], &all_buckets, head_oid, "missing/file.txt")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_compute_blame_annotated_tag_peeling_cancellation_and_cli_worktree_mode() {
        let (dir, _repo, head_oid) = create_test_repo_with_history();
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("git");
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["tag", "-a", "v1.0", "-m", "annotated release tag"]);
        let tag_oid = ObjectId::from_hex(run(&["rev-parse", "v1.0"]).as_bytes()).unwrap();
        assert_ne!(tag_oid, head_oid);

        let repo = gix::open(path).unwrap();
        // Annotated tag OID peels cleanly to commit in Tier-1 `compute_blame`.
        let blamed = compute_blame(&repo, Some(path), tag_oid, "hello.txt")
            .expect("blame on annotated tag OID");
        assert_eq!(blamed.commit_id, head_oid);
        assert_eq!(blamed.lines.len(), 3);

        // Pre-cancelled token aborts both `compute_blame_cancellable` and `compute_blame_via_cli_cancellable`.
        let (src, ctok) = tigrs_core::CancellationToken::new();
        src.cancel();
        assert!(matches!(
            compute_blame_cancellable(&repo, Some(path), head_oid, "hello.txt", &ctok),
            Err(TigError::Cancelled)
        ));
        assert!(matches!(
            compute_blame_via_cli_cancellable(Some(path), Some(head_oid), "hello.txt", &ctok),
            Err(TigError::Cancelled)
        ));

        // Tier-2 CLI blame with `commit_oid = None` blames live working-tree file.
        let wt_blame =
            compute_blame_via_cli(Some(path), None, "hello.txt").expect("worktree CLI blame");
        assert_eq!(wt_blame.lines.len(), 3);

        // Tier-2 CLI blame on missing file returns TigError::Git.
        let missing_err = compute_blame_via_cli(Some(path), Some(head_oid), "no_such_file.txt")
            .expect_err("missing file must fail");
        assert!(
            matches!(missing_err, TigError::Git(_)),
            "got: {missing_err:?}"
        );

        // `parse_line_porcelain_blame` unquotes C-quoted `filename "..."` and handles CR + boundary.
        let sha = "1111111111111111111111111111111111111111";
        let porcelain = format!(
            "^{sha} 1 1 1\n\
             author Alice\n\
             author-time 1700000000\n\
             summary initial\n\
             previous not_a_valid_sha old.txt\n\
             filename \"caf\\303\\251.txt\"\r\n\
             \thello line\n"
        );
        let parsed = parse_line_porcelain_blame(
            porcelain.as_bytes(),
            ObjectId::null(gix::hash::Kind::Sha1),
            "café.txt",
        )
        .unwrap();
        assert_eq!(parsed.lines.len(), 1);
        assert_eq!(parsed.lines[0].source_path.as_deref(), Some("café.txt"));
        assert_eq!(parsed.lines[0].parent_commit_id, None);
        assert_eq!(parsed.lines[0].content, "hello line");
    }

    #[test]
    fn test_gix_blame_merge_commit_parent_selects_parent_containing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice"]);
        run(&["config", "user.email", "alice@example.com"]);

        std::fs::write(path.join("main.txt"), "main1\n").unwrap();
        run(&["add", "main.txt"]);
        run(&["commit", "-m", "c1"]);
        let c1 = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        run(&["checkout", "-b", "side"]);
        std::fs::write(path.join("side.txt"), "line1\nline2\n").unwrap();
        run(&["add", "side.txt"]);
        run(&["commit", "-m", "c2 add side"]);
        let c2 = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        run(&["checkout", "main"]);
        std::fs::write(path.join("main.txt"), "main1\nmain2\n").unwrap();
        run(&["add", "main.txt"]);
        run(&["commit", "-m", "c3 main"]);
        let c3 = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        // Merge side into main and edit side.txt inside the merge commit.
        run(&["merge", "--no-commit", "--no-ff", "side"]);
        std::fs::write(path.join("side.txt"), "line1\nline2_edited_in_merge\n").unwrap();
        run(&["add", "side.txt"]);
        run(&["commit", "-m", "merge side and edit"]);
        let merge_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
        assert_ne!(c1, c3);

        let repo = gix::open(path).unwrap();
        let gix_res = compute_blame_gix(&repo, merge_oid, "side.txt").expect("gix blame");
        let cli_res =
            compute_blame_via_cli(Some(path), Some(merge_oid), "side.txt").expect("cli blame");

        assert_eq!(gix_res.lines.len(), 2);
        assert_eq!(gix_res.lines[1].commit_id, merge_oid);
        assert_eq!(
            gix_res.lines[1].parent_commit_id,
            Some(c2),
            "merge line must point to second parent C2 (which actually contains side.txt), not C3"
        );
        assert_eq!(
            gix_res.lines[1].parent_commit_id,
            cli_res.lines[1].parent_commit_id
        );
    }

    #[test]
    fn test_round2_gix_blame_merge_skips_directory_and_tracks_second_parent_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Alice")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .args(args)
                .current_dir(path)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("base.txt"), "base\n").unwrap();
        run(&["add", "base.txt"]);
        run(&["commit", "-m", "base"]);

        // Side branch adds regular file `foo` AND `old_side.txt`.
        run(&["checkout", "-b", "side"]);
        std::fs::write(path.join("foo"), "file line 1\nfile line 2\n").unwrap();
        std::fs::write(
            path.join("old_side.txt"),
            "alpha\nbeta\ngamma\ndelta\nepsilon\n",
        )
        .unwrap();
        run(&["add", "foo", "old_side.txt"]);
        run(&["commit", "-m", "side adds foo file and old_side.txt"]);
        let p2_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        // Main branch adds directory `foo/a.txt` (Tree entry at path `foo`).
        run(&["checkout", "main"]);
        std::fs::create_dir_all(path.join("foo")).unwrap();
        std::fs::write(path.join("foo/a.txt"), "inside dir\n").unwrap();
        run(&["add", "foo/a.txt"]);
        run(&["commit", "-m", "main adds dir foo"]);

        // Merge side into main: remove dir `foo/`, keep edited file `foo`, and rename
        // `old_side.txt` -> `new_side.txt` with a small edit.
        let _ = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["merge", "--no-commit", "--no-ff", "side"])
            .current_dir(path)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(path.join("foo"));
        let _ = std::fs::remove_file(path.join("foo~side"));
        run(&[
            "rm",
            "-rf",
            "-f",
            "--ignore-unmatch",
            "foo/a.txt",
            "foo~side",
        ]);
        std::fs::write(path.join("foo"), "file line 1\nfile line 2 edited\n").unwrap();
        run(&["rm", "-f", "old_side.txt"]);
        std::fs::write(
            path.join("new_side.txt"),
            "alpha\nbeta_edited\ngamma\ndelta\nepsilon\n",
        )
        .unwrap();
        run(&["add", "foo", "new_side.txt"]);
        run(&[
            "commit",
            "-m",
            "merge keeping file foo and renaming old_side.txt",
        ]);
        let merge_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let gix_foo = compute_blame_gix(&repo, merge_oid, "foo").expect("blame foo");
        assert_eq!(
            gix_foo.lines[1].parent_commit_id,
            Some(p2_oid),
            "merge blame on file `foo` must skip P1's Tree entry `foo/` and select P2"
        );

        let gix_ren =
            compute_blame_gix(&repo, merge_oid, "new_side.txt").expect("blame new_side.txt");
        assert_eq!(
            gix_ren.lines[1].parent_commit_id,
            Some(p2_oid),
            "merge blame on second-parent renamed file must select P2"
        );
    }

    #[test]
    fn test_blame_line_raw_source_path_tier1_and_tier2_quoted_and_non_utf8() {
        let sha1 = "1111111111111111111111111111111111111111";
        let sha2 = "2222222222222222222222222222222222222222";
        let sha3 = "3333333333333333333333333333333333333333";
        let fallback = ObjectId::from_hex(sha1.as_bytes()).unwrap();

        let mut raw = Vec::new();
        raw.extend_from_slice(
            format!(
                "{sha1} 1 1 1\nauthor Alice\nauthor-time 1700000000\nsummary ansi\nfilename \"src/\\033[31mold.rs\"\n\tline 1\n"
            )
            .as_bytes(),
        );
        raw.extend_from_slice(
            format!("{sha2} 2 2 1\nauthor Bob\nauthor-time 1700000000\nsummary nonutf8\nfilename ")
                .as_bytes(),
        );
        raw.extend_from_slice(b"src/note_\x80.rs\n\tline 2\n");
        raw.extend_from_slice(
            format!(
                "{sha3} 3 3 1\nauthor Carol\nauthor-time 1700000000\nsummary clean\nfilename src/clean.rs\n\tline 3\n"
            )
            .as_bytes(),
        );

        let parsed = parse_line_porcelain_blame(&raw, fallback, "src/renamed.rs").unwrap();
        assert_eq!(parsed.lines.len(), 3);

        // Quoted ANSI path: display is stripped, raw preserves exact ESC bytes.
        assert_eq!(parsed.lines[0].source_path.as_deref(), Some("src/old.rs"));
        assert_eq!(
            parsed.lines[0].raw_source_path_bytes(),
            Some(&b"src/\x1b[31mold.rs"[..])
        );
        assert_eq!(
            parsed.lines[0].exact_utf8_source_path(),
            Some("src/\x1b[31mold.rs")
        );
        assert!(!parsed.lines[0].has_exact_display_source_path());

        // Raw non-UTF-8 filename (core.quotePath = false): exact_utf8 is None, raw bytes kept.
        assert_eq!(
            parsed.lines[1].source_path.as_deref(),
            Some("src/note_\u{FFFD}.rs")
        );
        assert_eq!(
            parsed.lines[1].raw_source_path_bytes(),
            Some(&b"src/note_\x80.rs"[..])
        );
        assert_eq!(parsed.lines[1].exact_utf8_source_path(), None);
        assert!(!parsed.lines[1].has_exact_display_source_path());

        // Clean UTF-8 filename: raw_source_path is None, exact display is true.
        assert_eq!(parsed.lines[2].source_path.as_deref(), Some("src/clean.rs"));
        assert_eq!(parsed.lines[2].raw_source_path, None);
        assert_eq!(
            parsed.lines[2].exact_utf8_source_path(),
            Some("src/clean.rs")
        );
        assert!(parsed.lines[2].has_exact_display_source_path());

        // Tier-1 `gix` blame also preserves exact raw_source_path while sanitizing display source_path.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);
        let evil_name = "evil\x1b[31mred.txt";
        std::fs::write(
            root.join(evil_name),
            "line1\nline2\nline3\nline4\nline5\nline6\n",
        )
        .unwrap();
        run(&["add", "--", evil_name]);
        run(&["commit", "-qm", "add evil"]);
        run(&["mv", "--", evil_name, "clean.txt"]);
        run(&["commit", "-qm", "rename"]);

        let repo = gix::open(root).unwrap();
        let head = repo.head_id().unwrap().detach();
        let t1 = compute_blame_gix(&repo, head, "clean.txt").expect("tier-1 blame");
        assert_eq!(t1.lines[0].source_path.as_deref(), Some("evilred.txt"));
        assert_eq!(
            t1.lines[0].exact_utf8_source_path(),
            Some("evil\x1b[31mred.txt")
        );
        assert!(!t1.lines[0].has_exact_display_source_path());
    }
}
