// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Primary `GitEngine` abstraction orchestrating in-process gix operations and Tier-2 fallbacks.

use crate::discovery::discover_repository_with_shared_excludes;
use crate::reftable::{HeadState, resolve_head_state_via_cli};
use crate::types::{CommitSummary, RepoInfo};
use gix::ObjectId;
use parking_lot::RwLock;
use std::path::Path;
use std::sync::Arc;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::{Result, TigError};

/// Default baseline size in bytes for the bounded in-memory object cache (64 MB).
pub const PACK_CACHE_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of warm worker `gix::Repository` instances retained in the shared recycle pool.
const MAX_POOLED_WORKER_REPOS: usize = 24;

/// Reported when `HEAD` exists but no commit has been made yet.
const UNBORN_HEAD_MESSAGE: &str = "HEAD does not point to any commit (unborn branch)";

/// Wrapper around `Option<gix::Repository>` that implements `Deref` so the handle
/// can be returned to the warm worker pool in `Drop` without `unsafe`.
struct PooledRepo(Option<gix::Repository>);

impl std::ops::Deref for PooledRepo {
    type Target = gix::Repository;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("repository present until Drop")
    }
}

impl std::ops::DerefMut for PooledRepo {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("repository present until Drop")
    }
}

fn configure_repo_caches(repo: &mut gix::Repository, object_bytes: usize, pack_bytes: usize) {
    repo.object_cache_size(object_bytes);
    repo.objects.set_pack_cache(move || {
        Box::new(gix::odb::pack::cache::lru::MemoryCappedHashmap::new(
            pack_bytes,
        ))
    });
}

/// Bounded working-tree file classification and content identity used to verify that
/// a mutation or discard target has not changed on disk since it was reviewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeFileState {
    /// Path does not exist in the working tree.
    Missing,
    /// Regular file with exact byte length, POSIX owner-execute bit, and Git blob digest.
    RegularFile {
        /// Exact file length in bytes.
        len: u64,
        /// Whether the POSIX owner-execute bit (`0o100`, Git's `100755` rule) is set.
        executable: bool,
        /// Exact Git blob digest computed using the repository's object hash.
        blob_oid: ObjectId,
    },
    /// Symbolic link with its raw target bytes.
    Symlink {
        /// Raw OS-encoded symlink target bytes.
        target: Vec<u8>,
    },
    /// Plain directory (non-submodule).
    Directory,
    /// Checked-out submodule / nested Git repository with its resolved `HEAD` commit hex OID.
    Submodule {
        /// Resolved `HEAD` commit hex OID inside the submodule, or `None` if unborn/unreadable.
        head_hex: Option<String>,
    },
    /// Oversized (`> MAX_VIEW_BLOB_BYTES`) or non-regular special file (FIFO, socket, device).
    Unsupported,
}

/// Bounded snapshot of one repository path's working-tree state and Git index entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeEntryFingerprint {
    /// Working-tree file kind, mode, and bounded content digest.
    pub worktree: WorktreeFileState,
    /// All matching Git index entries `(mode_bits, oid, stage)` across stages `0..=3`.
    pub index_entries: Vec<(u32, ObjectId, u8)>,
}

/// Bounded snapshot covering a status target's current path and optional rename source path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeTargetFingerprint {
    /// Snapshot of the primary target path.
    pub primary: WorktreeEntryFingerprint,
    /// Snapshot of the rename source path, when present.
    pub old: Option<WorktreeEntryFingerprint>,
}

/// Parsed CLI revision arguments split into unresolved revision tokens and
/// already-normalized repo-root-relative pathspecs so history reloads re-resolve
/// moving refs without double-prepending subdirectory prefixes or failing when
/// a previously passed bare pathspec file no longer exists in the working tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedRevArgs {
    /// Unresolved revision, range, or exclusion tokens (e.g. `["HEAD"]`, `["main..feature"]`).
    pub rev_tokens: Vec<String>,
    /// Normalized repo-root-relative pathspecs (already resolved against `RepoInfo::prefix`).
    pub pathspecs: Vec<String>,
}

/// The central Git engine managing repository access, cache bounds, and ref routing.
pub struct GitEngine {
    repo: PooledRepo,
    info: RepoInfo,
    /// Resolved once at open time for reftable repositories, where every ref
    /// lookup costs a process spawn. `None` for the in-process `gix` path.
    /// Shared across worker clones so [`Self::purge_worktree_caches`] refreshes all handles.
    cached_head: Arc<RwLock<Option<HeadState>>>,
    invalidator: crate::invalidation::CacheInvalidator,
    graph_table: Arc<RwLock<Option<crate::graph_table::GraphOidTable>>>,
    cache: Arc<crate::cache::GitLruCache>,
    /// Shared pool of warmed worker `gix::Repository` handles tagged with `pool_epoch`,
    /// recycled across background tasks (`T0-1`).
    worker_repo_pool: Arc<parking_lot::Mutex<Vec<(u64, gix::Repository)>>>,
    /// Monotonic epoch bumped whenever `worker_repo_pool` is invalidated (`purge_worktree_caches`
    /// or `set_memory_profile`), preventing pre-reload clones from recycling stale handles on `Drop`.
    pool_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Epoch of `self.repo`'s underlying `gix::Repository` handle.
    repo_pool_epoch: u64,
    /// Active memory-for-speed profile (`Greedy` by default).
    memory_profile: Arc<parking_lot::Mutex<tigrs_core::MemoryProfile>>,
    /// Whether this `GitEngine` instance is a cloned worker handle that should be recycled on `Drop`.
    is_pooled_clone: bool,
    /// Atomic read-only enforcement gate (`false` by default; enable via `--read-only` or `:set read-only = true`).
    read_only: Arc<std::sync::atomic::AtomicBool>,
}

impl Clone for GitEngine {
    fn clone(&self) -> Self {
        let profile = *self.memory_profile.lock();
        let (warm, current_epoch) = {
            let mut pool = self.worker_repo_pool.lock();
            let epoch = self.pool_epoch.load(std::sync::atomic::Ordering::Acquire);
            let mut found = None;
            while let Some((entry_epoch, candidate)) = pool.pop() {
                if entry_epoch == epoch {
                    found = Some(candidate);
                    break;
                }
            }
            (found, epoch)
        };
        let (repo, repo_pool_epoch) = if let Some(warm_repo) = warm {
            (warm_repo, current_epoch)
        } else {
            let mut fresh = (*self.repo).clone();
            let budget = crate::cache::GitMemoryBudget::for_profile(profile);
            configure_repo_caches(
                &mut fresh,
                budget.worker_object_cache_bytes,
                budget.worker_delta_pack_cache_bytes,
            );
            (fresh, self.repo_pool_epoch)
        };
        Self {
            repo: PooledRepo(Some(repo)),
            info: self.info.clone(),
            cached_head: Arc::clone(&self.cached_head),
            invalidator: self.invalidator.clone(),
            graph_table: Arc::clone(&self.graph_table),
            cache: Arc::clone(&self.cache),
            worker_repo_pool: Arc::clone(&self.worker_repo_pool),
            pool_epoch: Arc::clone(&self.pool_epoch),
            repo_pool_epoch,
            memory_profile: Arc::clone(&self.memory_profile),
            is_pooled_clone: true,
            read_only: Arc::clone(&self.read_only),
        }
    }
}

impl Drop for GitEngine {
    fn drop(&mut self) {
        if self.is_pooled_clone
            && self.repo_pool_epoch == self.pool_epoch.load(std::sync::atomic::Ordering::Acquire)
            && let Some(repo) = self.repo.0.take()
        {
            let mut pool = self.worker_repo_pool.lock();
            if self.repo_pool_epoch == self.pool_epoch.load(std::sync::atomic::Ordering::Acquire)
                && pool.len() < MAX_POOLED_WORKER_REPOS
            {
                pool.push((self.repo_pool_epoch, repo));
            }
        }
    }
}

impl GitEngine {
    /// Opens a repository at or above the given path using the default [`tigrs_core::MemoryProfile`] (`Greedy`).
    pub fn open(path: Option<&Path>) -> Result<Self> {
        Self::open_with_profile(path, tigrs_core::MemoryProfile::default())
    }

    /// Opens a repository at or above the given path with an explicit [`tigrs_core::MemoryProfile`].
    pub fn open_with_profile(
        path: Option<&Path>,
        profile: tigrs_core::MemoryProfile,
    ) -> Result<Self> {
        let (mut repo, info, shared_excludes) = discover_repository_with_shared_excludes(path)?;

        let budget = crate::cache::GitMemoryBudget::for_profile(profile);
        configure_repo_caches(
            &mut repo,
            budget.object_cache_bytes,
            budget.delta_pack_cache_bytes,
        );

        // Reftable repositories must shell out for ref resolution. Doing it once
        // here keeps the startup path to a single `git` spawn instead of one per
        // query, which is the dominant fixed cost of time-to-first-frame.
        let cached_head = if info.is_reftable {
            let dir = info.work_dir.as_deref().unwrap_or(&info.git_dir);
            Some(resolve_head_state_via_cli(dir)?)
        } else {
            None
        };

        let invalidator =
            crate::invalidation::CacheInvalidator::with_promoted_excludes(shared_excludes);
        let pack_dir = info.common_dir.join("objects").join("pack");
        let _ = invalidator.record_pack_stamps(&pack_dir);

        let graph_table = Arc::new(RwLock::new(None));

        let cache = Arc::new(crate::cache::GitLruCache::with_profile(profile));

        Ok(Self {
            repo: PooledRepo(Some(repo)),
            info,
            cached_head: Arc::new(RwLock::new(cached_head)),
            invalidator,
            graph_table,
            cache,
            worker_repo_pool: Arc::new(parking_lot::Mutex::new(Vec::with_capacity(
                MAX_POOLED_WORKER_REPOS,
            ))),
            pool_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            repo_pool_epoch: 0,
            memory_profile: Arc::new(parking_lot::Mutex::new(profile)),
            is_pooled_clone: false,
            read_only: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    fn with_graph_table<R>(&self, f: impl FnOnce(&crate::graph_table::GraphOidTable) -> R) -> R {
        {
            let guard = self.graph_table.read();
            if let Some(ref table) = *guard {
                return f(table);
            }
        }
        let opened = crate::graph_table::GraphOidTable::open_with_hash(
            &self.info.common_dir,
            self.repo.object_hash(),
        );
        let mut guard = self.graph_table.write();
        let table = guard.get_or_insert(opened);
        f(table)
    }

    /// Returns the active [`tigrs_core::MemoryProfile`].
    #[must_use]
    pub fn memory_profile(&self) -> tigrs_core::MemoryProfile {
        *self.memory_profile.lock()
    }

    /// Updates the [`tigrs_core::MemoryProfile`] at runtime, resizing LRU budgets and object/pack caches.
    pub fn set_memory_profile(&mut self, profile: tigrs_core::MemoryProfile) {
        {
            let mut guard = self.memory_profile.lock();
            if *guard == profile {
                return;
            }
            *guard = profile;
        }
        self.cache.reconfigure(profile);
        let epoch = self
            .pool_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        self.repo_pool_epoch = epoch;
        // Foreground cache budgets can be much larger than worker budgets, so do not
        // recycle this handle back into `worker_repo_pool` on drop.
        self.is_pooled_clone = false;
        self.worker_repo_pool.lock().clear();
        let budget = crate::cache::GitMemoryBudget::for_profile(profile);
        configure_repo_caches(
            &mut self.repo,
            budget.object_cache_bytes,
            budget.delta_pack_cache_bytes,
        );
    }

    /// Returns whether this `GitEngine` is currently locked in Read-Only Mode.
    #[inline]
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Updates the Read-Only Mode lock for this `GitEngine` and all of its clones.
    #[inline]
    pub fn set_read_only(&self, read_only: bool) {
        self.read_only
            .store(read_only, std::sync::atomic::Ordering::Relaxed);
    }

    /// Verifies that the repository is currently in Update Mode (`read_only == false`),
    /// returning [`TigError::ReadOnly`] if Read-Only Mode is active.
    #[inline]
    pub fn ensure_writable(&self, action_desc: &str) -> Result<()> {
        if self.is_read_only() {
            return Err(TigError::ReadOnly(action_desc.to_string()));
        }
        Ok(())
    }

    /// Returns the repository metadata and detected layout.
    pub fn info(&self) -> &RepoInfo {
        &self.info
    }

    /// Resolves the commit `ObjectId` pointed to by `HEAD`.
    ///
    /// Reftable repositories answer from the value cached at open time.
    pub fn head_commit_id(&self) -> Result<ObjectId> {
        self.head_commit_id_opt()?
            .ok_or_else(|| TigError::Git(UNBORN_HEAD_MESSAGE.to_string()))
    }

    /// Resolves `HEAD`, returning `None` when the branch is unborn.
    ///
    /// Callers that can render an empty history should prefer this over
    /// [`Self::head_commit_id`], which treats a commit-less repository as an error.
    pub fn head_commit_id_opt(&self) -> Result<Option<ObjectId>> {
        if let Some(ref head) = *self.cached_head.read() {
            return Ok(head.commit);
        }
        if self.info.is_reftable {
            let dir = self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir);
            let head = resolve_head_state_via_cli(dir)?;
            let commit = head.commit;
            *self.cached_head.write() = Some(head);
            return Ok(commit);
        }

        let head = self
            .repo
            .head()
            .map_err(|err| TigError::Git(format!("Failed to read HEAD: {err}")))?;

        Ok(head.id().map(gix::Id::detach))
    }

    /// Resolves the human-readable branch or ref name currently checked out.
    pub fn current_branch(&self) -> Result<String> {
        if let Some(ref head) = *self.cached_head.read() {
            return Ok(head.branch.clone());
        }
        if self.info.is_reftable {
            let dir = self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir);
            let head = resolve_head_state_via_cli(dir)?;
            let branch = head.branch.clone();
            *self.cached_head.write() = Some(head);
            return Ok(branch);
        }

        let head = self
            .repo
            .head()
            .map_err(|err| TigError::Git(format!("Failed to read HEAD: {err}")))?;

        match head.detach_repo() {
            gix::HeadOwned::Symbolic(reference) => {
                let full_name = reference.name.as_bstr().to_string();
                let short_name = full_name.strip_prefix("refs/heads/").unwrap_or(&full_name);
                Ok(tigrs_core::ansi::strip_control_chars(short_name).into_owned())
            }
            gix::HeadOwned::Detached { target, .. } => {
                let hex = target.to_hex().to_string();
                Ok(hex[..7.min(hex.len())].to_string())
            }
            gix::HeadOwned::Unborn(name) => {
                let full = name.as_bstr().to_string();
                let short = full.strip_prefix("refs/heads/").unwrap_or(&full);
                let clean = tigrs_core::ansi::strip_control_chars(short);
                Ok(format!("{clean} (unborn)"))
            }
        }
    }

    /// Resolves and caches `HeadState` for reftable repositories without holding the
    /// `cached_head` read guard across subprocess execution or write-lock acquisition.
    fn reftable_head_state(&self) -> Option<HeadState> {
        let cached = self.cached_head.read().clone();
        if let Some(head) = cached {
            return Some(head);
        }
        let dir = self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir);
        let head = resolve_head_state_via_cli(dir).ok()?;
        *self.cached_head.write() = Some(head.clone());
        Some(head)
    }

    /// Resolves the Git-usable `HEAD` ref name for `%(repo:head)`:
    /// the short symbolic branch name (even when unborn, without `" (unborn)"`),
    /// or the full commit OID when `HEAD` is detached.
    #[must_use]
    pub fn head_ref_name(&self) -> Option<String> {
        if self.info.is_reftable {
            let head = self.reftable_head_state()?;
            return if head.is_detached {
                head.commit
                    .map(|id| id.to_string())
                    .or_else(|| Some("HEAD".to_string()))
            } else {
                let clean = head
                    .branch
                    .strip_suffix(" (unborn)")
                    .unwrap_or(&head.branch);
                Some(tigrs_core::ansi::strip_control_chars(clean).into_owned())
            };
        }

        let head = self.repo.head().ok()?;
        match head.detach_repo() {
            gix::HeadOwned::Symbolic(reference) => {
                let full = reference.name.as_bstr().to_string();
                let short = full.strip_prefix("refs/heads/").unwrap_or(&full);
                Some(tigrs_core::ansi::strip_control_chars(short).into_owned())
            }
            gix::HeadOwned::Unborn(name) => {
                let full = name.as_bstr().to_string();
                let short = full.strip_prefix("refs/heads/").unwrap_or(&full);
                Some(tigrs_core::ansi::strip_control_chars(short).into_owned())
            }
            gix::HeadOwned::Detached { target, .. } => Some(target.to_string()),
        }
    }

    /// Resolves the repository's default remote name for `%(repo:remote)`:
    /// `branch.<current>.remote` when on a symbolic branch with a configured remote,
    /// falling back to `"origin"` when `[remote "origin"]` has a `url`, or the first
    /// configured `[remote "<name>"]` with a `url`.
    #[must_use]
    pub fn default_remote(&self) -> Option<String> {
        let symbolic_branch: Option<String> = if self.info.is_reftable {
            self.reftable_head_state().and_then(|st| {
                (!st.is_detached).then(|| {
                    st.branch
                        .strip_suffix(" (unborn)")
                        .unwrap_or(&st.branch)
                        .to_string()
                })
            })
        } else {
            self.repo.head().ok().and_then(|h| match h.detach_repo() {
                gix::HeadOwned::Symbolic(reference) => {
                    let full = reference.name.as_bstr().to_string();
                    Some(
                        full.strip_prefix("refs/heads/")
                            .unwrap_or(&full)
                            .to_string(),
                    )
                }
                gix::HeadOwned::Unborn(name) => {
                    let full = name.as_bstr().to_string();
                    Some(
                        full.strip_prefix("refs/heads/")
                            .unwrap_or(&full)
                            .to_string(),
                    )
                }
                gix::HeadOwned::Detached { .. } => None,
            })
        };

        let cfg = self.repo.config_snapshot();
        if let Some(ref branch) = symbolic_branch
            && let Some(raw_remote) =
                cfg.string_by("branch", Some(branch.as_str().into()), "remote")
        {
            let remote = raw_remote.to_string();
            let clean = tigrs_core::ansi::strip_control_chars(remote.trim());
            if !clean.is_empty() {
                return Some(clean.into_owned());
            }
        }
        if cfg
            .string_by("remote", Some("origin".into()), "url")
            .is_some()
        {
            return Some("origin".to_string());
        }
        if let Some(sections) = cfg.plumbing().sections_by_name("remote") {
            for section in sections {
                if let Some(sub) = section.header().subsection_name()
                    && (section.value("url").is_some() || section.value("fetch").is_some())
                {
                    let name = sub.to_string();
                    let clean = tigrs_core::ansi::strip_control_chars(name.trim());
                    if !clean.is_empty() {
                        return Some(clean.into_owned());
                    }
                }
            }
        }
        None
    }

    /// Resolves `(HEAD commit, merge-base(HEAD, upstream))` for push-status calculation.
    ///
    /// Returns `(Some(head_oid), Some(merge_base_oid))` when `HEAD` has a resolvable upstream
    /// tracking ref (`@{upstream}`, or `refs/remotes/origin/<branch>` fallback) sharing a common
    /// ancestor with `HEAD`, `(Some(head_oid), None)` when detached or without a resolvable
    /// upstream, and `(None, None)` on unborn `HEAD`. Using the merge-base guarantees `↑` unpushed
    /// badges accurately flag only genuinely unpushed local commits even when the remote branch
    /// is ahead of or has diverged from `HEAD`.
    #[must_use]
    pub fn head_and_upstream_merge_base(&self) -> (Option<ObjectId>, Option<ObjectId>) {
        let Ok(Some(head_oid)) = self.head_commit_id_opt() else {
            return (None, None);
        };
        let upstream_oid = if self.info.is_reftable {
            let head_state = self.reftable_head_state();
            match head_state {
                Some(ref st) if st.is_detached || st.commit.is_none() => None,
                Some(ref st) => self
                    .resolve_revision("@{upstream}")
                    .ok()
                    .and_then(|oid| self.peel_to_commit_id(oid).ok())
                    .or_else(|| {
                        let cfg = self.repo.config_snapshot();
                        let has_explicit_upstream = cfg
                            .string_by("branch", Some(st.branch.as_str().into()), "remote")
                            .is_some()
                            && cfg
                                .string_by("branch", Some(st.branch.as_str().into()), "merge")
                                .is_some();
                        if has_explicit_upstream {
                            return None;
                        }
                        self.resolve_commit(&format!("refs/remotes/origin/{}", st.branch))
                            .ok()
                    }),
                None => None,
            }
        } else {
            // Resolve upstream tracking ref in-process on files-backend repos to avoid
            // spawning `git rev-parse` during background ref refreshes or sync reloads.
            self.resolve_upstream_in_process()
                .and_then(|oid| self.peel_to_commit_id(oid).ok())
        };
        let Some(up_oid) = upstream_oid else {
            return (Some(head_oid), None);
        };
        if up_oid == head_oid {
            return (Some(head_oid), Some(head_oid));
        }
        let merge_base = self
            .repo
            .merge_base(head_oid, up_oid)
            .ok()
            .flatten()
            .map(gix::Id::detach);
        (Some(head_oid), merge_base)
    }

    /// Resolves the upstream tracking branch OID for `HEAD` in-process using `gix`
    /// (`branch.<name>.remote` + `branch.<name>.merge`, with `refs/remotes/origin/<branch>` fallback).
    ///
    /// Operates on raw Git ref bytes (`&BStr`) so valid non-UTF-8 branch or remote names still
    /// resolve their upstream tracking branch accurately.
    fn resolve_upstream_in_process(&self) -> Option<ObjectId> {
        use gix::bstr::{BStr, BString, ByteSlice as _};

        let head_ref = self.repo.head_ref().ok().flatten()?;
        let short: &BStr = head_ref.name().shorten();
        let cfg = self.repo.config_snapshot();

        if let (Some(remote_raw), Some(merge_raw)) = (
            cfg.string_by("branch", Some(short), "remote"),
            cfg.string_by("branch", Some(short), "merge"),
        ) {
            let remote: &[u8] = remote_raw.as_ref();
            let merge: &[u8] = merge_raw.as_ref();
            let mut full_merge = BString::new(Vec::new());
            if merge.starts_with(b"refs/") {
                full_merge.extend_from_slice(merge);
            } else {
                full_merge.extend_from_slice(b"refs/heads/");
                full_merge.extend_from_slice(merge);
            }
            let local_ref: BString = if remote == b"." {
                full_merge
            } else {
                // Map `full_merge` through `remote.<remote>.fetch` refspecs when configured
                // (supporting exact, trailing `*`, and inline `*` wildcards while ignoring
                // negative `^` refspecs), falling back to `refs/remotes/<remote>/<branch>`.
                let mapped = cfg
                    .strings_by("remote", Some(BStr::new(remote)), "fetch")
                    .and_then(|specs| {
                        specs.into_iter().find_map(|raw_spec| {
                            let spec: &[u8] = raw_spec.as_ref();
                            if spec.starts_with(b"^") {
                                return None;
                            }
                            let trimmed = spec.strip_prefix(b"+").unwrap_or(spec);
                            let colon = memchr::memchr(b':', trimmed)?;
                            let (lhs, rhs) = (&trimmed[..colon], &trimmed[colon + 1..]);
                            if lhs == full_merge.as_slice() {
                                return Some(BString::from(rhs));
                            }
                            let lhs_star = memchr::memchr(b'*', lhs)?;
                            let rhs_star = memchr::memchr(b'*', rhs)?;
                            let (lhs_pre, lhs_suf) = (&lhs[..lhs_star], &lhs[lhs_star + 1..]);
                            let (rhs_pre, rhs_suf) = (&rhs[..rhs_star], &rhs[rhs_star + 1..]);
                            if lhs_suf.contains(&b'*') || rhs_suf.contains(&b'*') {
                                return None;
                            }
                            let matched = full_merge
                                .as_slice()
                                .strip_prefix(lhs_pre)
                                .and_then(|rest| rest.strip_suffix(lhs_suf))?;
                            let mut out = BString::new(Vec::with_capacity(
                                rhs_pre.len() + matched.len() + rhs_suf.len(),
                            ));
                            out.extend_from_slice(rhs_pre);
                            out.extend_from_slice(matched);
                            out.extend_from_slice(rhs_suf);
                            Some(out)
                        })
                    });
                mapped.unwrap_or_else(|| {
                    let merge_short = full_merge
                        .as_slice()
                        .strip_prefix(b"refs/heads/")
                        .unwrap_or(full_merge.as_slice());
                    let mut out = BString::new(Vec::with_capacity(
                        b"refs/remotes/".len() + remote.len() + 1 + merge_short.len(),
                    ));
                    out.extend_from_slice(b"refs/remotes/");
                    out.extend_from_slice(remote);
                    out.push(b'/');
                    out.extend_from_slice(merge_short);
                    out
                })
            };
            if !local_ref.starts_with(b"refs/") {
                return None;
            }
            let mut r = self
                .repo
                .try_find_reference(local_ref.as_bstr())
                .ok()
                .flatten()?;
            return r.follow_to_object().ok().map(gix::Id::detach);
        }

        let mut fallback = BString::new(Vec::with_capacity(
            b"refs/remotes/origin/".len() + short.len(),
        ));
        fallback.extend_from_slice(b"refs/remotes/origin/");
        fallback.extend_from_slice(short.as_ref());
        let mut r = self
            .repo
            .try_find_reference(fallback.as_bstr())
            .ok()
            .flatten()?;
        r.follow_to_object().ok().map(gix::Id::detach)
    }

    /// Streams commits starting from `start_id` (or `HEAD` if None) in chunked batches.
    pub fn stream_commits(
        &self,
        start_id: Option<ObjectId>,
        chunk_size: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<impl Iterator<Item = Result<Vec<CommitSummary>>> + '_> {
        let root_id = match start_id {
            Some(id) => id,
            None => self.head_commit_id()?,
        };
        let batch_size = chunk_size.unwrap_or_else(|| {
            crate::cache::GitMemoryBudget::for_profile(self.memory_profile()).revwalk_chunk_size
        });
        crate::revwalk::stream_commit_chunks(&self.repo, root_id, batch_size, cancel)
    }

    /// Returns `spec` with its implicit starting tip resolved.
    ///
    /// A spec naming no revisions means "walk from `HEAD`". That default is
    /// applied here rather than inside the revwalk because only the engine can
    /// read `HEAD` from a reftable repository, where `gix` cannot instantiate
    /// the reference and would otherwise abort the walk before it starts.
    ///
    /// An unborn `HEAD` leaves the spec without tips, which walks nothing
    /// instead of failing, so a fresh repository renders an empty log.
    pub fn resolve_spec_tips(&self, mut spec: crate::RevwalkSpec) -> Result<crate::RevwalkSpec> {
        if spec.included.is_empty()
            && spec.excluded.is_empty()
            && let Some(head) = self.head_commit_id_opt()?
        {
            spec.included.push(head);
        }
        Ok(spec)
    }

    /// Streams commits matching a structured [`crate::RevwalkSpec`] (ranges, exclusions, pathspecs).
    pub fn stream_commits_spec(
        &self,
        spec: crate::RevwalkSpec,
        chunk_size: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<impl Iterator<Item = Result<Vec<CommitSummary>>> + '_> {
        let spec = self.resolve_spec_tips(spec)?;
        let batch_size = chunk_size.unwrap_or_else(|| {
            crate::cache::GitMemoryBudget::for_profile(self.memory_profile()).revwalk_chunk_size
        });
        crate::revwalk::stream_commit_chunks_with_spec(&self.repo, spec, batch_size, cancel)
    }

    /// Counts the commits a walk over `spec` will yield.
    ///
    /// This is the denominator behind the main view's "N% commits loaded"
    /// progress readout. It delegates to `git rev-list --count`, which applies
    /// the same reachability, exclusion and pathspec rules as
    /// [`Self::stream_commits_spec`], so the total matches what streaming will
    /// eventually deliver. Git answers in a single pass, instantly when a
    /// commit-graph is present.
    ///
    /// Never call this on the startup path: on a large repository without a
    /// commit-graph it costs a full history traversal. Run it on a background
    /// thread and let the result arrive whenever it is ready.
    pub fn count_commits_for_spec(&self, spec: &crate::RevwalkSpec) -> Result<usize> {
        self.count_commits_for_spec_cancellable(spec, &CancellationToken::none())
    }

    /// Cooperatively cancellable variant of [`Self::count_commits_for_spec`].
    pub fn count_commits_for_spec_cancellable(
        &self,
        spec: &crate::RevwalkSpec,
        cancel: &CancellationToken,
    ) -> Result<usize> {
        if !spec.pathspecs.is_empty() {
            return crate::revwalk::count_commits_with_pathspecs_in_repo_cancellable(
                &self.repo, spec, cancel,
            );
        }
        crate::revwalk::count_commits_for_spec_cancellable(self.work_dir(), spec, cancel)
    }

    /// Returns how many commits the commit-graph holds, if one is in use.
    ///
    /// Free to call: the graph is memory-mapped at [`Self::open`] and the count
    /// is a header field, so this is the only total available without walking
    /// history. It counts every commit in the graph rather than those reachable
    /// from one tip, and a graph written before the most recent commits will
    /// undercount, so treat the result as an estimate and only apply it to a
    /// full-history walk ([`crate::RevwalkSpec::is_full_history`]).
    #[must_use]
    pub fn commit_graph_commit_count(&self) -> Option<usize> {
        self.with_graph_table(|table| table.is_commitgraph().then(|| table.len()))
    }

    /// Returns a fast (`< 2 ms`) estimate of the repository's total commit count without walking history.
    ///
    /// Checks the memory-mapped `commit-graph` header first ([`Self::commit_graph_commit_count`]);
    /// when no `commit-graph` is present (the default for fresh `git clone` repositories), falls
    /// back to [`Self::estimate_pack_commit_count`], which binary-searches the contiguous
    /// `OBJ_COMMIT` region in `.git/objects/pack/pack-*.idx` (and `pack-*.rev` when available).
    #[must_use]
    pub fn fast_commit_count_estimate(&self) -> Option<usize> {
        self.commit_graph_commit_count()
            .or_else(|| self.estimate_pack_commit_count())
    }

    /// Estimates the total number of commits across all packfiles in `.git/objects/pack` in `< 2 ms`.
    ///
    /// Git's `pack-objects` places `OBJ_COMMIT` (`type == 1`) contiguously in pack-offset order.
    /// When a `pack-*.rev` reverse index is present alongside `pack-*.idx` and `pack-*.pack`,
    /// this probes and binary-searches the `.rev` table directly (`~99.9%` accuracy). When no
    /// `.rev` file exists, it reads and sorts the first `16,384` `.idx` offsets (a uniform
    /// cryptographic-hash sample of the pack), binary-searches the sample's contiguous commit
    /// span, and scales by `total_objects / sample_size` (`~99.3%` accuracy).
    #[must_use]
    pub fn estimate_pack_commit_count(&self) -> Option<usize> {
        let hash_len = self.repo.object_hash().len_in_bytes() as u64;
        crate::pack_stats::estimate_pack_commit_count(&self.info.common_dir, hash_len)
    }

    /// Peels an annotated tag (or chain of tags) boundedly to its target commit `ObjectId`,
    /// failing closed on tag cycles and non-commit objects (trees, blobs).
    fn peel_to_commit_id(&self, id: ObjectId) -> Result<ObjectId> {
        crate::path_security::peel_object_to_kind_bounded(&self.repo, id, gix::objs::Kind::Commit)
            .map(|obj| obj.id)
    }

    /// Resolves a CLI path argument relative to the invocation subdirectory (`self.info.prefix`),
    /// folding `.` and `..` segments lexically and verifying the result stays within the repository root.
    ///
    /// Returns an empty string when `raw_path` is empty or resolves to the repository root itself.
    ///
    /// # Errors
    ///
    /// Returns [`TigError::Security`] if `raw_path` contains a NUL byte, uses forbidden Git pathspec
    /// magic prefixes, is absolute, traverses above the repository root, or enters `.git`.
    pub fn resolve_cli_path(&self, raw_path: &str) -> Result<String> {
        if raw_path.contains('\0') {
            return Err(TigError::Security(
                "Path contains forbidden null byte".to_string(),
            ));
        }
        if raw_path.is_empty() {
            return Ok(String::new());
        }
        if raw_path.starts_with(":(")
            || raw_path.starts_with(":/")
            || raw_path.starts_with(":!")
            || raw_path.starts_with(":^")
        {
            return Err(TigError::Security(format!(
                "Git pathspec magic prefixes are forbidden in repository paths: '{raw_path}'"
            )));
        }

        let mut parts: Vec<String> = self
            .info
            .prefix
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();

        for comp in Path::new(raw_path).components() {
            match comp {
                std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                    return Err(TigError::Security(format!(
                        "Absolute path not permitted: '{raw_path}'"
                    )));
                }
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    if parts.pop().is_none() {
                        return Err(TigError::Security(format!(
                            "Path traversal attempt escaping root: '{raw_path}'"
                        )));
                    }
                }
                std::path::Component::Normal(s) => {
                    parts.push(s.to_string_lossy().into_owned());
                }
            }
        }

        if parts.is_empty() {
            return Ok(String::new());
        }

        let normalized = parts.join("/");
        crate::path_security::verify_relative_path(&normalized)
    }

    /// Parses revision, range, exclusion and path arguments into a [`crate::RevwalkSpec`].
    /// Parses CLI revision arguments (ranges, symmetric differences, exclusions, and pathspecs)
    /// into a [`crate::RevwalkSpec`].
    pub fn parse_rev_args(&self, raw_args: &[String]) -> Result<crate::RevwalkSpec> {
        self.parse_rev_args_detailed(raw_args).map(|(spec, _)| spec)
    }

    /// Parses CLI revision arguments into both the resolved [`crate::RevwalkSpec`] and a
    /// [`ParsedRevArgs`] separating unresolved revision tokens from repo-root-relative pathspecs.
    pub fn parse_rev_args_detailed(
        &self,
        raw_args: &[String],
    ) -> Result<(crate::RevwalkSpec, ParsedRevArgs)> {
        let mut rev_tokens = Vec::new();
        let mut pathspecs = Vec::new();

        let dashdash_idx = raw_args.iter().position(|a| a == "--");
        let (raw_rev_tokens, raw_path_tokens) = if let Some(idx) = dashdash_idx {
            (&raw_args[..idx], &raw_args[idx + 1..])
        } else {
            (raw_args, &[][..])
        };

        for p in raw_path_tokens {
            let resolved = self.resolve_cli_path(p)?;
            pathspecs.push(if resolved.is_empty() {
                ".".to_string()
            } else if p.ends_with('/') {
                format!("{resolved}/")
            } else {
                resolved
            });
        }

        let bare_worktree_path = |arg: &str| -> Option<String> {
            if dashdash_idx.is_some() {
                return None;
            }
            let wd = self.info.work_dir.as_deref()?;
            let resolved = self.resolve_cli_path(arg).ok()?;
            if wd.join(&resolved).symlink_metadata().is_err() {
                return None;
            }
            Some(if resolved.is_empty() {
                ".".to_string()
            } else if arg.ends_with('/') {
                format!("{resolved}/")
            } else {
                resolved
            })
        };

        let mut included = Vec::new();
        let mut excluded = Vec::new();
        for arg in raw_rev_tokens {
            match self.resolve_single_rev_token(arg, &mut included, &mut excluded, true) {
                Ok(true) => {
                    rev_tokens.push(arg.clone());
                }
                Ok(false) => {
                    // Bare `".."` or `"..."` when a matching worktree path exists (e.g. `tigrs -C sub ..`).
                    if let Some(path) = bare_worktree_path(arg) {
                        pathspecs.push(path);
                    } else if arg == "..." {
                        self.resolve_single_rev_token(arg, &mut included, &mut excluded, false)?;
                        rev_tokens.push(arg.clone());
                    } else {
                        return Err(TigError::Argument(format!(
                            "ambiguous argument '{arg}': unknown revision or path not in the working tree.\nUse '--' to separate paths from revisions, like this:\n'tigrs [<revision>...] -- [<file>...]'"
                        )));
                    }
                }
                Err(err @ TigError::Security(_)) => {
                    return Err(err);
                }
                Err(rev_err) => {
                    if let Some(path) = bare_worktree_path(arg) {
                        pathspecs.push(path);
                    } else {
                        return Err(TigError::Argument(format!(
                            "ambiguous argument '{arg}': unknown revision or path not in the working tree.\nUse '--' to separate paths from revisions, like this:\n'tigrs [<revision>...] -- [<file>...]'\nDetails: {rev_err}"
                        )));
                    }
                }
            }
        }

        let spec = self.build_revwalk_spec(included, excluded, &rev_tokens, pathspecs.clone());
        let parsed = ParsedRevArgs {
            rev_tokens,
            pathspecs,
        };
        Ok((spec, parsed))
    }

    /// Re-resolves previously parsed revision tokens against current refs while preserving
    /// already-normalized repo-root-relative pathspecs verbatim.
    pub fn resolve_parsed_rev_args(&self, parsed: &ParsedRevArgs) -> Result<crate::RevwalkSpec> {
        let mut included = Vec::new();
        let mut excluded = Vec::new();
        for arg in &parsed.rev_tokens {
            self.resolve_single_rev_token(arg, &mut included, &mut excluded, false)?;
        }
        Ok(self.build_revwalk_spec(
            included,
            excluded,
            &parsed.rev_tokens,
            parsed.pathspecs.clone(),
        ))
    }

    fn resolve_rev_token_part(&self, rev: &str) -> Result<ObjectId> {
        if rev.starts_with('-') && rev != "-" {
            return Err(TigError::Argument(format!(
                "Revision cannot start with dash: '{rev}'"
            )));
        }
        self.resolve_revision(rev)
    }

    /// Resolves a single revision/range/exclusion token into `included`/`excluded`.
    ///
    /// When `defer_bare_dots` is `true`, bare `".."` and `"..."` return `Ok(false)` so the
    /// caller can check whether they denote an existing working-tree path (such as `..` from a
    /// subdirectory) before falling back to range parsing or reporting an error.
    fn resolve_single_rev_token(
        &self,
        arg: &str,
        included: &mut Vec<ObjectId>,
        excluded: &mut Vec<ObjectId>,
        defer_bare_dots: bool,
    ) -> Result<bool> {
        let push_unique = |list: &mut Vec<ObjectId>, id: ObjectId| {
            if !list.contains(&id) {
                list.push(id);
            }
        };

        // Symmetric difference A...B (commits reachable from A or B, excluding merge bases)
        if let Some((left, right)) = arg.split_once("...") {
            if defer_bare_dots && left.is_empty() && right.is_empty() {
                return Ok(false);
            }
            let left_rev = if left.is_empty() { "HEAD" } else { left };
            let right_rev = if right.is_empty() { "HEAD" } else { right };
            let left_id = self.peel_to_commit_id(self.resolve_rev_token_part(left_rev)?)?;
            let right_id = self.peel_to_commit_id(self.resolve_rev_token_part(right_rev)?)?;
            included.push(left_id);
            included.push(right_id);
            if left_id == right_id {
                push_unique(excluded, left_id);
            } else if let Ok(bases) = self.repo.merge_bases_many(left_id, &[right_id]) {
                for base in bases {
                    push_unique(excluded, base.detach());
                }
            }
            return Ok(true);
        }

        // Revision range A..B
        if let Some((left, right)) = arg.split_once("..") {
            if defer_bare_dots && left.is_empty() && right.is_empty() {
                return Ok(false);
            }
            let left_rev = if left.is_empty() { "HEAD" } else { left };
            let right_rev = if right.is_empty() { "HEAD" } else { right };
            let left_id = self.peel_to_commit_id(self.resolve_rev_token_part(left_rev)?)?;
            let right_id = self.peel_to_commit_id(self.resolve_rev_token_part(right_rev)?)?;
            push_unique(excluded, left_id);
            included.push(right_id);
            return Ok(true);
        }

        // Exclusion ^ref
        if let Some(rev) = arg.strip_prefix('^') {
            let id = self.peel_to_commit_id(self.resolve_rev_token_part(rev)?)?;
            push_unique(excluded, id);
            return Ok(true);
        }

        let id = self.resolve_rev_token_part(arg)?;
        included.push(self.peel_to_commit_id(id)?);
        Ok(true)
    }

    /// Returns the set of repository-relative directory prefixes (each ending with `'/'`)
    /// that are ancestors of at least one entry in `untracked` AND contain at least one
    /// tracked entry in the Git index.
    ///
    /// Used by `StatusView` when `status-show-untracked-dirs = false` so only purely
    /// untracked directories are collapsed (matching `git status --untracked-files=normal`).
    #[must_use]
    pub fn tracked_ancestor_dirs(
        &self,
        untracked: &[crate::StatusItem],
    ) -> std::collections::HashSet<Vec<u8>> {
        let mut candidates: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        for item in untracked {
            let raw = item.raw_path_bytes();
            for (idx, &b) in raw.iter().enumerate() {
                if b == b'/' {
                    candidates.insert(raw[..=idx].to_vec());
                }
            }
        }
        if candidates.is_empty() {
            return candidates;
        }
        if crate::path_security::verify_git_index_and_shared_indexes_nonblocking(&self.info.git_dir)
            .is_err()
        {
            return std::collections::HashSet::new();
        }
        let Ok(index) = self.repo.open_index() else {
            return std::collections::HashSet::new();
        };
        let entries = index.entries();
        let mut tracked = std::collections::HashSet::new();
        for prefix in candidates {
            let pos = entries.partition_point(|e| {
                let path_bytes: &[u8] = e.path(&index).as_ref();
                path_bytes < prefix.as_slice()
            });
            if entries.get(pos).is_some_and(|e| {
                let path_bytes: &[u8] = e.path(&index).as_ref();
                path_bytes.starts_with(prefix.as_slice())
            }) {
                tracked.insert(prefix);
            }
        }
        tracked
    }

    fn build_revwalk_spec(
        &self,
        included: Vec<ObjectId>,
        excluded: Vec<ObjectId>,
        rev_tokens: &[String],
        pathspecs: Vec<String>,
    ) -> crate::RevwalkSpec {
        let display_title = if rev_tokens.is_empty() {
            let branch = self.current_branch().unwrap_or_else(|_| "HEAD".to_string());
            if pathspecs.is_empty() {
                branch
            } else {
                format!("{branch} -- {}", pathspecs.join(" "))
            }
        } else if pathspecs.is_empty() {
            rev_tokens.join(" ")
        } else {
            format!("{} -- {}", rev_tokens.join(" "), pathspecs.join(" "))
        };

        crate::RevwalkSpec {
            included,
            excluded,
            pathspecs,
            display_title,
            order: tigrs_core::CommitOrder::Default,
        }
    }

    /// Computes and returns an `Arc<CommitDiff>` for the specified commit against its parent.
    ///
    /// Results are cached in an in-memory LRU cache to make historical backtracking instant
    /// with zero cloning on cache hits.
    pub fn compute_commit_diff(&self, commit_id: ObjectId) -> Result<Arc<crate::diff::CommitDiff>> {
        self.compute_commit_diff_cancellable(commit_id, &CancellationToken::none())
    }

    /// Cancellable variant of [`Self::compute_commit_diff`].
    pub fn compute_commit_diff_cancellable(
        &self,
        commit_id: ObjectId,
        cancel: &CancellationToken,
    ) -> Result<Arc<crate::diff::CommitDiff>> {
        cancel.check_cancelled()?;
        if let Some(cached) = self.cache.get_diff(&commit_id) {
            return Ok(cached);
        }

        let diff = Arc::new(crate::diff::compute_commit_diff_cancellable(
            &self.repo, commit_id, cancel,
        )?);
        // Shallow boundary diffs depend on `.git/shallow` and become stale if the
        // repository is deepened or unshallowed while open; avoid pinning them in
        // the immutable commit-diff cache (they are cheap metadata-only structs).
        if !diff.is_shallow {
            self.cache.insert_diff(commit_id, Arc::clone(&diff));
        }
        Ok(diff)
    }

    /// Checks the LRU cache for a previously computed commit diff without performing
    /// any git object lookups or Myers diff calculations.
    pub fn get_cached_diff(&self, commit_id: &ObjectId) -> Option<Arc<crate::diff::CommitDiff>> {
        self.cache.get_diff(commit_id)
    }

    /// Resolves a revision specification (e.g. "HEAD", "HEAD~1", branch name, or commit hash) to an `ObjectId`.
    pub fn resolve_revision(&self, rev: &str) -> Result<ObjectId> {
        if (rev == "HEAD" || rev == "@")
            && let Some(ref head) = *self.cached_head.read()
            && let Some(oid) = head.commit
        {
            return Ok(oid);
        }
        let effective_rev = if rev == "-" { "@{-1}" } else { rev };
        crate::path_security::verify_git_refs_and_logs_nonblocking(
            &self.info.git_dir,
            &self.info.common_dir,
        )?;
        crate::path_security::verify_single_ref_spec_nonblocking(
            &self.info.git_dir,
            &self.info.common_dir,
            effective_rev,
        )?;
        if effective_rev.contains(':') {
            crate::path_security::verify_git_index_and_shared_indexes_nonblocking(
                &self.info.git_dir,
            )?;
        }
        if self.info.is_reftable
            || rev == "-"
            || effective_rev.contains(['^', '~', ':', '@', '{'])
            || effective_rev.contains("..")
        {
            // Route reftable repos and revspecs containing peel/path/ancestry/range operators
            // through hardened `git rev-parse --verify` so untrusted cyclic tags or malformed
            // commits cannot trigger `gix::Object::peel_to_kind`'s unbounded loop or `.expect()`.
            let dir = self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir);
            crate::reftable::resolve_rev_via_cli(dir, effective_rev)
        } else {
            self.repo
                .rev_parse_single(effective_rev)
                .map(gix::Id::detach)
                .map_err(|err| TigError::Git(format!("Failed to resolve revision '{rev}': {err}")))
        }
    }

    /// Resolves a revision specification (e.g. "HEAD", "HEAD~1", branch name, annotated tag, or commit hash)
    /// and peels any annotated tag chain to its target commit `ObjectId`.
    pub fn resolve_commit(&self, rev: &str) -> Result<ObjectId> {
        let oid = self.resolve_revision(rev)?;
        self.peel_to_commit_id(oid)
    }

    /// Resolves the path of `path` inside `parent_oid` when navigating from `commit_oid` to its parent
    /// in blame view, following renames/copies performed in `commit_oid` itself.
    #[must_use]
    pub fn resolve_parent_blame_path(
        &self,
        parent_oid: ObjectId,
        commit_oid: ObjectId,
        path: &str,
    ) -> String {
        let Ok(clean_path) = crate::path_security::verify_relative_path(path) else {
            return path.to_string();
        };
        if !clean_path.is_empty()
            && let Ok(parent_obj) = crate::path_security::peel_object_to_kind_bounded(
                &self.repo,
                parent_oid,
                gix::objs::Kind::Commit,
            )
            && let Ok(parent_commit) = parent_obj.try_into_commit()
            && let Ok(parent_tree) = parent_commit.tree()
            && matches!(
                parent_tree.lookup_entry_by_path(&clean_path),
                Ok(Some(entry)) if entry.mode().is_blob() || entry.mode().is_link()
            )
        {
            return clean_path;
        }
        if let Some(source_path) = crate::diff::resolve_rename_source_between_commits(
            &self.repo,
            parent_oid,
            commit_oid,
            &clean_path,
        ) {
            return source_path;
        }
        path.to_string()
    }

    /// Lists all branches (local and remote) and tags in the repository.
    pub fn list_refs(&self) -> Result<Vec<crate::RefEntry>> {
        crate::refs::list_refs(self.work_dir())
    }

    /// Lists stashes from `refs/stash` in descending order (`stash@{0}`, etc.).
    pub fn list_stashes(&self) -> Result<Vec<crate::StashEntry>> {
        crate::refs::list_stashes(self.work_dir())
    }

    /// Reads reflog entries for `ref_name` (e.g. "HEAD" or branch name).
    pub fn read_reflog(&self, ref_name: &str) -> Result<Vec<crate::ReflogEntry>> {
        crate::refs::read_reflog(&self.repo, self.work_dir(), self.info.is_reftable, ref_name)
    }

    /// Runs a sandboxed `git grep` for `pattern` in this repository.
    pub fn grep(&self, pattern: &str) -> Result<Vec<crate::grep::GrepMatch>> {
        crate::grep::run_git_grep(pattern, Some(self.work_dir()))
    }

    /// Runs a sandboxed `git grep` for `pattern` scoped to this engine's invocation
    /// subdirectory prefix (`self.info.prefix`), matching `git [-C <subdir>] grep`.
    pub fn grep_in_prefix(&self, pattern: &str) -> Result<Vec<crate::grep::GrepMatch>> {
        let prefix =
            (!self.info.prefix.as_os_str().is_empty()).then_some(self.info.prefix.as_path());
        crate::grep::run_git_grep_in_prefix(pattern, Some(self.work_dir()), prefix)
    }

    /// Loads repository status (staged, unstaged, untracked, unmerged) using
    /// two-tier scanning with cancellation support.
    pub fn load_status(&self, cancel: &CancellationToken) -> Result<crate::status::StatusReport> {
        let branch = self.current_branch().unwrap_or_else(|_| "HEAD".to_string());
        let head_commit = self.head_commit_id().ok();
        crate::status::scan_status(&self.repo, &self.info, branch, head_commit, cancel)
    }

    /// Marks files with `linguist-generated=true` in `.gitattributes` on Tier-2 status diffs
    /// so generated-file folding matches Tier-1 commit diffs, failing closed on unsafe
    /// worktree `.gitattributes` files.
    fn populate_status_generated_flags(&self, diff: &mut crate::diff::CommitDiff) -> Result<()> {
        if diff.files.is_empty() {
            return Ok(());
        }
        let mut drivers = crate::userdiff::DriverResolver::try_new(&self.repo)?;
        for file in &mut diff.files {
            file.is_generated = drivers.try_is_linguist_generated_bytes(file.raw_path_bytes())?;
        }
        Ok(())
    }

    /// Computes a viewable [`CommitDiff`](crate::diff::CommitDiff) for a selected [`StatusItem`](crate::status::StatusItem).
    pub fn compute_status_item_diff(
        &self,
        item: &crate::status::StatusItem,
    ) -> Result<crate::diff::CommitDiff> {
        self.compute_status_item_diff_cancellable(item, &CancellationToken::none())
    }

    /// Computes a viewable [`CommitDiff`](crate::diff::CommitDiff) for a selected [`StatusItem`](crate::status::StatusItem) with cancellation support.
    pub fn compute_status_item_diff_cancellable(
        &self,
        item: &crate::status::StatusItem,
        cancel: &tigrs_core::cancel::CancellationToken,
    ) -> Result<crate::diff::CommitDiff> {
        let mut diff =
            crate::status::compute_status_item_diff_cancellable(self.work_dir(), item, cancel)?;
        self.populate_status_generated_flags(&mut diff)?;
        Ok(diff)
    }

    /// Computes a viewable [`CommitDiff`](crate::diff::CommitDiff) covering an entire worktree section.
    ///
    /// Backs the main view's synthetic uncommitted-changes rows. `items` is only
    /// consulted for the untracked section, which has no `git diff` equivalent.
    pub fn compute_status_section_diff(
        &self,
        section: crate::status::StatusSection,
        items: &[crate::status::StatusItem],
    ) -> Result<crate::diff::CommitDiff> {
        self.compute_status_section_diff_cancellable(section, items, &CancellationToken::none())
    }

    /// Cancellable variant of [`Self::compute_status_section_diff`].
    pub fn compute_status_section_diff_cancellable(
        &self,
        section: crate::status::StatusSection,
        items: &[crate::status::StatusItem],
        cancel: &CancellationToken,
    ) -> Result<crate::diff::CommitDiff> {
        if section != crate::status::StatusSection::Untracked {
            crate::path_security::verify_git_index_and_shared_indexes_nonblocking(
                self.repo.git_dir(),
            )?;
            if let Ok(idx) = self.repo.open_index() {
                crate::path_security::verify_index_file_entries_nonblocking(self.work_dir(), &idx)?;
            }
        }
        let mut diff = crate::status::compute_status_section_diff_cancellable(
            self.work_dir(),
            section,
            items,
            cancel,
        )?;
        self.populate_status_generated_flags(&mut diff)?;
        Ok(diff)
    }

    /// Returns the working directory path for this repository, or `git_dir` for bare repositories.
    pub fn work_dir(&self) -> &Path {
        self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir)
    }

    /// Returns the value of `core.editor` if configured from a trusted scope.
    ///
    /// Ignores `gix`'s synthetic `Source::EnvOverride` mapping (`GIT_EDITOR`), because
    /// `$GIT_EDITOR` precedence is handled explicitly by editor resolution.
    /// When `is_repo_trusted` is `false`, values defined in the repository-local
    /// `.git/config` (`Source::Local` / `Source::Worktree`) are also ignored to prevent
    /// untrusted repositories from executing arbitrary commands on `e` / `edit`.
    pub fn core_editor(&self, is_repo_trusted: bool) -> Option<String> {
        let config = self.repo.config_snapshot();
        let mut editor = None;
        if let Some(sections) = config.plumbing().sections_by_name("core") {
            for section in sections {
                if section.header().subsection_name().is_some() {
                    continue;
                }
                let source = section.meta().source;
                if source == gix::config::Source::EnvOverride {
                    continue;
                }
                if !is_repo_trusted
                    && matches!(
                        source,
                        gix::config::Source::Local | gix::config::Source::Worktree
                    )
                {
                    continue;
                }
                if let Some(val) = section.value("editor") {
                    editor = Some(val.to_string());
                }
            }
        }
        editor
    }

    /// Returns the active Git author `(name, email)` identity from `GIT_AUTHOR_NAME` /
    /// `GIT_AUTHOR_EMAIL` environment variables, falling back to `user.name` / `user.email`
    /// in the repository's resolved Git configuration.
    #[must_use]
    pub fn configured_user_identity(&self) -> (Option<String>, Option<String>) {
        let config = self.repo.config_snapshot();
        let resolve = |env_key: &str, cfg_key: &str| -> Option<String> {
            if let Ok(val) = std::env::var(env_key) {
                let clean = tigrs_core::ansi::strip_control_chars(val.trim());
                if !clean.is_empty() {
                    return Some(clean.into_owned());
                }
            }
            config.string(cfg_key).and_then(|raw| {
                let lossy = String::from_utf8_lossy(raw.as_ref());
                let clean = tigrs_core::ansi::strip_control_chars(lossy.trim());
                (!clean.is_empty()).then(|| clean.into_owned())
            })
        };
        (
            resolve("GIT_AUTHOR_NAME", "user.name"),
            resolve("GIT_AUTHOR_EMAIL", "user.email"),
        )
    }

    /// Stages an entire file (unstaged or untracked) using raw OS path bytes.
    pub fn stage_file_os(
        &self,
        path: &std::ffi::OsStr,
        old_path: Option<&std::ffi::OsStr>,
    ) -> Result<()> {
        self.ensure_writable("stage_file")?;
        crate::stage::stage_file_os(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Stages an entire file (unstaged or untracked).
    pub fn stage_file(&self, path: &str, old_path: Option<&str>) -> Result<()> {
        self.ensure_writable("stage_file")?;
        crate::stage::stage_file(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Unstages an entire file from the index using raw OS path bytes.
    pub fn unstage_file_os(
        &self,
        path: &std::ffi::OsStr,
        old_path: Option<&std::ffi::OsStr>,
    ) -> Result<()> {
        self.ensure_writable("unstage_file")?;
        crate::stage::unstage_file_os(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Unstages an entire file from the index.
    pub fn unstage_file(&self, path: &str, old_path: Option<&str>) -> Result<()> {
        self.ensure_writable("unstage_file")?;
        crate::stage::unstage_file(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Discards unstaged modifications in the working tree for a tracked file using raw OS path bytes.
    pub fn discard_file_changes_os(
        &self,
        path: &std::ffi::OsStr,
        old_path: Option<&std::ffi::OsStr>,
    ) -> Result<()> {
        self.ensure_writable("discard_file_changes")?;
        crate::stage::discard_file_changes_os(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Discards unstaged modifications in the working tree for a tracked file.
    pub fn discard_file_changes(&self, path: &str, old_path: Option<&str>) -> Result<()> {
        self.ensure_writable("discard_file_changes")?;
        crate::stage::discard_file_changes(self.work_dir(), path, old_path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Discards an untracked file or directory using raw OS path bytes.
    pub fn discard_untracked_file_os(&self, path: &std::ffi::OsStr) -> Result<()> {
        self.ensure_writable("discard_untracked_file")?;
        crate::stage::discard_untracked_file_os(self.work_dir(), path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Discards an untracked file or directory.
    pub fn discard_untracked_file(&self, path: &str) -> Result<()> {
        self.ensure_writable("discard_untracked_file")?;
        crate::stage::discard_untracked_file(self.work_dir(), path)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Stages a single diff hunk into the index.
    pub fn stage_hunk(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
    ) -> Result<()> {
        self.ensure_writable("stage_hunk")?;
        crate::stage::stage_hunk(self.work_dir(), file, hunk)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Unstages a single diff hunk from the index.
    pub fn unstage_hunk(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
    ) -> Result<()> {
        self.ensure_writable("unstage_hunk")?;
        crate::stage::unstage_hunk(self.work_dir(), file, hunk)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Discards a single unstaged diff hunk in the working tree.
    pub fn discard_hunk(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
    ) -> Result<()> {
        self.ensure_writable("discard_hunk")?;
        crate::stage::discard_hunk(self.work_dir(), file, hunk)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Stages one or more lines within a hunk into the index.
    pub fn stage_lines(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
        line_indices: &[usize],
    ) -> Result<()> {
        self.ensure_writable("stage_lines")?;
        crate::stage::stage_lines(self.work_dir(), file, hunk, line_indices)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Unstages one or more lines within a hunk from the index.
    pub fn unstage_lines(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
        line_indices: &[usize],
    ) -> Result<()> {
        self.ensure_writable("unstage_lines")?;
        crate::stage::unstage_lines(self.work_dir(), file, hunk, line_indices)?;
        self.invalidator.bump_generation();
        Ok(())
    }

    /// Stages a single line within a hunk into the index.
    pub fn stage_line(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
        line_idx: usize,
    ) -> Result<()> {
        self.stage_lines(file, hunk, &[line_idx])
    }

    /// Unstages a single line within a hunk from the index.
    pub fn unstage_line(
        &self,
        file: &crate::diff::FileDiff,
        hunk: &crate::diff::DiffHunk,
        line_idx: usize,
    ) -> Result<()> {
        self.unstage_lines(file, hunk, &[line_idx])
    }

    /// Reads a directory tree at the specified subpath for a given commit, returning a cached `Arc`.
    pub fn read_tree(
        &self,
        commit_oid: ObjectId,
        path: &str,
    ) -> Result<Arc<crate::tree::TreeListing>> {
        self.read_tree_cancellable(commit_oid, path, &CancellationToken::none())
    }

    /// Cancellable variant of [`Self::read_tree`].
    pub fn read_tree_cancellable(
        &self,
        commit_oid: ObjectId,
        path: &str,
        cancel: &CancellationToken,
    ) -> Result<Arc<crate::tree::TreeListing>> {
        cancel.check_cancelled()?;
        let clean_path = crate::path_security::verify_relative_path(path)?;
        if let Some(cached) = self.cache.get_tree(&commit_oid, &clean_path) {
            return Ok(cached);
        }

        let tree = Arc::new(crate::tree::read_tree_at_path_cancellable(
            &self.repo,
            commit_oid,
            &clean_path,
            cancel,
        )?);
        self.cache
            .insert_tree(commit_oid, &clean_path, Arc::clone(&tree));
        Ok(tree)
    }

    /// Reads a blob object by its OID, returning a cached `Arc` when the path matches.
    pub fn read_blob(&self, oid: ObjectId, path: &str) -> Result<Arc<crate::tree::BlobContent>> {
        if let Some(cached) = self.cache.get_blob(&oid) {
            if cached.path == path {
                return Ok(cached);
            }
            let mut content = (*cached).clone();
            content.path = path.to_string();
            return Ok(Arc::new(content));
        }

        let blob = Arc::new(crate::tree::read_blob(&self.repo, oid, path)?);
        self.cache.insert_blob(oid, Arc::clone(&blob));
        Ok(blob)
    }

    /// Reads a blob object at a specific path and commit, caching both the `(commit, path)` OID
    /// lookup and the decoded blob contents.
    pub fn read_blob_at_commit_path(
        &self,
        commit_oid: ObjectId,
        path: &str,
    ) -> Result<Arc<crate::tree::BlobContent>> {
        let clean_path = crate::path_security::verify_relative_path(path)?;
        if let Some(blob_oid) = self.cache.get_commit_blob_oid(&commit_oid, &clean_path) {
            return self.read_blob(blob_oid, &clean_path);
        }

        let commit = crate::path_security::peel_object_to_kind_bounded(
            &self.repo,
            commit_oid,
            gix::objs::Kind::Commit,
        )?
        .try_into_commit()
        .map_err(|_| TigError::Git(format!("Object {commit_oid} is not a commit")))?;

        let tree = commit
            .tree()
            .map_err(|e| TigError::Git(format!("Failed to read tree: {e}")))?;

        let entry = tree
            .lookup_entry_by_path(&clean_path)
            .map_err(|e| TigError::Git(format!("Failed looking up path '{clean_path}': {e}")))?
            .ok_or_else(|| TigError::Git(format!("Path '{clean_path}' not found in commit")))?;

        let oid = entry.id().detach();
        if entry.mode().is_commit() {
            return Ok(Arc::new(crate::tree::BlobContent {
                oid,
                path: clean_path,
                size: 0,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec![format!("Subproject commit {oid}")]),
            }));
        }

        let blob = self.read_blob(oid, &clean_path)?;
        self.cache
            .insert_commit_blob_oid(commit_oid, &clean_path, oid);
        Ok(blob)
    }

    /// Reads a blob object by its OID and returns raw decoded lines for diff context expansion.
    pub fn read_blob_raw_lines(&self, oid: ObjectId) -> Result<Arc<[Arc<str>]>> {
        if let Some(cached) = self.cache.get_raw_blob_lines(&oid) {
            return Ok(cached);
        }
        let lines = crate::tree::read_blob_raw_lines(&self.repo, oid)?;
        self.cache.insert_raw_blob_lines(oid, Arc::clone(&lines));
        Ok(lines)
    }

    /// Fast metadata-only check verifying that `path` stays within the worktree (parents only,
    /// never dereferencing a leaf symlink) and is a regular file within [`crate::tree::MAX_VIEW_BLOB_BYTES`]
    /// (or missing when `allow_missing_deleted` is `true`).
    ///
    /// Performs zero file-body reads, zero hashing, and zero `.git/index` parsing so it is safe
    /// to call synchronously on the UI thread before spawning async preflight workers.
    #[must_use]
    pub fn is_worktree_regular_file_fast_os(
        &self,
        path: &std::ffi::OsStr,
        allow_missing_deleted: bool,
    ) -> bool {
        if self.info.is_bare {
            return false;
        }
        let Ok(safe_path) =
            crate::path_security::verify_worktree_parent_os_path_safety(self.work_dir(), path)
        else {
            return false;
        };
        match std::fs::symlink_metadata(&safe_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => allow_missing_deleted,
            Ok(meta) if meta.file_type().is_file() => {
                meta.len() <= crate::tree::MAX_VIEW_BLOB_BYTES as u64
            }
            _ => false,
        }
    }

    /// Inspects a single repository-relative OS path in the working tree and Git index
    /// using bounded, non-blocking reads, returning its [`WorktreeEntryFingerprint`].
    ///
    /// Never relies on size or mtime alone: regular files are opened with `O_NOFOLLOW` and
    /// hashed with the repository's Git blob hash up to [`crate::tree::MAX_VIEW_BLOB_BYTES`],
    /// tracked symlinks (including out-of-worktree targets) are inspected via `read_link`,
    /// checked-out submodules record their resolved `HEAD` OID, and all four Git index stages
    /// (`0..=3`) are recorded after non-blocking `.git/index` verification.
    pub fn inspect_worktree_entry_fingerprint_os(
        &self,
        path: &std::ffi::OsStr,
    ) -> Result<WorktreeEntryFingerprint> {
        use std::io::Read as _;

        if self.info.is_bare {
            return Err(TigError::Git(
                "Cannot inspect working tree in a bare repository".to_string(),
            ));
        }
        let clean_rel = crate::path_security::RepoRelOsPath::parse(path)?;
        let safe_path = crate::path_security::verify_worktree_parent_os_path_safety(
            self.work_dir(),
            clean_rel.as_os_str(),
        )?;

        let worktree = match std::fs::symlink_metadata(&safe_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => WorktreeFileState::Missing,
            Err(err) => {
                return Err(TigError::Git(format!(
                    "Failed to stat working-tree path '{}': {err}",
                    safe_path.display()
                )));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(&safe_path).map_err(|e| {
                    TigError::Git(format!(
                        "Failed to read symlink '{}': {e}",
                        safe_path.display()
                    ))
                })?;
                WorktreeFileState::Symlink {
                    target: target.into_os_string().as_encoded_bytes().to_vec(),
                }
            }
            Ok(meta) if meta.is_dir() => {
                if safe_path.join(".git").symlink_metadata().is_ok() {
                    let head_hex =
                        match crate::path_security::resolve_nested_head_oid_locked(&safe_path) {
                            Ok(hex) => Some(hex),
                            Err(err @ TigError::Security(_)) => return Err(err),
                            Err(_) => None,
                        };
                    WorktreeFileState::Submodule { head_hex }
                } else {
                    WorktreeFileState::Directory
                }
            }
            Ok(meta) if meta.is_file() => {
                let limit = crate::tree::MAX_VIEW_BLOB_BYTES as u64;
                if meta.len() > limit {
                    WorktreeFileState::Unsupported
                } else {
                    let file = crate::path_security::open_readonly_nonblocking_nofollow(&safe_path)
                        .map_err(|e| {
                            TigError::Git(format!(
                                "Failed to open working-tree file '{}': {e}",
                                safe_path.display()
                            ))
                        })?;
                    let fd_meta = file.metadata().map_err(|e| {
                        TigError::Git(format!(
                            "Failed to inspect working-tree file '{}': {e}",
                            safe_path.display()
                        ))
                    })?;
                    if !fd_meta.is_file() || fd_meta.len() > limit {
                        WorktreeFileState::Unsupported
                    } else {
                        let cap = usize::try_from(fd_meta.len()).unwrap_or(0).min(65_536);
                        let mut data = Vec::with_capacity(cap);
                        file.take(limit + 1).read_to_end(&mut data).map_err(|e| {
                            TigError::Git(format!(
                                "Failed to read working-tree file '{}': {e}",
                                safe_path.display()
                            ))
                        })?;
                        if data.len() > crate::tree::MAX_VIEW_BLOB_BYTES {
                            WorktreeFileState::Unsupported
                        } else {
                            let blob_oid = gix::objs::compute_hash(
                                self.repo.object_hash(),
                                gix::objs::Kind::Blob,
                                &data,
                            )
                            .map_err(|e| {
                                TigError::Git(format!("Failed to hash working-tree file: {e}"))
                            })?;
                            #[cfg(unix)]
                            let executable = {
                                use std::os::unix::fs::PermissionsExt as _;
                                (fd_meta.permissions().mode() & 0o100) != 0
                            };
                            #[cfg(not(unix))]
                            let executable = false;
                            WorktreeFileState::RegularFile {
                                len: data.len() as u64,
                                executable,
                                blob_oid,
                            }
                        }
                    }
                }
            }
            Ok(_) => WorktreeFileState::Unsupported,
        };

        let index_bytes = gix::path::os_str_into_bstr(clean_rel.as_os_str())
            .map_err(|_| TigError::Security("Invalid OS path bytes for Git index".to_string()))?;
        crate::path_security::verify_git_index_and_shared_indexes_nonblocking(self.repo.git_dir())?;
        let mut index_entries = Vec::new();
        match self.repo.open_index() {
            Ok(index) => {
                const STAGES: [(gix::index::entry::Stage, u8); 4] = [
                    (gix::index::entry::Stage::Unconflicted, 0),
                    (gix::index::entry::Stage::Base, 1),
                    (gix::index::entry::Stage::Ours, 2),
                    (gix::index::entry::Stage::Theirs, 3),
                ];
                for (stage, stage_num) in STAGES {
                    if let Some(entry) = index.entry_by_path_and_stage(index_bytes, stage) {
                        index_entries.push((entry.mode.bits(), entry.id, stage_num));
                    }
                }
            }
            Err(err) => {
                let index_missing = std::fs::symlink_metadata(self.repo.index_path())
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                if !index_missing {
                    return Err(TigError::Git(format!("Failed to open Git index: {err}")));
                }
            }
        }

        Ok(WorktreeEntryFingerprint {
            worktree,
            index_entries,
        })
    }

    /// Inspects both a primary path and an optional rename source path in the working tree
    /// and Git index, returning a [`WorktreeTargetFingerprint`].
    pub fn inspect_worktree_target_fingerprint_os(
        &self,
        path: &std::ffi::OsStr,
        old_path: Option<&std::ffi::OsStr>,
    ) -> Result<WorktreeTargetFingerprint> {
        let primary = self.inspect_worktree_entry_fingerprint_os(path)?;
        let old = match old_path {
            Some(old_p) => Some(self.inspect_worktree_entry_fingerprint_os(old_p)?),
            None => None,
        };
        Ok(WorktreeTargetFingerprint { primary, old })
    }

    /// Reads a working-tree file (or symlink target) after verifying path safety and returns a [`crate::tree::BlobContent`].
    pub fn read_worktree_blob(&self, path: &str) -> Result<crate::tree::BlobContent> {
        crate::tree::read_worktree_blob(self.work_dir(), path)
    }

    /// Reads the stage-0 blob currently staged in the Git index for `path`,
    /// returning a synthetic `"Subproject commit <oid>"` blob for staged submodule gitlinks.
    pub fn read_index_blob(&self, path: &str) -> Result<Arc<crate::tree::BlobContent>> {
        let clean_path = crate::path_security::verify_relative_path(path)?;
        crate::path_security::verify_git_index_and_shared_indexes_nonblocking(self.repo.git_dir())?;
        let index = self
            .repo
            .open_index()
            .map_err(|e| TigError::Git(format!("Failed to open index: {e}")))?;
        let entry = index
            .entry_by_path_and_stage(
                gix::bstr::BStr::new(clean_path.as_bytes()),
                gix::index::entry::Stage::Unconflicted,
            )
            .ok_or_else(|| TigError::Git(format!("Path '{clean_path}' not found in index")))?;
        if entry.mode == gix::index::entry::Mode::COMMIT {
            return Ok(Arc::new(crate::tree::BlobContent {
                oid: entry.id,
                path: clean_path,
                size: 0,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec![format!(
                    "Subproject commit {}",
                    entry.id
                )]),
            }));
        }
        let obj_dirs = crate::path_security::verify_objects_and_alternates_nonblocking(
            self.repo.git_dir(),
            self.repo.common_dir(),
        )
        .map_err(TigError::Security)?;
        crate::path_security::verify_loose_object_nonblocking(&obj_dirs, entry.id)
            .map_err(TigError::Security)?;
        self.read_blob(entry.id, &clean_path)
    }

    /// Reads a working-tree file after verifying path safety and returns raw decoded lines for diff context expansion.
    pub fn read_worktree_raw_lines(&self, path: &str) -> Result<Arc<[Arc<str>]>> {
        crate::tree::read_worktree_raw_lines(self.work_dir(), path)
    }

    /// Returns a reference to the underlying `gix::Repository`.
    #[inline]
    pub fn repository(&self) -> &gix::Repository {
        &self.repo
    }

    /// Retrieves a cached `BlameResult` if available without running a blame walk.
    #[must_use]
    pub fn get_cached_blame(
        &self,
        commit_oid: ObjectId,
        path: &str,
    ) -> Option<Arc<crate::blame::BlameResult>> {
        let clean_path = crate::path_security::RepoRelPath::parse(path).ok()?;
        let peeled = self.peel_to_commit_id(commit_oid).unwrap_or(commit_oid);
        self.cache.get_blame(&peeled, clean_path.as_str())
    }

    /// Computes blame annotation for a file at a specific commit, returning a cached `Arc`.
    pub fn blame_file(
        &self,
        commit_oid: ObjectId,
        path: &str,
    ) -> Result<Arc<crate::blame::BlameResult>> {
        self.blame_file_cancellable(commit_oid, path, &CancellationToken::none())
    }

    /// Cancellable variant of [`Self::blame_file`].
    pub fn blame_file_cancellable(
        &self,
        commit_oid: ObjectId,
        path: &str,
        cancel: &CancellationToken,
    ) -> Result<Arc<crate::blame::BlameResult>> {
        cancel.check_cancelled()?;
        let clean_path = crate::path_security::RepoRelPath::parse(path)?;
        let peeled = self.peel_to_commit_id(commit_oid)?;
        if let Some(cached) = self.cache.get_blame(&peeled, clean_path.as_str()) {
            return Ok(cached);
        }
        let res = Arc::new(crate::blame::compute_blame_cancellable(
            &self.repo,
            Some(self.work_dir()),
            peeled,
            clean_path.as_str(),
            cancel,
        )?);
        if !self.repo.is_shallow().unwrap_or(true) {
            self.cache
                .insert_blame(peeled, clean_path.as_str(), Arc::clone(&res));
        }
        Ok(res)
    }

    /// Starts a repository filesystem watcher monitoring repository references,
    /// index, and packfiles, with an mtime heartbeat fallback.
    pub fn start_watcher(&self) -> Result<crate::watcher::RepoWatcher> {
        crate::watcher::RepoWatcher::start(&self.info.git_dir, &self.info.common_dir)
    }

    /// Purges in-process repository caches including content-addressed LRUs and increments the generation counter.
    pub fn purge_caches(&mut self) -> Result<u64> {
        self.cache.clear();
        self.purge_worktree_caches()
    }

    /// Purges worktree/index-dependent caches and increments the generation counter while preserving
    /// content-addressed commit diffs, trees, blobs, and blames (P3-27).
    pub fn purge_worktree_caches(&mut self) -> Result<u64> {
        if self.info.is_reftable {
            let dir = self.info.work_dir.as_deref().unwrap_or(&self.info.git_dir);
            *self.cached_head.write() = resolve_head_state_via_cli(dir).ok();
        }
        self.cache.purge_worktree();
        let generation = self.invalidator.purge_caches(&mut self.repo)?;
        let profile = self.memory_profile();
        let budget = crate::cache::GitMemoryBudget::for_profile(profile);
        configure_repo_caches(
            &mut self.repo,
            budget.object_cache_bytes,
            budget.delta_pack_cache_bytes,
        );
        // Unconditionally invalidate pooled worker repos whenever `self.repo` is reloaded so
        // recycled handles never carry stale refs, config, index, or shallow-boundary state, and
        // in-flight pre-reload clones cannot re-enter the pool on `Drop`.
        let epoch = self
            .pool_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        self.repo_pool_epoch = epoch;
        self.is_pooled_clone = false;
        self.worker_repo_pool.lock().clear();

        let pack_dir = self.info.common_dir.join("objects").join("pack");
        if !self
            .invalidator
            .verify_pack_stamps(&pack_dir)
            .unwrap_or(false)
        {
            let _ = self.invalidator.record_pack_stamps(&pack_dir);
        }
        *self.graph_table.write() = None;

        Ok(generation)
    }

    /// Returns the current cache invalidation generation counter.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.invalidator.current_generation()
    }

    /// Returns a reference to the cache invalidator.
    #[inline]
    #[must_use]
    pub fn invalidator(&self) -> &crate::invalidation::CacheInvalidator {
        &self.invalidator
    }

    /// Verifies whether all mapped packfiles have unchanged inode and mtime stamps.
    pub fn verify_pack_stamps(&self) -> Result<bool> {
        let pack_dir = self.info.common_dir.join("objects").join("pack");
        self.invalidator.verify_pack_stamps(&pack_dir)
    }

    /// Returns `true` if a valid commit-graph file is backing commit OID lookups.
    #[must_use]
    pub fn is_commitgraph(&self) -> bool {
        self.with_graph_table(crate::graph_table::GraphOidTable::is_commitgraph)
    }

    /// Adjusts the in-memory object cache size, shedding excess cache pages.
    pub fn shrink_object_cache(&mut self, limit_bytes: usize) {
        self.repo.object_cache_size(limit_bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn create_test_repo() -> tempfile::TempDir {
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
                .expect("failed to run git command");
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        run(&["commit", "--allow-empty", "-m", "Initial commit"]);
        run(&["commit", "--allow-empty", "-m", "Second commit"]);

        dir
    }

    #[test]
    fn test_git_engine_open_and_revwalk() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        assert!(engine.info().work_dir.is_some());
        assert!(!engine.info().is_bare);

        let head_id = engine.head_commit_id().expect("failed to resolve head");
        let branch = engine.current_branch().expect("failed to resolve branch");
        assert!(!branch.is_empty());

        let (_src, token) = CancellationToken::new();
        let stream = engine
            .stream_commits(Some(head_id), Some(10), token)
            .expect("failed stream");
        let batches: Vec<Vec<CommitSummary>> = stream.map(|res| res.unwrap()).collect();

        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(&*batches[0][0].summary, "Second commit");
        assert_eq!(&*batches[0][0].author_name, "Tigrs Tester");
        assert_eq!(&*batches[0][1].summary, "Initial commit");
    }

    #[test]
    fn test_count_commits_for_spec_matches_the_walk() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        // The count is a progress denominator, so what matters is that it agrees
        // with the number of commits streaming actually delivers.
        let spec = engine
            .resolve_spec_tips(crate::RevwalkSpec::default())
            .expect("resolve tips");
        let (_src, token) = CancellationToken::new();
        let streamed: usize = engine
            .stream_commits_spec(spec.clone(), Some(10), token)
            .expect("failed stream")
            .map(|batch| batch.unwrap().len())
            .sum();

        assert_eq!(
            engine.count_commits_for_spec(&spec).expect("count"),
            streamed
        );
        assert_eq!(streamed, 2);
    }

    #[test]
    fn test_count_commits_for_spec_cancellable_honours_cancel() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");
        let spec = engine
            .resolve_spec_tips(crate::RevwalkSpec::default())
            .expect("resolve tips");

        let (src, token) = CancellationToken::new();
        src.cancel();
        assert!(matches!(
            engine.count_commits_for_spec_cancellable(&spec, &token),
            Err(TigError::Cancelled)
        ));

        let mut pathspec = spec;
        pathspec.pathspecs.push("file1.txt".to_string());
        assert!(matches!(
            engine.count_commits_for_spec_cancellable(&pathspec, &token),
            Err(TigError::Cancelled)
        ));
    }

    #[test]
    fn test_count_commits_for_spec_honours_exclusions() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        let head = engine.head_commit_id().expect("head");
        let parent = engine.resolve_revision("HEAD~1").expect("parent");

        let spec = crate::RevwalkSpec {
            included: vec![head],
            excluded: vec![parent],
            ..Default::default()
        };
        assert_eq!(engine.count_commits_for_spec(&spec).expect("count"), 1);
    }

    #[test]
    fn test_count_commits_for_spec_without_tips_is_zero() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        // An unresolved spec walks nothing; `git rev-list` with no revision
        // arguments would fail, so this case must be answered without spawning.
        let spec = crate::RevwalkSpec::default();
        assert_eq!(engine.count_commits_for_spec(&spec).expect("count"), 0);
    }

    #[test]
    fn test_commit_graph_commit_count_tracks_the_graph_file() {
        let repo_dir = create_test_repo();

        // A freshly created repository has no commit-graph, so there is no free
        // total available and the caller must fall back to counting.
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");
        assert_eq!(engine.commit_graph_commit_count(), None);

        // `git commit-graph write` silently does nothing (warning, exit 0) when
        // `core.commitGraph` is disabled, which it may well be globally.
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "core.commitGraph", "true"])
            .current_dir(repo_dir.path())
            .status()
            .expect("failed to enable core.commitGraph");
        assert!(status.success());

        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit-graph", "write", "--reachable"])
            .current_dir(repo_dir.path())
            .status()
            .expect("failed to write commit-graph");
        assert!(status.success());
        assert!(
            repo_dir
                .path()
                .join(".git/objects/info/commit-graph")
                .exists()
        );

        // Reopened so the engine maps the newly written graph.
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to reopen test repo");
        let spec = engine
            .resolve_spec_tips(crate::RevwalkSpec::default())
            .expect("resolve tips");
        assert_eq!(
            engine.commit_graph_commit_count(),
            Some(engine.count_commits_for_spec(&spec).expect("count"))
        );
    }

    #[test]
    fn test_estimate_pack_commit_count_without_commit_graph() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        // Unpacked loose objects only -> None
        assert_eq!(engine.estimate_pack_commit_count(), None);

        // Method A: Pack objects with a `.rev` reverse index file (`pack.writeReverseIndex=true`)
        // without writing a commit-graph.
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "pack.writeReverseIndex=true", "repack", "-ad", "-q"])
            .current_dir(repo_dir.path())
            .status()
            .expect("failed to repack with rev-index");
        assert!(status.success());
        assert_eq!(engine.commit_graph_commit_count(), None);
        assert_eq!(engine.estimate_pack_commit_count(), Some(2));
        assert_eq!(engine.fast_commit_count_estimate(), Some(2));

        // Method B: Remove any `.rev` files in `.git/objects/pack/` to force fallback to
        // `.idx` v2 offset-table sampling.
        let pack_dir = repo_dir.path().join(".git/objects/pack");
        for entry in std::fs::read_dir(&pack_dir)
            .expect("read pack dir")
            .flatten()
        {
            if entry.path().extension().and_then(|e| e.to_str()) == Some("rev") {
                std::fs::remove_file(entry.path()).expect("remove .rev file");
            }
        }
        assert_eq!(engine.estimate_pack_commit_count(), Some(2));
        assert_eq!(engine.fast_commit_count_estimate(), Some(2));
    }

    #[test]
    fn test_estimate_contiguous_commits_binary_search() {
        // Commit region at the very start of the pack: 0..1_850 out of 10_000 objects
        assert_eq!(
            crate::pack_stats::estimate_contiguous_commits(10_000, |pos| Some(pos < 1_850)),
            Some(1_850)
        );
        // Commit region preceded by incremental trees/deltas: 420..2_420 out of 10_000 objects
        assert_eq!(
            crate::pack_stats::estimate_contiguous_commits(10_000, |pos| {
                Some((420..2_420).contains(&pos))
            }),
            Some(2_000)
        );
        // Primary commit region (100..1_600) followed by blobs/deltas and a secondary commit island (7_500..7_900)
        assert_eq!(
            crate::pack_stats::estimate_contiguous_commits(10_000, |pos| {
                Some((100..1_600).contains(&pos) || (7_500..7_900).contains(&pos))
            }),
            Some(1_500)
        );
        // Empty commit region
        assert_eq!(
            crate::pack_stats::estimate_contiguous_commits(10_000, |_| Some(false)),
            Some(0)
        );
    }

    #[test]
    fn test_git_engine_cancellation() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        let (src, token) = CancellationToken::new();
        src.cancel();

        let stream = engine
            .stream_commits(None, Some(10), token)
            .expect("stream init ok");
        let results: Vec<_> = stream.collect();
        assert_eq!(results.len(), 1);
        assert!(matches!(results[0], Err(TigError::Cancelled)));
    }

    /// Repeated ref queries must not re-spawn `git` on the reftable path.
    #[test]
    fn test_repeated_ref_queries_are_consistent() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        let a = engine.head_commit_id().unwrap();
        let b = engine.head_commit_id().unwrap();
        assert_eq!(a, b);
        assert_eq!(
            engine.current_branch().unwrap(),
            engine.current_branch().unwrap()
        );
    }

    #[test]
    fn test_git_engine_resolve_revision() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("failed to open test repo");

        let head_id = engine.head_commit_id().unwrap();
        let resolved_head = engine.resolve_revision("HEAD").unwrap();
        assert_eq!(head_id, resolved_head);

        let resolved_parent = engine.resolve_revision("HEAD~1").unwrap();
        assert_ne!(head_id, resolved_parent);

        let hex = head_id.to_hex().to_string();
        let resolved_hex = engine.resolve_revision(&hex).unwrap();
        assert_eq!(head_id, resolved_hex);
    }

    #[test]
    fn test_git_engine_invalidation_and_watcher() {
        let repo_dir = create_test_repo();
        let mut engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        let gen_before = engine.generation();
        assert_eq!(gen_before, 1);

        let gen_after = engine.purge_caches().expect("purge caches");
        assert_eq!(gen_after, 2);
        assert_eq!(engine.generation(), 2);

        let watcher = engine.start_watcher().expect("start watcher");
        assert!(watcher.drain_events().is_empty());
    }

    #[test]
    fn test_parse_rev_args_and_stream_spec() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        // 1. Empty args -> HEAD
        let spec = engine.parse_rev_args(&[]).unwrap();
        assert!(spec.included.is_empty());
        assert!(spec.excluded.is_empty());
        assert!(spec.pathspecs.is_empty());

        // 2. Single ref
        let spec = engine.parse_rev_args(&["HEAD".to_string()]).unwrap();
        assert_eq!(spec.included.len(), 1);
        assert!(spec.excluded.is_empty());

        // 3. Range A..B (HEAD~1..HEAD)
        let spec = engine
            .parse_rev_args(&["HEAD~1..HEAD".to_string()])
            .unwrap();
        assert_eq!(spec.included.len(), 1);
        assert_eq!(spec.excluded.len(), 1);

        let (_src, token) = CancellationToken::new();
        let stream = engine
            .stream_commits_spec(spec, Some(10), token)
            .expect("stream range ok");
        let batches: Vec<Vec<CommitSummary>> = stream.map(|res| res.unwrap()).collect();
        assert_eq!(batches.len(), 1);
        // Only 1 commit in HEAD~1..HEAD
        assert_eq!(batches[0].len(), 1);
        assert_eq!(&*batches[0][0].summary, "Second commit");

        // 4. Invalid revision -> ambiguous argument error
        let err = engine.parse_rev_args(&["nonexistent_ref_12345".to_string()]);
        assert!(err.is_err());
        let err_msg = err.unwrap_err().to_string();
        assert!(err_msg.contains("ambiguous argument 'nonexistent_ref_12345'"));
    }

    #[test]
    fn test_parse_rev_args_symmetric_difference_and_partial_ranges() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        // Symmetric difference A...B (excludes merge-base HEAD~1)
        let head_parent = engine.resolve_revision("HEAD~1").expect("resolve HEAD~1");
        let spec = engine
            .parse_rev_args(&["HEAD~1...HEAD".to_string()])
            .expect("parse symmetric difference");
        assert_eq!(spec.included.len(), 2);
        assert_eq!(spec.excluded, vec![head_parent]);

        // Partial symmetric difference ...HEAD and HEAD...
        let head_id = engine.head_commit_id().expect("resolve HEAD");
        let spec_left = engine
            .parse_rev_args(&["...HEAD".to_string()])
            .expect("parse ...HEAD");
        assert_eq!(spec_left.included.len(), 2);
        assert_eq!(spec_left.excluded, vec![head_id]);

        let spec_right = engine
            .parse_rev_args(&["HEAD...".to_string()])
            .expect("parse HEAD...");
        assert_eq!(spec_right.included.len(), 2);
        assert_eq!(spec_right.excluded, vec![head_id]);

        // Partial range ..HEAD and HEAD..
        let spec_range_left = engine
            .parse_rev_args(&["..HEAD".to_string()])
            .expect("parse ..HEAD");
        assert_eq!(spec_range_left.included.len(), 1);
        assert_eq!(spec_range_left.excluded.len(), 1);

        let spec_range_right = engine
            .parse_rev_args(&["HEAD..".to_string()])
            .expect("parse HEAD..");
        assert_eq!(spec_range_right.included.len(), 1);
        assert_eq!(spec_range_right.excluded.len(), 1);
    }

    #[test]
    fn test_parse_rev_args_exclusion_and_pathspecs() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        // Exclusion ^ref
        let spec = engine
            .parse_rev_args(&["HEAD".to_string(), "^HEAD~1".to_string()])
            .expect("parse exclusion");
        assert_eq!(spec.included.len(), 1);
        assert_eq!(spec.excluded.len(), 1);

        // Explicit pathspecs separated by --
        let spec_paths = engine
            .parse_rev_args(&[
                "HEAD".to_string(),
                "--".to_string(),
                "file.txt".to_string(),
                "src/".to_string(),
            ])
            .expect("parse pathspecs");
        assert_eq!(spec_paths.included.len(), 1);
        assert_eq!(spec_paths.pathspecs, vec!["file.txt", "src/"]);
        assert!(spec_paths.display_title.contains("HEAD -- file.txt src/"));

        // Only pathspecs after -- with default HEAD
        let spec_only_paths = engine
            .parse_rev_args(&["--".to_string(), "file.txt".to_string()])
            .expect("parse only paths");
        assert!(spec_only_paths.included.is_empty());
        assert_eq!(spec_only_paths.pathspecs, vec!["file.txt"]);
    }

    #[test]
    fn test_parse_rev_args_bare_path_fallback() {
        let repo_dir = create_test_repo();
        let path = repo_dir.path();
        let engine = GitEngine::open(Some(path)).expect("open test repo");

        // Create a working tree file that is not a git revision
        std::fs::write(path.join("working_file.txt"), "hello").expect("write file");

        // Pass the bare filename without --
        let spec = engine
            .parse_rev_args(&["working_file.txt".to_string()])
            .expect("parse bare path");
        assert!(spec.included.is_empty());
        assert_eq!(spec.pathspecs, vec!["working_file.txt"]);
    }

    #[test]
    fn test_stream_commits_with_pathspec_filter() {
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
                .expect("failed git command");
            assert!(status.success());
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);

        std::fs::write(path.join("file.txt"), "content 1\n").expect("write file");
        run(&["add", "file.txt"]);
        run(&["commit", "-m", "commit 1: file.txt"]);

        std::fs::write(path.join("other.txt"), "other content\n").expect("write other");
        run(&["add", "other.txt"]);
        run(&["commit", "-m", "commit 2: other.txt"]);

        let engine = GitEngine::open(Some(path)).expect("open test repo");

        // Filter for file.txt (should match only commit 1)
        let spec = engine
            .parse_rev_args(&["HEAD".to_string(), "--".to_string(), "file.txt".to_string()])
            .expect("parse spec");
        let (_src, token) = CancellationToken::new();
        let stream = engine
            .stream_commits_spec(spec, Some(10), token)
            .expect("stream ok");
        let commits: Vec<CommitSummary> = stream.flat_map(|res| res.unwrap()).collect();
        assert_eq!(commits.len(), 1);
        assert_eq!(&*commits[0].summary, "commit 1: file.txt");

        // Filter for a path that was never touched
        let spec_empty = engine
            .parse_rev_args(&[
                "HEAD".to_string(),
                "--".to_string(),
                "nonexistent_file.rs".to_string(),
            ])
            .expect("parse spec");
        let (_src, token) = CancellationToken::new();
        let stream_empty = engine
            .stream_commits_spec(spec_empty, Some(10), token)
            .expect("stream ok");
        let commits_empty: Vec<CommitSummary> = stream_empty.flat_map(|res| res.unwrap()).collect();
        assert_eq!(commits_empty.len(), 0);
    }

    #[test]
    fn test_list_refs_and_stashes() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        let refs = engine.list_refs().expect("list refs");
        assert!(!refs.is_empty());
        assert!(refs.iter().any(|r| r.name == "master" || r.name == "main"));

        let stashes = engine.list_stashes().expect("list stashes");
        assert!(stashes.is_empty());
    }

    /// Initializes a repository with an explicit ref backend, returning `None`
    /// when the local `git` does not support that format.
    fn create_repo_with_format(format: &str, commits: &[&str]) -> Option<tempfile::TempDir> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();

        let init = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main", &format!("--ref-format={format}")])
            .current_dir(path)
            .output()
            .expect("failed to run git init");
        if !init.status.success() {
            eprintln!("git does not support --ref-format={format}, skipping");
            return None;
        }

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("failed to run git command");
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        for message in commits {
            run(&["commit", "--allow-empty", "-m", message]);
        }

        Some(dir)
    }

    /// The implicit `HEAD` tip must be resolved by the engine for every ref
    /// backend; `gix` alone cannot read `HEAD` from reftable storage.
    #[test]
    fn test_resolve_spec_tips_defaults_to_head_on_every_ref_backend() {
        for format in ["files", "reftable"] {
            let Some(repo_dir) =
                create_repo_with_format(format, &["First commit", "Second commit"])
            else {
                continue;
            };
            let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

            let spec = engine.parse_rev_args(&[]).expect("parse empty args");
            assert!(spec.included.is_empty(), "{format}: no explicit tips");

            let resolved = engine.resolve_spec_tips(spec).expect("resolve tips");
            assert_eq!(
                resolved.included,
                vec![engine.head_commit_id().expect("head")],
                "{format}: the implicit tip must be HEAD"
            );

            let (_src, token) = CancellationToken::new();
            let commits: Vec<CommitSummary> = engine
                .stream_commits_spec(resolved, Some(10), token)
                .expect("stream")
                .flat_map(|batch| batch.expect("batch"))
                .collect();
            assert_eq!(commits.len(), 2, "{format}: full history must be walked");
        }
    }

    #[test]
    fn test_resolve_spec_tips_preserves_explicit_tips() {
        let repo_dir = create_test_repo();
        let engine = GitEngine::open(Some(repo_dir.path())).expect("open test repo");

        let spec = engine
            .parse_rev_args(&["HEAD~1..HEAD".to_string()])
            .expect("parse range");
        let expected = spec.clone();

        let resolved = engine.resolve_spec_tips(spec).expect("resolve tips");
        assert_eq!(resolved, expected, "an explicit range must pass through");
    }

    /// A repository with no commits renders an empty log instead of erroring.
    #[test]
    fn test_unborn_repository_resolves_to_no_tips() {
        for format in ["files", "reftable"] {
            let Some(repo_dir) = create_repo_with_format(format, &[]) else {
                continue;
            };
            let engine = GitEngine::open(Some(repo_dir.path())).expect("open unborn repo");

            assert_eq!(
                engine.head_commit_id_opt().expect("head lookup"),
                None,
                "{format}: unborn HEAD has no commit"
            );
            assert!(engine.head_commit_id().is_err(), "{format}");

            let spec = engine
                .resolve_spec_tips(engine.parse_rev_args(&[]).expect("parse args"))
                .expect("resolve tips on unborn HEAD");
            assert!(spec.included.is_empty(), "{format}");

            let (_src, token) = CancellationToken::new();
            let commits: Vec<CommitSummary> = engine
                .stream_commits_spec(spec, Some(10), token)
                .expect("stream")
                .flat_map(|batch| batch.expect("batch"))
                .collect();
            assert!(commits.is_empty(), "{format}");
        }
    }

    #[test]
    fn test_git_engine_lru_cache_hit_and_purge() {
        let repo_dir = create_test_repo();
        std::fs::write(repo_dir.path().join("note.txt"), "hello cache\n").unwrap();
        for args in [&["add", "note.txt"][..], &["commit", "-m", "add note"][..]] {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_dir.path())
                .status()
                .unwrap();
            assert!(st.success());
        }
        let mut engine = GitEngine::open(Some(repo_dir.path())).expect("open repo");
        let head_id = engine.head_commit_id().expect("head id");

        // First call computes diff and caches it
        let diff1 = engine.compute_commit_diff(head_id).expect("diff 1");

        // Second call should return identical Arc pointer from cache
        let diff2 = engine.compute_commit_diff(head_id).expect("diff 2");
        assert!(Arc::ptr_eq(&diff1, &diff2));

        // Worktree purge advances generation but preserves content-addressed commit diff (P3-27)
        let _ = engine.purge_worktree_caches().expect("purge worktree");
        let diff_after_worktree = engine
            .compute_commit_diff(head_id)
            .expect("diff after worktree");
        assert!(Arc::ptr_eq(&diff1, &diff_after_worktree));

        // Full purge clears in-memory LRU
        let _ = engine.purge_caches().expect("purge");
        let diff3 = engine.compute_commit_diff(head_id).expect("diff 3");
        assert_eq!(*diff1, *diff3);
        // After full purge, a fresh Arc is produced
        assert!(!Arc::ptr_eq(&diff1, &diff3));

        // Verify read_blob_at_commit_path caches both OID lookup and Arc<BlobContent>
        let b1 = engine
            .read_blob_at_commit_path(head_id, "note.txt")
            .expect("blob 1");
        let b2 = engine
            .read_blob_at_commit_path(head_id, "note.txt")
            .expect("blob 2");
        assert!(Arc::ptr_eq(&b1, &b2));

        // Verify read_tree and blame_file return shared Arc hits
        let t1 = engine.read_tree(head_id, "").expect("tree 1");
        let t2 = engine.read_tree(head_id, "").expect("tree 2");
        assert!(Arc::ptr_eq(&t1, &t2));
        let bl1 = engine.blame_file(head_id, "note.txt").expect("blame 1");
        let bl2 = engine.blame_file(head_id, "note.txt").expect("blame 2");
        assert!(Arc::ptr_eq(&bl1, &bl2));
    }

    #[test]
    fn test_git_engine_core_editor() {
        let repo_dir = create_test_repo();

        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "core.editor", "test-editor-custom"])
            .current_dir(repo_dir.path())
            .status()
            .expect("git config core.editor");
        assert!(status.success());

        // Subsection keys like `core.ignored.editor` must never shadow `core.editor`
        let sub_status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "core.ignored.editor", "wrong-subsection-editor"])
            .current_dir(repo_dir.path())
            .status()
            .expect("git config core.ignored.editor");
        assert!(sub_status.success());

        let engine = GitEngine::open(Some(repo_dir.path())).expect("reopen repo");
        // Untrusted repository MUST reject repository-local .git/config core.editor
        assert_ne!(
            engine.core_editor(false).as_deref(),
            Some("test-editor-custom")
        );
        // Explicitly trusted repository accepts local core.editor
        assert_eq!(
            engine.core_editor(true).as_deref(),
            Some("test-editor-custom")
        );
    }

    #[test]
    fn test_git_engine_reflog_and_stashes_and_refs() {
        let repo_dir = create_test_repo();
        let path = repo_dir.path();
        let engine = GitEngine::open(Some(path)).expect("open repo");

        // Reflog
        let reflog = engine.read_reflog("HEAD").expect("read reflog");
        assert!(!reflog.is_empty());
        assert_eq!(reflog[0].index, 0);
        assert!(!reflog[0].message.is_empty());

        // Stash
        std::fs::write(path.join("stash_me.txt"), "stash content\n").expect("write");
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "stash_me.txt"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["stash", "push", "-m", "my-test-stash"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());

        let stashes = engine.list_stashes().expect("list stashes");
        assert_eq!(stashes.len(), 1);
        assert!(stashes[0].summary.contains("my-test-stash"));

        // Create tag and remote ref
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["tag", "v1.0.0"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());

        let head = engine.head_commit_id().unwrap();
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "update-ref",
                "refs/remotes/origin/main",
                &head.to_hex().to_string(),
            ])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());

        let refs = engine.list_refs().expect("list refs");
        assert!(
            refs.iter()
                .any(|r| r.kind == crate::RefKind::Tag && r.name == "v1.0.0")
        );
        assert!(
            refs.iter()
                .any(|r| r.kind == crate::RefKind::RemoteBranch && r.name == "origin/main")
        );
        assert!(refs.iter().any(|r| r.kind == crate::RefKind::Stash));

        // Engine helpers
        assert!(engine.verify_pack_stamps().is_ok());
        let _ = engine.invalidator();
        let _ = engine.is_commitgraph();
        let mut eng_mut = engine;
        eng_mut.shrink_object_cache(1024 * 1024);
    }

    #[test]
    fn test_git_engine_detached_head_and_pathspecs() {
        let repo_dir = create_test_repo();
        let path = repo_dir.path();

        // Detach HEAD
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["checkout", "--detach", "HEAD"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());

        let engine = GitEngine::open(Some(path)).expect("open detached");
        let branch = engine.current_branch().expect("current branch detached");
        let head = engine.head_commit_id().unwrap();
        assert_eq!(branch, head.to_hex().to_string()[..7]);

        // Resolve revision
        let resolved = engine.resolve_revision("HEAD").expect("resolve HEAD");
        assert_eq!(resolved, head);
        assert!(engine.resolve_revision("nonexistent_rev_xyz_123").is_err());

        // Count with pathspecs
        let head = engine.head_commit_id().unwrap();
        let spec = crate::RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["nonexistent_file.txt".to_string()],
            ..Default::default()
        };
        let count = engine
            .count_commits_for_spec(&spec)
            .expect("count with pathspecs");
        assert_eq!(count, 0);

        // Discard untracked file via engine: default Update Mode is false; set_read_only(true) blocks, set_read_only(false) allows
        std::fs::write(path.join("to_discard.txt"), "hello").unwrap();
        assert!(path.join("to_discard.txt").exists());
        assert!(!engine.is_read_only());
        engine.set_read_only(true);
        assert!(engine.is_read_only());
        assert!(matches!(
            engine.discard_untracked_file("to_discard.txt"),
            Err(tigrs_core::error::TigError::ReadOnly(_))
        ));
        assert!(
            path.join("to_discard.txt").exists(),
            "file must remain untouched in read-only mode"
        );

        engine.set_read_only(false);
        assert!(!engine.is_read_only());
        engine
            .discard_untracked_file("to_discard.txt")
            .expect("engine discard untracked in update mode");
        assert!(!path.join("to_discard.txt").exists());
    }

    #[test]
    fn test_read_only_blocks_all_mutating_engine_methods() {
        use std::ffi::OsStr;

        let repo_dir = create_test_repo();
        let path = repo_dir.path();
        std::fs::write(path.join("tracked.txt"), "line1\nline2\n").unwrap();
        let engine = GitEngine::open(Some(path)).expect("open");
        engine.stage_file("tracked.txt", None).unwrap();
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "add tracked"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());

        std::fs::write(path.join("tracked.txt"), "line1\nline2_mod\n").unwrap();
        std::fs::write(path.join("untracked.txt"), "new\n").unwrap();

        let item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "tracked.txt",
            None,
        );
        let diff = engine.compute_status_item_diff(&item).unwrap();
        let file = &diff.files[0];
        let hunk = &file.hunks[0];

        engine.set_read_only(true);
        let cloned = engine.clone();
        assert!(cloned.is_read_only());

        let gen_before = engine.generation();

        assert!(matches!(
            engine.stage_file("tracked.txt", None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.stage_file_os(OsStr::new("tracked.txt"), None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.unstage_file("tracked.txt", None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.unstage_file_os(OsStr::new("tracked.txt"), None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.discard_file_changes("tracked.txt", None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.discard_file_changes_os(OsStr::new("tracked.txt"), None),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.discard_untracked_file("untracked.txt"),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.discard_untracked_file_os(OsStr::new("untracked.txt")),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.stage_hunk(file, hunk),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.unstage_hunk(file, hunk),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.discard_hunk(file, hunk),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.stage_lines(file, hunk, &[1]),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.unstage_lines(file, hunk, &[1]),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.stage_line(file, hunk, 1),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            engine.unstage_line(file, hunk, 1),
            Err(TigError::ReadOnly(_))
        ));
        assert!(matches!(
            cloned.stage_file("tracked.txt", None),
            Err(TigError::ReadOnly(_))
        ));

        assert_eq!(
            engine.generation(),
            gen_before,
            "blocked read-only calls must not bump generation"
        );
        assert!(path.join("untracked.txt").exists());
    }

    #[test]
    fn test_engine_staging_wrappers_and_generation_bump() {
        use std::ffi::OsStr;

        let repo_dir = create_test_repo();
        let path = repo_dir.path();
        std::fs::write(path.join("work.txt"), "alpha\nbeta\ngamma\n").unwrap();

        let mut engine = GitEngine::open(Some(path)).expect("open");
        engine.set_memory_profile(tigrs_core::MemoryProfile::Balanced);
        assert_eq!(engine.memory_profile(), tigrs_core::MemoryProfile::Balanced);

        let g0 = engine.generation();
        engine
            .stage_file_os(OsStr::new("work.txt"), None)
            .expect("stage_file_os");
        assert!(engine.generation() > g0);

        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "commit work.txt"])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());
        engine.purge_caches().expect("purge_caches");

        let head = engine.head_commit_id().unwrap();
        let blob_at_commit = engine
            .read_blob_at_commit_path(head, "work.txt")
            .expect("read_blob_at_commit_path");
        assert_eq!(blob_at_commit.lines.len(), 3);

        let tree = engine.read_tree(head, "").expect("read_tree");
        let work_entry = tree
            .entries
            .iter()
            .find(|e| e.name == "work.txt")
            .expect("work.txt entry");
        let raw_lines = engine
            .read_blob_raw_lines(work_entry.oid)
            .expect("read_blob_raw_lines");
        assert_eq!(raw_lines.len(), 3);
        let raw_lines_cached = engine
            .read_blob_raw_lines(work_entry.oid)
            .expect("read_blob_raw_lines cached");
        assert!(Arc::ptr_eq(&raw_lines, &raw_lines_cached));

        assert!(engine.get_cached_blame(head, "work.txt").is_none());
        let blame = engine.blame_file(head, "work.txt").expect("blame_file");
        assert_eq!(blame.lines.len(), 3);
        assert!(engine.get_cached_blame(head, "work.txt").is_some());

        // Modify work.txt with two added lines and test stage_line / unstage_line / stage_hunk / unstage_hunk
        std::fs::write(path.join("work.txt"), "alpha\nbeta_1\nbeta_2\ngamma\n").unwrap();
        let unstaged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Unstaged,
            "work.txt",
            None,
        );
        let staged_item = crate::status::StatusItem::new(
            'M',
            crate::status::StatusSection::Staged,
            "work.txt",
            None,
        );

        let diff1 = engine
            .compute_status_item_diff_cancellable(&unstaged_item, &CancellationToken::none())
            .unwrap();
        let hunk1 = &diff1.files[0].hunks[0];
        let add_idx = hunk1
            .lines
            .iter()
            .position(|l| l.kind == crate::diff::DiffLineKind::Add)
            .unwrap();

        let g1 = engine.generation();
        engine
            .stage_line(&diff1.files[0], hunk1, add_idx)
            .expect("stage_line");
        assert!(engine.generation() > g1);

        let staged_diff1 = engine.compute_status_item_diff(&staged_item).unwrap();
        let staged_hunk1 = &staged_diff1.files[0].hunks[0];
        let staged_add_idx = staged_hunk1
            .lines
            .iter()
            .position(|l| l.kind == crate::diff::DiffLineKind::Add)
            .unwrap();

        let g2 = engine.generation();
        engine
            .unstage_line(&staged_diff1.files[0], staged_hunk1, staged_add_idx)
            .expect("unstage_line");
        assert!(engine.generation() > g2);

        // Now stage entire hunk via stage_hunk and unstage via unstage_hunk
        let diff2 = engine.compute_status_item_diff(&unstaged_item).unwrap();
        let g3 = engine.generation();
        engine
            .stage_hunk(&diff2.files[0], &diff2.files[0].hunks[0])
            .expect("stage_hunk");
        assert!(engine.generation() > g3);

        let staged_diff2 = engine.compute_status_item_diff(&staged_item).unwrap();
        let g4 = engine.generation();
        engine
            .unstage_hunk(&staged_diff2.files[0], &staged_diff2.files[0].hunks[0])
            .expect("unstage_hunk");
        assert!(engine.generation() > g4);

        // Also test stage_hunk, unstage_lines, unstage_hunk with raw_path, plus discard_file_changes_os / discard_untracked_file_os
        let diff3 = engine.compute_status_item_diff(&unstaged_item).unwrap();
        engine
            .stage_hunk(&diff3.files[0], &diff3.files[0].hunks[0])
            .expect("stage_hunk");
        let staged_diff3 = engine.compute_status_item_diff(&staged_item).unwrap();
        let sh3 = &staged_diff3.files[0].hunks[0];
        let first_add = sh3
            .lines
            .iter()
            .position(|l| l.kind == crate::diff::DiffLineKind::Add)
            .unwrap();
        engine
            .unstage_lines(&staged_diff3.files[0], sh3, &[first_add])
            .expect("unstage_lines");
        let staged_diff4 = engine.compute_status_item_diff(&staged_item).unwrap();
        engine
            .unstage_hunk(&staged_diff4.files[0], &staged_diff4.files[0].hunks[0])
            .expect("unstage_hunk");

        engine
            .discard_file_changes_os(OsStr::new("work.txt"), None)
            .expect("discard_file_changes_os");
        assert_eq!(
            std::fs::read_to_string(path.join("work.txt")).unwrap(),
            "alpha\nbeta\ngamma\n"
        );

        std::fs::write(path.join("temp_untracked.txt"), "scratch\n").unwrap();
        engine
            .discard_untracked_file_os(OsStr::new("temp_untracked.txt"))
            .expect("discard_untracked_file_os");
        assert!(!path.join("temp_untracked.txt").exists());
    }

    #[test]
    fn test_bare_repository_work_dir_and_operations() {
        let src_dir = create_test_repo();
        let parent_dir = tempfile::tempdir().expect("parent tempdir");
        let bare_path = parent_dir.path().join("repo.git");

        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "clone",
                "--bare",
                src_dir.path().to_str().unwrap(),
                bare_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let engine = GitEngine::open(Some(&bare_path)).expect("open bare repo");
        assert_eq!(
            engine.work_dir().canonicalize().unwrap(),
            bare_path.canonicalize().unwrap(),
            "bare repository work_dir() must point to git_dir, not parent directory"
        );

        let refs = engine.list_refs().expect("list_refs on bare repo");
        assert!(!refs.is_empty());

        let head = engine
            .head_commit_id()
            .expect("head_commit_id on bare repo");
        let spec = crate::RevwalkSpec {
            included: vec![head],
            ..Default::default()
        };
        let count = engine
            .count_commits_for_spec(&spec)
            .expect("count_commits_for_spec on bare repo");
        assert!(count >= 1);
    }

    #[test]
    fn test_symmetric_difference_excludes_merge_base() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);
        git(&["commit", "--allow-empty", "-m", "root"]);
        git(&["commit", "--allow-empty", "-m", "shared base"]);
        let base_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        git(&["checkout", "-b", "branch_a"]);
        git(&["commit", "--allow-empty", "-m", "commit on A"]);
        let a_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        git(&["checkout", "main"]);
        git(&["checkout", "-b", "branch_b"]);
        git(&["commit", "--allow-empty", "-m", "commit on B"]);
        let b_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let engine = GitEngine::open(Some(path)).expect("open repo");
        let spec = engine
            .parse_rev_args(&["branch_a...branch_b".to_string()])
            .expect("parse symmetric diff");
        assert!(
            spec.excluded.contains(&base_oid),
            "symmetric difference A...B must exclude merge base {base_oid}; excluded={:?}",
            spec.excluded
        );

        let walked: Vec<ObjectId> = engine
            .stream_commits_spec(spec, Some(64), CancellationToken::none())
            .expect("walk symmetric diff")
            .flat_map(|batch| batch.expect("batch"))
            .map(|c| c.id)
            .collect();
        assert_eq!(walked.len(), 2, "expected only A and B, got {walked:?}");
        assert!(walked.contains(&a_oid));
        assert!(walked.contains(&b_oid));
        assert!(!walked.contains(&base_oid));
    }

    #[test]
    fn test_list_refs_populates_annotated_tag_timestamp_and_author() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let git = |args: &[&str], extra_env: &[(&str, &str)]| {
            let mut cmd = Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path);
            for &(k, v) in extra_env {
                cmd.env(k, v);
            }
            let out = cmd.output().expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        git(&["init", "-b", "main"], &[]);
        git(&["config", "user.name", "Alice Developer"], &[]);
        git(&["config", "user.email", "alice@example.com"], &[]);
        git(
            &["commit", "--allow-empty", "-m", "initial"],
            &[
                ("GIT_AUTHOR_DATE", "1700000100 +0000"),
                ("GIT_COMMITTER_DATE", "1700000100 +0000"),
            ],
        );
        git(
            &["tag", "-a", "v2.0", "-m", "Release 2.0"],
            &[
                ("GIT_COMMITTER_NAME", "Tagger Bob"),
                ("GIT_COMMITTER_EMAIL", "bob@example.com"),
                ("GIT_COMMITTER_DATE", "1700009999 +0000"),
            ],
        );

        let engine = GitEngine::open(Some(path)).expect("open repo");
        let refs = engine.list_refs().expect("list refs");
        let tag = refs
            .iter()
            .find(|r| r.kind == crate::RefKind::Tag && r.name == "v2.0")
            .expect("annotated tag v2.0 must be listed");
        assert_eq!(tag.author_name, "Tagger Bob");
        assert_eq!(tag.author_time_secs, 1_700_009_999);
        assert_eq!(tag.summary, "Release 2.0");
    }

    #[test]
    fn test_read_reflog_returns_genuine_old_id() {
        for ref_format in ["files", "reftable"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path();
            if ref_format == "reftable" {
                let init = Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(["init", "--ref-format=reftable", "-b", "main"])
                    .current_dir(path)
                    .output()
                    .expect("run git init");
                if !init.status.success() {
                    eprintln!("git does not support --ref-format=reftable, skipping");
                    continue;
                }
            }
            let git = |args: &[&str]| -> String {
                let out = Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(args)
                    .current_dir(path)
                    .output()
                    .expect("run git");
                assert!(
                    out.status.success(),
                    "git {args:?} failed ({ref_format}): {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };

            if ref_format == "files" {
                git(&["init", "-b", "main"]);
            }
            git(&["config", "user.name", "Alice Developer"]);
            git(&["config", "user.email", "alice@example.com"]);
            git(&["commit", "--allow-empty", "-m", "c1"]);
            let c1 = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
            git(&["commit", "--allow-empty", "-m", "c2"]);
            let c2 = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
            git(&["reset", "--hard", "HEAD~1"]);

            let engine = GitEngine::open(Some(path)).expect("open repo");
            let entries = engine.read_reflog("HEAD").expect("read reflog");
            assert_eq!(entries.len(), 3, "expected 3 reflog entries ({ref_format})");
            assert_eq!(entries[0].new_id, c1);
            assert_eq!(
                entries[0].old_id, c2,
                "HEAD@{{0}} reset must record genuine old_id c2 ({ref_format})"
            );
            assert_eq!(entries[1].new_id, c2);
            assert_eq!(
                entries[1].old_id, c1,
                "HEAD@{{1}} commit c2 must record genuine old_id c1 ({ref_format})"
            );
            assert_eq!(entries[2].new_id, c1);
            assert_eq!(
                entries[2].old_id,
                ObjectId::null(gix::hash::Kind::Sha1),
                "HEAD@{{2}} initial commit must record null old_id ({ref_format})"
            );
        }
    }

    #[test]
    fn test_pack_commit_estimator_handles_obj_ref_delta() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);

        let shared_body = "long shared commit body segment ".repeat(40);
        for i in 1..=12 {
            git(&[
                "commit",
                "--allow-empty",
                "-m",
                &format!("commit {i} {shared_body}"),
            ]);
        }

        // Pack all objects WITHOUT `--delta-base-offset` so delta-compressed commits
        // use OBJ_REF_DELTA (type 7) rather than OBJ_OFS_DELTA (type 6).
        let objects = git(&["rev-list", "--objects", "--all"]);
        let pack_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["pack-objects", "-q", ".git/objects/pack/pack"])
            .current_dir(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                writeln!(child.stdin.as_mut().unwrap(), "{objects}")?;
                child.wait_with_output()
            })
            .expect("git pack-objects");
        assert!(
            pack_out.status.success(),
            "pack-objects failed: {}",
            String::from_utf8_lossy(&pack_out.stderr)
        );

        // Remove loose objects so only the packfile remains.
        for entry in std::fs::read_dir(path.join(".git/objects"))
            .unwrap()
            .flatten()
        {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.len() == 2 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }

        let engine = GitEngine::open(Some(path)).expect("open packed repo");
        let est = engine
            .estimate_pack_commit_count()
            .expect("pack commit estimator must return Some");
        assert_eq!(
            est, 12,
            "pack commit estimator must follow OBJ_REF_DELTA (type 7) chains to count all 12 commits"
        );
    }

    #[test]
    fn test_worker_repo_pool_purged_and_rejects_pre_reload_clone_drop() {
        let dir = create_test_repo();
        let mut engine = GitEngine::open(Some(dir.path())).expect("open repo");

        // Warm one handle into the pool, and keep another clone alive across reload.
        let pre_reload_in_flight = engine.clone();
        {
            let short_lived = engine.clone();
            assert_eq!(short_lived.repo_pool_epoch, 0);
        }
        assert_eq!(engine.worker_repo_pool.lock().len(), 1);

        // Purging worktree caches must clear the pool even without packfile changes
        // and advance the pool epoch so pre-reload clones cannot re-enter on Drop.
        engine.purge_worktree_caches().expect("purge worktree");
        assert!(
            engine.worker_repo_pool.lock().is_empty(),
            "purge_worktree_caches must unconditionally clear worker_repo_pool"
        );
        assert_eq!(engine.repo_pool_epoch, 1);

        // Dropping the pre-reload in-flight worker must NOT poison the pool.
        drop(pre_reload_in_flight);
        assert!(
            engine.worker_repo_pool.lock().is_empty(),
            "dropping a pre-reload clone must not recycle stale handle into worker_repo_pool"
        );

        // Post-reload clones do recycle at the new epoch.
        {
            let fresh_worker = engine.clone();
            assert_eq!(fresh_worker.repo_pool_epoch, 1);
        }
        let pool = engine.worker_repo_pool.lock();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].0, 1);
    }

    #[test]
    fn test_symmetric_difference_peels_annotated_tags() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);
        git(&["commit", "--allow-empty", "-m", "shared base"]);
        let base_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        git(&["checkout", "-b", "side_a"]);
        git(&["commit", "--allow-empty", "-m", "commit A"]);
        let a_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
        git(&["tag", "-a", "v1.0", "-m", "Annotated tag v1.0"]);

        git(&["checkout", "main"]);
        git(&["checkout", "-b", "side_b"]);
        git(&["commit", "--allow-empty", "-m", "commit B"]);
        let b_oid = ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
        git(&["tag", "-a", "v2.0", "-m", "Annotated tag v2.0"]);

        let engine = GitEngine::open(Some(path)).expect("open repo");

        // 1. Two diverging annotated tags must peel to commits so merge-base is excluded.
        let spec = engine
            .parse_rev_args(&["v1.0...v2.0".to_string()])
            .expect("parse tag symmetric diff");
        assert!(
            spec.excluded.contains(&base_oid),
            "v1.0...v2.0 must peel annotated tags and exclude merge base {base_oid}; excluded={:?}",
            spec.excluded
        );
        let walked: Vec<ObjectId> = engine
            .stream_commits_spec(spec, Some(64), CancellationToken::none())
            .expect("walk tag symmetric diff")
            .flat_map(|batch| batch.expect("batch"))
            .map(|c| c.id)
            .collect();
        assert_eq!(walked.len(), 2, "expected only A and B, got {walked:?}");
        assert!(walked.contains(&a_oid));
        assert!(walked.contains(&b_oid));
        assert!(!walked.contains(&base_oid));

        // 2. Annotated tag pointing to HEAD (`v2.0...HEAD`) must compare equal after peeling and yield 0 commits.
        let same_spec = engine
            .parse_rev_args(&["v2.0...HEAD".to_string()])
            .expect("parse v2.0...HEAD");
        assert!(same_spec.excluded.contains(&b_oid));
        let walked_same: Vec<ObjectId> = engine
            .stream_commits_spec(same_spec, Some(64), CancellationToken::none())
            .expect("walk v2.0...HEAD")
            .flat_map(|batch| batch.expect("batch"))
            .map(|c| c.id)
            .collect();
        assert!(
            walked_same.is_empty(),
            "v2.0...HEAD pointing to the same commit must yield 0 commits, got {walked_same:?}"
        );
    }

    #[test]
    fn test_resolve_revision_dash_translates_to_previous_branch() {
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
        std::fs::write(path.join("a.txt"), "main\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-m", "main"]);

        run(&["checkout", "-b", "prev"]);
        std::fs::write(path.join("b.txt"), "prev\n").unwrap();
        run(&["add", "b.txt"]);
        run(&["commit", "-m", "prev"]);

        run(&["checkout", "main"]);

        let eng = GitEngine::open(Some(path)).unwrap();
        let prev_oid = eng.resolve_revision("prev").unwrap();
        let dash_oid = eng
            .resolve_revision("-")
            .expect("resolve_revision(\"-\") must resolve previous branch @{-1}");
        assert_eq!(dash_oid, prev_oid);
    }

    #[test]
    fn test_round14_annotated_tag_subdir_prefix_discovery_and_typechange_stats() {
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
        std::fs::create_dir_all(path.join("sub/dir")).unwrap();
        std::fs::write(path.join("README.md"), "root readme\n").unwrap();
        std::fs::write(path.join("other.txt"), "other\n").unwrap();
        std::fs::write(path.join("sub/README.md"), "sub readme\n").unwrap();
        std::fs::write(path.join("sub/dir/file.txt"), "nested file\n").unwrap();
        std::fs::write(path.join("t.txt"), "regular file\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);
        run(&["tag", "-a", "v1.0", "-m", "annotated release"]);

        // 1. P0-2: Annotated tag peeling in resolve_commit, read_tree, and blame cache.
        let eng_root = GitEngine::open(Some(path)).unwrap();
        let head_oid = eng_root.head_commit_id().unwrap();
        let tag_oid = eng_root.resolve_revision("v1.0").unwrap();
        assert_ne!(
            tag_oid, head_oid,
            "annotated tag has its own tag object OID"
        );
        assert_eq!(eng_root.resolve_commit("v1.0").unwrap(), head_oid);
        let listing = eng_root.read_tree(tag_oid, "").unwrap();
        assert_eq!(listing.commit_oid, head_oid);
        let blame = eng_root.blame_file(tag_oid, "README.md").unwrap();
        assert_eq!(blame.commit_id, head_oid);
        assert!(eng_root.get_cached_blame(tag_oid, "README.md").is_some());
        assert!(eng_root.get_cached_blame(head_oid, "README.md").is_some());

        // 2. P0-3: Subdirectory prefix & relative CLI path resolution.
        let eng_sub = GitEngine::open(Some(&path.join("sub"))).unwrap();
        assert_eq!(eng_sub.info().prefix, std::path::Path::new("sub"));
        assert_eq!(
            eng_sub.resolve_cli_path("dir/file.txt").unwrap(),
            "sub/dir/file.txt"
        );
        assert_eq!(
            eng_sub.resolve_cli_path("README.md").unwrap(),
            "sub/README.md"
        );
        assert_eq!(
            eng_sub.resolve_cli_path("../other.txt").unwrap(),
            "other.txt"
        );
        assert!(matches!(
            eng_sub.resolve_cli_path("../../outside.txt"),
            Err(TigError::Security(_))
        ));
        let spec_bare = eng_sub
            .parse_rev_args(&["dir/file.txt".to_string()])
            .unwrap();
        assert_eq!(spec_bare.pathspecs, vec!["sub/dir/file.txt".to_string()]);
        let spec_readme = eng_sub.parse_rev_args(&["README.md".to_string()]).unwrap();
        assert_eq!(spec_readme.pathspecs, vec!["sub/README.md".to_string()]);
        let spec_dash = eng_sub
            .parse_rev_args(&["--".to_string(), "dir/file.txt".to_string()])
            .unwrap();
        assert_eq!(spec_dash.pathspecs, vec!["sub/dir/file.txt".to_string()]);

        // 3. P1-3: Typechange commit (file -> symlink) counts as 1 file changed, not 2.
        #[cfg(unix)]
        {
            std::fs::remove_file(path.join("t.txt")).unwrap();
            std::os::unix::fs::symlink("other.txt", path.join("t.txt")).unwrap();
            run(&["add", "t.txt"]);
            run(&["commit", "-m", "typechange t.txt"]);
            let tc_oid = eng_root.resolve_commit("HEAD").unwrap();
            let tc_diff = eng_root.compute_commit_diff(tc_oid).unwrap();
            assert_eq!(
                tc_diff.stats.files_changed, 1,
                "typechange commit must count 1 file changed, not 2"
            );
        }

        // 4. SHA-256 repo opens cleanly (with `gix/sha256` enabled), while an unsupported
        //    `extensions.objectFormat` returns TigError::Git (NOT TigError::RepoNotFound).
        let sha256_dir = tempfile::TempDir::new().unwrap();
        let sha_out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "--object-format=sha256"])
            .current_dir(sha256_dir.path())
            .output()
            .expect("git init sha256");
        if sha_out.status.success() {
            GitEngine::open(Some(sha256_dir.path()))
                .expect("SHA-256 repository should open cleanly");
            let cfg_path = sha256_dir.path().join(".git/config");
            let cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
            std::fs::write(&cfg_path, cfg_text.replace("sha256", "sha999")).unwrap();
            let Err(err) = GitEngine::open(Some(sha256_dir.path())) else {
                panic!("unsupported objectFormat open should fail");
            };
            assert!(
                !matches!(err, TigError::RepoNotFound(_)),
                "Unsupported objectFormat open error must NOT be masked as RepoNotFound, got: {err:?}"
            );
        }
    }

    #[test]
    fn test_round15_rev_args_dots_gitdir_prefix_reload_and_status_typechange() {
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
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);

        std::fs::create_dir_all(path.join("sub/dir")).unwrap();
        std::fs::write(path.join("README.md"), "root\n").unwrap();
        std::fs::write(path.join("sub/dir/file.txt"), "sub file\n").unwrap();
        std::fs::write(path.join("foo..bar.txt"), "double dot\n").unwrap();
        std::fs::write(path.join("foo...bar.txt"), "triple dot\n").unwrap();
        std::fs::write(path.join("^caret.txt"), "caret file\n").unwrap();
        std::fs::write(path.join("tc.txt"), "regular file\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        // 1. P0-1: Bare `..` from subdir resolves to repo-root pathspec `"."` (NOT `HEAD..HEAD` 0 commits),
        //    and `../README.md` + `foo..bar.txt` + `foo...bar.txt` + `^caret.txt` fall back to worktree paths.
        let eng_sub = GitEngine::open(Some(&path.join("sub"))).unwrap();
        let (spec_dotdot, parsed_dotdot) = eng_sub
            .parse_rev_args_detailed(&["..".to_string()])
            .expect("subdir `..` must resolve to repo-root pathspec");
        assert!(spec_dotdot.included.is_empty());
        assert!(spec_dotdot.excluded.is_empty());
        assert_eq!(spec_dotdot.pathspecs, vec![".".to_string()]);
        assert!(parsed_dotdot.rev_tokens.is_empty());
        assert_eq!(parsed_dotdot.pathspecs, vec![".".to_string()]);

        let spec_parent_file = eng_sub
            .parse_rev_args(&["../README.md".to_string()])
            .expect("subdir `../README.md` must fall back to worktree pathspec");
        assert!(spec_parent_file.included.is_empty());
        assert_eq!(spec_parent_file.pathspecs, vec!["README.md".to_string()]);

        // At repo root, bare `..` escapes the repository and must fail instead of returning 0 commits.
        let eng_root = GitEngine::open(Some(path)).unwrap();
        assert!(
            eng_root.parse_rev_args(&["..".to_string()]).is_err(),
            "repo-root bare `..` must return an error, not empty HEAD..HEAD"
        );
        for special_file in ["foo..bar.txt", "foo...bar.txt", "^caret.txt"] {
            let spec_special = eng_root
                .parse_rev_args(&[special_file.to_string()])
                .unwrap_or_else(|e| panic!("{special_file} should fall back to pathspec: {e}"));
            assert!(spec_special.included.is_empty());
            assert_eq!(spec_special.pathspecs, vec![special_file.to_string()]);
        }

        // 2. P0-2: Opening inside `.git` directory leaves `info().prefix` empty, NOT `.git`.
        let eng_gitdir = GitEngine::open(Some(&path.join(".git"))).unwrap();
        assert!(
            eng_gitdir.info().prefix.as_os_str().is_empty(),
            "opening inside `.git` must leave prefix empty, got: {:?}",
            eng_gitdir.info().prefix
        );
        assert_eq!(
            eng_gitdir.resolve_cli_path("README.md").unwrap(),
            "README.md"
        );

        // 3. P1-5: `resolve_parsed_rev_args` preserves already-normalized subdir pathspecs
        //    without double-prepending `sub/` AND succeeds even after the bare file is deleted!
        let (initial_spec, parsed_sub) = eng_sub
            .parse_rev_args_detailed(&["dir/file.txt".to_string()])
            .expect("parse bare subdir path");
        assert_eq!(initial_spec.pathspecs, vec!["sub/dir/file.txt".to_string()]);
        assert!(parsed_sub.rev_tokens.is_empty());
        assert_eq!(parsed_sub.pathspecs, vec!["sub/dir/file.txt".to_string()]);

        // Delete the file from the working tree and add a new commit on a new branch.
        run(&["checkout", "-b", "feature"]);
        std::fs::remove_file(path.join("sub/dir/file.txt")).unwrap();
        std::fs::write(path.join("README.md"), "updated\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-m", "delete sub file"]);

        let reloaded = eng_sub
            .resolve_parsed_rev_args(&parsed_sub)
            .expect("reloading deleted bare subdir pathspec must succeed");
        assert_eq!(reloaded.pathspecs, vec!["sub/dir/file.txt".to_string()]);
        assert_eq!(reloaded.display_title, "feature -- sub/dir/file.txt");

        // 4. P1-2: Unstaged typechange (regular file -> symlink) status diff counts 1 file changed, not 2.
        #[cfg(unix)]
        {
            std::fs::remove_file(path.join("tc.txt")).unwrap();
            std::os::unix::fs::symlink("README.md", path.join("tc.txt")).unwrap();
            let (_cancel_src, token) = CancellationToken::new();
            let report = eng_root.load_status(&token).expect("load status");
            let tc_item = report
                .unstaged
                .iter()
                .find(|i| i.path == "tc.txt")
                .expect("typechanged tc.txt in unstaged");
            let diff = eng_root
                .compute_status_item_diff(tc_item)
                .expect("compute status typechange diff");
            assert_eq!(
                diff.stats.files_changed, 1,
                "status typechange diff must count 1 file changed, not 2"
            );
        }
    }

    #[test]
    fn test_round16_peel_commit_exclusion_only_index_blob_and_raw_path_dedup() {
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
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        std::fs::write(path.join("a.txt"), "v1\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-m", "c1"]);
        std::fs::write(path.join("a.txt"), "v2\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-m", "c2"]);
        run(&[
            "tag",
            "-a",
            "blob-tag",
            "-m",
            "points to blob",
            "HEAD:a.txt",
        ]);

        let eng = GitEngine::open(Some(path)).unwrap();

        // 1. P1-1: Non-commit objects (`HEAD^{tree}`, blob-tag) must fail `resolve_commit` and `parse_rev_args`.
        assert!(
            eng.resolve_commit("HEAD^{tree}").is_err(),
            "resolve_commit must reject tree object"
        );
        assert!(
            eng.resolve_commit("blob-tag").is_err(),
            "resolve_commit must reject tag pointing to a blob"
        );
        assert!(
            eng.parse_rev_args(&["HEAD^{tree}".to_string()]).is_err(),
            "parse_rev_args must reject tree revspec up front"
        );
        assert!(
            eng.parse_rev_args(&["blob-tag".to_string()]).is_err(),
            "parse_rev_args must reject blob tag revspec up front"
        );

        // 2. P1-2: Exclusion-only revspec (`^HEAD~1`) must NOT inject implicit HEAD.
        let excl_spec = eng.parse_rev_args(&["^HEAD~1".to_string()]).unwrap();
        assert!(excl_spec.included.is_empty());
        assert_eq!(excl_spec.excluded.len(), 1);
        let resolved = eng.resolve_spec_tips(excl_spec).unwrap();
        assert!(
            resolved.included.is_empty(),
            "resolve_spec_tips must NOT inject HEAD when exclusions are present"
        );
        let (_cs, tok) = CancellationToken::new();
        let walked: Vec<_> = eng
            .stream_commits_spec(resolved, Some(10), tok)
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        assert!(
            walked.is_empty(),
            "exclusion-only revspec `^HEAD~1` must walk 0 commits"
        );

        // 3. `read_index_blob` reads live stage-0 staged blobs even for newly added files absent from HEAD.
        std::fs::write(path.join("staged_new.txt"), "STAGED_V1\n").unwrap();
        run(&["add", "staged_new.txt"]);
        let b1 = eng.read_index_blob("staged_new.txt").unwrap();
        assert_eq!(b1.lines.get(0), Some("STAGED_V1"));
        std::fs::write(path.join("staged_new.txt"), "STAGED_V2\n").unwrap();
        run(&["add", "staged_new.txt"]);
        let b2 = eng.read_index_blob("staged_new.txt").unwrap();
        assert_eq!(b2.lines.get(0), Some("STAGED_V2"));

        // 4. Round 17 P1-1 & P1-3: `read_index_blob` handles staged submodule gitlinks (160000),
        //    and `grep_in_prefix` scopes matches to `self.info.prefix`.
        let fake_sub_oid = eng.head_commit_id().unwrap();
        let sub_cacheinfo = format!("160000,{fake_sub_oid},my_submod");
        run(&["update-index", "--add", "--cacheinfo", &sub_cacheinfo]);
        let sub_blob = eng
            .read_index_blob("my_submod")
            .expect("read_index_blob must synthesize Subproject commit line for gitlink");
        assert_eq!(
            sub_blob.lines.get(0),
            Some(format!("Subproject commit {fake_sub_oid}").as_str())
        );

        std::fs::create_dir_all(path.join("sub")).unwrap();
        std::fs::write(path.join("root_grep.txt"), "R17_PREFIX_NEEDLE\n").unwrap();
        std::fs::write(path.join("sub/inner_grep.txt"), "R17_PREFIX_NEEDLE\n").unwrap();
        run(&["add", "root_grep.txt", "sub/inner_grep.txt"]);
        let eng_sub = GitEngine::open(Some(&path.join("sub"))).unwrap();
        let scoped = eng_sub.grep_in_prefix("R17_PREFIX_NEEDLE").unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].path, "sub/inner_grep.txt");
    }

    #[cfg(unix)]
    #[test]
    fn test_round18_parse_rev_args_tracked_dangling_symlink() {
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
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        std::os::unix::fs::symlink("does_not_exist_target", path.join("dangling_link")).unwrap();
        run(&["add", "dangling_link"]);
        run(&["commit", "-m", "add dangling symlink"]);

        let eng = GitEngine::open(Some(path)).unwrap();
        let spec = eng
            .parse_rev_args(&["dangling_link".to_string()])
            .expect("tracked dangling symlink bare path argument must parse as pathspec");
        assert!(spec.included.is_empty());
        assert!(spec.excluded.is_empty());
        assert_eq!(spec.pathspecs, vec!["dangling_link".to_string()]);
    }

    #[test]
    fn test_round19_leading_newlines_summary_file_prefix_and_commit_graph_invalidation() {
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
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        std::fs::create_dir_all(path.join("sub")).unwrap();
        std::fs::write(path.join("sub/file.txt"), "hello\n").unwrap();
        run(&["add", "."]);
        run(&[
            "commit",
            "--cleanup=verbatim",
            "-m",
            "\n\n\r\nReal Subject R19\n\nBody text\n",
        ]);

        // 1. Git P1-3: Leading blank lines / CRLF in commit message must not yield empty summary.
        let mut eng = GitEngine::open(Some(path)).unwrap();
        let (_cs, tok) = CancellationToken::new();
        let spec = eng
            .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
            .unwrap();
        let commits: Vec<_> = eng
            .stream_commits_spec(spec, Some(10), tok)
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].summary.as_ref(), "Real Subject R19");

        // 2. Git P1-5: Opening with a file path sets prefix to its parent dir, NOT the file itself.
        let file_eng = GitEngine::open(Some(&path.join("sub/file.txt"))).unwrap();
        assert_eq!(file_eng.info().prefix, std::path::Path::new("sub"));
        assert_eq!(
            file_eng.resolve_cli_path("other.txt").unwrap(),
            "sub/other.txt"
        );

        // 3. Git P1-6: `purge_worktree_caches` invalidates cached `graph_table` even when packfiles
        //    were not repacked.
        assert!(!eng.is_commitgraph());
        run(&["commit-graph", "write", "--reachable"]);
        let _ = eng.purge_worktree_caches().unwrap();
        assert!(
            eng.is_commitgraph(),
            "purge_worktree_caches must invalidate graph_table so new commit-graph is observed"
        );
    }

    #[test]
    fn test_round20_dash_prefixed_bare_file_and_head_upstream_merge_base() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        std::fs::write(path.join("-notes.txt"), "dash file\n").unwrap();
        std::fs::write(path.join("-backup~1"), "dash tilde file\n").unwrap();
        std::fs::write(path.join("base.txt"), "base\n").unwrap();
        run(&["add", "--", "-notes.txt", "-backup~1", "base.txt"]);
        run(&["commit", "-m", "base commit"]);
        let base_hex = run(&["rev-parse", "HEAD"]);
        let base_oid = ObjectId::from_hex(base_hex.as_bytes()).unwrap();

        // 1. Git P1-2: Bare dash-prefixed worktree filenames resolve as pathspecs instead of failing
        //    with TigError::Security.
        let eng = GitEngine::open(Some(path)).unwrap();
        let (spec_notes, parsed_notes) = eng
            .parse_rev_args_detailed(&["-notes.txt".to_string()])
            .expect("bare -notes.txt must resolve as worktree pathspec");
        assert_eq!(spec_notes.pathspecs, vec!["-notes.txt"]);
        assert_eq!(parsed_notes.pathspecs, vec!["-notes.txt"]);
        assert!(parsed_notes.rev_tokens.is_empty());

        let (spec_tilde, _) = eng
            .parse_rev_args_detailed(&["-backup~1".to_string()])
            .expect("bare -backup~1 must resolve as worktree pathspec");
        assert_eq!(spec_tilde.pathspecs, vec!["-backup~1"]);

        // Non-existent dash flag still fails cleanly with TigError::Argument (not Security).
        let err = eng
            .parse_rev_args_detailed(&["--definitely-unknown-flag".to_string()])
            .unwrap_err();
        assert!(
            matches!(err, TigError::Argument(_)),
            "unknown dash flag must return TigError::Argument, got: {err:?}"
        );

        // 2. UI P0-6 support: `head_and_upstream_merge_base()` handles equal, ahead, behind,
        //    diverged, custom `@{upstream}`, and detached HEAD accurately.
        // 2a. Equal: origin/main == base
        run(&["update-ref", "refs/remotes/origin/main", &base_hex]);
        assert_eq!(
            eng.head_and_upstream_merge_base(),
            (Some(base_oid), Some(base_oid))
        );

        // 2b. Diverged: create remote-only branch commit and local-only commit on main.
        run(&["checkout", "-b", "remote-tip"]);
        std::fs::write(path.join("remote.txt"), "remote\n").unwrap();
        run(&["add", "remote.txt"]);
        run(&["commit", "-m", "remote commit"]);
        let remote_hex = run(&["rev-parse", "HEAD"]);
        run(&["update-ref", "refs/remotes/origin/main", &remote_hex]);

        // Behind: checkout main (at base), origin/main is ahead -> merge-base is base (HEAD).
        run(&["checkout", "main"]);
        let eng_behind = GitEngine::open(Some(path)).unwrap();
        assert_eq!(
            eng_behind.head_and_upstream_merge_base(),
            (Some(base_oid), Some(base_oid)),
            "when origin/main is ahead of HEAD, merge-base must equal HEAD"
        );

        // Diverged: add local commit on main while origin/main is at remote_hex.
        std::fs::write(path.join("local.txt"), "local\n").unwrap();
        run(&["add", "local.txt"]);
        run(&["commit", "-m", "local commit"]);
        let local_hex = run(&["rev-parse", "HEAD"]);
        let local_oid = ObjectId::from_hex(local_hex.as_bytes()).unwrap();
        let eng_div = GitEngine::open(Some(path)).unwrap();
        assert_eq!(
            eng_div.head_and_upstream_merge_base(),
            (Some(local_oid), Some(base_oid)),
            "when main and origin/main diverged, merge-base must be base_oid (not remote_oid)"
        );

        // 2c. Custom tracking upstream (`upstream/custom`) via branch.main.remote + branch.main.merge.
        run(&["update-ref", "refs/remotes/upstream/custom", &local_hex]);
        run(&[
            "config",
            "remote.upstream.url",
            "https://example.invalid/r.git",
        ]);
        run(&[
            "config",
            "remote.upstream.fetch",
            "+refs/heads/*:refs/remotes/upstream/*",
        ]);
        run(&["config", "branch.main.remote", "upstream"]);
        run(&["config", "branch.main.merge", "refs/heads/custom"]);
        let eng_custom = GitEngine::open(Some(path)).unwrap();
        assert_eq!(
            eng_custom.head_and_upstream_merge_base(),
            (Some(local_oid), Some(local_oid)),
            "configured @{{upstream}} must take precedence over origin/<branch>"
        );

        // 2d. Detached HEAD -> (Some(head), None)
        run(&["checkout", "--detach", &local_hex]);
        let eng_detached = GitEngine::open(Some(path)).unwrap();
        assert_eq!(
            eng_detached.head_and_upstream_merge_base(),
            (Some(local_oid), None),
            "detached HEAD must report no upstream"
        );
    }

    #[test]
    fn test_round21_inline_wildcard_composite_dash_tracked_dirs_and_reftable_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        let run = |cwd: &std::path::Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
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

        run(path, &["init", "-b", "team/alpha/main"]);
        run(path, &["config", "user.name", "Tigrs Tester"]);
        run(path, &["config", "user.email", "tester@example.com"]);
        std::fs::create_dir_all(path.join("src/new_sub")).unwrap();
        std::fs::create_dir_all(path.join("brand_new")).unwrap();
        std::fs::write(path.join("src/tracked.rs"), "fn main() {}\n").unwrap();
        std::fs::write(path.join("^-foo"), "caret dash\n").unwrap();
        std::fs::write(path.join("a..-foo"), "dots dash\n").unwrap();
        run(path, &["add", "--", "src/tracked.rs", "^-foo", "a..-foo"]);
        run(path, &["commit", "-m", "initial"]);
        let head_hex = run(path, &["rev-parse", "HEAD"]);
        let head_oid = ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        // 1. Git P1-2: Inline (non-trailing) wildcard fetch refspec + negative refspec.
        run(
            path,
            &["update-ref", "refs/remotes/custom/alpha/main", &head_hex],
        );
        run(
            path,
            &["config", "remote.corp.url", "https://example.invalid/c.git"],
        );
        run(
            path,
            &["config", "--add", "remote.corp.fetch", "^refs/heads/team/*"],
        );
        run(
            path,
            &[
                "config",
                "--add",
                "remote.corp.fetch",
                "+refs/heads/team/*/main:refs/remotes/custom/*/main",
            ],
        );
        run(path, &["config", "branch.team/alpha/main.remote", "corp"]);
        run(
            path,
            &[
                "config",
                "branch.team/alpha/main.merge",
                "refs/heads/team/alpha/main",
            ],
        );
        let eng = GitEngine::open(Some(path)).unwrap();
        assert_eq!(
            eng.head_and_upstream_merge_base(),
            (Some(head_oid), Some(head_oid)),
            "inline wildcard fetch refspec must resolve refs/remotes/custom/alpha/main"
        );

        // 2. Git P1-3: Composite dash-prefixed bare files fall back to worktree pathspecs,
        //    and invalid composite `HEAD..-foo` returns TigError::Argument (not Security).
        for bare in ["^-foo", "a..-foo"] {
            let (spec, _) = eng
                .parse_rev_args_detailed(&[bare.to_string()])
                .unwrap_or_else(|e| panic!("bare {bare:?} must resolve as pathspec: {e:?}"));
            assert_eq!(spec.pathspecs, vec![bare]);
        }
        let err = eng
            .parse_rev_args_detailed(&["HEAD..-nonexistent".to_string()])
            .unwrap_err();
        assert!(
            matches!(err, TigError::Argument(_)),
            "HEAD..-nonexistent must return TigError::Argument, got: {err:?}"
        );

        // 3. UI P1-3 support: `tracked_ancestor_dirs` identifies tracked `src/` without
        //    marking purely untracked `src/new_sub/` or `brand_new/` as tracked.
        std::fs::write(path.join("src/untracked.rs"), "u\n").unwrap();
        std::fs::write(path.join("src/new_sub/a.rs"), "a\n").unwrap();
        std::fs::write(path.join("brand_new/b.rs"), "b\n").unwrap();
        let (_cs, tok) = CancellationToken::new();
        let rep = eng.load_status(&tok).unwrap();
        let tracked = eng.tracked_ancestor_dirs(&rep.untracked);
        assert!(tracked.contains(b"src/".as_slice()));
        assert!(!tracked.contains(b"src/new_sub/".as_slice()));
        assert!(!tracked.contains(b"brand_new/".as_slice()));

        // 4. Git P1-1: Reftable HEAD resolution (tag/branch ambiguity, detached, explicit upstream).
        let rt_dir = tempfile::tempdir().expect("reftable tempdir");
        let init_rt = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "--ref-format=reftable", "-b", "main"])
            .current_dir(rt_dir.path())
            .output()
            .expect("git init reftable");
        if init_rt.status.success() {
            let rp = rt_dir.path();
            run(rp, &["config", "user.name", "Tigrs Tester"]);
            run(rp, &["config", "user.email", "tester@example.com"]);
            std::fs::write(rp.join("r.txt"), "rt\n").unwrap();
            run(rp, &["add", "r.txt"]);
            run(rp, &["commit", "-m", "rt init"]);
            let rt_hex = run(rp, &["rev-parse", "HEAD"]);
            let rt_oid = ObjectId::from_hex(rt_hex.as_bytes()).unwrap();
            // Create a tag with the exact same name as branch `main`.
            run(rp, &["tag", "main"]);
            let rt_eng = GitEngine::open(Some(rp)).unwrap();
            assert_eq!(
                rt_eng.current_branch().unwrap(),
                "main",
                "reftable current_branch must strip refs/heads/ cleanly even when tag `main` exists"
            );
            // Explicit upstream configured to an unfetched ref must NOT fall back to origin/main.
            run(rp, &["update-ref", "refs/remotes/origin/main", &rt_hex]);
            run(rp, &["config", "branch.main.remote", "upstream"]);
            run(rp, &["config", "branch.main.merge", "refs/heads/main"]);
            let rt_eng_cfg = GitEngine::open(Some(rp)).unwrap();
            assert_eq!(
                rt_eng_cfg.head_and_upstream_merge_base(),
                (Some(rt_oid), None),
                "reftable with explicit unfetched upstream must NOT fall back to origin/main"
            );
            // Detached HEAD must report is_detached and no upstream even if remote matches short hash.
            let short_hex: String = rt_hex.chars().take(7).collect();
            run(
                rp,
                &[
                    "update-ref",
                    &format!("refs/remotes/origin/{short_hex}"),
                    &rt_hex,
                ],
            );
            run(rp, &["checkout", "--detach", &rt_hex]);
            let rt_eng_det = GitEngine::open(Some(rp)).unwrap();
            assert_eq!(
                rt_eng_det.head_and_upstream_merge_base(),
                (Some(rt_oid), None),
                "detached reftable HEAD must not probe refs/remotes/origin/<short-hash>"
            );
        }
    }

    #[test]
    fn test_round22_modules_head_sparse_monorepo_icase_conflict_and_non_utf8_upstream() {
        let run = |dir: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Tigrs Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.com")
                .env("GIT_COMMITTER_NAME", "Tigrs Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.com")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git cmd");
            assert!(
                out.status.success(),
                "git {:?} failed in {}: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let (_cs, tok) = CancellationToken::new();

        // 1. Git P0-1 + P1-3: `.git/modules/<sub>` with `logs/HEAD`, `refs/remotes/origin/HEAD`,
        //    270 fetched slash-branches, `commit-graphs/`, `multi-pack-index.d/`, and 256 loose
        //    fanout dirs (`00..ff`) must NOT trip `.git/modules` directory/entry caps; plus 35
        //    submodules with full `00..ff` fanout dirs must also pass.
        {
            let tmp = tempfile::tempdir().expect("modules tempdir");
            let rp = tmp.path();
            run(rp, &["init", "-b", "main"]);
            run(rp, &["config", "user.name", "Tigrs Tester"]);
            run(rp, &["config", "user.email", "tester@example.com"]);
            std::fs::write(rp.join("needle.txt"), "hello_round22\n").unwrap();
            run(rp, &["add", "needle.txt"]);
            run(rp, &["commit", "-m", "init"]);
            let head_hex = run(rp, &["rev-parse", "HEAD"]);

            // Populate `.git/modules/sub0` as a realistic submodule gitdir with `logs/HEAD`,
            // `refs/remotes/origin/HEAD`, 270 fetched slash-branches, `objects/info/commit-graphs`,
            // `objects/pack/multi-pack-index.d`, and 256 loose-object fanout dirs `00..ff`.
            let sub0 = rp.join(".git/modules/sub0");
            std::fs::create_dir_all(sub0.join("objects/info/commit-graphs")).unwrap();
            std::fs::create_dir_all(sub0.join("objects/pack/multi-pack-index.d")).unwrap();
            std::fs::create_dir_all(sub0.join("refs/heads")).unwrap();
            std::fs::create_dir_all(sub0.join("refs/remotes/origin")).unwrap();
            std::fs::create_dir_all(sub0.join("logs/refs/heads")).unwrap();
            std::fs::write(sub0.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(
                sub0.join("config"),
                "[core]\n\trepositoryformatversion = 0\n",
            )
            .unwrap();
            std::fs::write(sub0.join("refs/heads/main"), format!("{head_hex}\n")).unwrap();
            std::fs::write(
                sub0.join("refs/remotes/origin/HEAD"),
                "ref: refs/remotes/origin/main\n",
            )
            .unwrap();
            std::fs::write(
                sub0.join("logs/HEAD"),
                format!("0000000000000000000000000000000000000000 {head_hex} T <t@example.com> 1700000000 +0000\tclone\n"),
            )
            .unwrap();
            std::fs::write(
                sub0.join("objects/info/commit-graphs/commit-graph-chain"),
                "",
            )
            .unwrap();
            std::fs::write(
                sub0.join("objects/pack/multi-pack-index.d/multi-pack-index-chain"),
                "",
            )
            .unwrap();
            for i in 0..270usize {
                let rdir = sub0.join(format!("refs/remotes/origin/team/b{i:03}"));
                let ldir = sub0.join(format!("logs/refs/remotes/origin/team/b{i:03}"));
                std::fs::create_dir_all(&rdir).unwrap();
                std::fs::create_dir_all(&ldir).unwrap();
                std::fs::write(rdir.join("tip"), format!("{head_hex}\n")).unwrap();
                std::fs::write(ldir.join("tip"), "").unwrap();
            }
            // Add 35 submodules each with `logs/HEAD`, `refs/remotes/origin/HEAD`, and all 256
            // loose-object `00..ff` fanout directories (35 * 256 = 8,960 > 8,192!).
            for s in 0..35usize {
                let sm = rp.join(format!(".git/modules/sub{s}"));
                std::fs::create_dir_all(sm.join("refs/remotes/origin")).unwrap();
                std::fs::create_dir_all(sm.join("logs")).unwrap();
                if s > 0 {
                    std::fs::write(sm.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                    std::fs::write(sm.join("config"), "[core]\n\trepositoryformatversion = 0\n")
                        .unwrap();
                    std::fs::write(
                        sm.join("refs/remotes/origin/HEAD"),
                        "ref: refs/remotes/origin/main\n",
                    )
                    .unwrap();
                    std::fs::write(sm.join("logs/HEAD"), "").unwrap();
                }
                for byte in 0u8..=255u8 {
                    std::fs::create_dir_all(sm.join(format!("objects/{byte:02x}"))).unwrap();
                }
            }

            std::fs::write(rp.join("needle.txt"), "hello_round22_modified\n").unwrap();
            let eng = GitEngine::open(Some(rp)).expect("open repo with realistic modules");
            let report = eng
                .load_status(&tok)
                .expect("load_status must succeed with 35 submodules and 270 slash-branches");
            assert_eq!(report.unstaged.len(), 1);
            let diff = eng
                .compute_status_item_diff(&report.unstaged[0])
                .expect("status item diff must succeed");
            assert!(!diff.files.is_empty());
            let grep_hits = eng
                .grep("hello_round22")
                .expect("grep must succeed with realistic .git/modules");
            assert_eq!(grep_hits.len(), 1);
        }

        // 2. Git P0-2: Sparse-index monorepo with 75 excluded top-level dirs (>64 old cap) must
        //    succeed in `load_status`, `compute_status_item_diff`, and `grep` (SHA-1 AND SHA-256).
        for (label, extra_init) in [
            ("sha1", &[][..]),
            ("sha256", &["--object-format=sha256"][..]),
        ] {
            let tmp = tempfile::tempdir().expect("sparse tempdir");
            let rp = tmp.path();
            let mut init_args = vec!["init", "-b", "main"];
            init_args.extend_from_slice(extra_init);
            run(rp, &init_args);
            run(rp, &["config", "user.name", "Tigrs Tester"]);
            run(rp, &["config", "user.email", "tester@example.com"]);
            for i in 0..75usize {
                let d = rp.join(format!("dir_{i:03}"));
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join("f.txt"), format!("content_{i}\n")).unwrap();
            }
            run(rp, &["add", "."]);
            run(rp, &["commit", "-m", "monorepo root"]);
            run(rp, &["sparse-checkout", "init", "--cone", "--sparse-index"]);
            run(rp, &["sparse-checkout", "set", "dir_000"]);
            std::fs::write(rp.join("dir_000/f.txt"), "content_0_edited\n").unwrap();
            run(rp, &["add", "dir_000/f.txt"]);

            if label == "sha1" {
                let eng = GitEngine::open(Some(rp)).unwrap_or_else(|e| {
                    panic!("open {label} 75-dir sparse-index repo failed: {e}")
                });
                let status = eng.load_status(&tok).unwrap_or_else(|e| {
                    panic!("load_status on {label} 75-dir sparse repo failed: {e}")
                });
                assert_eq!(status.staged.len(), 1, "{label}: staged edit must appear");
                let diff = eng
                    .compute_status_item_diff(&status.staged[0])
                    .unwrap_or_else(|e| panic!("diff on {label} 75-dir sparse repo failed: {e}"));
                assert!(!diff.files.is_empty());
                let grep_hits = eng
                    .grep("content_0_edited")
                    .unwrap_or_else(|e| panic!("grep on {label} 75-dir sparse repo failed: {e}"));
                assert_eq!(grep_hits.len(), 1);
            } else {
                // `gix::open` only supports SHA-1; verify our SHA-256 batched sparse-tree
                // sanitization & safe CLI command path handles 75 sparse trees swiftly!
                let mut cmd = crate::path_security::safe_git_command(rp).unwrap_or_else(|e| {
                    panic!("safe_git_command on {label} 75-dir sparse repo failed: {e}")
                });
                let out = cmd
                    .args(["status", "--porcelain=v2"])
                    .output()
                    .expect("sha256 git status");
                assert!(out.status.success());
                assert!(
                    String::from_utf8_lossy(&out.stdout).contains("dir_000/f.txt"),
                    "sha256 75-dir sparse repo status must report staged edit"
                );
            }
        }

        // 3. Git P1-2: Unmerged top-level submodule-vs-file conflict under `core.ignoreCase = true`
        //    must fall back to Tier-2 CLI status cleanly instead of failing with `TigError::Security`.
        {
            let tmp = tempfile::tempdir().expect("icase conflict tempdir");
            let rp = tmp.path();
            run(rp, &["init", "-b", "main"]);
            run(rp, &["config", "user.name", "Tigrs Tester"]);
            run(rp, &["config", "user.email", "tester@example.com"]);
            run(rp, &["config", "core.ignoreCase", "true"]);
            std::fs::write(rp.join("init.txt"), "base\n").unwrap();
            run(rp, &["add", "init.txt"]);
            run(rp, &["commit", "-m", "base"]);
            let head_hex = run(rp, &["rev-parse", "HEAD"]);
            let blob_hex = {
                use std::io::Write as _;
                let mut child = std::process::Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(["hash-object", "-w", "--stdin"])
                    .current_dir(rp)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(b"file side\n")
                    .unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success());
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };
            // Populate stage 2 (`160000` gitlink `modx`) and stage 3 (`100644` file `ModX`).
            {
                use std::io::Write as _;
                let index_info = format!("160000 {head_hex} 2\tmodx\n100644 {blob_hex} 3\tModX\n");
                let mut child = std::process::Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(["update-index", "--index-info"])
                    .current_dir(rp)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(index_info.as_bytes())
                    .unwrap();
                assert!(child.wait().unwrap().success());
            }

            let eng = GitEngine::open(Some(rp)).unwrap();
            let rep = eng.load_status(&tok).expect(
                "unmerged icase gitlink/file conflict must fall back cleanly to CLI status",
            );
            assert!(
                !rep.unmerged.is_empty(),
                "unmerged conflict must be reported in StatusReport::unmerged"
            );
        }

        // 4. Git P1-5: Non-UTF-8 branch name resolves upstream tracking branch in-process on Unix.
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;

            let tmp = tempfile::tempdir().expect("non-utf8 branch tempdir");
            let rp = tmp.path();
            run(rp, &["init", "-b", "main"]);
            run(rp, &["config", "user.name", "Tigrs Tester"]);
            run(rp, &["config", "user.email", "tester@example.com"]);
            std::fs::write(rp.join("a.txt"), "v1\n").unwrap();
            run(rp, &["add", "a.txt"]);
            run(rp, &["commit", "-m", "c1"]);
            let c1_hex = run(rp, &["rev-parse", "HEAD"]);
            let c1_oid = ObjectId::from_hex(c1_hex.as_bytes()).unwrap();

            let raw_branch = b"feat-\xff-wip";
            let raw_remote_ref = b"refs/remotes/origin/feat-\xff-wip";
            let status = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args([
                    OsStr::new("checkout"),
                    OsStr::new("-b"),
                    OsStr::from_bytes(raw_branch),
                ])
                .current_dir(rp)
                .status()
                .unwrap();
            if status.success() {
                let ustat = std::process::Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args([
                        OsStr::new("update-ref"),
                        OsStr::from_bytes(raw_remote_ref),
                        OsStr::new(&c1_hex),
                    ])
                    .current_dir(rp)
                    .status()
                    .unwrap();
                if ustat.success() {
                    std::fs::write(rp.join("a.txt"), "v2\n").unwrap();
                    run(rp, &["add", "a.txt"]);
                    run(rp, &["commit", "-m", "c2"]);
                    let c2_hex = run(rp, &["rev-parse", "HEAD"]);
                    let c2_oid = ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
                    let eng = GitEngine::open(Some(rp)).unwrap();
                    assert_eq!(
                        eng.head_and_upstream_merge_base(),
                        (Some(c2_oid), Some(c1_oid)),
                        "non-UTF-8 branch must resolve origin/<raw-bytes> upstream merge-base"
                    );
                }
            }
        }
    }

    #[test]
    fn test_reftable_head_ref_name_and_default_remote_do_not_deadlock_on_cache_miss() {
        let dir = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Test User")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test User")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .current_dir(dir.path())
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "--ref-format=reftable", "-b", "main"]);
        run_git(&["remote", "add", "upstream", "https://example.com/repo.git"]);
        run_git(&["config", "branch.main.remote", "upstream"]);
        std::fs::write(dir.path().join("a.txt"), "hello\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-m", "init"]);

        let eng = GitEngine::open(Some(dir.path())).expect("open reftable repo");
        assert!(eng.info().is_reftable);

        // Simulate cache miss after transient CLI failure during `purge_worktree_caches()`.
        *eng.cached_head.write() = None;
        assert_eq!(eng.head_ref_name().as_deref(), Some("main"));
        assert!(eng.cached_head.read().is_some());

        *eng.cached_head.write() = None;
        assert_eq!(eng.default_remote().as_deref(), Some("upstream"));
        assert!(eng.cached_head.read().is_some());

        *eng.cached_head.write() = None;
        let (head_opt, _) = eng.head_and_upstream_merge_base();
        assert!(head_opt.is_some());
        assert!(eng.cached_head.read().is_some());
    }

    #[test]
    fn test_resolve_parent_blame_path_follows_rename_and_rejects_bad_paths() {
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
        run(&["config", "user.name", "Blame Path Tester"]);
        run(&["config", "user.email", "bp@example.com"]);
        std::fs::write(root.join("stay.txt"), "unchanged\n").unwrap();
        std::fs::write(root.join("before.txt"), "line1\nline2\nline3\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        run(&["mv", "before.txt", "after.txt"]);
        std::fs::write(root.join("fresh.txt"), "brand new\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "rename before -> after"]);

        let eng = GitEngine::open(Some(root)).unwrap();
        let head = eng.head_commit_id().unwrap();
        let parent = eng.resolve_commit("HEAD~1").unwrap();

        // File still present in parent returns clean path directly.
        assert_eq!(
            eng.resolve_parent_blame_path(parent, head, "./stay.txt"),
            "stay.txt"
        );
        // Renamed file absent at new path in parent resolves to its pre-rename source path.
        assert_eq!(
            eng.resolve_parent_blame_path(parent, head, "after.txt"),
            "before.txt"
        );
        // Brand-new file not in parent and not a rename keeps original path cleanly.
        assert_eq!(
            eng.resolve_parent_blame_path(parent, head, "fresh.txt"),
            "fresh.txt"
        );
        // Unsafe traversal path falls back without panicking.
        assert_eq!(
            eng.resolve_parent_blame_path(parent, head, "../outside.txt"),
            "../outside.txt"
        );
    }

    #[test]
    fn test_default_remote_head_ref_name_and_upstream_refspec_variants() {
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

        // 1. Unborn repo with no remotes.
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Remote Tester"]);
        run(&["config", "user.email", "remote@example.com"]);
        let eng_unborn = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_unborn.head_ref_name().as_deref(), Some("main"));
        assert_eq!(eng_unborn.default_remote(), None);
        assert_eq!(eng_unborn.head_and_upstream_merge_base(), (None, None));

        // 2. Custom remote without `origin` falls back to first remote with `url`.
        run(&["remote", "add", "upstream", "https://example.com/up.git"]);
        let eng_up = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_up.default_remote().as_deref(), Some("upstream"));

        // 3. Adding `origin` makes `origin` win when `branch.main.remote` is unset.
        run(&["remote", "add", "origin", "https://example.com/orig.git"]);
        let eng_orig = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_orig.default_remote().as_deref(), Some("origin"));

        // Commit 1 and Commit 2 to test upstream tracking resolution.
        std::fs::write(root.join("f.txt"), "v1\n").unwrap();
        run(&["add", "f.txt"]);
        run(&["commit", "-m", "c1"]);
        let c1 = GitEngine::open(Some(root))
            .unwrap()
            .head_commit_id()
            .unwrap();
        std::fs::write(root.join("f.txt"), "v2\n").unwrap();
        run(&["add", "f.txt"]);
        run(&["commit", "-m", "c2"]);
        let c2 = GitEngine::open(Some(root))
            .unwrap()
            .head_commit_id()
            .unwrap();

        // 4. Local upstream (`remote = .`, short `merge = base` without `refs/heads/` prefix).
        run(&["branch", "base", &c1.to_string()]);
        run(&["config", "branch.main.remote", "."]);
        run(&["config", "branch.main.merge", "base"]);
        let eng_local = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_local.default_remote().as_deref(), Some("."));
        assert_eq!(
            eng_local.head_and_upstream_merge_base(),
            (Some(c2), Some(c1))
        );

        // 5. Custom fetch refspecs: negative refspec skipped, exact refspec matched!
        run(&[
            "update-ref",
            "refs/remotes/upstream/tracked-main",
            &c2.to_string(),
        ]);
        run(&["config", "branch.main.remote", "upstream"]);
        run(&["config", "branch.main.merge", "refs/heads/main"]);
        run(&["config", "--unset-all", "remote.upstream.fetch"]);
        run(&[
            "config",
            "--add",
            "remote.upstream.fetch",
            "^refs/heads/main",
        ]);
        run(&[
            "config",
            "--add",
            "remote.upstream.fetch",
            "+refs/heads/main:refs/remotes/upstream/tracked-main",
        ]);
        let eng_exact = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_exact.default_remote().as_deref(), Some("upstream"));
        assert_eq!(
            eng_exact.head_and_upstream_merge_base(),
            (Some(c2), Some(c2))
        );

        // 6. Fallback when no fetch refspec matches uses `refs/remotes/<remote>/<branch>`.
        run(&["update-ref", "refs/remotes/upstream/main", &c1.to_string()]);
        run(&["config", "--unset-all", "remote.upstream.fetch"]);
        run(&[
            "config",
            "--add",
            "remote.upstream.fetch",
            "+refs/heads/other/*:refs/remotes/upstream/other/*",
        ]);
        let eng_fb = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_fb.head_and_upstream_merge_base(), (Some(c2), Some(c1)));

        // 7. Detached HEAD returns full commit OID in `head_ref_name`, falls back to `origin`
        //    in `default_remote`, and returns `(Some(head), None)` for upstream merge-base.
        run(&["checkout", "--detach", "HEAD"]);
        let eng_det = GitEngine::open(Some(root)).unwrap();
        assert_eq!(eng_det.head_ref_name(), Some(c2.to_string()));
        assert_eq!(eng_det.default_remote().as_deref(), Some("origin"));
        assert_eq!(eng_det.head_and_upstream_merge_base(), (Some(c2), None));
    }

    #[test]
    fn test_resolve_cli_path_memory_profile_reconfigure_blob_cache_and_generated_status_flags() {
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
        run(&["config", "user.name", "Engine Tester"]);
        run(&["config", "user.email", "engine@example.com"]);
        std::fs::create_dir_all(root.join("pkg/sub")).unwrap();
        std::fs::write(
            root.join(".gitattributes"),
            "*.gen linguist-generated=true\n",
        )
        .unwrap();
        std::fs::write(root.join("pkg/sub/a.txt"), "same content\n").unwrap();
        std::fs::write(root.join("pkg/b.txt"), "same content\n").unwrap();
        std::fs::write(root.join("out.gen"), "v1\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        // Open from nested subdirectory `pkg/sub` to test `resolve_cli_path`.
        let mut eng = GitEngine::open_with_profile(
            Some(&root.join("pkg/sub")),
            tigrs_core::MemoryProfile::Lean,
        )
        .expect("open in subdir");
        assert_eq!(eng.resolve_cli_path("").unwrap(), "");
        assert_eq!(eng.resolve_cli_path("a.txt").unwrap(), "pkg/sub/a.txt");
        assert_eq!(eng.resolve_cli_path("../b.txt").unwrap(), "pkg/b.txt");
        assert_eq!(eng.resolve_cli_path("../..").unwrap(), "");
        assert!(matches!(
            eng.resolve_cli_path("../../.."),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            eng.resolve_cli_path("/etc/passwd"),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            eng.resolve_cli_path("bad\0path"),
            Err(TigError::Security(_))
        ));
        for magic in [":(top)a.txt", ":/a.txt", ":!a.txt", ":^a.txt"] {
            assert!(
                matches!(eng.resolve_cli_path(magic), Err(TigError::Security(_))),
                "magic {magic} must be rejected"
            );
        }
        assert!(matches!(
            eng.resolve_cli_path("../../.git/config"),
            Err(TigError::Security(_))
        ));

        // Cache hit on same blob OID at same path returns identical Arc; different path updates `.path`.
        let head = eng.head_commit_id().unwrap();
        let b_a1 = eng.read_blob_at_commit_path(head, "pkg/sub/a.txt").unwrap();
        let b_a2 = eng.read_blob_at_commit_path(head, "pkg/sub/a.txt").unwrap();
        assert!(Arc::ptr_eq(&b_a1, &b_a2));
        let b_b = eng.read_blob_at_commit_path(head, "pkg/b.txt").unwrap();
        assert_eq!(b_b.oid, b_a1.oid);
        assert_eq!(b_b.path, "pkg/b.txt");
        assert!(
            eng.read_blob_at_commit_path(head, "no/such/file.txt")
                .is_err()
        );

        // MemoryProfile switching at runtime (including growing from Lean -> Balanced -> Greedy
        // after cache eviction/update without hitting clru 0.6.3 resize panic!).
        assert_eq!(eng.memory_profile(), tigrs_core::MemoryProfile::Lean);
        let _ = eng.blame_file(head, "pkg/sub/a.txt").unwrap();
        assert!(
            eng.get_cached_blame(head, "pkg/sub/a.txt").is_none(),
            "Lean disables blame caching"
        );
        eng.set_memory_profile(tigrs_core::MemoryProfile::Lean); // no-op same profile
        eng.set_memory_profile(tigrs_core::MemoryProfile::Balanced);
        assert_eq!(eng.memory_profile(), tigrs_core::MemoryProfile::Balanced);
        let _ = eng.blame_file(head, "pkg/sub/a.txt").unwrap();
        assert!(eng.get_cached_blame(head, "pkg/sub/a.txt").is_some());
        eng.set_memory_profile(tigrs_core::MemoryProfile::Greedy);
        assert_eq!(eng.memory_profile(), tigrs_core::MemoryProfile::Greedy);
        assert!(eng.get_cached_blame(head, "pkg/sub/a.txt").is_some());

        // `populate_status_generated_flags` marks `linguist-generated=true` files on status diffs.
        std::fs::write(root.join("out.gen"), "v2\n").unwrap();
        let report = eng.load_status(&CancellationToken::none()).unwrap();
        let gen_item = report
            .unstaged
            .iter()
            .find(|i| i.path == "out.gen")
            .expect("unstaged out.gen");
        let item_diff = eng.compute_status_item_diff(gen_item).unwrap();
        assert_eq!(item_diff.files.len(), 1);
        assert!(item_diff.files[0].is_generated);
        let sec_diff = eng
            .compute_status_section_diff(crate::StatusSection::Unstaged, &report.unstaged)
            .unwrap();
        assert!(
            sec_diff
                .files
                .iter()
                .any(|f| f.path == "out.gen" && f.is_generated)
        );

        // `fast_commit_count_estimate`: None on loose-only repo, Some(1) after repack.
        assert_eq!(eng.fast_commit_count_estimate(), None);
        run(&["repack", "-ad"]);
        assert_eq!(eng.fast_commit_count_estimate(), Some(1));
    }

    #[test]
    fn test_worktree_fingerprint_symlink_exec_bit_submodule_and_fast_regular_check() {
        use std::ffi::OsStr;

        let outside = tempfile::tempdir().unwrap();
        let outside_target = outside.path().join("external.txt");
        std::fs::write(&outside_target, "external payload\n").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run_in = |cwd: &std::path::Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} in {:?} failed: {}",
                args,
                cwd,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_in(root, &["init", "-b", "main"]);
        run_in(root, &["config", "user.name", "Engine Tester"]);
        run_in(root, &["config", "user.email", "engine@example.com"]);
        std::fs::write(root.join("script.sh"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("subdir/nested.txt"), "nested\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                root.join("script.sh"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_target, root.join("ext_link")).unwrap();
        }

        // Create a real nested git repo registered as a gitlink (mode 160000).
        let sub_dir = root.join("submod");
        std::fs::create_dir_all(&sub_dir).unwrap();
        run_in(&sub_dir, &["init", "-b", "main"]);
        run_in(&sub_dir, &["config", "user.name", "Sub Tester"]);
        run_in(&sub_dir, &["config", "user.email", "sub@example.com"]);
        std::fs::write(sub_dir.join("a.txt"), "v1\n").unwrap();
        run_in(&sub_dir, &["add", "a.txt"]);
        run_in(&sub_dir, &["commit", "-m", "sub v1"]);
        let sub_head_1 = run_in(&sub_dir, &["rev-parse", "HEAD"]);

        run_in(root, &["add", "script.sh", "subdir/nested.txt"]);
        #[cfg(unix)]
        run_in(root, &["add", "ext_link"]);
        run_in(
            root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_head_1},submod"),
            ],
        );
        run_in(root, &["commit", "-m", "initial"]);

        let eng = GitEngine::open(Some(root)).expect("open");

        // Fast metadata-only regular-file check accepts regular/deleted files and rejects dirs/submodules/symlinks.
        assert!(eng.is_worktree_regular_file_fast_os(OsStr::new("script.sh"), false));
        assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("missing.txt"), false));
        assert!(eng.is_worktree_regular_file_fast_os(OsStr::new("missing.txt"), true));
        assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("subdir"), false));
        assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("submod"), false));

        // Submodule HEAD advance changes WorktreeFileState::Submodule.head_hex.
        let sub_fp1 = eng
            .inspect_worktree_entry_fingerprint_os(OsStr::new("submod"))
            .expect("submodule fp1");
        assert_eq!(
            sub_fp1.worktree,
            WorktreeFileState::Submodule {
                head_hex: Some(sub_head_1.clone())
            }
        );
        std::fs::write(sub_dir.join("a.txt"), "v2\n").unwrap();
        run_in(&sub_dir, &["add", "a.txt"]);
        run_in(&sub_dir, &["commit", "-m", "sub v2"]);
        let sub_head_2 = run_in(&sub_dir, &["rev-parse", "HEAD"]);
        assert_ne!(sub_head_1, sub_head_2);
        let sub_fp2 = eng
            .inspect_worktree_entry_fingerprint_os(OsStr::new("submod"))
            .expect("submodule fp2");
        assert_eq!(
            sub_fp2.worktree,
            WorktreeFileState::Submodule {
                head_hex: Some(sub_head_2)
            }
        );
        assert_ne!(sub_fp1, sub_fp2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Out-of-worktree tracked symlink must inspect as Symlink (never false Security error)
            // while fast regular-file check still rejects it.
            assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("ext_link"), false));
            let link_fp = eng
                .inspect_worktree_entry_fingerprint_os(OsStr::new("ext_link"))
                .expect("out-of-worktree symlink must inspect cleanly");
            assert!(matches!(
                link_fp.worktree,
                WorktreeFileState::Symlink { .. }
            ));

            // Git executable bit tracks user-exec `0o100` (not `0o111` group/other bits).
            let exec_fp_755 = eng
                .inspect_worktree_entry_fingerprint_os(OsStr::new("script.sh"))
                .expect("fp 0755");
            assert!(matches!(
                exec_fp_755.worktree,
                WorktreeFileState::RegularFile {
                    executable: true,
                    ..
                }
            ));
            std::fs::set_permissions(
                root.join("script.sh"),
                std::fs::Permissions::from_mode(0o655),
            )
            .unwrap();
            let exec_fp_655 = eng
                .inspect_worktree_entry_fingerprint_os(OsStr::new("script.sh"))
                .expect("fp 0655");
            assert!(matches!(
                exec_fp_655.worktree,
                WorktreeFileState::RegularFile {
                    executable: false,
                    ..
                }
            ));
            assert_ne!(exec_fp_755, exec_fp_655);
        }
    }

    #[test]
    fn test_configured_user_identity_reads_repo_config() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(root)
                .status()
                .expect("git");
            assert!(st.success());
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Identity Tester"]);
        run(&["config", "user.email", "identity@example.com"]);
        let eng = GitEngine::open(Some(root)).expect("open");
        let (name, email) = eng.configured_user_identity();
        if std::env::var_os("GIT_AUTHOR_NAME").is_none() {
            assert_eq!(name.as_deref(), Some("Identity Tester"));
        }
        if std::env::var_os("GIT_AUTHOR_EMAIL").is_none() {
            assert_eq!(email.as_deref(), Some("identity@example.com"));
        }
    }

    #[test]
    fn test_round2_resolve_parent_blame_path_skips_dir_and_follows_second_parent_rename() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.com")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.com")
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
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        // Case 1: Parent has directory `foo/a.txt` and file `old.txt`; child removes dir `foo/`
        // and renames `old.txt` -> file `foo`.
        std::fs::create_dir_all(root.join("foo")).unwrap();
        std::fs::write(root.join("foo/a.txt"), "dir content\n").unwrap();
        std::fs::write(
            root.join("old.txt"),
            "line one\nline two\nline three\nline four\nline five\n",
        )
        .unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "parent with dir foo and old.txt"]);
        let p_dir_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        run(&["rm", "-rf", "foo", "old.txt"]);
        std::fs::write(
            root.join("foo"),
            "line one\nline two\nline three\nline four\nline five edited\n",
        )
        .unwrap();
        run(&["add", "foo"]);
        run(&["commit", "-m", "replace dir foo with renamed old.txt"]);
        let c_file_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        // Case 2: Non-first merge parent rename (`old_side.txt` in P2 -> `new_side.txt` in merge M).
        run(&["checkout", "-b", "side"]);
        std::fs::write(root.join("old_side.txt"), "a\nb\nc\nd\ne\n").unwrap();
        run(&["add", "old_side.txt"]);
        run(&["commit", "-m", "side adds old_side.txt"]);
        let p2_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        run(&["checkout", "main"]);
        std::fs::write(root.join("main_only.txt"), "main\n").unwrap();
        run(&["add", "main_only.txt"]);
        run(&["commit", "-m", "main progresses"]);

        run(&["merge", "--no-commit", "--no-ff", "side"]);
        run(&["rm", "-f", "old_side.txt"]);
        std::fs::write(root.join("new_side.txt"), "a\nb_mod\nc\nd\ne\n").unwrap();
        run(&["add", "new_side.txt"]);
        run(&[
            "commit",
            "-m",
            "merge renaming old_side.txt to new_side.txt",
        ]);
        let merge_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let eng = GitEngine::open(Some(root)).expect("open");
        assert_eq!(
            eng.resolve_parent_blame_path(p_dir_oid, c_file_oid, "foo"),
            "old.txt",
            "directory entry at `foo` in parent must not short-circuit rename resolution"
        );
        assert_eq!(
            eng.resolve_parent_blame_path(p2_oid, merge_oid, "new_side.txt"),
            "old_side.txt",
            "rename resolution must diff against `parent_oid` (P2), not only first parent (P1)"
        );
    }

    #[test]
    fn test_worktree_fingerprint_matrix_target_stages_unborn_corrupt_and_bare() {
        use std::ffi::OsStr;
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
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

        // 1. Bare repository.
        let bare = dir.path().join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        run_in(&bare, &["init", "--bare", "-b", "main"], None);
        let bare_eng = GitEngine::open(Some(&bare)).unwrap();
        assert!(!bare_eng.is_worktree_regular_file_fast_os(OsStr::new("a.txt"), true));
        assert!(matches!(
            bare_eng.inspect_worktree_entry_fingerprint_os(OsStr::new("a.txt")),
            Err(TigError::Git(_))
        ));

        // 2. Unborn repository without `.git/index`, then with corrupt `.git/index`.
        let unborn = dir.path().join("unborn");
        std::fs::create_dir_all(&unborn).unwrap();
        run_in(&unborn, &["init", "-b", "main"], None);
        std::fs::write(unborn.join("u.txt"), b"hello\n").unwrap();
        let unborn_eng = GitEngine::open(Some(&unborn)).unwrap();
        let unborn_fp = unborn_eng
            .inspect_worktree_entry_fingerprint_os(OsStr::new("u.txt"))
            .unwrap();
        assert!(unborn_fp.index_entries.is_empty());
        assert!(matches!(
            unborn_fp.worktree,
            WorktreeFileState::RegularFile {
                len: 6,
                executable: false,
                ..
            }
        ));
        std::fs::write(unborn.join(".git/index"), b"NOT_DIRC").unwrap();
        assert!(matches!(
            unborn_eng.inspect_worktree_entry_fingerprint_os(OsStr::new("u.txt")),
            Err(TigError::Git(_))
        ));

        // 3. Normal repository: Missing, Directory, oversized sparse file, ENOTDIR, unborn
        //    submodule, conflict stages 1..=3, and `inspect_worktree_target_fingerprint_os`.
        let root = dir.path().join("wt");
        std::fs::create_dir_all(root.join("plain_dir")).unwrap();
        run_in(&root, &["init", "-b", "main"], None);
        run_in(&root, &["config", "user.name", "Alice Developer"], None);
        run_in(&root, &["config", "user.email", "alice@example.com"], None);
        std::fs::write(root.join("base.txt"), b"base\n").unwrap();
        run_in(&root, &["add", "base.txt"], None);
        run_in(&root, &["commit", "-m", "init"], None);

        let huge = std::fs::File::create(root.join("huge.bin")).unwrap();
        huge.set_len(crate::tree::MAX_VIEW_BLOB_BYTES as u64 + 1)
            .unwrap();
        drop(huge);

        let empty_sub = root.join("empty_sub");
        std::fs::create_dir_all(&empty_sub).unwrap();
        run_in(&empty_sub, &["init", "-b", "main"], None);

        let b1 = run_in(&root, &["hash-object", "-w", "--stdin"], Some(b"base\n"));
        let b2 = run_in(&root, &["hash-object", "-w", "--stdin"], Some(b"ours\n"));
        let b3 = run_in(&root, &["hash-object", "-w", "--stdin"], Some(b"theirs\n"));
        let idx_info = format!(
            "100644 {b1} 1\tconflict.txt\n100644 {b2} 2\tconflict.txt\n100644 {b3} 3\tconflict.txt\n"
        );
        run_in(
            &root,
            &["update-index", "--index-info"],
            Some(idx_info.as_bytes()),
        );

        let eng = GitEngine::open(Some(&root)).unwrap();
        assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("../escape"), true));
        assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("huge.bin"), false));

        assert_eq!(
            eng.inspect_worktree_entry_fingerprint_os(OsStr::new("absent.txt"))
                .unwrap()
                .worktree,
            WorktreeFileState::Missing
        );
        assert_eq!(
            eng.inspect_worktree_entry_fingerprint_os(OsStr::new("plain_dir"))
                .unwrap()
                .worktree,
            WorktreeFileState::Directory
        );
        assert_eq!(
            eng.inspect_worktree_entry_fingerprint_os(OsStr::new("huge.bin"))
                .unwrap()
                .worktree,
            WorktreeFileState::Unsupported
        );
        assert!(matches!(
            eng.inspect_worktree_entry_fingerprint_os(OsStr::new("base.txt/child")),
            Err(TigError::Git(_))
        ));
        assert_eq!(
            eng.inspect_worktree_entry_fingerprint_os(OsStr::new("empty_sub"))
                .unwrap()
                .worktree,
            WorktreeFileState::Submodule { head_hex: None }
        );

        let conflict_fp = eng
            .inspect_worktree_entry_fingerprint_os(OsStr::new("conflict.txt"))
            .unwrap();
        let stages: Vec<u8> = conflict_fp
            .index_entries
            .iter()
            .map(|&(_, _, s)| s)
            .collect();
        assert_eq!(stages, vec![1, 2, 3]);

        let t_none = eng
            .inspect_worktree_target_fingerprint_os(OsStr::new("base.txt"), None)
            .unwrap();
        assert!(t_none.old.is_none());
        let t_some = eng
            .inspect_worktree_target_fingerprint_os(
                OsStr::new("base.txt"),
                Some(OsStr::new("absent.txt")),
            )
            .unwrap();
        assert_eq!(t_some.old.unwrap().worktree, WorktreeFileState::Missing);

        // 4. Unix-only: symlink-parent escape, FIFO, FIFO-HEAD submodule, unreadable file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            struct RestoreMode(std::path::PathBuf);
            impl Drop for RestoreMode {
                fn drop(&mut self) {
                    let _ =
                        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o644));
                }
            }

            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("link_out")).unwrap();
            assert!(!eng.is_worktree_regular_file_fast_os(OsStr::new("link_out/x"), true));
            assert!(matches!(
                eng.inspect_worktree_entry_fingerprint_os(OsStr::new("link_out/x")),
                Err(TigError::Security(_))
            ));

            let pipe = root.join("pipe_file");
            assert!(
                Command::new("mkfifo")
                    .arg(&pipe)
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(
                eng.inspect_worktree_entry_fingerprint_os(OsStr::new("pipe_file"))
                    .unwrap()
                    .worktree,
                WorktreeFileState::Unsupported
            );

            let fifo_sub = root.join("fifo_sub");
            std::fs::create_dir_all(&fifo_sub).unwrap();
            run_in(&fifo_sub, &["init", "-b", "main"], None);
            let sub_head = fifo_sub.join(".git/HEAD");
            std::fs::remove_file(&sub_head).unwrap();
            assert!(
                Command::new("mkfifo")
                    .arg(&sub_head)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(matches!(
                eng.inspect_worktree_entry_fingerprint_os(OsStr::new("fifo_sub")),
                Err(TigError::Security(_))
            ));

            let no_read = root.join("no_read.txt");
            std::fs::write(&no_read, b"secret\n").unwrap();
            std::fs::set_permissions(&no_read, std::fs::Permissions::from_mode(0o000)).unwrap();
            let _restore = RestoreMode(no_read.clone());
            if std::fs::File::open(&no_read).is_err() {
                assert!(matches!(
                    eng.inspect_worktree_entry_fingerprint_os(OsStr::new("no_read.txt")),
                    Err(TigError::Git(_))
                ));
            }
        }
    }

    #[test]
    fn test_engine_gitlink_blob_upstream_revargs_pack_reload_and_reftable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let run_in = |cwd: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_in(&root, &["init", "-b", "main"]);
        run_in(&root, &["config", "user.name", "Alice Developer"]);
        run_in(&root, &["config", "user.email", "alice@example.com"]);
        std::fs::write(root.join("sub/a.txt"), "hello\n").unwrap();
        run_in(&root, &["add", "sub/a.txt"]);
        run_in(&root, &["commit", "-m", "c1"]);
        let c1_hex = run_in(&root, &["rev-parse", "HEAD"]);
        run_in(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{c1_hex},submod"),
            ],
        );
        run_in(&root, &["commit", "-m", "c2 gitlink"]);
        let c2 = ObjectId::from_hex(run_in(&root, &["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let mut eng = GitEngine::open(Some(&root)).unwrap();

        // Default `chunk_size = None` streaming path.
        let batches: Vec<_> = eng
            .stream_commits(None, None, tigrs_core::CancellationToken::none())
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let total: usize = batches.iter().map(Vec::len).sum();
        assert_eq!(total, 2);

        // `parse_rev_args_detailed` `.` -> `"."`, trailing `/` preservation, and bare `..` error.
        let (spec, _) = eng
            .parse_rev_args_detailed(&["--".to_string(), ".".to_string(), "sub/".to_string()])
            .unwrap();
        assert_eq!(spec.pathspecs, vec![".".to_string(), "sub/".to_string()]);
        let (bare_sub_spec, _) = eng.parse_rev_args_detailed(&["sub/".to_string()]).unwrap();
        assert_eq!(bare_sub_spec.pathspecs, vec!["sub/".to_string()]);
        assert!(matches!(
            eng.parse_rev_args_detailed(&["..".to_string()]),
            Err(TigError::Argument(_))
        ));

        // `read_blob_at_commit_path` returns synthetic single-line blob for `160000` gitlinks.
        let gitlink_blob = eng.read_blob_at_commit_path(c2, "submod").unwrap();
        assert_eq!(gitlink_blob.size, 0);
        assert!(!gitlink_blob.is_binary);
        assert_eq!(gitlink_blob.lines.len(), 1);

        // `resolve_upstream_in_process`: multi-wildcard refspec and non-`refs/` target return None.
        run_in(&root, &["config", "branch.main.remote", "origin"]);
        run_in(&root, &["config", "branch.main.merge", "refs/heads/main"]);
        run_in(
            &root,
            &[
                "config",
                "remote.origin.fetch",
                "+refs/heads/*/*:refs/remotes/origin/*/*",
            ],
        );
        eng.purge_worktree_caches().unwrap();
        assert_eq!(eng.resolve_upstream_in_process(), None);

        run_in(
            &root,
            &[
                "config",
                "remote.origin.fetch",
                "+refs/heads/main:custom/main",
            ],
        );
        eng.purge_worktree_caches().unwrap();
        assert_eq!(eng.resolve_upstream_in_process(), None);

        // Repack changes `.git/objects/pack/`, exercising pack stamp re-recording on purge.
        run_in(&root, &["repack", "-ad"]);
        eng.purge_worktree_caches().unwrap();

        // Optional reftable `current_branch`, `purge_worktree_caches`, and detached `head_ref_name`.
        let rt_dir = dir.path().join("reftable_repo");
        std::fs::create_dir_all(&rt_dir).unwrap();
        let rt_init = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "--ref-format=reftable", "-b", "main"])
            .current_dir(&rt_dir)
            .output()
            .expect("git init reftable");
        if rt_init.status.success() {
            run_in(&rt_dir, &["config", "user.name", "Alice Developer"]);
            run_in(&rt_dir, &["config", "user.email", "alice@example.com"]);
            run_in(&rt_dir, &["commit", "--allow-empty", "-m", "rt init"]);
            let rt_hex = run_in(&rt_dir, &["rev-parse", "HEAD"]);
            let mut rt_eng = GitEngine::open(Some(&rt_dir)).unwrap();
            *rt_eng.cached_head.write() = None;
            assert_eq!(rt_eng.current_branch().unwrap(), "main");

            run_in(&rt_dir, &["checkout", "--detach", "HEAD"]);
            rt_eng.purge_worktree_caches().unwrap();
            assert_eq!(rt_eng.head_ref_name().as_deref(), Some(rt_hex.as_str()));
        }
    }
}
