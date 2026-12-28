// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Atomic Cache Invalidation Protocol.
//!
//! Enforces post-mutation cache consistency:
//! - Monotonic atomic generation counter incremented on every mutation or watcher invalidation.
//! - Post-mutation cache purge: `repo.clear_caches()`, `repo.objects.refresh()`.
//! - Inode + mtime verification for mapped packfiles to prevent SIGBUS.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tigrs_core::error::{Result, TigError};

/// Monotonic generation counter tracking repository state revisions.
#[derive(Debug, Clone)]
pub struct RepoGeneration(Arc<AtomicU64>);

impl Default for RepoGeneration {
    fn default() -> Self {
        Self::new()
    }
}

impl RepoGeneration {
    /// Creates a new generation counter initialized to 1.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(1)))
    }

    /// Returns the current generation number.
    #[inline]
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Bumps the generation counter by 1 and returns the new value.
    pub fn bump(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// Packfile inode and modification stamp to verify memory-mapped file consistency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFileStamp {
    /// Filesystem inode number (0 on non-Unix platforms).
    pub inode: u64,
    /// Last modification timestamp of the packfile.
    pub mtime: SystemTime,
    /// File size in bytes.
    pub size: u64,
}

impl PackFileStamp {
    /// Captures file inode, modification timestamp, and size from filesystem metadata.
    pub fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        #[cfg(unix)]
        let inode = meta.ino();
        #[cfg(not(unix))]
        let inode = 0;

        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let size = meta.len();

        Self { inode, mtime, size }
    }
}

/// Enforces the Atomic Cache Invalidation Protocol.
#[derive(Debug, Default)]
struct RecordedPackState {
    dir_stamp: Option<PackFileStamp>,
    files: HashMap<OsString, PackFileStamp>,
    paths: Vec<(PathBuf, PackFileStamp)>,
}

/// Enforces the Atomic Cache Invalidation Protocol.
#[derive(Debug, Clone)]
pub struct CacheInvalidator {
    generation: RepoGeneration,
    pack_stamps: Arc<RwLock<RecordedPackState>>,
    promoted_excludes: Option<crate::discovery::SharedPromotedExcludes>,
}

impl Default for CacheInvalidator {
    fn default() -> Self {
        Self::new()
    }
}

impl CacheInvalidator {
    /// Creates a new cache invalidator with an initial generation counter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            generation: RepoGeneration::new(),
            pack_stamps: Arc::new(RwLock::new(RecordedPackState::default())),
            promoted_excludes: None,
        }
    }

    /// Creates a cache invalidator bound to the shared promoted `core.excludesFile` slot
    /// so related-repository opens stay synchronized after `gix::Repository::reload()`.
    #[must_use]
    pub(crate) fn with_promoted_excludes(
        promoted_excludes: crate::discovery::SharedPromotedExcludes,
    ) -> Self {
        Self {
            generation: RepoGeneration::new(),
            pack_stamps: Arc::new(RwLock::new(RecordedPackState::default())),
            promoted_excludes: Some(promoted_excludes),
        }
    }

    /// Returns a cloneable handle to the generation counter.
    #[must_use]
    pub fn generation(&self) -> RepoGeneration {
        self.generation.clone()
    }

    /// Returns the current generation number.
    #[inline]
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.generation.get()
    }

    /// Bumps the generation counter to invalidate stale render caches.
    pub fn bump_generation(&self) -> u64 {
        self.generation.bump()
    }

    /// Executes the post-mutation purge protocol:
    ///
    /// 1. Clears in-process object memory (`repo.objects.reset_object_memory()`).
    /// 2. Forces a refresh of the cached `packed-refs` buffer.
    /// 3. Reloads the `gix::Repository` handle in place (preserving hardened open options
    ///    and the working-tree binding even on submodules and `--separate-git-dir` repos,
    ///    where `gix::Repository::reload()` would otherwise lose `workdir()` because
    ///    `allow_only_api_config_source` filters local `core.worktree`), and re-applies
    ///    promoted safe config (`core.symlinks`, trusted `core.excludesFile`).
    /// 4. Increments the monotonic generation counter.
    pub fn purge_caches(&self, repo: &mut gix::Repository) -> Result<u64> {
        let prev_workdir = repo.workdir().map(Path::to_path_buf);
        let prev_git_dir = repo.git_dir().to_path_buf();
        let prev_common_dir = repo.common_dir().to_path_buf();

        let verify_root = prev_workdir.as_deref().unwrap_or(&prev_git_dir);
        crate::path_security::verify_discovery_metadata_nonblocking(verify_root)?;
        let canon_wd = match prev_workdir.as_deref() {
            Some(wd) => Some(crate::discovery::resolve_path_even_if_missing(wd)?),
            None => None,
        };
        crate::discovery::verify_untrusted_core_worktree(
            &prev_git_dir,
            &prev_common_dir,
            canon_wd.as_deref(),
        )?;

        let reloaded = if let Some(ref wd) = prev_workdir {
            if let Some(reopened) = crate::discovery::reopen_worktree_repository(
                wd,
                &prev_git_dir,
                self.promoted_excludes.clone(),
            )? {
                *repo = reopened;
                true
            } else {
                // Only fall back to `repo.reload()` when `prev_git_dir` can reconstruct
                // its worktree without `core.worktree` (standard `.git` dir or linked
                // worktree with `gitdir` backpointer); never overwrite a submodule or
                // `--separate-git-dir` handle with a worktree-less handle, and never allow
                // a post-open `commondir` + `gitdir` worktree redirect.
                let is_dot_git = prev_git_dir.file_name() == Some(std::ffi::OsStr::new(".git"));
                if is_dot_git
                    && (prev_git_dir.join("commondir").symlink_metadata().is_ok()
                        || prev_git_dir.join("gitdir").symlink_metadata().is_ok())
                {
                    return Err(TigError::Security(format!(
                        "Untrusted repository '{}' gained unexpected 'commondir'/'gitdir' worktree redirect",
                        prev_git_dir.display()
                    )));
                }
                crate::path_security::verify_discovery_metadata_nonblocking(&prev_git_dir)?;
                let can_preserve_wt =
                    is_dot_git || prev_git_dir.join("gitdir").symlink_metadata().is_ok();
                if can_preserve_wt {
                    let mut candidate = repo.clone();
                    if candidate.reload().is_ok() {
                        let reloaded_wd = candidate
                            .workdir()
                            .map(crate::discovery::resolve_path_even_if_missing)
                            .transpose()?;
                        if reloaded_wd.as_deref() != canon_wd.as_deref() {
                            return Err(TigError::Security(format!(
                                "Untrusted repository reload redirected worktree from '{}' to '{}'",
                                wd.display(),
                                reloaded_wd.as_deref().map_or_else(
                                    || "<bare>".to_string(),
                                    |p| p.display().to_string(),
                                ),
                            )));
                        }
                        *repo = candidate;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        } else {
            if prev_git_dir.join("gitdir").symlink_metadata().is_ok() {
                return Err(TigError::Security(format!(
                    "Bare repository '{}' unexpectedly gained a 'gitdir' worktree link",
                    prev_git_dir.display()
                )));
            }
            let mut candidate = repo.clone();
            if candidate.reload().is_ok() {
                if candidate.workdir().is_some() {
                    return Err(TigError::Security(format!(
                        "Bare repository '{}' unexpectedly attached a worktree on reload",
                        prev_git_dir.display()
                    )));
                }
                *repo = candidate;
                true
            } else {
                false
            }
        };
        repo.objects.reset_object_memory();
        let _ = repo.refs.force_refresh_packed_buffer();
        if reloaded
            && let Ok(excludes) = crate::discovery::promote_safe_gix_config(repo)
            && let Some(ref shared) = self.promoted_excludes
        {
            *shared.write() = excludes;
        }
        Ok(self.bump_generation())
    }

    #[inline]
    fn is_tracked_pack_filename(name: &std::ffi::OsStr) -> bool {
        let bytes = name.as_encoded_bytes();
        // Exclude temporary packfiles (.tmp_pack_*) while tracking .pack and .idx files
        if bytes.starts_with(b".tmp_pack") {
            return false;
        }
        bytes.ends_with(b".pack") || bytes.ends_with(b".idx")
    }

    fn scan_pack_dir(pack_dir: &Path) -> RecordedPackState {
        let dir_stamp = std::fs::metadata(pack_dir)
            .ok()
            .map(|m| PackFileStamp::from_metadata(&m));
        let mut files = HashMap::new();
        let mut paths = Vec::new();
        if let Ok(entries) = std::fs::read_dir(pack_dir) {
            for entry in entries.flatten() {
                // Use getdents64 d_type directly from user-space buffer without statx syscall
                if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                    continue;
                }
                let file_name = entry.file_name();
                if Self::is_tracked_pack_filename(&file_name)
                    && let Ok(meta) = entry.metadata()
                {
                    let stamp = PackFileStamp::from_metadata(&meta);
                    paths.push((entry.path(), stamp));
                    files.insert(file_name, stamp);
                }
            }
        }
        RecordedPackState {
            dir_stamp,
            files,
            paths,
        }
    }

    /// Scans the pack directory and records packfile stamps.
    pub fn record_pack_stamps(&self, pack_dir: &Path) -> Result<()> {
        let state = Self::scan_pack_dir(pack_dir);
        *self.pack_stamps.write() = state;
        Ok(())
    }

    /// Verifies whether all mapped packfiles have identical inode and mtime stamps.
    ///
    /// Executes with **zero heap allocations** and skips directory `openat`/`getdents64`/`close`
    /// syscalls entirely when the parent directory's `mtime`/`ino` stamp is unchanged.
    pub fn verify_pack_stamps(&self, pack_dir: &Path) -> Result<bool> {
        let recorded = self.pack_stamps.read();

        // Fast path: if the directory inode/mtime stamp hasn't changed, no files were added,
        // renamed, or unlinked in `pack_dir`. We only need to verify existing tracked files.
        if let (Some(expected_dir_stamp), Ok(dir_meta)) =
            (recorded.dir_stamp, std::fs::metadata(pack_dir))
            && PackFileStamp::from_metadata(&dir_meta) == expected_dir_stamp
        {
            for (path, expected_stamp) in &recorded.paths {
                let Ok(meta) = std::fs::metadata(path) else {
                    return Ok(false);
                };
                if PackFileStamp::from_metadata(&meta) != *expected_stamp {
                    return Ok(false);
                }
            }
            return Ok(true);
        }

        // Slow path: directory mtime changed (e.g. new file created or unlinked); scan read_dir.
        let Ok(entries) = std::fs::read_dir(pack_dir) else {
            return Ok(recorded.files.is_empty());
        };

        let mut seen_count = 0usize;
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            let file_name = entry.file_name();
            if !Self::is_tracked_pack_filename(&file_name) {
                continue;
            }
            seen_count += 1;
            let Some(expected_stamp) = recorded.files.get(&file_name) else {
                return Ok(false);
            };
            let Ok(meta) = entry.metadata() else {
                return Ok(false);
            };
            if PackFileStamp::from_metadata(&meta) != *expected_stamp {
                return Ok(false);
            }
        }

        Ok(seen_count == recorded.files.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generation_counter_monotonic() {
        let generation = RepoGeneration::new();
        assert_eq!(generation.get(), 1);
        assert_eq!(generation.bump(), 2);
        assert_eq!(generation.get(), 2);
        assert_eq!(generation.bump(), 3);
    }

    #[test]
    fn test_pack_stamp_recording_and_verification() {
        let temp = tempfile::tempdir().unwrap();
        let pack_path = temp.path().join("pack-123456.pack");
        std::fs::write(&pack_path, b"dummy pack content").unwrap();

        let invalidator = CacheInvalidator::new();
        invalidator.record_pack_stamps(temp.path()).unwrap();
        assert!(invalidator.verify_pack_stamps(temp.path()).unwrap());

        // Modify file -> stamp mismatch detected
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&pack_path, b"modified pack content").unwrap();
        assert!(!invalidator.verify_pack_stamps(temp.path()).unwrap());

        // Re-record -> verification succeeds
        invalidator.record_pack_stamps(temp.path()).unwrap();
        assert!(invalidator.verify_pack_stamps(temp.path()).unwrap());

        // Irrelevant file (not .pack or .idx) should not affect pack stamps
        let other_file = temp.path().join("notes.txt");
        std::fs::write(&other_file, b"some notes").unwrap();
        assert!(invalidator.verify_pack_stamps(temp.path()).unwrap());

        // Deleting the packfile must fail verification
        std::fs::remove_file(&pack_path).unwrap();
        assert!(!invalidator.verify_pack_stamps(temp.path()).unwrap());
    }

    #[test]
    fn test_invalidation_defaults_and_nonexistent_dir() {
        let generation = RepoGeneration::default();
        assert_eq!(generation.get(), 1);

        let invalidator = CacheInvalidator::default();
        assert_eq!(
            invalidator.generation().get(),
            invalidator.current_generation()
        );
        let nonexistent = Path::new("/nonexistent/directory/packs");
        // Nonexistent dir should record cleanly (0 stamps)
        assert!(invalidator.record_pack_stamps(nonexistent).is_ok());
        // Verify on nonexistent dir should be true (both 0 stamps)
        assert!(invalidator.verify_pack_stamps(nonexistent).unwrap());
    }

    #[test]
    fn test_purge_caches_reloads_external_repo_config_and_odb_state() {
        let temp = tempfile::tempdir().unwrap();
        let repo_path = temp.path();
        let run = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .status()
                .expect("run git");
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "core.abbrev", "7"]);

        let (mut repo, _info) =
            crate::discovery::discover_repository(Some(repo_path)).expect("discover");
        assert_eq!(repo.config_snapshot().integer("core.abbrev"), Some(7));

        // Mutate repo config externally; `purge_caches` must actually reload/refresh
        // `gix::Repository` rather than calling no-op `clear_namespace()`.
        run(&["config", "core.abbrev", "12"]);
        let invalidator = CacheInvalidator::new();
        let gen_after = invalidator.purge_caches(&mut repo).expect("purge_caches");
        assert_eq!(gen_after, 2);
        assert_eq!(
            repo.config_snapshot().integer("core.abbrev"),
            Some(12),
            "purge_caches must refresh cached repository state from disk"
        );
    }

    #[test]
    fn test_purge_caches_on_bare_and_separate_git_dir_repos_without_promoted_excludes() {
        let temp = tempfile::tempdir().unwrap();
        let run = |cwd: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // 1. Bare repository reload path.
        let bare_dir = temp.path().join("bare.git");
        std::fs::create_dir_all(&bare_dir).unwrap();
        run(&bare_dir, &["init", "--bare"]);
        run(&bare_dir, &["config", "core.abbrev", "8"]);
        let (mut bare_repo, _) = crate::discovery::discover_repository(Some(&bare_dir)).unwrap();
        assert!(bare_repo.is_bare());
        run(&bare_dir, &["config", "core.abbrev", "11"]);
        let inv_bare = CacheInvalidator::new();
        assert_eq!(inv_bare.purge_caches(&mut bare_repo).unwrap(), 2);
        assert!(bare_repo.is_bare());
        assert_eq!(bare_repo.config_snapshot().integer("core.abbrev"), Some(11));

        // 2. `--separate-git-dir` repository with standalone `CacheInvalidator::new()`
        //    (promoted_excludes == None) must reopen to preserve `workdir()`.
        let sep_wt = temp.path().join("sep_wt");
        let sep_git = temp.path().join("sep_git");
        std::fs::create_dir_all(&sep_wt).unwrap();
        run(
            &sep_wt,
            &[
                "init",
                "-b",
                "main",
                "--separate-git-dir",
                sep_git.to_str().unwrap(),
            ],
        );
        run(&sep_wt, &["config", "core.abbrev", "9"]);
        let (mut sep_repo, _) = crate::discovery::discover_repository(Some(&sep_wt)).unwrap();
        assert!(sep_repo.workdir().is_some());
        run(&sep_wt, &["config", "core.abbrev", "14"]);
        let inv_sep = CacheInvalidator::new();
        assert_eq!(inv_sep.purge_caches(&mut sep_repo).unwrap(), 2);
        assert!(
            sep_repo.workdir().is_some(),
            "separate-git-dir workdir must be preserved after purge_caches"
        );
        assert_eq!(sep_repo.config_snapshot().integer("core.abbrev"), Some(14));
    }

    #[test]
    fn test_purge_caches_reload_fallbacks_worktree_redirect_and_pack_subdirs() {
        let temp = tempfile::tempdir().unwrap();
        let run = |cwd: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(cwd)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        // 1. `with_promoted_excludes` updates shared excludes and rejects post-open `core.worktree`.
        let std_repo_dir = temp.path().join("std_repo");
        std::fs::create_dir_all(&std_repo_dir).unwrap();
        run(&std_repo_dir, &["init", "-b", "main"]);
        let (mut std_repo, _, shared) =
            crate::discovery::discover_repository_with_shared_excludes(Some(&std_repo_dir))
                .unwrap();
        let inv_std = CacheInvalidator::with_promoted_excludes(shared);
        assert_eq!(inv_std.purge_caches(&mut std_repo).unwrap(), 2);

        // `core.worktree` is resolved relative to `git_dir` (`std_repo/.git`), so `../../outside`
        // escapes `std_repo` (whereas `../outside` stays inside it).
        run(&std_repo_dir, &["config", "core.worktree", "../../outside"]);
        let wt_cfg_err = inv_std.purge_caches(&mut std_repo);
        assert!(
            matches!(wt_cfg_err, Err(TigError::Security(_))),
            "{wt_cfg_err:?}"
        );

        // 2. `.git` fallback when `reopen_worktree_repository` returns `Ok(None)`:
        //    rejects planted `commondir`, and cleanly returns `Ok` when `candidate.reload()` fails.
        let dot_repo_dir = temp.path().join("dot_repo");
        std::fs::create_dir_all(&dot_repo_dir).unwrap();
        run(&dot_repo_dir, &["init", "-b", "main"]);
        let (mut dot_repo, _) = crate::discovery::discover_repository(Some(&dot_repo_dir)).unwrap();
        let inv_dot = CacheInvalidator::new();
        std::fs::remove_file(dot_repo_dir.join(".git/HEAD")).unwrap();
        assert_eq!(inv_dot.purge_caches(&mut dot_repo).unwrap(), 2);

        std::fs::write(dot_repo_dir.join(".git/commondir"), ".\n").unwrap();
        let commondir_err = inv_dot.purge_caches(&mut dot_repo);
        assert!(
            matches!(commondir_err, Err(TigError::Security(_))),
            "{commondir_err:?}"
        );

        // 3. `--separate-git-dir` with `.git` replaced by a different repo: `reopen` returns
        //    `Ok(None)` and `can_preserve_wt == false` preserves the existing `workdir()`.
        let sep_wt = temp.path().join("sep_wt2");
        let sep_git = temp.path().join("sep_git2");
        std::fs::create_dir_all(&sep_wt).unwrap();
        run(
            &sep_wt,
            &[
                "init",
                "-b",
                "main",
                "--separate-git-dir",
                sep_git.to_str().unwrap(),
            ],
        );
        let (mut sep_repo, _) = crate::discovery::discover_repository(Some(&sep_wt)).unwrap();
        std::fs::remove_file(sep_wt.join(".git")).unwrap();
        run(&sep_wt, &["init", "-b", "decoy"]);
        let inv_sep = CacheInvalidator::new();
        assert_eq!(inv_sep.purge_caches(&mut sep_repo).unwrap(), 2);
        assert!(sep_repo.workdir().is_some());

        // 4. Linked worktree whose `.git` gitfile is replaced by a decoy repo: fallback reloads
        //    via `gitdir` while workdir matches, and rejects once `gitdir` points outside.
        let main_wt = temp.path().join("main_wt");
        let linked_wt = temp.path().join("linked_wt");
        std::fs::create_dir_all(&main_wt).unwrap();
        run(&main_wt, &["init", "-b", "main"]);
        run(&main_wt, &["config", "user.name", "Alice Developer"]);
        run(&main_wt, &["config", "user.email", "alice@example.com"]);
        run(&main_wt, &["commit", "--allow-empty", "-m", "init"]);
        run(
            &main_wt,
            &[
                "worktree",
                "add",
                "-b",
                "wt-branch",
                linked_wt.to_str().unwrap(),
            ],
        );
        let (mut wt_repo, _) = crate::discovery::discover_repository(Some(&linked_wt)).unwrap();
        let wt_git_dir = wt_repo.git_dir().to_path_buf();
        std::fs::remove_file(linked_wt.join(".git")).unwrap();
        run(&linked_wt, &["init", "-b", "decoy"]);
        let inv_wt = CacheInvalidator::new();
        assert_eq!(inv_wt.purge_caches(&mut wt_repo).unwrap(), 2);

        std::fs::write(
            wt_git_dir.join("gitdir"),
            format!("{}/.git\n", outside.display()),
        )
        .unwrap();
        let redirect_err = inv_wt.purge_caches(&mut wt_repo);
        assert!(
            matches!(redirect_err, Err(TigError::Security(_))),
            "{redirect_err:?}"
        );

        // 5. Bare repo gaining `gitdir` fails closed; missing `HEAD` causes `reload()` -> `false`.
        let bare_dir = temp.path().join("bare2.git");
        std::fs::create_dir_all(&bare_dir).unwrap();
        run(&bare_dir, &["init", "--bare", "-b", "main"]);
        let (mut bare_repo, _) = crate::discovery::discover_repository(Some(&bare_dir)).unwrap();
        let inv_bare = CacheInvalidator::new();
        std::fs::write(
            bare_dir.join("gitdir"),
            format!("{}/.git\n", outside.display()),
        )
        .unwrap();
        let bare_gitdir_err = inv_bare.purge_caches(&mut bare_repo);
        assert!(
            matches!(bare_gitdir_err, Err(TigError::Security(_))),
            "{bare_gitdir_err:?}"
        );
        std::fs::remove_file(bare_dir.join("gitdir")).unwrap();
        std::fs::remove_file(bare_dir.join("HEAD")).unwrap();
        assert_eq!(inv_bare.purge_caches(&mut bare_repo).unwrap(), 2);

        // 6. `scan_pack_dir` and slow-path `verify_pack_stamps` ignore subdirectories.
        let pack_dir = temp.path().join("packs");
        std::fs::create_dir_all(pack_dir.join("nested.pack")).unwrap();
        let inv_pack = CacheInvalidator::new();
        inv_pack.record_pack_stamps(&pack_dir).unwrap();
        inv_pack.pack_stamps.write().dir_stamp = None;
        assert!(inv_pack.verify_pack_stamps(&pack_dir).unwrap());
    }
}
