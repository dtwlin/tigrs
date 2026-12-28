// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Background repository file watcher with mtime heartbeat fallback.
//!
//! Enforces:
//! - Watcher paths:
//!   - `git_dir/HEAD`, `git_dir/index`, `git_dir/MERGE_HEAD`, `git_dir/rebase-merge/`
//!   - `common_dir/packed-refs`, `common_dir/refs/`, `common_dir/reftable/`, `common_dir/objects/pack/`
//! - 1.5 s mtime heartbeat fallback for filesystems where inotify is unreliable.
//! - Non-blocking event streaming through crossbeam channel.

use crossbeam_channel::{Receiver, Sender, after, bounded, select};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tigrs_core::error::{Result, TigError};

/// Default interval for the mtime heartbeat fallback (1.5 seconds).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(1500);

/// Granular category of repository file modifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RepoChangeEvent {
    /// HEAD pointer or current branch changed.
    Head,
    /// Staging index file modified.
    Index,
    /// References modified (`packed-refs`, `refs/`, or `reftable/`).
    Refs,
    /// Working tree status changed (`MERGE_HEAD`, `rebase-merge/`).
    Status,
    /// Object database modified (`objects/pack/`, repack, fetch).
    Objects,
    /// General repository file change.
    Generic,
}

impl RepoChangeEvent {
    const ALL: [Self; 6] = [
        Self::Head,
        Self::Index,
        Self::Refs,
        Self::Status,
        Self::Objects,
        Self::Generic,
    ];

    #[inline]
    const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }

    fn from_mask(mask: u8) -> Vec<Self> {
        let mut events = Vec::new();
        for ev in Self::ALL {
            if (mask & ev.bit()) != 0 {
                events.push(ev);
            }
        }
        events
    }

    fn strip_git_prefix<'a>(path: &'a Path, git_dir: &Path, common_dir: &Path) -> &'a Path {
        path.strip_prefix(git_dir)
            .or_else(|_| path.strip_prefix(common_dir))
            .unwrap_or(path)
    }

    fn strip_leading_dot_git(path: &Path) -> &Path {
        path.strip_prefix(".git").unwrap_or(path)
    }

    /// Returns `true` if a path relative to `git_dir`/`common_dir` is a transient lockfile,
    /// reflog, or git internal scratch file that should not trigger UI refresh / status rescans.
    #[must_use]
    pub fn should_ignore_git_relative_path(path: &Path, git_dir: &Path, common_dir: &Path) -> bool {
        let rel = Self::strip_git_prefix(path, git_dir, common_dir);
        Self::should_ignore_relative(rel)
    }

    /// Returns `true` if a `.git` path is a transient lockfile, reflog, or git internal scratch file
    /// that should not trigger UI refresh / status rescans.
    #[must_use]
    pub fn should_ignore_git_path(path: &Path) -> bool {
        Self::should_ignore_relative(Self::strip_leading_dot_git(path))
    }

    fn should_ignore_relative(rel: &Path) -> bool {
        let mut comps = rel.components().filter_map(|c| match c {
            std::path::Component::Normal(os) => os.to_str(),
            _ => None,
        });
        let first = comps.next().unwrap_or("");
        let is_root_entry = comps.next().is_none();
        let name = rel.file_name().and_then(|f| f.to_str()).unwrap_or("");

        if Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        {
            return true;
        }
        if is_root_entry
            && matches!(
                first,
                "COMMIT_EDITMSG"
                    | "FETCH_HEAD"
                    | "ORIG_HEAD"
                    | "AUTO_MERGE"
                    | "gc.pid"
                    | "gc.log"
                    | "fsmonitor--daemon.ipc"
            )
        {
            return true;
        }
        matches!(first, "logs" | "fsmonitor--daemon")
    }

    /// Classifies a path change after stripping `git_dir` or `common_dir` so ancestor
    /// directory names outside `.git` cannot spoof event categories.
    #[must_use]
    pub fn from_git_relative_path(path: &Path, git_dir: &Path, common_dir: &Path) -> Self {
        let rel = Self::strip_git_prefix(path, git_dir, common_dir);
        Self::classify_relative(rel)
    }

    /// Classifies a path change relative to git directory and common directory.
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self::classify_relative(Self::strip_leading_dot_git(path))
    }

    fn classify_relative(rel: &Path) -> Self {
        let mut comps = rel.components().filter_map(|c| match c {
            std::path::Component::Normal(os) => os.to_str(),
            _ => None,
        });
        let first = comps.next().unwrap_or("");
        let is_root_entry = comps.next().is_none();
        let name = rel.file_name().and_then(|f| f.to_str()).unwrap_or("");

        // Check top-level git subdirectories first so paths like `refs/remotes/origin/HEAD`
        // or a branch named `refs/heads/index` are classified as `Refs`, never `Head`/`Index`.
        if matches!(first, "packed-refs" | "refs" | "reftable") {
            Self::Refs
        } else if first == "objects" || name.starts_with("pack-") {
            Self::Objects
        } else if matches!(first, "rebase-merge" | "rebase-apply") {
            Self::Status
        } else if is_root_entry && matches!(first, "HEAD" | "HEAD.lock") {
            Self::Head
        } else if is_root_entry && matches!(first, "index" | "index.lock") {
            Self::Index
        } else if is_root_entry
            && matches!(first, "MERGE_HEAD" | "CHERRY_PICK_HEAD" | "REVERT_HEAD")
        {
            Self::Status
        } else {
            Self::Generic
        }
    }
}

/// Strips any matching canonical or raw `git_dir`/`common_dir` prefix from `path`.
///
/// On macOS, `tempfile` and symlinked workspaces pass `/var/...` while `FSEvents` delivers
/// canonical `/private/var/...` paths; checking both avoids fallback to unstripped ancestors.
fn strip_any_git_prefix<'a>(
    path: &'a Path,
    gd_canon: &Path,
    cd_canon: &Path,
    gd_raw: &Path,
    cd_raw: &Path,
) -> &'a Path {
    path.strip_prefix(gd_canon)
        .or_else(|_| path.strip_prefix(cd_canon))
        .or_else(|_| path.strip_prefix(gd_raw))
        .or_else(|_| path.strip_prefix(cd_raw))
        .unwrap_or(path)
}

/// Messages sent from the `notify` callback to the background watcher thread for dynamic `refs/` maintenance.
enum RefDirOp {
    /// Register (or re-register after recreate) non-recursive watches on `path` and its subdirs.
    Watch(PathBuf),
    /// Prune watches for a removed `refs/` subdirectory so recreation on a new inode is re-watched.
    Prune(PathBuf),
}

/// Maximum number of subdirectories under `refs/` to register with inotify.
const MAX_WATCHED_REF_DIRS: usize = 512;

/// Walks `refs_dir` without following symlinks and registers `NonRecursive` watches on up to
/// `MAX_WATCHED_REF_DIRS` real directories total (tracked across `watched_dirs`).
///
/// When `force_rewatch` is `true`, directories under `refs_dir` are re-registered even if
/// their paths were previously tracked (handling Linux inotify `rmdir` + `mkdir` inode replacement).
fn watch_refs_bounded(
    watcher: &mut RecommendedWatcher,
    refs_dir: &Path,
    watched_dirs: &mut HashSet<PathBuf>,
    force_rewatch: bool,
) {
    let Ok(meta) = std::fs::symlink_metadata(refs_dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mut stack = vec![refs_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if !watched_dirs.contains(&dir) && watched_dirs.len() >= MAX_WATCHED_REF_DIRS {
            break;
        }
        let inserted = watched_dirs.insert(dir.clone());
        if inserted || force_rewatch {
            let _ = watcher.watch(&dir, RecursiveMode::NonRecursive);
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Ok(ft) = entry.file_type()
                    && ft.is_dir()
                {
                    stack.push(entry.path());
                }
            }
        }
    }
}

#[inline]
fn enqueue_change(mask: &AtomicU8, tx: &Sender<RepoChangeEvent>, change: RepoChangeEvent) {
    mask.fetch_or(change.bit(), Ordering::Release);
    let _ = tx.try_send(change);
}

/// Active filesystem watcher monitoring repository paths for modifications.
pub struct RepoWatcher {
    event_rx: Receiver<RepoChangeEvent>,
    pending_mask: Arc<AtomicU8>,
    shutdown_tx: Option<Sender<()>>,
    heartbeat_handle: Option<JoinHandle<()>>,
}

impl RepoWatcher {
    /// Starts watching the specified repository directories with inotify and mtime fallback.
    pub fn start(git_dir: &Path, common_dir: &Path) -> Result<Self> {
        let (tx, rx) = bounded::<RepoChangeEvent>(1);
        let pending_mask = Arc::new(AtomicU8::new(0));
        let (shutdown_tx, shutdown_rx) = bounded::<()>(0);
        let (ref_dir_tx, ref_dir_rx) = bounded::<RefDirOp>(64);

        // Canonicalize `git_dir` / `common_dir` so macOS FSEvents (`/private/var/...`)
        // and symlinked Linux workspaces match reliably while keeping raw fallbacks.
        let gd_canon = std::fs::canonicalize(git_dir).unwrap_or_else(|_| git_dir.to_path_buf());
        let cd_canon =
            std::fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
        let gd_raw = git_dir.to_path_buf();
        let cd_raw = common_dir.to_path_buf();

        // 1. Configure inotify / OS filesystem watcher (degrading gracefully to the
        // 1.5s heartbeat fallback if `inotify_init1` hits `EMFILE`).
        let tx_notify = tx.clone();
        let mask_notify = Arc::clone(&pending_mask);
        let gd_notify = gd_canon.clone();
        let cd_notify = cd_canon.clone();
        let gd_raw_notify = gd_raw;
        let cd_raw_notify = cd_raw;

        let mut watcher = RecommendedWatcher::new(
            move |res: std::result::Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    match event.kind {
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                            let is_remove = matches!(event.kind, EventKind::Remove(_));
                            let may_create_dir = matches!(
                                event.kind,
                                EventKind::Create(_)
                                    | EventKind::Modify(notify::event::ModifyKind::Name(_))
                            );
                            let mut batch_seen_mask: u8 = 0;
                            for path in &event.paths {
                                let rel = strip_any_git_prefix(
                                    path,
                                    &gd_notify,
                                    &cd_notify,
                                    &gd_raw_notify,
                                    &cd_raw_notify,
                                );
                                if RepoChangeEvent::should_ignore_relative(rel) {
                                    continue;
                                }
                                let is_under_refs = rel.starts_with("refs");
                                if is_under_refs {
                                    if is_remove {
                                        let _ = ref_dir_tx.try_send(RefDirOp::Prune(path.clone()));
                                    } else if may_create_dir
                                        && std::fs::symlink_metadata(path)
                                            .is_ok_and(|m| m.file_type().is_dir())
                                    {
                                        let _ = ref_dir_tx.try_send(RefDirOp::Watch(path.clone()));
                                    }
                                }
                                let change = RepoChangeEvent::classify_relative(rel);
                                let bit = change.bit();
                                if (batch_seen_mask & bit) == 0 {
                                    batch_seen_mask |= bit;
                                    enqueue_change(&mask_notify, &tx_notify, change);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            },
            Config::default(),
        )
        .ok();

        // Watch primary top-level git_dir immediately (single inotify_add_watch syscall)
        // and defer bounded `.git/refs` directory registration to the background thread.
        if let Some(ref mut w) = watcher {
            let _ = w.watch(&gd_canon, RecursiveMode::NonRecursive);
        }

        // 2. Spawn background registration + 1.5-second mtime heartbeat fallback thread
        let tx_heartbeat = tx;
        let mask_heartbeat = Arc::clone(&pending_mask);
        let gd = gd_canon;
        let cd = cd_canon;

        let heartbeat_handle = thread::Builder::new()
            .name("tigrs-watch-hb".to_string())
            .spawn(move || {
                let mut watcher = watcher;
                let mut watched_ref_dirs: HashSet<PathBuf> = HashSet::new();
                if let Some(ref mut w) = watcher {
                    if cd != gd && cd.exists() {
                        let _ = w.watch(&cd, RecursiveMode::NonRecursive);
                        watch_refs_bounded(w, &gd.join("refs"), &mut watched_ref_dirs, false);
                        let wt_reftable = gd.join("reftable");
                        if wt_reftable.is_dir() {
                            let _ = w.watch(&wt_reftable, RecursiveMode::NonRecursive);
                        }
                    }

                    watch_refs_bounded(w, &cd.join("refs"), &mut watched_ref_dirs, false);
                    let reftable_dir = cd.join("reftable");
                    if reftable_dir.is_dir() {
                        let _ = w.watch(&reftable_dir, RecursiveMode::NonRecursive);
                    }
                    let pack_dir = cd.join("objects").join("pack");
                    if pack_dir.is_dir() {
                        let _ = w.watch(&pack_dir, RecursiveMode::NonRecursive);
                    }
                }

                let mut heartbeat = HeartbeatState::default();

                // Initial seed (records baseline stamps without emitting events)
                let _ = poll_heartbeat_targets(&gd, &cd, &mut heartbeat);

                let mut next_tick = Instant::now() + HEARTBEAT_INTERVAL;

                // Wakes immediately on shutdown (`shutdown_tx` dropped in `Drop::drop`),
                // on newly created/removed `refs/` subdirectories, or every `HEARTBEAT_INTERVAL` (1.5s).
                loop {
                    let wait = next_tick.saturating_duration_since(Instant::now());
                    select! {
                        recv(shutdown_rx) -> _ => break,
                        recv(ref_dir_rx) -> msg => {
                            if let Ok(op) = msg
                                && let Some(ref mut w) = watcher
                            {
                                match op {
                                    RefDirOp::Prune(removed) => {
                                        watched_ref_dirs
                                            .retain(|d| !d.starts_with(&removed) && d.exists());
                                    }
                                    RefDirOp::Watch(new_dir) => {
                                        watched_ref_dirs.retain(|d| d.exists());
                                        watch_refs_bounded(w, &new_dir, &mut watched_ref_dirs, true);
                                    }
                                }
                            }
                        }
                        recv(after(wait)) -> _ => {
                            let changes = poll_heartbeat_targets(&gd, &cd, &mut heartbeat);
                            for change in changes {
                                enqueue_change(&mask_heartbeat, &tx_heartbeat, change);
                            }
                            next_tick = Instant::now() + HEARTBEAT_INTERVAL;
                        }
                    }
                }
                drop(watcher);
            })
            .map_err(TigError::Io)?;

        Ok(Self {
            event_rx: rx,
            pending_mask,
            shutdown_tx: Some(shutdown_tx),
            heartbeat_handle: Some(heartbeat_handle),
        })
    }

    /// Returns a reference to the bounded wakeup receiver channel.
    #[inline]
    #[must_use]
    pub fn receiver(&self) -> &Receiver<RepoChangeEvent> {
        &self.event_rx
    }

    /// Drains all currently coalesced change events into a deduplicated vector.
    pub fn drain_events(&self) -> Vec<RepoChangeEvent> {
        while self.event_rx.try_recv().is_ok() {}
        let bits = self.pending_mask.swap(0, Ordering::AcqRel);
        RepoChangeEvent::from_mask(bits)
    }
}

impl Drop for RepoWatcher {
    fn drop(&mut self) {
        // Dropping shutdown_tx immediately wakes select! in the heartbeat thread.
        self.shutdown_tx.take();
        if let Some(handle) = self.heartbeat_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Snapshot of tracked heartbeat file stamps (`None` means absent on previous poll).
#[derive(Debug, Default)]
struct HeartbeatState {
    seeded: bool,
    stamps: HashMap<PathBuf, Option<crate::invalidation::PackFileStamp>>,
}

/// Resolves the loose ref file pointed to by a symbolic `HEAD` (e.g. `ref: refs/heads/main`),
/// returning `None` for detached HEAD or invalid/traversal paths.
fn active_branch_loose_ref_path(git_dir: &Path, common_dir: &Path) -> Option<PathBuf> {
    let raw = crate::path_security::read_bounded_regular_file(&git_dir.join("HEAD"), 1024).ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    let target = text.strip_prefix("ref:")?.trim();
    if !target.starts_with("refs/") {
        return None;
    }
    let clean = crate::path_security::RepoRelPath::parse(target).ok()?;
    Some(common_dir.join(clean.as_path()))
}

/// Polls target file paths (including presence/deletion and the active branch loose ref)
/// and returns events for any files whose existence, mtime, or size changed.
fn poll_heartbeat_targets(
    git_dir: &Path,
    common_dir: &Path,
    state: &mut HeartbeatState,
) -> Vec<RepoChangeEvent> {
    let mut targets = vec![
        git_dir.join("HEAD"),
        git_dir.join("index"),
        git_dir.join("MERGE_HEAD"),
        git_dir.join("CHERRY_PICK_HEAD"),
        git_dir.join("REVERT_HEAD"),
        common_dir.join("packed-refs"),
        common_dir.join("reftable"),
        common_dir.join("reftable").join("tables.list"),
        common_dir.join("objects").join("pack"),
    ];
    if git_dir != common_dir {
        targets.push(git_dir.join("reftable"));
        targets.push(git_dir.join("reftable").join("tables.list"));
    }
    if let Some(active_ref) = active_branch_loose_ref_path(git_dir, common_dir) {
        targets.push(active_ref);
    }

    let mut changes = Vec::new();
    for target in &targets {
        let current = std::fs::symlink_metadata(target)
            .ok()
            .map(|meta| crate::invalidation::PackFileStamp::from_metadata(&meta));

        if !state.seeded {
            state.stamps.insert(target.clone(), current);
            continue;
        }

        if let Some(prev) = state.stamps.get(target) {
            if *prev != current {
                state.stamps.insert(target.clone(), current);
                changes.push(RepoChangeEvent::from_git_relative_path(
                    target, git_dir, common_dir,
                ));
            }
        } else {
            state.stamps.insert(target.clone(), current);
            if current.is_some() {
                changes.push(RepoChangeEvent::from_git_relative_path(
                    target, git_dir, common_dir,
                ));
            }
        }
    }

    state.stamps.retain(|k, _| targets.contains(k));
    state.seeded = true;
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_repo_change_event_classification() {
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/HEAD")),
            RepoChangeEvent::Head
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/index")),
            RepoChangeEvent::Index
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/packed-refs")),
            RepoChangeEvent::Refs
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/refs/heads/main")),
            RepoChangeEvent::Refs
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/reftable/tables.list")),
            RepoChangeEvent::Refs
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/MERGE_HEAD")),
            RepoChangeEvent::Status
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/objects/pack/pack-123.pack")),
            RepoChangeEvent::Objects
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/rebase-merge/head-name")),
            RepoChangeEvent::Status
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/rebase-apply/patch")),
            RepoChangeEvent::Status
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/CHERRY_PICK_HEAD")),
            RepoChangeEvent::Status
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/REVERT_HEAD")),
            RepoChangeEvent::Status
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/COMMIT_EDITMSG")),
            RepoChangeEvent::Generic
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/config")),
            RepoChangeEvent::Generic
        );
        // Remote HEAD and branches named `index` / `MERGE_HEAD` under `refs/` must classify as Refs.
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/refs/remotes/origin/HEAD")),
            RepoChangeEvent::Refs
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/refs/heads/index")),
            RepoChangeEvent::Refs
        );
        assert_eq!(
            RepoChangeEvent::from_path(Path::new(".git/refs/heads/MERGE_HEAD")),
            RepoChangeEvent::Refs
        );
    }

    #[test]
    fn test_watcher_lifecycle_and_drain() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let watcher = RepoWatcher::start(&git_dir, &git_dir).expect("Watcher start");
        assert!(watcher.drain_events().is_empty());

        // Modify HEAD file
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/feature\n").unwrap();

        // Wait up to 2s (exceeding the 1.5s HEARTBEAT_INTERVAL fallback) for event delivery
        let mut got_head = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            for ev in watcher.drain_events() {
                if ev == RepoChangeEvent::Head || ev == RepoChangeEvent::Generic {
                    got_head = true;
                    break;
                }
            }
            if got_head {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        assert!(got_head, "Watcher must observe HEAD file modification");
    }

    #[test]
    fn test_poll_heartbeat_targets_and_split_common_dir() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        let common_dir = temp.path().join("common_git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::create_dir_all(&common_dir).unwrap();

        let head_file = git_dir.join("HEAD");
        std::fs::write(&head_file, "ref: refs/heads/main\n").unwrap();

        let mut heartbeat = HeartbeatState::default();
        // Initial scan records mtime
        let changes1 = poll_heartbeat_targets(&git_dir, &common_dir, &mut heartbeat);
        assert!(changes1.is_empty());
        assert!(heartbeat.stamps.contains_key(&head_file));

        // Sleep briefly and update HEAD mtime
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&head_file, "ref: refs/heads/dev\n").unwrap();

        let changes2 = poll_heartbeat_targets(&git_dir, &common_dir, &mut heartbeat);
        assert_eq!(changes2.len(), 1);
        assert_eq!(changes2[0], RepoChangeEvent::Head);

        // Start watcher with different common_dir and git_dir
        let watcher =
            RepoWatcher::start(&git_dir, &common_dir).expect("Watcher start separate dirs");
        let _ = watcher.drain_events();
    }

    #[test]
    fn test_heartbeat_detects_creation_deletion_and_active_branch_loose_ref() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let main_ref = git_dir.join("refs/heads/main");
        std::fs::write(&main_ref, "1111111111111111111111111111111111111111\n").unwrap();

        let mut heartbeat = HeartbeatState::default();
        // Initial scan seeds stamps
        assert!(poll_heartbeat_targets(&git_dir, &git_dir, &mut heartbeat).is_empty());

        // 1. Creation of MERGE_HEAD after startup must emit Status
        let merge_head = git_dir.join("MERGE_HEAD");
        std::fs::write(&merge_head, "2222222222222222222222222222222222222222\n").unwrap();
        let on_create = poll_heartbeat_targets(&git_dir, &git_dir, &mut heartbeat);
        assert!(
            on_create.contains(&RepoChangeEvent::Status),
            "heartbeat must emit Status when MERGE_HEAD is created, got: {on_create:?}"
        );

        // 2. Deletion of MERGE_HEAD must emit Status
        std::fs::remove_file(&merge_head).unwrap();
        let on_delete = poll_heartbeat_targets(&git_dir, &git_dir, &mut heartbeat);
        assert!(
            on_delete.contains(&RepoChangeEvent::Status),
            "heartbeat must emit Status when MERGE_HEAD is removed, got: {on_delete:?}"
        );

        // 3. Updating active branch loose ref (`refs/heads/main`) while HEAD stays unchanged
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&main_ref, "3333333333333333333333333333333333333333\n").unwrap();
        let on_branch_commit = poll_heartbeat_targets(&git_dir, &git_dir, &mut heartbeat);
        assert!(
            on_branch_commit.contains(&RepoChangeEvent::Refs),
            "heartbeat must poll active branch loose ref from HEAD, got: {on_branch_commit:?}"
        );

        // 4. Switching branches must prune stale previous branch loose-ref stamps (O(1) map size).
        let dev_ref = git_dir.join("refs/heads/dev");
        std::fs::write(&dev_ref, "4444444444444444444444444444444444444444\n").unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/dev\n").unwrap();
        let _ = poll_heartbeat_targets(&git_dir, &git_dir, &mut heartbeat);
        assert!(heartbeat.stamps.contains_key(&dev_ref));
        assert!(
            !heartbeat.stamps.contains_key(&main_ref),
            "stale previous branch loose ref must be pruned from heartbeat.stamps"
        );
    }

    #[test]
    fn test_watcher_under_logs_and_refs_ancestor_dirs_and_bounded_channel() {
        // A repository living under `/tmp/.../logs/refs/my-repo/.git` (even reached via
        // a symlink like macOS `/var` -> `/private/var`) must NOT ignore HEAD or index.
        let temp = tempfile::tempdir().unwrap();
        let real_git_dir = temp
            .path()
            .join("logs")
            .join("refs")
            .join("repo")
            .join(".git");
        std::fs::create_dir_all(real_git_dir.join("refs/heads")).unwrap();
        std::fs::write(real_git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        #[cfg(unix)]
        let watched_git_dir = {
            let link_root = temp.path().join("alias_link");
            std::os::unix::fs::symlink(temp.path().join("logs"), &link_root).unwrap();
            link_root.join("refs").join("repo").join(".git")
        };
        #[cfg(not(unix))]
        let watched_git_dir = real_git_dir.clone();

        let watcher =
            RepoWatcher::start(&watched_git_dir, &watched_git_dir).expect("start watcher");
        std::thread::sleep(Duration::from_millis(50));
        let _ = watcher.drain_events();

        // Trigger a burst of 60 rapid mutations on HEAD and index without draining
        for i in 0..30u32 {
            std::fs::write(real_git_dir.join("HEAD"), format!("ref: refs/heads/b{i}\n")).unwrap();
            std::fs::write(real_git_dir.join("index"), format!("idx-{i}")).unwrap();
        }

        // Channel depth must stay bounded to <= 1 wakeup token (no unbounded queue growth),
        // while `drain_events()` must report BOTH `Head` and `Index` within a generous deadline.
        assert!(
            watcher.receiver().len() <= 1,
            "watcher channel must remain O(1) bounded, len={}",
            watcher.receiver().len()
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_head = false;
        let mut saw_index = false;
        while std::time::Instant::now() < deadline && !(saw_head && saw_index) {
            let _ = watcher.receiver().recv_timeout(Duration::from_millis(40));
            for ev in watcher.drain_events() {
                if ev == RepoChangeEvent::Head {
                    saw_head = true;
                }
                if ev == RepoChangeEvent::Index {
                    saw_index = true;
                }
            }
        }
        assert!(
            saw_head,
            "HEAD changes under a `logs/` ancestor directory must not be ignored"
        );
        assert!(
            saw_index,
            "Index changes under a `logs/` ancestor directory must not be ignored"
        );
    }

    #[test]
    fn test_watcher_dynamically_watches_new_and_recreated_refs_subdirectories() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let watcher = RepoWatcher::start(&git_dir, &git_dir).expect("start watcher");
        // Wait for background initial `refs/heads` registration by touching a probe ref until seen.
        let probe_ref = git_dir.join("refs/heads/probe_init");
        let init_deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut ready = false;
        let mut seq = 0u32;
        while std::time::Instant::now() < init_deadline {
            seq += 1;
            std::fs::write(&probe_ref, format!("{seq:040x}\n")).unwrap();
            let _ = watcher.receiver().recv_timeout(Duration::from_millis(40));
            if watcher.drain_events().contains(&RepoChangeEvent::Refs) {
                ready = true;
                break;
            }
        }
        assert!(ready, "initial refs/heads watch did not become active");
        let _ = std::fs::remove_file(&probe_ref);
        let _ = watcher.drain_events();

        // 1. Create a brand-new branch namespace directory after startup and wait until observed.
        let new_dir = git_dir.join("refs/heads/feature_ns");
        std::fs::create_dir(&new_dir).unwrap();
        let _ = watcher.receiver().recv_timeout(Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(40));
        let _ = watcher.drain_events();

        let topic = new_dir.join("topic");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_refs = false;
        while std::time::Instant::now() < deadline {
            seq += 1;
            std::fs::write(&topic, format!("{seq:040x}\n")).unwrap();
            let _ = watcher.receiver().recv_timeout(Duration::from_millis(40));
            if watcher.drain_events().contains(&RepoChangeEvent::Refs) {
                saw_refs = true;
                break;
            }
        }
        assert!(
            saw_refs,
            "watcher must dynamically register non-recursive watches on newly created refs/ subdirs"
        );

        // 2. Delete the namespace directory (`git branch -D feature_ns/topic`) and recreate it;
        //    Linux inotify invalidates the deleted inode, so the recreated directory must be re-watched.
        std::fs::remove_file(&topic).unwrap();
        std::fs::remove_dir(&new_dir).unwrap();
        let _ = watcher.receiver().recv_timeout(Duration::from_millis(200));
        std::thread::sleep(Duration::from_millis(40));
        let _ = watcher.drain_events();

        std::fs::create_dir(&new_dir).unwrap();
        let _ = watcher.receiver().recv_timeout(Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(40));
        let _ = watcher.drain_events();

        let topic2 = new_dir.join("topic2");
        let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_recreated_refs = false;
        while std::time::Instant::now() < deadline2 {
            seq += 1;
            std::fs::write(&topic2, format!("{seq:040x}\n")).unwrap();
            let _ = watcher.receiver().recv_timeout(Duration::from_millis(40));
            if watcher.drain_events().contains(&RepoChangeEvent::Refs) {
                saw_recreated_refs = true;
                break;
            }
        }
        assert!(
            saw_recreated_refs,
            "watcher must re-watch a recreated refs/ subdirectory after delete + recreate"
        );
    }

    #[test]
    fn test_should_ignore_fsmonitor_daemon_paths() {
        assert!(RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/fsmonitor--daemon.ipc"
        )));
        assert!(RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/fsmonitor--daemon/cookies/12345"
        )));
        assert!(RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/logs/HEAD"
        )));
        assert!(RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/refs/heads/main.lock"
        )));
        assert!(!RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/HEAD"
        )));
        assert!(!RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/index"
        )));
        // Branches/refs reusing internal names must NOT be ignored.
        assert!(!RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/refs/heads/fsmonitor--daemon/topic"
        )));
        assert!(!RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/refs/heads/fsmonitor--daemon.ipc"
        )));
        assert!(!RepoChangeEvent::should_ignore_git_path(Path::new(
            ".git/refs/heads/logs/feature"
        )));
    }

    #[test]
    fn test_round19_heartbeat_polls_linked_worktree_reftable() {
        let dir = tempfile::TempDir::new().unwrap();
        let common_dir = dir.path().join("common_git");
        let wt_git_dir = common_dir.join("worktrees/wt1");
        std::fs::create_dir_all(common_dir.join("reftable")).unwrap();
        std::fs::create_dir_all(&wt_git_dir).unwrap();

        let mut state = HeartbeatState::default();
        // Initial baseline poll
        let _ = poll_heartbeat_targets(&wt_git_dir, &common_dir, &mut state);

        // Creating per-worktree `git_dir/reftable` must be detected by heartbeat fallback.
        std::fs::create_dir_all(wt_git_dir.join("reftable")).unwrap();
        let events = poll_heartbeat_targets(&wt_git_dir, &common_dir, &mut state);
        assert!(
            events.contains(&RepoChangeEvent::Refs),
            "heartbeat fallback must detect per-worktree git_dir/reftable changes, got: {events:?}"
        );
    }

    #[test]
    fn test_should_ignore_git_relative_path_handles_git_dir_common_dir_and_scratch_files() {
        let git_dir = Path::new("/tmp/logs/worktrees/wt1");
        let common_dir = Path::new("/tmp/logs/main/.git");

        // Transient lockfiles and root scratch files under git_dir / common_dir are ignored.
        for ignored in [
            git_dir.join("index.lock"),
            git_dir.join("COMMIT_EDITMSG"),
            git_dir.join("FETCH_HEAD"),
            git_dir.join("ORIG_HEAD"),
            git_dir.join("AUTO_MERGE"),
            git_dir.join("gc.pid"),
            git_dir.join("gc.log"),
            git_dir.join("fsmonitor--daemon.ipc"),
            git_dir.join("logs/HEAD"),
            common_dir.join("packed-refs.LOCK"),
            common_dir.join("logs/refs/heads/main"),
        ] {
            assert!(
                RepoChangeEvent::should_ignore_git_relative_path(&ignored, git_dir, common_dir),
                "expected ignored: {}",
                ignored.display()
            );
        }

        // Core watched paths (even under an ancestor named `logs/`) and branches reusing scratch names are NOT ignored.
        for kept in [
            git_dir.join("HEAD"),
            git_dir.join("index"),
            git_dir.join("MERGE_HEAD"),
            common_dir.join("refs/heads/main"),
            common_dir.join("refs/heads/FETCH_HEAD"),
            common_dir.join("refs/heads/COMMIT_EDITMSG"),
        ] {
            assert!(
                !RepoChangeEvent::should_ignore_git_relative_path(&kept, git_dir, common_dir),
                "expected NOT ignored: {}",
                kept.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_round2_heartbeat_detects_atomic_inode_replacement_with_same_mtime_and_len() {
        let dir = tempfile::tempdir().unwrap();
        let git_dir = dir.path().join(".git");
        let refs_heads = git_dir.join("refs/heads");
        std::fs::create_dir_all(&refs_heads).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let branch_ref = refs_heads.join("main");
        std::fs::write(&branch_ref, "1111111111111111111111111111111111111111\n").unwrap();

        let mut state = HeartbeatState::default();
        assert!(poll_heartbeat_targets(&git_dir, &git_dir, &mut state).is_empty());

        // Simulate Git's atomic `.lock` + `rename` replacement preserving exact byte length (41)
        // AND preserving the exact same mtime (coarse filesystem timestamp quantum).
        let lock_path = refs_heads.join("main.lock");
        std::fs::write(&lock_path, "2222222222222222222222222222222222222222\n").unwrap();
        let orig_mtime = std::fs::symlink_metadata(&branch_ref)
            .unwrap()
            .modified()
            .unwrap();
        let lock_file = std::fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .unwrap();
        lock_file.set_modified(orig_mtime).unwrap();
        drop(lock_file);
        std::fs::rename(&lock_path, &branch_ref).unwrap();

        let events = poll_heartbeat_targets(&git_dir, &git_dir, &mut state);
        assert!(
            events.contains(&RepoChangeEvent::Refs),
            "heartbeat fallback must detect atomic inode replacement even with identical mtime & size, got: {events:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_round3_heartbeat_detects_reftable_tables_list_atomic_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let common_dir = dir.path().join("common_git");
        let wt_git_dir = common_dir.join("worktrees/wt1");
        let common_reftable = common_dir.join("reftable");
        let wt_reftable = wt_git_dir.join("reftable");
        std::fs::create_dir_all(&common_reftable).unwrap();
        std::fs::create_dir_all(&wt_reftable).unwrap();

        let common_tables = common_reftable.join("tables.list");
        let wt_tables = wt_reftable.join("tables.list");
        std::fs::write(
            &common_tables,
            "0x000000000001-0x000000000001-11111111.ref\n",
        )
        .unwrap();
        std::fs::write(&wt_tables, "0x000000000001-0x000000000001-aaaaaaaa.ref\n").unwrap();

        let mut state = HeartbeatState::default();
        assert!(poll_heartbeat_targets(&wt_git_dir, &common_dir, &mut state).is_empty());

        for (label, reftable_dir, tables_path, new_contents) in [
            (
                "common_dir/reftable/tables.list",
                &common_reftable,
                &common_tables,
                "0x000000000002-0x000000000002-22222222.ref\n",
            ),
            (
                "wt_git_dir/reftable/tables.list",
                &wt_reftable,
                &wt_tables,
                "0x000000000002-0x000000000002-bbbbbbbb.ref\n",
            ),
        ] {
            let lock_path = reftable_dir.join("tables.list.lock");
            std::fs::write(&lock_path, new_contents).unwrap();
            let orig_mtime = std::fs::symlink_metadata(tables_path)
                .unwrap()
                .modified()
                .unwrap();
            let lock_file = std::fs::OpenOptions::new()
                .write(true)
                .open(&lock_path)
                .unwrap();
            lock_file.set_modified(orig_mtime).unwrap();
            drop(lock_file);
            std::fs::rename(&lock_path, tables_path).unwrap();

            // Simulate a coarse-mtime filesystem where the `reftable/` directory mtime did not
            // advance on rename, isolating detection strictly to `tables.list`'s inode stamp.
            let dir_meta = std::fs::symlink_metadata(reftable_dir).unwrap();
            state.stamps.insert(
                reftable_dir.clone(),
                Some(crate::PackFileStamp::from_metadata(&dir_meta)),
            );

            let events = poll_heartbeat_targets(&wt_git_dir, &common_dir, &mut state);
            assert!(
                events.contains(&RepoChangeEvent::Refs),
                "heartbeat must detect atomic inode replacement of {label}, got: {events:?}"
            );
        }
    }

    #[test]
    fn test_watcher_curdir_components_refs_bounds_reftable_and_head_switch() {
        // Non-normal components (`./`) are ignored by both helpers.
        assert!(RepoChangeEvent::should_ignore_git_path(Path::new(
            "./COMMIT_EDITMSG"
        )));
        assert_eq!(
            RepoChangeEvent::from_path(Path::new("./HEAD")),
            RepoChangeEvent::Head
        );

        let dir = tempfile::tempdir().unwrap();
        let git_dir = dir.path().join("wt_git");
        let common_dir = dir.path().join("common_git");
        std::fs::create_dir_all(git_dir.join("reftable")).unwrap();
        std::fs::create_dir_all(common_dir.join("reftable")).unwrap();
        std::fs::create_dir_all(common_dir.join("refs/heads")).unwrap();

        // `watch_refs_bounded` skips non-directory `refs_dir` and respects `MAX_WATCHED_REF_DIRS`.
        if let Ok(mut raw_watcher) = RecommendedWatcher::new(
            |_: std::result::Result<Event, notify::Error>| {},
            Config::default(),
        ) {
            let not_a_dir = dir.path().join("refs_file");
            std::fs::write(&not_a_dir, b"x").unwrap();
            let mut watched = HashSet::new();
            watch_refs_bounded(&mut raw_watcher, &not_a_dir, &mut watched, false);
            assert!(watched.is_empty());

            for i in 0..MAX_WATCHED_REF_DIRS {
                watched.insert(dir.path().join(format!("synthetic_{i}")));
            }
            let extra_dir = dir.path().join("extra_refs");
            std::fs::create_dir(&extra_dir).unwrap();
            watch_refs_bounded(&mut raw_watcher, &extra_dir, &mut watched, false);
            assert_eq!(watched.len(), MAX_WATCHED_REF_DIRS);
            assert!(!watched.contains(&extra_dir));
        }

        // Starting and immediately dropping `RepoWatcher` with distinct `git_dir != common_dir`
        // and both `reftable/` dirs exercises background watch registration before join.
        let watcher = RepoWatcher::start(&git_dir, &common_dir).expect("start watcher");
        drop(watcher);

        // `active_branch_loose_ref_path` rejects non-`refs/`, traversal, and detached HEAD.
        std::fs::write(git_dir.join("HEAD"), "ref: main\n").unwrap();
        assert_eq!(active_branch_loose_ref_path(&git_dir, &common_dir), None);

        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/../../etc/passwd\n").unwrap();
        assert_eq!(active_branch_loose_ref_path(&git_dir, &common_dir), None);

        std::fs::write(
            git_dir.join("HEAD"),
            "1111111111111111111111111111111111111111\n",
        )
        .unwrap();
        assert_eq!(active_branch_loose_ref_path(&git_dir, &common_dir), None);

        // Switching HEAD to an unborn branch emits Head (not Refs) and prunes the old branch;
        // switching to an existing branch emits both Head and Refs.
        let main_ref = common_dir.join("refs/heads/main");
        let feat_ref = common_dir.join("refs/heads/feat");
        std::fs::write(&main_ref, "1111111111111111111111111111111111111111\n").unwrap();
        std::fs::write(&feat_ref, "2222222222222222222222222222222222222222\n").unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let mut hb = HeartbeatState::default();
        assert!(poll_heartbeat_targets(&git_dir, &common_dir, &mut hb).is_empty());
        assert!(hb.stamps.contains_key(&main_ref));

        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/unborn_branch\n").unwrap();
        let ev_unborn = poll_heartbeat_targets(&git_dir, &common_dir, &mut hb);
        assert!(ev_unborn.contains(&RepoChangeEvent::Head));
        assert!(!ev_unborn.contains(&RepoChangeEvent::Refs));
        assert!(!hb.stamps.contains_key(&main_ref));

        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/feat\n").unwrap();
        let ev_feat = poll_heartbeat_targets(&git_dir, &common_dir, &mut hb);
        assert!(ev_feat.contains(&RepoChangeEvent::Head));
        assert!(ev_feat.contains(&RepoChangeEvent::Refs));
        assert!(hb.stamps.contains_key(&feat_ref));
    }
}
