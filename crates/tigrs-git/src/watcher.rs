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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
        let name = rel.file_name().and_then(|f| f.to_str()).unwrap_or("");
        if matches!(
            name,
            "index.lock"
                | "HEAD.lock"
                | "config.lock"
                | "packed-refs.lock"
                | "COMMIT_EDITMSG"
                | "FETCH_HEAD"
                | "ORIG_HEAD"
                | "AUTO_MERGE"
                | "gc.pid"
                | "gc.log"
        ) || Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        {
            return true;
        }
        rel.components().any(|c| c.as_os_str() == "logs")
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
        let name = rel.file_name().and_then(|f| f.to_str()).unwrap_or("");
        if first == "HEAD" || first == "HEAD.lock" || name == "HEAD" || name == "HEAD.lock" {
            Self::Head
        } else if first == "index"
            || first == "index.lock"
            || name == "index"
            || name == "index.lock"
        {
            Self::Index
        } else if matches!(
            first,
            "MERGE_HEAD" | "rebase-merge" | "rebase-apply" | "CHERRY_PICK_HEAD" | "REVERT_HEAD"
        ) || matches!(name, "MERGE_HEAD" | "CHERRY_PICK_HEAD" | "REVERT_HEAD")
        {
            Self::Status
        } else if matches!(first, "packed-refs" | "refs" | "reftable") {
            Self::Refs
        } else if first == "objects" || name.starts_with("pack-") {
            Self::Objects
        } else {
            Self::Generic
        }
    }
}

/// Maximum number of subdirectories under `refs/` to register with inotify.
const MAX_WATCHED_REF_DIRS: usize = 512;

/// Walks `refs_dir` without following symlinks and registers `NonRecursive` watches on up to
/// `MAX_WATCHED_REF_DIRS` real directories total (tracked across `watched_dirs`).
fn watch_refs_bounded(
    watcher: &mut RecommendedWatcher,
    refs_dir: &Path,
    watched_dirs: &mut HashSet<PathBuf>,
) {
    let Ok(meta) = std::fs::symlink_metadata(refs_dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mut stack = vec![refs_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if watched_dirs.len() >= MAX_WATCHED_REF_DIRS {
            break;
        }
        if watched_dirs.insert(dir.clone()) {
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
        let (new_ref_dir_tx, new_ref_dir_rx) = bounded::<PathBuf>(64);

        // 1. Configure inotify / OS filesystem watcher (degrading gracefully to the
        // 1.5s heartbeat fallback if `inotify_init1` hits `EMFILE`).
        let tx_notify = tx.clone();
        let mask_notify = Arc::clone(&pending_mask);
        let gd_notify = git_dir.to_path_buf();
        let cd_notify = common_dir.to_path_buf();
        let gd_refs_notify = gd_notify.join("refs");
        let cd_refs_notify = cd_notify.join("refs");

        let mut watcher = RecommendedWatcher::new(
            move |res: std::result::Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    match event.kind {
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                            let is_create = matches!(event.kind, EventKind::Create(_));
                            let mut batch_seen_mask: u8 = 0;
                            for path in &event.paths {
                                if RepoChangeEvent::should_ignore_git_relative_path(
                                    path, &gd_notify, &cd_notify,
                                ) {
                                    continue;
                                }
                                if is_create
                                    && (path.starts_with(&cd_refs_notify)
                                        || path.starts_with(&gd_refs_notify))
                                    && std::fs::symlink_metadata(path)
                                        .is_ok_and(|m| m.file_type().is_dir())
                                {
                                    let _ = new_ref_dir_tx.try_send(path.clone());
                                }
                                let change = RepoChangeEvent::from_git_relative_path(
                                    path, &gd_notify, &cd_notify,
                                );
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
            let _ = w.watch(git_dir, RecursiveMode::NonRecursive);
        }

        // 2. Spawn background registration + 1.5-second mtime heartbeat fallback thread
        let tx_heartbeat = tx;
        let mask_heartbeat = Arc::clone(&pending_mask);
        let gd = git_dir.to_path_buf();
        let cd = common_dir.to_path_buf();

        let heartbeat_handle = thread::Builder::new()
            .name("tigrs-watch-hb".to_string())
            .spawn(move || {
                let mut watcher = watcher;
                let mut watched_ref_dirs: HashSet<PathBuf> = HashSet::new();
                if let Some(ref mut w) = watcher {
                    if cd != gd && cd.exists() {
                        let _ = w.watch(&cd, RecursiveMode::NonRecursive);
                        watch_refs_bounded(w, &gd.join("refs"), &mut watched_ref_dirs);
                        let wt_reftable = gd.join("reftable");
                        if wt_reftable.is_dir() {
                            let _ = w.watch(&wt_reftable, RecursiveMode::NonRecursive);
                        }
                    }

                    watch_refs_bounded(w, &cd.join("refs"), &mut watched_ref_dirs);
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
                // on newly created `refs/` subdirectories, or every `HEARTBEAT_INTERVAL` (1.5s).
                loop {
                    let wait = next_tick.saturating_duration_since(Instant::now());
                    select! {
                        recv(shutdown_rx) -> _ => break,
                        recv(new_ref_dir_rx) -> msg => {
                            if let Ok(new_dir) = msg
                                && let Some(ref mut w) = watcher
                            {
                                watch_refs_bounded(w, &new_dir, &mut watched_ref_dirs);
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
    stamps: HashMap<PathBuf, Option<(SystemTime, u64)>>,
}

/// Resolves the loose ref file pointed to by a symbolic `HEAD` (e.g. `ref: refs/heads/main`),
/// returning `None` for detached HEAD or invalid/traversal paths.
fn active_branch_loose_ref_path(git_dir: &Path, common_dir: &Path) -> Option<PathBuf> {
    let raw = std::fs::read(git_dir.join("HEAD")).ok()?;
    if raw.len() > 1024 {
        return None;
    }
    let text = std::str::from_utf8(&raw).ok()?;
    let target = text.strip_prefix("ref:")?.trim();
    if !target.starts_with("refs/") {
        return None;
    }
    let clean = crate::path_security::verify_strict_repo_relative_path(target).ok()?;
    Some(common_dir.join(clean))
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
        common_dir.join("objects").join("pack"),
    ];
    if let Some(active_ref) = active_branch_loose_ref_path(git_dir, common_dir) {
        targets.push(active_ref);
    }

    let mut changes = Vec::new();
    for target in &targets {
        let current = std::fs::metadata(target)
            .ok()
            .map(|meta| (meta.modified().unwrap_or(UNIX_EPOCH), meta.len()));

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
    }

    #[test]
    fn test_watcher_under_logs_and_refs_ancestor_dirs_and_bounded_channel() {
        // A repository living under `/tmp/.../logs/refs/my-repo/.git` must NOT ignore HEAD
        // (because of ancestor `logs`) and must NOT misclassify `config` as `Refs`.
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp
            .path()
            .join("logs")
            .join("refs")
            .join("repo")
            .join(".git");
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let watcher = RepoWatcher::start(&git_dir, &git_dir).expect("start watcher");
        std::thread::sleep(Duration::from_millis(80));
        let _ = watcher.drain_events();

        // Trigger a burst of 60 rapid mutations on HEAD and index without draining
        for i in 0..30u32 {
            std::fs::write(git_dir.join("HEAD"), format!("ref: refs/heads/b{i}\n")).unwrap();
            std::fs::write(git_dir.join("index"), format!("idx-{i}")).unwrap();
        }
        std::thread::sleep(Duration::from_millis(120));

        // Channel depth must stay bounded to <= 1 wakeup token (no unbounded queue growth),
        // while `drain_events()` must still report BOTH `Head` and `Index` despite the `logs/` ancestor!
        assert!(
            watcher.receiver().len() <= 1,
            "watcher channel must remain O(1) bounded, len={}",
            watcher.receiver().len()
        );
        let events = watcher.drain_events();
        assert!(
            events.contains(&RepoChangeEvent::Head),
            "HEAD changes under a `logs/` ancestor directory must not be ignored, got: {events:?}"
        );
        assert!(
            events.contains(&RepoChangeEvent::Index),
            "Index changes under a `logs/` ancestor directory must not be ignored, got: {events:?}"
        );
    }

    #[test]
    fn test_watcher_dynamically_watches_new_refs_subdirectories() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let watcher = RepoWatcher::start(&git_dir, &git_dir).expect("start watcher");
        std::thread::sleep(Duration::from_millis(100));
        let _ = watcher.drain_events();

        // Create a brand-new branch namespace directory after startup
        let new_dir = git_dir.join("refs/heads/feature_ns");
        std::fs::create_dir(&new_dir).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let _ = watcher.drain_events();

        // Now write a ref file inside the newly created namespace directory.
        // Without dynamic watch registration, inotify misses this completely and
        // heartbeat doesn't watch non-active branches either.
        std::fs::write(
            new_dir.join("topic"),
            "4444444444444444444444444444444444444444\n",
        )
        .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_millis(800);
        let mut saw_refs = false;
        while std::time::Instant::now() < deadline {
            if watcher.drain_events().contains(&RepoChangeEvent::Refs) {
                saw_refs = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            saw_refs,
            "watcher must dynamically register non-recursive watches on newly created refs/ subdirs"
        );
    }
}
