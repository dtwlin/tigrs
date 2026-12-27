// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Bounded in-memory LRU caching for diffs, tree listings, and blobs.
//!
//! Provides instant backtracking when navigating history (e.g. child -> parent -> child)
//! and prevents redundant Myers diff recomputation. Cache entries are keyed by Git object ID
//! and invalidated whenever the repository generation counter advances.

use crate::blame::BlameResult;
use crate::diff::CommitDiff;
use crate::tree::{BlobContent, TreeListing};
use clru::CLruCache;
use gix::ObjectId;
use parking_lot::Mutex;
use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::Arc;
use tigrs_core::MemoryProfile;

/// Key for the tree listing and blame caches: a commit plus a path within its tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TreeCacheKey(pub ObjectId, pub Box<str>);

/// Borrowable lookup trait enabling zero-allocation `(ObjectId, &str)` probes against [`TreeCacheKey`].
pub trait TreeKey {
    /// Returns the commit or tree object ID component of the cache key.
    fn oid(&self) -> &ObjectId;
    /// Returns the repository-relative path component of the cache key.
    fn path(&self) -> &str;
}

impl TreeKey for TreeCacheKey {
    fn oid(&self) -> &ObjectId {
        &self.0
    }
    fn path(&self) -> &str {
        &self.1
    }
}

impl TreeKey for (&ObjectId, &str) {
    fn oid(&self) -> &ObjectId {
        self.0
    }
    fn path(&self) -> &str {
        self.1
    }
}

impl Hash for dyn TreeKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.oid().hash(state);
        self.path().hash(state);
    }
}

impl PartialEq for dyn TreeKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.oid() == other.oid() && self.path() == other.path()
    }
}

impl Eq for dyn TreeKey + '_ {}

impl<'a> Borrow<dyn TreeKey + 'a> for TreeCacheKey {
    fn borrow(&self) -> &(dyn TreeKey + 'a) {
        self
    }
}

/// Rebuilds `old` into a fresh `CLruCache` with capacity `new_cap` while preserving exact
/// LRU order (most-recently-used at front, least-recently-used at back).
///
/// Works around a `clru 0.6.3` bug where `CLruCache::resize(new_cap)` panics in
/// `rebuild_lookup()` whenever `new_cap >= old.capacity()` on a cache that has ever had an
/// entry popped or evicted (leaving holes below `len` in its internal `FixedSizeList`).
fn rebuild_clru_with_capacity<K: Hash + Eq, V>(
    mut old: CLruCache<K, V>,
    new_cap: NonZeroUsize,
) -> CLruCache<K, V> {
    while old.len() > new_cap.get() {
        let _ = old.pop_back();
    }
    let mut rebuilt = CLruCache::new(new_cap);
    // `pop_back` yields entries from least-recently-used to most-recently-used;
    // inserting in that order places the most-recently-used entry at the front.
    while let Some((k, v)) = old.pop_back() {
        rebuilt.put(k, v);
    }
    rebuilt
}

/// Bounded LRU cache enforcing both an entry-count ceiling and a cumulative byte budget.
#[derive(Debug)]
struct ByteBudgetedLru<K: Hash + Eq, V> {
    lru: Option<CLruCache<K, (V, usize)>>,
    used_bytes: usize,
    max_bytes: usize,
}

impl<K: Hash + Eq, V: Clone> ByteBudgetedLru<K, V> {
    fn new(capacity: usize, max_bytes: usize) -> Self {
        let lru = NonZeroUsize::new(capacity)
            .filter(|_| max_bytes > 0)
            .map(CLruCache::new);
        Self {
            lru,
            used_bytes: 0,
            max_bytes,
        }
    }

    fn get<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.lru.as_mut()?.get(key).map(|(v, _)| v.clone())
    }

    fn put(&mut self, key: K, value: V, entry_bytes: usize) {
        let Some(ref mut lru) = self.lru else {
            return;
        };
        if let Some((_, old_bytes)) = lru.pop(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old_bytes);
        }
        if entry_bytes > self.max_bytes {
            return;
        }
        while !lru.is_empty()
            && (lru.len() >= lru.capacity()
                || self.used_bytes.saturating_add(entry_bytes) > self.max_bytes)
        {
            if let Some((_, (_, evicted_bytes))) = lru.pop_back() {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
            } else {
                break;
            }
        }
        lru.put(key, (value, entry_bytes));
        self.used_bytes = self.used_bytes.saturating_add(entry_bytes);
    }

    fn reconfigure(&mut self, capacity: usize, max_bytes: usize) {
        self.max_bytes = max_bytes;
        let Some(non_zero_cap) = NonZeroUsize::new(capacity).filter(|_| max_bytes > 0) else {
            self.lru = None;
            self.used_bytes = 0;
            return;
        };
        if let Some(mut lru) = self.lru.take() {
            while !lru.is_empty() && (lru.len() > capacity || self.used_bytes > self.max_bytes) {
                if let Some((_, (_, evicted_bytes))) = lru.pop_back() {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            }
            self.lru = Some(rebuild_clru_with_capacity(lru, non_zero_cap));
        } else {
            self.lru = Some(CLruCache::new(non_zero_cap));
            self.used_bytes = 0;
        }
    }

    fn clear(&mut self) {
        if let Some(ref mut lru) = self.lru {
            lru.clear();
        }
        self.used_bytes = 0;
    }
}

fn approx_diff_bytes(diff: &CommitDiff) -> usize {
    let mut bytes = 256 + diff.title.len() + diff.body.as_deref().map_or(0, str::len);
    for file in &diff.files {
        bytes += 160
            + file.path.len()
            + file.raw_path.as_deref().map_or(0, <[u8]>::len)
            + file.raw_old_path.as_deref().map_or(0, <[u8]>::len);
        for hunk in &file.hunks {
            bytes += 96
                + hunk.func_context.as_deref().map_or(0, str::len)
                + hunk
                    .raw_lines
                    .iter()
                    .map(|(_, b)| 24 + b.len())
                    .sum::<usize>();
            for line in &hunk.lines {
                bytes += std::mem::size_of::<crate::diff::HunkLine>() + line.content.len();
            }
        }
    }
    bytes
}

fn approx_tree_bytes(tree: &TreeListing) -> usize {
    128 + tree.path.len()
        + tree
            .entries
            .iter()
            .map(|e| {
                std::mem::size_of::<crate::tree::TreeEntry>()
                    + e.name.len()
                    + e.path.len()
                    + e.raw_path.as_deref().map_or(0, <[u8]>::len)
            })
            .sum::<usize>()
}

fn approx_blob_bytes(blob: &BlobContent) -> usize {
    let line_bytes = blob.lines.iter().fold(0usize, |acc, s| {
        acc.saturating_add(s.len()).saturating_add(1)
    });
    let offsets = blob
        .lines
        .len()
        .saturating_add(usize::from(!blob.lines.is_empty()))
        .saturating_mul(std::mem::size_of::<u32>());
    128usize
        .saturating_add(blob.path.len())
        .saturating_add(line_bytes)
        .saturating_add(offsets)
}

fn approx_raw_lines_bytes(lines: &[Arc<str>]) -> usize {
    64 + lines
        .iter()
        .map(|s| std::mem::size_of::<Arc<str>>() + 16 + s.len())
        .sum::<usize>()
}

fn approx_blame_bytes(blame: &BlameResult) -> usize {
    use std::collections::HashSet;

    let mut bytes = 128
        + blame.path.len()
        + blame
            .lines
            .len()
            .saturating_mul(std::mem::size_of::<crate::blame::BlameLine>());
    let mut seen_commits: HashSet<ObjectId> = HashSet::new();
    for line in &blame.lines {
        bytes = bytes
            .saturating_add(line.content.len())
            .saturating_add(line.source_path.as_deref().map_or(0, str::len))
            .saturating_add(line.raw_source_path.as_deref().map_or(0, <[u8]>::len));
        // Commit metadata `Arc<str>`s are shared across lines belonging to the same commit,
        // so account for each unique commit's strings once rather than multiplying by line count.
        if seen_commits.insert(line.commit_id) {
            bytes = bytes
                .saturating_add(64)
                .saturating_add(line.short_commit_id.len())
                .saturating_add(line.author.len())
                .saturating_add(line.author_date.len())
                .saturating_add(line.summary.len());
        }
    }
    bytes
}

type TimedLru<V> = CLruCache<ObjectId, (V, usize, u64)>;

/// Shared byte-budgeted cache storing decoded [`BlobContent`] entries and sanitized raw blob
/// lines under ONE combined `max_bytes` ceiling, plus an entry-bounded (`4 * capacity`)
/// `(commit, path) -> blob OID` lookup cache.
#[derive(Debug)]
struct SharedBlobCache {
    blobs: Option<TimedLru<Arc<BlobContent>>>,
    raw_lines: Option<TimedLru<Arc<[Arc<str>]>>>,
    commit_blob_oids: Option<CLruCache<TreeCacheKey, ObjectId>>,
    used_bytes: usize,
    max_bytes: usize,
    tick: u64,
}

impl SharedBlobCache {
    fn new(capacity: usize, max_bytes: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).filter(|_| max_bytes > 0);
        let oid_cap = cap.and_then(|c| NonZeroUsize::new(c.get().saturating_mul(4)));
        Self {
            blobs: cap.map(CLruCache::new),
            raw_lines: cap.map(CLruCache::new),
            commit_blob_oids: oid_cap.map(CLruCache::new),
            used_bytes: 0,
            max_bytes,
            tick: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Evicts the least-recently-used entry across both `blobs` and `raw_lines` until
    /// `self.used_bytes + needed_bytes <= self.max_bytes`.
    fn evict_for_bytes(&mut self, needed_bytes: usize) {
        while self.used_bytes.saturating_add(needed_bytes) > self.max_bytes {
            let blob_oldest = self
                .blobs
                .as_ref()
                .and_then(|c| c.back().map(|(_, (_, _, t))| *t));
            let raw_oldest = self
                .raw_lines
                .as_ref()
                .and_then(|c| c.back().map(|(_, (_, _, t))| *t));

            let evict_blob = match (blob_oldest, raw_oldest) {
                (Some(tb), Some(tr)) => tb <= tr,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };

            if evict_blob {
                if let Some(ref mut blobs) = self.blobs
                    && let Some((_, (_, evicted_bytes, _))) = blobs.pop_back()
                {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            } else if let Some(ref mut raw) = self.raw_lines
                && let Some((_, (_, evicted_bytes, _))) = raw.pop_back()
            {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
            } else {
                break;
            }
        }
    }

    fn get_blob(&mut self, oid: &ObjectId) -> Option<Arc<BlobContent>> {
        let t = self.next_tick();
        let entry = self.blobs.as_mut()?.get_mut(oid)?;
        entry.2 = t;
        Some(Arc::clone(&entry.0))
    }

    fn put_blob(&mut self, oid: ObjectId, blob: Arc<BlobContent>, entry_bytes: usize) {
        if self.blobs.is_none() {
            return;
        }
        if let Some(ref mut blobs) = self.blobs
            && let Some((_, old_bytes, _)) = blobs.pop(&oid)
        {
            self.used_bytes = self.used_bytes.saturating_sub(old_bytes);
        }
        if entry_bytes > self.max_bytes {
            return;
        }
        if let Some(ref mut blobs) = self.blobs {
            while !blobs.is_empty() && blobs.len() >= blobs.capacity() {
                if let Some((_, (_, evicted_bytes, _))) = blobs.pop_back() {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            }
        }
        self.evict_for_bytes(entry_bytes);
        let t = self.next_tick();
        if let Some(ref mut blobs) = self.blobs {
            blobs.put(oid, (blob, entry_bytes, t));
            self.used_bytes = self.used_bytes.saturating_add(entry_bytes);
        }
    }

    fn get_raw_lines(&mut self, oid: &ObjectId) -> Option<Arc<[Arc<str>]>> {
        let t = self.next_tick();
        let entry = self.raw_lines.as_mut()?.get_mut(oid)?;
        entry.2 = t;
        Some(Arc::clone(&entry.0))
    }

    fn put_raw_lines(&mut self, oid: ObjectId, lines: Arc<[Arc<str>]>, entry_bytes: usize) {
        if self.raw_lines.is_none() {
            return;
        }
        if let Some(ref mut raw) = self.raw_lines
            && let Some((_, old_bytes, _)) = raw.pop(&oid)
        {
            self.used_bytes = self.used_bytes.saturating_sub(old_bytes);
        }
        if entry_bytes > self.max_bytes {
            return;
        }
        if let Some(ref mut raw) = self.raw_lines {
            while !raw.is_empty() && raw.len() >= raw.capacity() {
                if let Some((_, (_, evicted_bytes, _))) = raw.pop_back() {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            }
        }
        self.evict_for_bytes(entry_bytes);
        let t = self.next_tick();
        if let Some(ref mut raw) = self.raw_lines {
            raw.put(oid, (lines, entry_bytes, t));
            self.used_bytes = self.used_bytes.saturating_add(entry_bytes);
        }
    }

    fn get_commit_blob_oid(&mut self, commit_oid: &ObjectId, path: &str) -> Option<ObjectId> {
        let lookup = (commit_oid, path);
        self.commit_blob_oids
            .as_mut()?
            .get(&lookup as &dyn TreeKey)
            .copied()
    }

    fn put_commit_blob_oid(&mut self, commit_oid: ObjectId, path: &str, blob_oid: ObjectId) {
        if let Some(ref mut map) = self.commit_blob_oids {
            map.put(TreeCacheKey(commit_oid, Box::from(path)), blob_oid);
        }
    }

    fn reconfigure(&mut self, capacity: usize, max_bytes: usize) {
        self.max_bytes = max_bytes;
        let Some(cap) = NonZeroUsize::new(capacity).filter(|_| max_bytes > 0) else {
            self.blobs = None;
            self.raw_lines = None;
            self.commit_blob_oids = None;
            self.used_bytes = 0;
            return;
        };
        if let Some(mut blobs) = self.blobs.take() {
            while blobs.len() > capacity {
                if let Some((_, (_, evicted_bytes, _))) = blobs.pop_back() {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            }
            self.blobs = Some(rebuild_clru_with_capacity(blobs, cap));
        } else {
            self.blobs = Some(CLruCache::new(cap));
        }
        if let Some(mut raw) = self.raw_lines.take() {
            while raw.len() > capacity {
                if let Some((_, (_, evicted_bytes, _))) = raw.pop_back() {
                    self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
                } else {
                    break;
                }
            }
            self.raw_lines = Some(rebuild_clru_with_capacity(raw, cap));
        } else {
            self.raw_lines = Some(CLruCache::new(cap));
        }
        if let Some(oid_cap) = NonZeroUsize::new(capacity.saturating_mul(4)) {
            self.commit_blob_oids = Some(match self.commit_blob_oids.take() {
                Some(map) => rebuild_clru_with_capacity(map, oid_cap),
                None => CLruCache::new(oid_cap),
            });
        }
        self.evict_for_bytes(0);
    }

    fn clear(&mut self) {
        if let Some(ref mut blobs) = self.blobs {
            blobs.clear();
        }
        if let Some(ref mut raw) = self.raw_lines {
            raw.clear();
        }
        if let Some(ref mut map) = self.commit_blob_oids {
            map.clear();
        }
        self.used_bytes = 0;
    }
}

/// Unified Git LRU cache holding diffs, trees, blobs, raw blob lines, and blames with fine-grained per-domain locks.
#[derive(Debug)]
pub struct GitLruCache {
    diffs: Mutex<ByteBudgetedLru<ObjectId, Arc<CommitDiff>>>,
    trees: Mutex<ByteBudgetedLru<TreeCacheKey, Arc<TreeListing>>>,
    blob_store: Mutex<SharedBlobCache>,
    blames: Mutex<ByteBudgetedLru<TreeCacheKey, Arc<BlameResult>>>,
}

impl Default for GitLruCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Git engine and LRU cache sizing derived from [`MemoryProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GitMemoryBudget {
    /// Foreground `gix` decoded-object cache limit in bytes.
    pub object_cache_bytes: usize,
    /// Foreground `gix` pack delta-base cache limit in bytes.
    pub delta_pack_cache_bytes: usize,
    /// Per-worker pooled `gix` decoded-object cache limit in bytes.
    pub worker_object_cache_bytes: usize,
    /// Per-worker pooled `gix` pack delta-base cache limit in bytes.
    pub worker_delta_pack_cache_bytes: usize,
    /// Entry capacity for `GitLruCache` commit diffs.
    pub diff_cache_capacity: usize,
    /// Byte budget for `GitLruCache` commit diffs.
    pub diff_cache_byte_budget: usize,
    /// Entry capacity for `GitLruCache` tree listings.
    pub tree_cache_capacity: usize,
    /// Byte budget for `GitLruCache` tree listings.
    pub tree_cache_byte_budget: usize,
    /// Entry capacity for `GitLruCache` decoded blobs and raw lines.
    pub blob_cache_capacity: usize,
    /// Byte budget for `GitLruCache` decoded blobs and raw lines.
    pub blob_cache_byte_budget: usize,
    /// Entry capacity for `GitLruCache` blame results (`0` disables caching in `lean`).
    pub blame_cache_capacity: usize,
    /// Byte budget for `GitLruCache` blame results.
    pub blame_cache_byte_budget: usize,
    /// Batch size for streaming commit history revwalk chunks.
    pub revwalk_chunk_size: usize,
}

impl GitMemoryBudget {
    /// Resolves Git-layer cache capacities and byte budgets for `profile`.
    #[must_use]
    pub(crate) const fn for_profile(profile: MemoryProfile) -> Self {
        match profile {
            MemoryProfile::Lean => Self {
                object_cache_bytes: 64 * 1024 * 1024,
                delta_pack_cache_bytes: 32 * 1024 * 1024,
                worker_object_cache_bytes: 16 * 1024 * 1024,
                worker_delta_pack_cache_bytes: 16 * 1024 * 1024,
                diff_cache_capacity: 64,
                diff_cache_byte_budget: 32 * 1024 * 1024,
                tree_cache_capacity: 64,
                tree_cache_byte_budget: 16 * 1024 * 1024,
                blob_cache_capacity: 32,
                blob_cache_byte_budget: 64 * 1024 * 1024,
                blame_cache_capacity: 0,
                blame_cache_byte_budget: 0,
                revwalk_chunk_size: 250,
            },
            MemoryProfile::Balanced => Self {
                object_cache_bytes: 256 * 1024 * 1024,
                delta_pack_cache_bytes: 256 * 1024 * 1024,
                worker_object_cache_bytes: 64 * 1024 * 1024,
                worker_delta_pack_cache_bytes: 64 * 1024 * 1024,
                diff_cache_capacity: 512,
                diff_cache_byte_budget: 128 * 1024 * 1024,
                tree_cache_capacity: 512,
                tree_cache_byte_budget: 64 * 1024 * 1024,
                blob_cache_capacity: 256,
                blob_cache_byte_budget: 128 * 1024 * 1024,
                blame_cache_capacity: 32,
                blame_cache_byte_budget: 64 * 1024 * 1024,
                revwalk_chunk_size: 512,
            },
            MemoryProfile::Greedy => Self {
                object_cache_bytes: 1024 * 1024 * 1024,
                delta_pack_cache_bytes: 1024 * 1024 * 1024,
                worker_object_cache_bytes: 128 * 1024 * 1024,
                worker_delta_pack_cache_bytes: 128 * 1024 * 1024,
                diff_cache_capacity: 2048,
                diff_cache_byte_budget: 512 * 1024 * 1024,
                tree_cache_capacity: 2048,
                tree_cache_byte_budget: 128 * 1024 * 1024,
                blob_cache_capacity: 512,
                blob_cache_byte_budget: 256 * 1024 * 1024,
                blame_cache_capacity: 128,
                blame_cache_byte_budget: 256 * 1024 * 1024,
                revwalk_chunk_size: 512,
            },
        }
    }
}

impl GitLruCache {
    /// Creates a new `GitLruCache` initialized with baseline capacities (`DEFAULT_*_CACHE_CAPACITY`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_profile(MemoryProfile::Lean)
    }

    /// Creates a new `GitLruCache` sized according to `profile`.
    #[must_use]
    pub fn with_profile(profile: MemoryProfile) -> Self {
        let budget = GitMemoryBudget::for_profile(profile);
        Self {
            diffs: Mutex::new(ByteBudgetedLru::new(
                budget.diff_cache_capacity,
                budget.diff_cache_byte_budget,
            )),
            trees: Mutex::new(ByteBudgetedLru::new(
                budget.tree_cache_capacity,
                budget.tree_cache_byte_budget,
            )),
            blob_store: Mutex::new(SharedBlobCache::new(
                budget.blob_cache_capacity,
                budget.blob_cache_byte_budget,
            )),
            blames: Mutex::new(ByteBudgetedLru::new(
                budget.blame_cache_capacity,
                budget.blame_cache_byte_budget,
            )),
        }
    }

    /// Reconfigures capacities and byte budgets in-place for a new [`MemoryProfile`].
    pub fn reconfigure(&self, profile: MemoryProfile) {
        let budget = GitMemoryBudget::for_profile(profile);
        self.diffs
            .lock()
            .reconfigure(budget.diff_cache_capacity, budget.diff_cache_byte_budget);
        self.trees
            .lock()
            .reconfigure(budget.tree_cache_capacity, budget.tree_cache_byte_budget);
        self.blob_store
            .lock()
            .reconfigure(budget.blob_cache_capacity, budget.blob_cache_byte_budget);
        self.blames
            .lock()
            .reconfigure(budget.blame_cache_capacity, budget.blame_cache_byte_budget);
    }

    /// Retrieves a cached `CommitDiff` if available.
    pub fn get_diff(&self, id: &ObjectId) -> Option<Arc<CommitDiff>> {
        self.diffs.lock().get(id)
    }

    /// Inserts a `CommitDiff` into the cache.
    pub fn insert_diff(&self, id: ObjectId, diff: Arc<CommitDiff>) {
        let bytes = approx_diff_bytes(&diff);
        self.diffs.lock().put(id, diff, bytes);
    }

    /// Retrieves a cached `TreeListing` if available without allocating a heap string for `path`.
    pub fn get_tree(&self, commit_oid: &ObjectId, path: &str) -> Option<Arc<TreeListing>> {
        let lookup = (commit_oid, path);
        self.trees.lock().get(&lookup as &dyn TreeKey)
    }

    /// Inserts a `TreeListing` into the cache.
    pub fn insert_tree(&self, commit_oid: ObjectId, path: &str, tree: Arc<TreeListing>) {
        let bytes = approx_tree_bytes(&tree);
        self.trees
            .lock()
            .put(TreeCacheKey(commit_oid, Box::from(path)), tree, bytes);
    }

    /// Retrieves a cached `BlobContent` if available.
    pub fn get_blob(&self, oid: &ObjectId) -> Option<Arc<BlobContent>> {
        self.blob_store.lock().get_blob(oid)
    }

    /// Inserts a `BlobContent` into the shared blob cache.
    pub fn insert_blob(&self, oid: ObjectId, blob: Arc<BlobContent>) {
        let bytes = approx_blob_bytes(&blob);
        self.blob_store.lock().put_blob(oid, blob, bytes);
    }

    /// Retrieves cached sanitized blob lines (`Arc<[Arc<str>]>`) used for diff context expansion.
    pub fn get_raw_blob_lines(&self, oid: &ObjectId) -> Option<Arc<[Arc<str>]>> {
        self.blob_store.lock().get_raw_lines(oid)
    }

    /// Inserts sanitized blob lines (`Arc<[Arc<str>]>`) into the shared blob cache.
    pub fn insert_raw_blob_lines(&self, oid: ObjectId, lines: Arc<[Arc<str>]>) {
        let bytes = approx_raw_lines_bytes(&lines);
        self.blob_store.lock().put_raw_lines(oid, lines, bytes);
    }

    /// Retrieves a cached blob OID resolved for `(commit_oid, path)`.
    pub fn get_commit_blob_oid(&self, commit_oid: &ObjectId, path: &str) -> Option<ObjectId> {
        self.blob_store.lock().get_commit_blob_oid(commit_oid, path)
    }

    /// Records the resolved blob OID for `(commit_oid, path)`.
    pub fn insert_commit_blob_oid(&self, commit_oid: ObjectId, path: &str, blob_oid: ObjectId) {
        self.blob_store
            .lock()
            .put_commit_blob_oid(commit_oid, path, blob_oid);
    }

    /// Retrieves a cached `BlameResult` if available without allocating a heap string for `path`.
    pub fn get_blame(&self, commit_oid: &ObjectId, path: &str) -> Option<Arc<BlameResult>> {
        let lookup = (commit_oid, path);
        self.blames.lock().get(&lookup as &dyn TreeKey)
    }

    /// Inserts a `BlameResult` into the cache.
    pub fn insert_blame(&self, commit_oid: ObjectId, path: &str, blame: Arc<BlameResult>) {
        let bytes = approx_blame_bytes(&blame);
        self.blames
            .lock()
            .put(TreeCacheKey(commit_oid, Box::from(path)), blame, bytes);
    }

    /// Clears worktree-dependent caches while preserving content-addressed diffs, trees, blobs, and blames.
    pub fn purge_worktree(&self) {
        // Content-addressed items are preserved across worktree updates.
    }

    /// Clears all cached items unconditionally.
    pub fn clear(&self) {
        self.diffs.lock().clear();
        self.trees.lock().clear();
        self.blob_store.lock().clear();
        self.blames.lock().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(byte: u8) -> ObjectId {
        ObjectId::from_bytes_or_panic(&[byte; 20])
    }

    fn blob(text: &str) -> Arc<BlobContent> {
        Arc::new(BlobContent {
            oid: oid(0),
            path: text.to_string(),
            size: text.len(),
            is_binary: false,
            lines: vec![text.to_string()].into(),
        })
    }

    /// The blob cache must evict strictly by recency of *access*, not of
    /// insertion: re-reading an entry has to protect it from the next eviction.
    #[test]
    fn test_cache_evicts_least_recently_used_entry() {
        let cache = GitLruCache::new();
        let cap = GitMemoryBudget::for_profile(MemoryProfile::Lean).blob_cache_capacity;

        for i in 0..cap {
            cache.insert_blob(oid(u8::try_from(i).unwrap()), blob("x"));
        }

        // Touch the oldest entry so the second-oldest becomes the LRU victim.
        assert!(cache.get_blob(&oid(0)).is_some());

        let overflow = u8::try_from(cap).unwrap();
        cache.insert_blob(oid(overflow), blob("new"));

        assert!(
            cache.get_blob(&oid(0)).is_some(),
            "recently read entry was evicted"
        );
        assert!(
            cache.get_blob(&oid(1)).is_none(),
            "least recently used entry survived"
        );
        assert!(cache.get_blob(&oid(overflow)).is_some());
    }

    /// Re-inserting an existing key must update it in place rather than
    /// consuming another capacity slot.
    #[test]
    fn test_cache_reinsert_updates_in_place() {
        let cache = GitLruCache::new();
        let id = oid(7);

        cache.insert_blob(id, blob("first"));
        cache.insert_blob(id, blob("second"));

        let cached = cache.get_blob(&id).expect("entry present");
        assert_eq!(cached.path, "second");
    }

    /// Tree listings are keyed by both commit and path, so the same path under
    /// two different commits must not alias.
    #[test]
    fn test_tree_cache_is_keyed_by_commit_and_path() {
        let cache = GitLruCache::new();
        let listing = |name: &str| {
            Arc::new(TreeListing {
                commit_oid: oid(0),
                path: name.to_string(),
                parent_path: None,
                entries: Vec::new(),
            })
        };

        cache.insert_tree(oid(1), "src", listing("a"));
        cache.insert_tree(oid(2), "src", listing("b"));

        assert_eq!(cache.get_tree(&oid(1), "src").unwrap().path, "a");
        assert_eq!(cache.get_tree(&oid(2), "src").unwrap().path, "b");
        assert!(cache.get_tree(&oid(1), "docs").is_none());
    }

    #[test]
    fn test_git_lru_cache_content_addressed_persistence_and_clear() {
        let cache = GitLruCache::new();
        let oid1 = ObjectId::empty_tree(gix::hash::Kind::Sha1);

        let diff = Arc::new(CommitDiff {
            is_shallow: false,
            commit_id: oid1,
            parent_ids: Vec::new(),
            author_name: Arc::from("Alice"),
            author_email: Arc::from("alice@example.com"),
            author_date: "2026-09-14".to_string(),
            committer_name: Arc::from("Alice"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "2026-09-14".to_string(),
            title: Arc::from("Initial commit"),
            body: None,
            files: Vec::new(),
            stats: crate::diff::DiffSummaryStats::default(),
            synthetic_kind: None,
        });

        cache.insert_diff(oid1, diff.clone());
        assert!(cache.get_diff(&oid1).is_some());

        // Explicit clear must wipe entries
        cache.clear();
        assert!(cache.get_diff(&oid1).is_none());
    }

    #[test]
    fn test_git_memory_budget_monotonicity() {
        let lean = GitMemoryBudget::for_profile(MemoryProfile::Lean);
        let bal = GitMemoryBudget::for_profile(MemoryProfile::Balanced);
        let greedy = GitMemoryBudget::for_profile(MemoryProfile::Greedy);

        assert_eq!(lean.blame_cache_capacity, 0);
        assert!(lean.diff_cache_capacity > 0);
        assert!(lean.object_cache_bytes <= bal.object_cache_bytes);
        assert!(bal.object_cache_bytes <= greedy.object_cache_bytes);
        assert!(lean.delta_pack_cache_bytes <= bal.delta_pack_cache_bytes);
        assert!(bal.delta_pack_cache_bytes <= greedy.delta_pack_cache_bytes);
        assert!(lean.worker_object_cache_bytes <= bal.worker_object_cache_bytes);
        assert!(bal.worker_object_cache_bytes <= greedy.worker_object_cache_bytes);
        assert!(lean.worker_delta_pack_cache_bytes <= bal.worker_delta_pack_cache_bytes);
        assert!(bal.worker_delta_pack_cache_bytes <= greedy.worker_delta_pack_cache_bytes);
        assert!(lean.diff_cache_capacity <= bal.diff_cache_capacity);
        assert!(bal.diff_cache_capacity <= greedy.diff_cache_capacity);
        assert!(lean.diff_cache_byte_budget <= bal.diff_cache_byte_budget);
        assert!(bal.diff_cache_byte_budget <= greedy.diff_cache_byte_budget);
        assert!(lean.tree_cache_capacity <= bal.tree_cache_capacity);
        assert!(bal.tree_cache_capacity <= greedy.tree_cache_capacity);
        assert!(lean.tree_cache_byte_budget <= bal.tree_cache_byte_budget);
        assert!(bal.tree_cache_byte_budget <= greedy.tree_cache_byte_budget);
        assert!(lean.blob_cache_capacity <= bal.blob_cache_capacity);
        assert!(bal.blob_cache_capacity <= greedy.blob_cache_capacity);
        assert!(lean.blob_cache_byte_budget <= bal.blob_cache_byte_budget);
        assert!(bal.blob_cache_byte_budget <= greedy.blob_cache_byte_budget);
        assert!(lean.blame_cache_capacity <= bal.blame_cache_capacity);
        assert!(bal.blame_cache_capacity <= greedy.blame_cache_capacity);
        assert!(lean.blame_cache_byte_budget <= bal.blame_cache_byte_budget);
        assert!(bal.blame_cache_byte_budget <= greedy.blame_cache_byte_budget);
        assert!(lean.revwalk_chunk_size <= bal.revwalk_chunk_size);
        assert!(bal.revwalk_chunk_size <= greedy.revwalk_chunk_size);
    }

    #[test]
    fn test_blame_byte_accounting_includes_long_line_content_and_dedups_commits() {
        let commit_a = oid(1);
        let shared_author: Arc<str> = Arc::from("Alice Developer");
        let shared_short: Arc<str> = Arc::from("0101010");
        let shared_date: Arc<str> = Arc::from("2026-09-14");
        let shared_summary: Arc<str> = Arc::from("Long commit summary");
        let big_line = "x".repeat(100_000);

        let blame = BlameResult {
            commit_id: commit_a,
            path: "bundle.min.js".to_string(),
            is_binary: false,
            lines: (1..=10)
                .map(|line_number| crate::blame::BlameLine {
                    line_number,
                    commit_id: commit_a,
                    short_commit_id: Arc::clone(&shared_short),
                    author: Arc::clone(&shared_author),
                    author_date: Arc::clone(&shared_date),
                    summary: Arc::clone(&shared_summary),
                    content: big_line.clone(),
                    is_hunk_start: line_number == 1,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: line_number,
                })
                .collect(),
        };

        let accounted = approx_blame_bytes(&blame);
        assert!(
            accounted >= 1_000_000,
            "10 x 100 KB blame lines must account for >= 1 MB, got {accounted}"
        );
    }

    #[test]
    fn test_shared_blob_budget_evicts_across_blobs_and_raw_lines() {
        let mut store = SharedBlobCache::new(16, 1024);
        let b1 = blob(&"a".repeat(400));
        let b1_bytes = approx_blob_bytes(&b1);
        store.put_blob(oid(1), b1, b1_bytes);
        assert!(store.used_bytes <= 1024);

        let r1: Arc<[Arc<str>]> = Arc::from([Arc::from("b".repeat(400))]);
        let r1_bytes = approx_raw_lines_bytes(&r1);
        store.put_raw_lines(oid(2), r1, r1_bytes);
        assert!(store.used_bytes <= 1024);
        assert!(
            store.get_blob(&oid(1)).is_none() || store.used_bytes <= 1024,
            "combined blob + raw_lines usage must stay within shared max_bytes"
        );

        // Insert another large raw_lines entry to force cross-domain eviction of oid(1)
        let r2: Arc<[Arc<str>]> = Arc::from([Arc::from("c".repeat(450))]);
        let r2_bytes = approx_raw_lines_bytes(&r2);
        store.put_raw_lines(oid(3), r2, r2_bytes);
        assert!(
            store.used_bytes <= 1024,
            "shared blob store exceeded max_bytes: {}",
            store.used_bytes
        );
        assert!(
            store.get_blob(&oid(1)).is_none(),
            "oldest blob entry must be evicted when raw_lines consumes the shared budget"
        );
    }

    #[test]
    fn test_approx_blob_bytes_handles_usize_max_and_binary_without_overflow_or_eviction() {
        let mut store = SharedBlobCache::new(16, 4096);
        let text = blob(&"x".repeat(500));
        store.put_blob(oid(1), Arc::clone(&text), approx_blob_bytes(&text));

        // Simulate a crafted/huge binary blob whose declared `size` is `usize::MAX`
        // while its in-memory `lines` buffer holds only a short placeholder.
        let huge_binary = Arc::new(BlobContent {
            oid: oid(2),
            path: "huge.bin".to_string(),
            size: usize::MAX,
            is_binary: true,
            lines: tigrs_core::LineBuffer::from(vec!["[File exceeds 50 MB display limit]".into()]),
        });
        let huge_bytes = approx_blob_bytes(&huge_binary);
        assert!(
            huge_bytes < 1024,
            "approx_blob_bytes must charge actual LineBuffer footprint, not declared size; got {huge_bytes}"
        );
        store.put_blob(oid(2), huge_binary, huge_bytes);
        assert!(
            store.get_blob(&oid(1)).is_some(),
            "inserting a placeholder binary blob must not spuriously evict cached text blobs"
        );
    }

    #[test]
    fn test_byte_budgeted_lru_eviction_oversized_update_and_reconfigure() {
        let mut lru: ByteBudgetedLru<u32, &'static str> = ByteBudgetedLru::new(10, 100);
        lru.put(1, "a", 40);
        lru.put(2, "b", 40);
        assert_eq!(lru.used_bytes, 80);

        // Oversized entry (> max_bytes) is rejected without evicting existing keys.
        lru.put(3, "huge", 150);
        assert_eq!(lru.get(&1), Some("a"));
        assert_eq!(lru.get(&2), Some("b"));
        assert_eq!(lru.get(&3), None);
        assert_eq!(lru.used_bytes, 80);

        // Updating an existing key with an oversized entry removes the old entry cleanly.
        lru.put(2, "too_big", 150);
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.used_bytes, 40);

        // Re-insert keys 2 and 3; inserting 4 (40 bytes) must evict LRU key 1 to stay <= 100 bytes.
        lru.put(2, "b2", 30);
        lru.put(3, "c", 30);
        assert_eq!(lru.used_bytes, 100);
        let _ = lru.get(&1); // touch 1 so 2 becomes LRU
        lru.put(4, "d", 40);
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.get(&1), Some("a"));
        assert_eq!(lru.get(&4), Some("d"));
        assert!(lru.used_bytes <= 100);

        // Shrinking max_bytes via reconfigure evicts tail entries to meet the new byte cap,
        // and growing/equal-capacity reconfigure after evictions preserves LRU order without panicking.
        lru.reconfigure(10, 50);
        assert!(lru.used_bytes <= 50);
        assert_eq!(lru.get(&4), Some("d"));

        // Grow capacity on a fragmented cache (regression for clru 0.6.3 `resize` panic).
        lru.reconfigure(20, 200);
        assert_eq!(lru.get(&4), Some("d"));
        lru.put(10, "older", 20);
        lru.put(11, "newer", 20);
        // Reconfigure again at equal capacity after an update/pop hole to verify LRU order persists.
        lru.put(10, "older_v2", 20);
        lru.reconfigure(20, 200);
        assert_eq!(lru.get(&4), Some("d"));
        assert_eq!(lru.get(&11), Some("newer"));
        assert_eq!(lru.get(&10), Some("older_v2"));
        // Verify LRU order survived reconfigure: shrinking to capacity 2 keeps 10 and 11, evicting 4.
        lru.reconfigure(2, 200);
        assert_eq!(lru.get(&4), None);
        assert_eq!(lru.get(&11), Some("newer"));
        assert_eq!(lru.get(&10), Some("older_v2"));

        // Reconfigure to capacity 0 disables cache; re-enabling starts fresh.
        lru.reconfigure(0, 100);
        assert_eq!(lru.used_bytes, 0);
        assert_eq!(lru.get(&4), None);
        lru.put(5, "ignored", 10);
        assert_eq!(lru.get(&5), None);

        lru.reconfigure(4, 100);
        lru.put(5, "active", 10);
        assert_eq!(lru.get(&5), Some("active"));
        assert_eq!(lru.used_bytes, 10);
    }

    #[test]
    fn test_shared_blob_cache_cross_domain_recency_and_reconfigure() {
        let mut store = SharedBlobCache::new(4, 1200);
        let b1 = blob(&"a".repeat(200));
        let b1_bytes = approx_blob_bytes(&b1); // ~537 bytes
        store.put_blob(oid(1), b1, b1_bytes);

        let r1: Arc<[Arc<str>]> = Arc::from([Arc::from("b".repeat(200))]);
        let r1_bytes = approx_raw_lines_bytes(&r1); // ~296 bytes
        store.put_raw_lines(oid(2), r1, r1_bytes);
        assert!(store.used_bytes <= 1200);

        // Touch b1 so r1 becomes older across the shared tick clock.
        assert!(store.get_blob(&oid(1)).is_some());

        // Inserting another ~537-byte blob exceeds 1200 bytes and must evict older r1, keeping b1.
        let b2 = blob(&"c".repeat(200));
        let b2_bytes = approx_blob_bytes(&b2);
        store.put_blob(oid(3), b2, b2_bytes);
        assert!(store.get_blob(&oid(1)).is_some());
        assert!(store.get_raw_lines(&oid(2)).is_none());
        assert!(store.get_blob(&oid(3)).is_some());

        // Commit-blob-OID map works and survives grow/shrink reconfigure on fragmented caches.
        store.put_commit_blob_oid(oid(10), "src/lib.rs", oid(1));
        assert_eq!(
            store.get_commit_blob_oid(&oid(10), "src/lib.rs"),
            Some(oid(1))
        );

        // Growing after eviction must not panic (clru 0.6.3 `resize` regression).
        store.reconfigure(8, 2400);
        assert!(store.get_blob(&oid(1)).is_some());
        assert!(store.get_blob(&oid(3)).is_some());

        store.reconfigure(1, 600);
        assert!(store.used_bytes <= 600);
        assert!(store.get_blob(&oid(3)).is_some());

        store.reconfigure(0, 0);
        assert_eq!(store.used_bytes, 0);
        assert!(store.get_blob(&oid(3)).is_none());
        assert!(store.get_commit_blob_oid(&oid(10), "src/lib.rs").is_none());

        store.reconfigure(4, 1024);
        store.put_commit_blob_oid(oid(10), "src/lib.rs", oid(9));
        assert_eq!(
            store.get_commit_blob_oid(&oid(10), "src/lib.rs"),
            Some(oid(9))
        );
    }

    #[test]
    fn test_git_lru_cache_profiles_reconfigure_blame_and_purge_worktree() {
        let cache = GitLruCache::default(); // Lean: blame disabled (capacity 0)
        let blame = Arc::new(BlameResult {
            commit_id: oid(1),
            path: "a.rs".to_string(),
            is_binary: false,
            lines: Vec::new(),
        });

        cache.insert_blame(oid(1), "a.rs", Arc::clone(&blame));
        assert!(
            cache.get_blame(&oid(1), "a.rs").is_none(),
            "Lean profile disables blame cache"
        );

        // Switching to Balanced enables blame caching.
        cache.reconfigure(MemoryProfile::Balanced);
        cache.insert_blame(oid(1), "a.rs", Arc::clone(&blame));
        assert!(cache.get_blame(&oid(1), "a.rs").is_some());

        cache.insert_raw_blob_lines(oid(2), Arc::from([Arc::from("line 1")]));
        cache.insert_commit_blob_oid(oid(1), "a.rs", oid(2));
        assert_eq!(cache.get_raw_blob_lines(&oid(2)).unwrap().len(), 1);
        assert_eq!(cache.get_commit_blob_oid(&oid(1), "a.rs"), Some(oid(2)));

        // purge_worktree preserves content-addressed entries.
        cache.purge_worktree();
        assert!(cache.get_blame(&oid(1), "a.rs").is_some());
        assert!(cache.get_raw_blob_lines(&oid(2)).is_some());

        // Switching back to Lean drops blame cache while preserving blob/raw_lines.
        cache.reconfigure(MemoryProfile::Lean);
        assert!(cache.get_blame(&oid(1), "a.rs").is_none());
        assert!(cache.get_raw_blob_lines(&oid(2)).is_some());

        // clear() wipes all domains.
        cache.clear();
        assert!(cache.get_raw_blob_lines(&oid(2)).is_none());
        assert!(cache.get_commit_blob_oid(&oid(1), "a.rs").is_none());
    }
}
