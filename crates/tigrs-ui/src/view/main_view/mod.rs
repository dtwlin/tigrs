// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Main commit log view with virtual scrolling and column layout.

mod highlight_meta;
mod render;
#[cfg(test)]
mod tests;

pub use highlight_meta::{
    AuthorEntry, CommitHighlightMeta, FLAG_HAS_ISSUE_REF, FLAG_IS_ME, FLAG_REACHABLE_FROM_HEAD,
    FLAG_UNMERGED, FLAG_UNPUSHED, SubjectRuleKind, classify_subject, conventional_prefix_len,
    date_heat_bucket, fnv1a_author_hash,
};

use crate::canvas::{Canvas, Color, RenderContext};
use crate::graph::{CompactGraphRow, GraphRowBuilder};
use crate::view::ViewportCursor;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tigrs_git::{CommitSummary, ObjectId, RefEntry, RefKind};

/// History size above which the loading header reports a percentage instead of
/// an exact commit count.
///
/// A small history streams in faster than the eye can follow, so a running
/// count is both readable and informative there. Past this point the count is
/// just a blur of digits, and "how far along am I" is the only question worth
/// answering.
pub const LARGE_HISTORY_THRESHOLD: usize = 10_000;

/// Sentinel stored in [`MainView`]'s shared total meaning "not counted yet".
const TOTAL_UNKNOWN: usize = 0;

/// Category of an uncommitted-changes row shown above the commit history.
///
/// Ordering of the variants matches the top-to-bottom display order used by
/// upstream Tig: untracked, then unstaged, then staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangesKind {
    /// Files present in the worktree but not tracked by Git.
    Untracked,
    /// Tracked files modified in the worktree but not staged.
    Unstaged,
    /// Changes staged in the index, ready to be committed.
    Staged,
}

impl ChangesKind {
    /// Returns the row title, matching upstream Tig's wording.
    #[inline]
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Untracked => "Untracked changes",
            Self::Unstaged => "Unstaged changes",
            Self::Staged => "Staged changes",
        }
    }

    /// Returns the corresponding [`tigrs_git::SyntheticDiffKind`] for this section row.
    #[inline]
    #[must_use]
    pub const fn to_synthetic_diff_kind(self) -> tigrs_git::SyntheticDiffKind {
        match self {
            Self::Untracked => tigrs_git::SyntheticDiffKind::UntrackedSection,
            Self::Unstaged => tigrs_git::SyntheticDiffKind::UnstagedSection,
            Self::Staged => tigrs_git::SyntheticDiffKind::StagedSection,
        }
    }
}

/// A synthetic main-view row summarizing one category of uncommitted changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangesRow {
    /// Which category of changes this row represents.
    pub kind: ChangesKind,
    /// Number of files in this category (always greater than zero for displayed rows).
    pub file_count: usize,
}

impl ChangesRow {
    /// Creates a changes row for `kind` covering `file_count` files.
    #[inline]
    #[must_use]
    pub fn new(kind: ChangesKind, file_count: usize) -> Self {
        Self { kind, file_count }
    }
}

/// A single logical row of the main view: either a synthetic changes row or a commit.
#[derive(Clone, Copy, Debug)]
pub enum MainRow<'a> {
    /// An uncommitted-changes row rendered above the commit history.
    Changes(&'a ChangesRow),
    /// A commit from the revision walk.
    Commit(&'a CommitSummary),
}

/// Stable identity of the selected row, captured before the changes prefix is
/// replaced so the cursor can be re-derived against the new row indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectionAnchor {
    /// The cursor was on the changes row of this kind.
    Changes(ChangesKind),
    /// The cursor was on the commit at this index into `commits`.
    Commit(usize),
}

/// Extracts a 64-bit hash from a cryptographic Git `ObjectId`.
#[inline]
fn oid_hash64(id: &ObjectId) -> u64 {
    let bytes = id.as_bytes();
    let mut buf = [0u8; 8];
    let len = bytes.len().min(8);
    buf[..len].copy_from_slice(&bytes[..len]);
    u64::from_ne_bytes(buf)
}

/// Checks whether a commit `ObjectId` matches a hex prefix string with zero heap allocation.
#[inline]
fn oid_matches_hex_prefix(oid: &ObjectId, hex_prefix: &str) -> bool {
    let bytes = oid.as_bytes();
    if hex_prefix.is_empty() || hex_prefix.len() > bytes.len() * 2 {
        return false;
    }
    for (i, ch) in hex_prefix.bytes().enumerate() {
        let nibble = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => return false,
        };
        let byte = bytes[i / 2];
        let target_nibble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0F };
        if nibble != target_nibble {
            return false;
        }
    }
    true
}

/// State and layout coordinator for the main commit view.
#[allow(clippy::struct_excessive_bools)]
pub struct MainView {
    /// Synthetic uncommitted-changes rows rendered *before* [`Self::commits`].
    ///
    /// Kept separate from `commits` so that `graph_rows` remains positionally
    /// index-aligned with `commits`; display indices are mapped through
    /// [`MainView::row`] and [`MainView::commit_index`].
    changes: Vec<ChangesRow>,
    commits: Vec<CommitSummary>,
    /// Compact 8-byte per-commit highlight metadata side-table aligned 1:1 with `commits`.
    highlight_meta: Vec<CommitHighlightMeta>,
    /// Interned author table indexed by `CommitHighlightMeta::author_id`.
    authors: Vec<AuthorEntry>,
    /// Fast lookup from author name to interned `author_id`.
    author_lookup: HashMap<Arc<str>, u32>,
    /// Current user name for `"me"` commit detection (`P3`).
    current_user_name: String,
    /// Current user email for `"me"` commit detection (`P3`).
    current_user_email: String,
    /// Explicit or ref-inferred `HEAD` commit ID (`P5`).
    head_commit_id: Option<ObjectId>,
    /// Explicit or ref-inferred upstream tracking commit ID (`P6`).
    upstream_commit_id: Option<ObjectId>,
    /// Rolling frontier of commit IDs reachable from `HEAD` (`P5`).
    reachable_frontier: std::collections::HashSet<ObjectId>,
    /// Set of commit IDs reachable from `upstream_commit_id` (`P6`).
    upstream_reachable: std::collections::HashSet<ObjectId>,
    /// Whether `HEAD` reachability was explicitly configured (`set_head_and_upstream` or multi-branch refs).
    has_explicit_reachability: bool,
    /// True when `set_head_and_upstream` explicitly pinned `head_commit_id`/`upstream_commit_id`.
    explicit_head_and_upstream: bool,
    /// True when `upstream_commit_id` was configured before that commit streamed in, so
    /// earlier commits still need a BFS recompute once `upstream_commit_id` arrives or streaming finishes.
    upstream_flags_pending: bool,
    /// Cached ancestry lineage commit indices `(cursor_commit_idx, total_commits, lineage_set)` for `P2`.
    ancestry_cache: std::cell::RefCell<Option<(usize, usize, std::collections::HashSet<usize>)>>,
    /// Index-only hash table storing 4-byte `u32` indices into `commits` (`Phase A Item A3`).
    /// Achieves O(1) commit lookups without duplicating 20-byte `ObjectId` keys (~40 MB saved).
    commit_index_by_id: hashbrown::HashTable<u32>,
    /// 65,536-bucket head indices (`u32::MAX` = empty) keyed by the upper 16 bits (first 4 hex nibbles)
    /// of each commit OID for $O(1)$ [`MainView::unique_prefix_len`] lookup.
    prefix16_heads: Box<[u32]>,
    /// Intrusive next-commit index chain aligned 1:1 with `commits` for 16-bit OID prefix buckets.
    prefix16_next: Vec<u32>,
    graph_rows: Vec<CompactGraphRow>,
    graph_builder: GraphRowBuilder,
    ref_badges: HashMap<ObjectId, Vec<(String, Color)>>,
    /// Raw ref names per commit preserved even when co-located local+remote badges are merged (`P8`).
    raw_ref_names: HashMap<ObjectId, Vec<String>>,
    /// Selection cursor and vertical scroll viewport.
    nav: ViewportCursor,
    branch_name: String,
    is_loading: bool,
    /// Total commits the walk is expected to yield, or [`TOTAL_UNKNOWN`].
    ///
    /// Counting the history is far too slow to block the first frame on, so the
    /// total is filled in by a background thread through the handle returned by
    /// [`MainView::total_commits_handle`]. Shared rather than sent over a
    /// channel because it is write-once, read-during-render state that no other
    /// part of the app needs to react to.
    total_commits: Arc<AtomicUsize>,
    now_secs: i64,
    /// Optional `(0-based target line, initial visible_height)` from CLI `+N`, applied once enough rows stream in.
    initial_target_line: Option<(usize, usize)>,
}

impl MainView {
    /// Creates a new main view with the specified active branch name.
    pub fn new(branch_name: String) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);

        let current_user_name = std::env::var("GIT_AUTHOR_NAME").unwrap_or_default();
        let current_user_email = std::env::var("GIT_AUTHOR_EMAIL").unwrap_or_default();

        Self {
            changes: Vec::new(),
            commits: Vec::with_capacity(1024),
            highlight_meta: Vec::with_capacity(1024),
            authors: Vec::with_capacity(64),
            author_lookup: HashMap::with_capacity(64),
            current_user_name,
            current_user_email,
            head_commit_id: None,
            upstream_commit_id: None,
            reachable_frontier: std::collections::HashSet::new(),
            upstream_reachable: std::collections::HashSet::new(),
            has_explicit_reachability: false,
            explicit_head_and_upstream: false,
            upstream_flags_pending: false,
            ancestry_cache: std::cell::RefCell::new(None),
            commit_index_by_id: hashbrown::HashTable::with_capacity(1024),
            prefix16_heads: vec![u32::MAX; 65_536].into_boxed_slice(),
            prefix16_next: Vec::with_capacity(1024),
            graph_rows: Vec::with_capacity(1024),
            graph_builder: GraphRowBuilder::new(),
            ref_badges: HashMap::new(),
            raw_ref_names: HashMap::new(),
            nav: ViewportCursor::new(),
            branch_name,
            is_loading: true,
            total_commits: Arc::new(AtomicUsize::new(TOTAL_UNKNOWN)),
            now_secs: now,
            initial_target_line: None,
        }
    }

    /// Sets a 0-based initial target line (from CLI `+N`), jumped to once enough commits stream in.
    pub fn set_initial_target_line(&mut self, line: usize) {
        self.set_initial_target_line_with_height(line, 24);
    }

    /// Sets a 0-based initial target line (from CLI `+N`) with the terminal's initial visible height.
    pub fn set_initial_target_line_with_height(&mut self, line: usize, visible_height: usize) {
        self.initial_target_line = Some((line, visible_height.max(1)));
    }

    /// Refreshes the cached wall-clock timestamp used for relative dates and uncommitted change rows.
    pub fn refresh_now(&mut self) {
        self.now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(self.now_secs, |d| d.as_secs() as i64);
    }

    /// Returns the displayed branch or revision title.
    #[must_use]
    pub fn branch_name(&self) -> &str {
        &self.branch_name
    }

    /// Returns `true` while the main view is still streaming commits from a background revwalk.
    #[must_use]
    pub const fn is_loading(&self) -> bool {
        self.is_loading
    }

    /// Updates the displayed branch or revision title (e.g. after `R` refresh or `git checkout`).
    pub fn set_branch_name(&mut self, branch_name: &str) {
        self.branch_name = tigrs_core::ansi::strip_control_chars(branch_name).into_owned();
    }

    /// Clears streamed commits, DAG graph state, and lookup indices in preparation for
    /// reloading commit history (for example after changing `commit-order`), while
    /// preserving branch title, ref badges, local changes, and author/reachability metadata.
    pub fn clear_for_reload(&mut self) {
        self.commits.clear();
        self.highlight_meta.clear();
        self.authors.clear();
        self.author_lookup.clear();
        self.ancestry_cache.borrow_mut().take();
        self.commit_index_by_id.clear();
        self.prefix16_heads.fill(u32::MAX);
        self.prefix16_next.clear();
        self.graph_rows.clear();
        self.graph_builder = GraphRowBuilder::new();
        self.nav = ViewportCursor::new();
        self.is_loading = true;
        self.total_commits = Arc::new(AtomicUsize::new(TOTAL_UNKNOWN));
        self.refresh_now();
        // Re-seed streaming reachability frontiers from retained HEAD / upstream OIDs so
        // reloaded commits compute `FLAG_REACHABLE_FROM_HEAD`, `FLAG_UNPUSHED`, and
        // `FLAG_UNMERGED` identically to the initial load.
        self.reachable_frontier.clear();
        if let Some(hid) = self.head_commit_id {
            self.reachable_frontier.insert(hid);
        }
        self.upstream_reachable.clear();
        if let Some(uid) = self.upstream_commit_id {
            self.upstream_reachable.insert(uid);
        }
        // Defer `FLAG_UNPUSHED` / `FLAG_UNMERGED` until `upstream_commit_id` actually streams in
        // (or streaming finishes), matching `recompute_reachability_and_push_status` so reloaded
        // batches never flash false `↑` badges when `upstream_commit_id` is absent or late.
        self.upstream_flags_pending = self.upstream_commit_id.is_some();
    }

    /// Configures the current Git user identity (`user.name` and `user.email`) for `"me"` commit highlighting (`P3`).
    ///
    /// Runs in $O(A + C)$ time (one pass over interned authors, then one pass over `highlight_meta`).
    pub fn set_current_user(&mut self, name: impl Into<String>, email: impl Into<String>) {
        self.current_user_name = name.into();
        self.current_user_email = email.into();
        let uname = self.current_user_name.trim();
        let uemail = self.current_user_email.trim();
        let email_prefix = uemail.split('@').next().unwrap_or("");
        for entry in &mut self.authors {
            entry.is_me = Self::matches_user(&entry.name, uname, uemail, email_prefix);
        }
        for meta in &mut self.highlight_meta {
            let is_me = self
                .authors
                .get(meta.author_id as usize)
                .is_some_and(|entry| entry.is_me);
            if is_me {
                meta.flags |= FLAG_IS_ME;
            } else {
                meta.flags &= !FLAG_IS_ME;
            }
        }
    }

    fn matches_user(author: &str, uname: &str, uemail: &str, email_prefix: &str) -> bool {
        let a = author.trim();
        if a.is_empty() {
            return false;
        }
        if !uname.is_empty() && a.eq_ignore_ascii_case(uname) {
            return true;
        }
        if !uemail.is_empty() && a.eq_ignore_ascii_case(uemail) {
            return true;
        }
        if !email_prefix.is_empty() && a.eq_ignore_ascii_case(email_prefix) {
            return true;
        }
        false
    }

    /// Configures `HEAD` and `upstream` (`origin/<branch>`) commit IDs for reachability dimming (`P5`)
    /// and push-status SHA highlighting (`P6`), recomputing flags across all loaded commits.
    pub fn set_head_and_upstream(
        &mut self,
        head_id: Option<ObjectId>,
        upstream_id: Option<ObjectId>,
    ) {
        self.head_commit_id = head_id;
        self.upstream_commit_id = upstream_id;
        self.has_explicit_reachability = head_id.is_some();
        self.explicit_head_and_upstream = head_id.is_some() || upstream_id.is_some();
        self.recompute_reachability_and_push_status();
    }

    /// Returns the compact highlight metadata for the commit at `commit_idx`.
    #[must_use]
    pub fn highlight_meta(&self, commit_idx: usize) -> Option<CommitHighlightMeta> {
        self.highlight_meta.get(commit_idx).copied()
    }

    /// Returns the interned [`AuthorEntry`] for `author_id`.
    #[must_use]
    pub fn author_entry(&self, author_id: u32) -> Option<&AuthorEntry> {
        self.authors.get(author_id as usize)
    }

    /// Computes the shortest unique hex prefix length (`4..=7`) for `oid` among loaded commits (`P10`).
    #[must_use]
    pub fn unique_prefix_len(&self, oid: &ObjectId) -> usize {
        let target_bytes = oid.as_bytes();
        let p16 = usize::from(u16::from_be_bytes([target_bytes[0], target_bytes[1]]));
        let mut min_nibbles: usize = 4;
        let mut cur = self.prefix16_heads[p16];
        while cur != u32::MAX {
            let idx = cur as usize;
            cur = self.prefix16_next.get(idx).copied().unwrap_or(u32::MAX);
            let Some(c) = self.commits.get(idx) else {
                continue;
            };
            if c.id == *oid {
                continue;
            }
            let other_bytes = c.id.as_bytes();
            let mut common = 4;
            while common < 7 {
                let b1 = target_bytes[common / 2];
                let b2 = other_bytes[common / 2];
                let n1 = if common % 2 == 0 { b1 >> 4 } else { b1 & 0x0F };
                let n2 = if common % 2 == 0 { b2 >> 4 } else { b2 & 0x0F };
                if n1 == n2 {
                    common += 1;
                } else {
                    break;
                }
            }
            if common + 1 > min_nibbles {
                min_nibbles = (common + 1).min(7);
                if min_nibbles == 7 {
                    break;
                }
            }
        }
        min_nibbles
    }

    fn intern_author(&mut self, author_name: &Arc<str>) -> (u32, bool) {
        if let Some(&id) = self.author_lookup.get(author_name) {
            let idx = id as usize;
            self.authors[idx].commit_count = self.authors[idx].commit_count.saturating_add(1);
            return (id, self.authors[idx].is_me);
        }
        let id = u32::try_from(self.authors.len()).unwrap_or(u32::MAX);
        let hue_idx = fnv1a_author_hash(author_name) as u8;
        let uname = self.current_user_name.trim();
        let uemail = self.current_user_email.trim();
        let email_prefix = uemail.split('@').next().unwrap_or("");
        let is_me = Self::matches_user(author_name, uname, uemail, email_prefix);
        if id != u32::MAX {
            self.authors.push(AuthorEntry {
                name: Arc::clone(author_name),
                hue_idx,
                commit_count: 1,
                is_me,
            });
            self.author_lookup.insert(Arc::clone(author_name), id);
        }
        (id, is_me)
    }

    fn recompute_reachability_and_push_status(&mut self) {
        use std::collections::{HashSet, VecDeque};

        self.reachable_frontier.clear();
        self.upstream_reachable.clear();

        let effective_head = self
            .head_commit_id
            .or_else(|| self.commits.first().map(|c| c.id));

        // Order-independent BFS over `commit_index_by_id` so reachability and push status
        // are exact in every `CommitOrder`, including `CommitOrder::Reverse` (parents first).
        let mut head_reached: HashSet<ObjectId> = HashSet::new();
        let mut queue: VecDeque<ObjectId> = VecDeque::new();
        if let Some(hid) = effective_head {
            head_reached.insert(hid);
            queue.push_back(hid);
        }
        while let Some(oid) = queue.pop_front() {
            if let Some(idx) = self.commit_index_for_id(&oid) {
                for &p in &self.commits[idx].parents {
                    if head_reached.insert(p) {
                        queue.push_back(p);
                    }
                }
            } else {
                self.reachable_frontier.insert(oid);
            }
        }

        let mut upstream_reached: HashSet<ObjectId> = HashSet::new();
        if let Some(uid) = self.upstream_commit_id {
            upstream_reached.insert(uid);
            queue.push_back(uid);
        }
        while let Some(oid) = queue.pop_front() {
            if let Some(idx) = self.commit_index_for_id(&oid) {
                for &p in &self.commits[idx].parents {
                    if upstream_reached.insert(p) {
                        queue.push_back(p);
                    }
                }
            } else {
                self.upstream_reachable.insert(oid);
            }
        }

        // Only compute `FLAG_UNPUSHED` / `FLAG_UNMERGED` when `upstream_commit_id` is actually
        // present in `self.commit_index_by_id`; if `origin/<branch>` is ahead of or diverged
        // from `HEAD` and not in the walked commits, marking every commit in history as unpushed
        // would falsely flag the entire repository.
        let has_upstream = self
            .upstream_commit_id
            .is_some_and(|uid| self.commit_index_for_id(&uid).is_some());
        self.upstream_flags_pending = self.upstream_commit_id.is_some() && !has_upstream;
        for (idx, commit) in self.commits.iter().enumerate() {
            let is_head_reach = head_reached.contains(&commit.id);
            let is_up_reach = upstream_reached.contains(&commit.id);

            if let Some(meta) = self.highlight_meta.get_mut(idx) {
                meta.flags &= !(FLAG_REACHABLE_FROM_HEAD | FLAG_UNPUSHED | FLAG_UNMERGED);
                if is_head_reach {
                    meta.flags |= FLAG_REACHABLE_FROM_HEAD;
                    if has_upstream && !is_up_reach {
                        meta.flags |= FLAG_UNPUSHED;
                    }
                } else if has_upstream && !is_up_reach {
                    meta.flags |= FLAG_UNMERGED;
                }
            }
        }
    }

    /// Returns a handle a background counter uses to publish the walk's total.
    ///
    /// Storing `TOTAL_UNKNOWN` (or never storing at all) simply leaves the
    /// header reporting an exact commit count, so a counter that fails or never
    /// finishes degrades to the previous behaviour rather than breaking.
    #[must_use]
    pub fn total_commits_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.total_commits)
    }

    /// Publishes the walk's expected total commit count.
    pub fn set_total_commits(&self, total: usize) {
        self.total_commits.store(total, Ordering::Relaxed);
    }

    /// Returns the walk's expected total commit count once it is known.
    #[must_use]
    pub fn total_commits(&self) -> Option<usize> {
        match self.total_commits.load(Ordering::Relaxed) {
            TOTAL_UNKNOWN => None,
            total => Some(total),
        }
    }

    /// Returns loading progress as a percentage, when one is worth showing.
    #[must_use]
    pub fn load_percent(&self) -> Option<u8> {
        if !self.is_loading {
            return None;
        }
        let total = self.total_commits()?;
        if total < LARGE_HISTORY_THRESHOLD {
            return None;
        }
        let loaded = self.commits.len() as u64;
        let percent = loaded * 100 / total as u64;
        Some(u8::try_from(percent).unwrap_or(99).min(99))
    }

    /// Sets the repository ref badges mapping commit IDs to badge labels and colors,
    /// performing co-located local+remote branch deduplication (`P8`) and updating
    /// `HEAD` / `upstream` reachability (`P5`, `P6`).
    pub fn set_ref_badges(&mut self, refs: &[RefEntry]) {
        self.ref_badges.clear();
        self.raw_ref_names.clear();

        let mut inferred_head = None;
        let mut inferred_upstream = None;
        let base_branch = self
            .branch_name
            .split(" -- ")
            .next()
            .unwrap_or(&self.branch_name);
        let expected_remote = format!("origin/{base_branch}");
        let mut local_branches_count = 0usize;

        let mut by_commit: HashMap<ObjectId, Vec<&RefEntry>> = HashMap::new();
        for r in refs {
            self.raw_ref_names
                .entry(r.commit_id)
                .or_default()
                .push(r.name.clone());
            by_commit.entry(r.commit_id).or_default().push(r);
            match r.kind {
                RefKind::LocalBranch => {
                    local_branches_count += 1;
                    if r.name == base_branch {
                        inferred_head = Some(r.commit_id);
                    }
                }
                RefKind::RemoteBranch if r.name == expected_remote => {
                    inferred_upstream = Some(r.commit_id);
                }
                _ => {}
            }
        }

        for (cid, commit_refs) in by_commit {
            let mut merged_remotes = std::collections::HashSet::new();
            let mut badges = Vec::with_capacity(commit_refs.len());

            for r in &commit_refs {
                if r.kind == RefKind::LocalBranch {
                    // Check if there is a co-located remote tracking branch `<remote>/<r.name>` on this exact commit (`P8`)
                    let matching_remote = commit_refs.iter().find(|cand| {
                        cand.kind == RefKind::RemoteBranch
                            && !merged_remotes.contains(cand.full_name.as_str())
                            && cand
                                .name
                                .split_once('/')
                                .is_some_and(|(_, branch)| branch == r.name)
                    });
                    if let Some(rem) = matching_remote {
                        let (remote_host, _) = rem.name.split_once('/').unwrap_or(("", ""));
                        merged_remotes.insert(rem.full_name.as_str());
                        badges.push((format!("[{} ⇄ {remote_host}]", r.name), Color::Green));
                    } else {
                        badges.push((format!("[{}]", r.name), Color::Green));
                    }
                }
            }

            for r in &commit_refs {
                match r.kind {
                    RefKind::LocalBranch => {}
                    RefKind::RemoteBranch => {
                        if !merged_remotes.contains(r.full_name.as_str()) {
                            badges.push((format!("[{}]", r.name), Color::Red));
                        }
                    }
                    RefKind::Tag => badges.push((format!("<{}>", r.name), Color::Yellow)),
                    RefKind::Stash => badges.push(("{stash}".to_string(), Color::Magenta)),
                    RefKind::Other => badges.push((format!("({})", r.name), Color::Cyan)),
                }
            }
            self.ref_badges.insert(cid, badges);
        }

        if !self.explicit_head_and_upstream {
            self.head_commit_id = inferred_head;
            self.upstream_commit_id = inferred_upstream;
            self.has_explicit_reachability = inferred_head.is_some() && local_branches_count > 1;
        }
        self.recompute_reachability_and_push_status();
    }

    /// Returns a map of commit IDs to plain reference names extracted from loaded ref badges.
    #[must_use]
    pub fn ref_names_by_commit(&self) -> HashMap<ObjectId, Vec<String>> {
        if !self.raw_ref_names.is_empty() {
            return self.raw_ref_names.clone();
        }
        self.ref_badges
            .iter()
            .map(|(&oid, badges)| {
                let names = badges
                    .iter()
                    .map(|(b, _)| {
                        b.trim_matches(|c| {
                            matches!(c, '[' | ']' | '<' | '>' | '(' | ')' | '{' | '}')
                        })
                        .to_string()
                    })
                    .collect();
                (oid, names)
            })
            .collect()
    }

    /// Appends a new batch of streamed commits to the view.
    pub fn append_commits(&mut self, batch: Vec<CommitSummary>) {
        if let Some(total) = self.total_commits()
            && self.commits.capacity() < total
        {
            let additional = total.saturating_sub(self.commits.len());
            self.commits.reserve(additional);
            self.highlight_meta.reserve(additional);
            self.prefix16_next.reserve(additional);
            self.graph_rows.reserve(additional);
            let commits_ref = &self.commits;
            self.commit_index_by_id
                .reserve(additional, |&existing_idx| {
                    oid_hash64(&commits_ref[existing_idx as usize].id)
                });
        }
        let base_idx = self.commits.len();
        if base_idx == 0
            && self.head_commit_id.is_none()
            && let Some(first) = batch.first()
        {
            self.reachable_frontier.insert(first.id);
        }
        let has_upstream = self.upstream_commit_id.is_some() && !self.upstream_flags_pending;

        for (offset, commit) in batch.iter().enumerate() {
            let commit_idx = (base_idx + offset) as u32;
            let is_merge = commit.is_merge();

            let graph_row = self
                .graph_builder
                .process_commit(commit.id, &commit.parents);
            self.graph_rows.push(graph_row);

            let (author_id, is_me) = self.intern_author(&commit.author_name);
            let (subject_kind, has_issue) = classify_subject(&commit.summary, is_merge);
            let is_head_reach = self.reachable_frontier.remove(&commit.id);
            if is_head_reach {
                for &p in &commit.parents {
                    self.reachable_frontier.insert(p);
                }
            }
            let is_up_reach = self.upstream_reachable.remove(&commit.id);
            if is_up_reach {
                for &p in &commit.parents {
                    self.upstream_reachable.insert(p);
                }
            }
            let mut flags = 0u8;
            if is_head_reach {
                flags |= FLAG_REACHABLE_FROM_HEAD;
                if has_upstream && !is_up_reach {
                    flags |= FLAG_UNPUSHED;
                }
            } else if has_upstream && !is_up_reach {
                flags |= FLAG_UNMERGED;
            }
            if is_me {
                flags |= FLAG_IS_ME;
            }
            if has_issue {
                flags |= FLAG_HAS_ISSUE_REF;
            }
            self.highlight_meta.push(CommitHighlightMeta {
                author_id,
                subject_kind,
                flags,
            });

            let oid_bytes = commit.id.as_bytes();
            let p16 = usize::from(u16::from_be_bytes([oid_bytes[0], oid_bytes[1]]));
            let prev_head = self.prefix16_heads[p16];
            self.prefix16_next.push(prev_head);
            self.prefix16_heads[p16] = commit_idx;

            let hash = oid_hash64(&commit.id);
            let commits_slice = &self.commits;
            let batch_slice = &batch[..offset];
            self.commit_index_by_id
                .insert_unique(hash, commit_idx, |&existing_idx| {
                    let existing_usize = existing_idx as usize;
                    let existing_oid = if existing_usize < commits_slice.len() {
                        &commits_slice[existing_usize].id
                    } else {
                        &batch_slice[existing_usize - base_idx].id
                    };
                    oid_hash64(existing_oid)
                });
        }
        self.commits.extend(batch);
        *self.ancestry_cache.borrow_mut() = None;
        if self.upstream_flags_pending
            && self
                .upstream_commit_id
                .is_some_and(|uid| self.commit_index_for_id(&uid).is_some())
        {
            self.recompute_reachability_and_push_status();
        }
        if let Some((target_line, vis_h)) = self.initial_target_line {
            let len = self.changes.len() + self.commits.len();
            if len > target_line {
                self.nav.set_cursor(target_line, len, vis_h);
                self.initial_target_line = None;
            }
        }
    }

    /// Looks up a commit index in $O(1)$ time using the index-only hash table.
    #[inline]
    #[must_use]
    pub fn commit_index_for_id(&self, target_id: &ObjectId) -> Option<usize> {
        let hash = oid_hash64(target_id);
        self.commit_index_by_id
            .find(hash, |&idx| {
                self.commits
                    .get(idx as usize)
                    .is_some_and(|c| c.id == *target_id)
            })
            .map(|&idx| idx as usize)
    }

    /// Maps a commit `ObjectId` directly to its display row index in $O(1)$ time.
    #[inline]
    #[must_use]
    pub fn row_for_commit_id(&self, target_id: &ObjectId) -> Option<usize> {
        self.commit_index_for_id(target_id)
            .map(|idx| self.row_for_commit(idx))
    }

    /// Finds the display row index of the first commit matching a hex prefix without heap allocation.
    #[must_use]
    pub fn find_row_by_hex_prefix(&self, hex_prefix: &str) -> Option<usize> {
        self.commits
            .iter()
            .position(|c| oid_matches_hex_prefix(&c.id, hex_prefix))
            .map(|idx| self.row_for_commit(idx))
    }

    /// Trims unused heap capacity across commit, index, and graph buffers.
    pub fn shrink_to_fit(&mut self) {
        self.commits.shrink_to_fit();
        self.prefix16_next.shrink_to_fit();
        self.commit_index_by_id.shrink_to_fit(|&idx| {
            self.commits
                .get(idx as usize)
                .map_or(0, |c| oid_hash64(&c.id))
        });
        self.graph_rows.shrink_to_fit();
        self.graph_builder.shrink_to_fit();
    }

    /// Marks that commit streaming has finished.
    pub fn set_finished(&mut self) {
        self.is_loading = false;
        // When commits arrived parents-first (e.g., `CommitOrder::Reverse`), frontier entries
        // inserted when HEAD/upstream appeared still refer to earlier indices in `self.commits`;
        // run the order-independent BFS once to finalize reachability and push-status flags.
        let needs_bfs = self
            .reachable_frontier
            .iter()
            .any(|oid| self.commit_index_for_id(oid).is_some())
            || self
                .upstream_reachable
                .iter()
                .any(|oid| self.commit_index_for_id(oid).is_some())
            || self.upstream_flags_pending
            || self
                .upstream_commit_id
                .is_some_and(|uid| self.commit_index_for_id(&uid).is_none());
        if needs_bfs {
            self.recompute_reachability_and_push_status();
        }
        if let Some((target_line, vis_h)) = self.initial_target_line.take() {
            let len = self.changes.len() + self.commits.len();
            if len > 0 {
                self.nav.set_cursor(target_line.min(len - 1), len, vis_h);
            }
        }
    }

    /// Returns the total number of loaded commits.
    #[inline]
    pub fn commit_count(&self) -> usize {
        self.commits.len()
    }

    /// Returns the slice of commit summaries currently in the view.
    #[inline]
    pub fn commits(&self) -> &[CommitSummary] {
        &self.commits
    }

    /// Returns the synthetic uncommitted-changes rows shown above the history.
    #[inline]
    #[must_use]
    pub fn changes(&self) -> &[ChangesRow] {
        &self.changes
    }

    /// Returns the number of synthetic rows preceding the first commit.
    #[inline]
    #[must_use]
    pub fn changes_len(&self) -> usize {
        self.changes.len()
    }

    /// Returns the total number of displayed rows (changes rows plus commits).
    #[inline]
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.changes.len() + self.commits.len()
    }

    /// Returns the logical row at display index `idx`, if it exists.
    #[must_use]
    pub fn row(&self, idx: usize) -> Option<MainRow<'_>> {
        if let Some(change) = self.changes.get(idx) {
            return Some(MainRow::Changes(change));
        }
        self.commits
            .get(idx - self.changes.len())
            .map(MainRow::Commit)
    }

    /// Returns the logical row under the cursor, if any.
    #[inline]
    #[must_use]
    pub fn selected_row(&self) -> Option<MainRow<'_>> {
        self.row(self.nav.cursor)
    }

    /// Maps a display row index to an index into [`Self::commits`].
    ///
    /// Returns `None` for synthetic changes rows.
    #[inline]
    #[must_use]
    pub fn commit_index(&self, row_idx: usize) -> Option<usize> {
        row_idx
            .checked_sub(self.changes.len())
            .filter(|i| *i < self.commits.len())
    }

    /// Maps an index into [`Self::commits`] to its display row index.
    #[inline]
    #[must_use]
    pub fn row_for_commit(&self, commit_idx: usize) -> usize {
        self.changes.len() + commit_idx
    }

    /// Replaces the uncommitted-changes rows, preserving the current selection.
    ///
    /// The cursor follows the same logical content across the update: a selected
    /// commit stays selected even though its display index shifts, and a selected
    /// changes section stays selected as long as it still exists. The viewport is
    /// shifted by the same delta so the screen does not jump.
    pub fn set_changes(&mut self, changes: Vec<ChangesRow>) {
        self.set_changes_preserving_selection(changes, true);
    }

    /// Replaces the uncommitted-changes rows, optionally disabling the `(0, 0)` top-pin
    /// so an already-open `Main | Diff` view stays anchored on the selected commit or
    /// changes section when new rows appear above it.
    pub fn set_changes_preserving_selection(&mut self, changes: Vec<ChangesRow>, pin_top: bool) {
        if self.changes == changes {
            return;
        }

        // A view pinned to the very top stays pinned when `pin_top` is true, so rows
        // inserted above the history become visible instead of being scrolled off. This
        // also makes the first changes row the initial selection, matching upstream Tig.
        if pin_top && self.nav.cursor == 0 && self.nav.scroll_offset == 0 {
            self.changes = changes;
            self.clamp_viewport();
            return;
        }

        let anchor = self.selection_anchor();
        let old_cursor = self.nav.cursor;
        self.changes = changes;
        let new_prefix = self.changes.len();

        let (new_cursor, fell_through_vanished_changes) = match anchor {
            Some(SelectionAnchor::Commit(commit_idx)) => (new_prefix + commit_idx, false),
            // If the selected section disappeared, fall through to the first commit without
            // scrolling surviving changes rows off the top of the viewport.
            Some(SelectionAnchor::Changes(kind)) => {
                match self.changes.iter().position(|c| c.kind == kind) {
                    Some(idx) => (idx, false),
                    None => (new_prefix, true),
                }
            }
            None => (0, false),
        };
        self.nav.cursor = new_cursor;

        if fell_through_vanished_changes {
            self.nav.scroll_offset = self.nav.scroll_offset.min(new_cursor);
        } else {
            self.nav.scroll_offset = if self.nav.cursor >= old_cursor {
                self.nav.scroll_offset + (self.nav.cursor - old_cursor)
            } else {
                self.nav
                    .scroll_offset
                    .saturating_sub(old_cursor - self.nav.cursor)
            };
        }

        self.clamp_viewport();
    }

    /// Captures the stable identity of the selected row before a prefix update.
    fn selection_anchor(&self) -> Option<SelectionAnchor> {
        match self.row(self.nav.cursor)? {
            MainRow::Changes(c) => Some(SelectionAnchor::Changes(c.kind)),
            MainRow::Commit(_) => Some(SelectionAnchor::Commit(
                self.nav.cursor - self.changes.len(),
            )),
        }
    }

    /// Clamps the cursor and scroll offset to the current row count and ensures
    /// the selected row is never scrolled off-screen above the viewport.
    fn clamp_viewport(&mut self) {
        let max_idx = self.row_count().saturating_sub(1);
        self.nav.cursor = self.nav.cursor.min(max_idx);
        self.nav.scroll_offset = self.nav.scroll_offset.min(self.nav.cursor);
    }

    /// Returns the currently selected commit summary.
    ///
    /// Returns `None` when the cursor rests on a synthetic changes row, which
    /// lets commit-oriented actions fail safe rather than acting on the wrong
    /// commit.
    pub fn selected_commit(&self) -> Option<&CommitSummary> {
        self.commit_index(self.nav.cursor)
            .and_then(|i| self.commits.get(i))
    }

    /// Returns the index of the currently selected row.
    #[inline]
    pub fn cursor_index(&self) -> usize {
        self.nav.cursor
    }

    /// Explicitly sets the selection cursor and adjusts scroll viewport.
    pub fn set_cursor(&mut self, cursor: usize, visible_height: usize) {
        let total = self.row_count();
        self.nav.set_cursor(cursor, total, visible_height);
    }

    /// Moves the selection cursor down by `n` rows, updating the scroll viewport.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        let total = self.row_count();
        self.nav.move_down_by(n, total, visible_height);
    }

    /// Moves the selection cursor up by `n` rows, updating the scroll viewport.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves the selection down by one screen page.
    pub fn page_down(&mut self, visible_height: usize) {
        let step = visible_height.saturating_sub(2).max(1);
        self.move_down(step, visible_height);
    }

    /// Moves the selection up by one screen page.
    pub fn page_up(&mut self, visible_height: usize) {
        let step = visible_height.saturating_sub(2).max(1);
        self.move_up(step, visible_height);
    }

    /// Jumps directly to the very first row (top of the view).
    pub fn home(&mut self) {
        self.nav.scroll_top();
    }

    /// Jumps directly to the very last displayed row.
    pub fn end(&mut self, visible_height: usize) {
        let total = self.row_count();
        self.nav.scroll_bottom(total, visible_height);
    }

    /// Returns the current vertical scroll offset.
    #[inline]
    #[must_use]
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset
    }

    /// Scrolls the viewport down by `n` lines, clamping to available rows
    /// and keeping the cursor within the visible viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        let total = self.row_count();
        self.nav.scroll_line_down(n, total, visible_height);
    }

    /// Scrolls the viewport up by `n` lines, clamping to 0
    /// and keeping the cursor within the visible viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Computes (or borrows the cached) set of commit indices belonging to the selected commit's
    /// DAG ancestry or descendant lineage (`P2` `MainSpotlight::Ancestry`) without cloning per frame.
    pub(super) fn ancestry_lineage_set(
        &self,
        selected_commit_idx: usize,
    ) -> std::cell::Ref<'_, std::collections::HashSet<usize>> {
        let total = self.commits.len();
        let needs_recompute = match *self.ancestry_cache.borrow() {
            Some((cached_cursor, cached_total, _)) => {
                cached_cursor != selected_commit_idx || cached_total != total
            }
            None => true,
        };
        if needs_recompute {
            let set = self.compute_ancestry_lineage_set(selected_commit_idx);
            *self.ancestry_cache.borrow_mut() = Some((selected_commit_idx, total, set));
        }
        std::cell::Ref::map(self.ancestry_cache.borrow(), |slot| {
            &slot
                .as_ref()
                .expect("ancestry_cache populated immediately above")
                .2
        })
    }

    fn compute_ancestry_lineage_set(
        &self,
        selected_commit_idx: usize,
    ) -> std::collections::HashSet<usize> {
        let total = self.commits.len();
        let mut set = std::collections::HashSet::new();
        if selected_commit_idx >= total {
            return set;
        }
        set.insert(selected_commit_idx);

        // 1. Order-independent ancestor BFS via `commit_index_by_id` (handles all `CommitOrder`
        //    modes including `Reverse` and clock-skewed `AuthorDate`).
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(selected_commit_idx);
        while let Some(idx) = queue.pop_front() {
            if let Some(c) = self.commits.get(idx) {
                for &p in &c.parents {
                    if let Some(p_idx) = self.commit_index_for_id(&p)
                        && set.insert(p_idx)
                    {
                        queue.push_back(p_idx);
                    }
                }
            }
        }

        // 2. Order-independent descendant BFS using flat CSR child adjacency (exact even
        //    under non-topological `CommitOrder::Default` BreadthFirst and `Reverse`).
        let mut child_counts = vec![0usize; total];
        for c in &self.commits {
            for &p in &c.parents {
                if let Some(p_idx) = self.commit_index_for_id(&p) {
                    child_counts[p_idx] += 1;
                }
            }
        }
        let mut offsets = Vec::with_capacity(total + 1);
        let mut running = 0usize;
        for &cnt in &child_counts {
            offsets.push(running);
            running += cnt;
        }
        offsets.push(running);
        let mut children = vec![0usize; running];
        let mut cursor = offsets[..total].to_vec();
        for (idx, c) in self.commits.iter().enumerate() {
            for &p in &c.parents {
                if let Some(p_idx) = self.commit_index_for_id(&p) {
                    children[cursor[p_idx]] = idx;
                    cursor[p_idx] += 1;
                }
            }
        }
        let mut desc_queue = std::collections::VecDeque::new();
        desc_queue.push_back(selected_commit_idx);
        while let Some(idx) = desc_queue.pop_front() {
            for &child_idx in &children[offsets[idx]..offsets[idx + 1]] {
                if set.insert(child_idx) {
                    desc_queue.push_back(child_idx);
                }
            }
        }

        set
    }
}

impl super::View for MainView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Main
    }

    fn line_count(&self) -> usize {
        self.row_count()
    }

    fn nav(&self) -> &ViewportCursor {
        &self.nav
    }

    fn nav_mut(&mut self) -> &mut ViewportCursor {
        &mut self.nav
    }

    fn render(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        self.render_to_canvas(canvas, ctx);
    }

    fn page_down(&mut self, visible_height: usize) {
        self.page_down(visible_height);
    }

    fn page_up(&mut self, visible_height: usize) {
        self.page_up(visible_height);
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        locale: tigrs_core::Locale,
    ) -> bool {
        match self.row(index) {
            Some(MainRow::Commit(c)) => {
                pat.is_match(&c.summary) || pat.is_match(&c.author_name) || pat.is_match_oid(&c.id)
            }
            Some(MainRow::Changes(ch)) => {
                let loc = crate::i18n::catalog(locale)
                    .views
                    .changes_kind_title(ch.kind);
                pat.is_match(loc) || pat.is_match(ch.kind.title())
            }
            None => false,
        }
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        self.selected_commit().map(|c| c.id)
    }

    fn has_content(&self) -> bool {
        self.commit_count() > 0
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        match self.row(self.nav.cursor()) {
            Some(MainRow::Commit(c)) => {
                ctx.text = Some(c.summary.to_string());
            }
            Some(MainRow::Changes(ch)) => {
                ctx.text = Some(ch.kind.title().to_string());
            }
            None => {}
        }
    }
}
