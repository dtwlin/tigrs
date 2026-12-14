// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Streaming topological commit revwalk engine.
//!
//! Provides memory-bounded, cancellable iteration over commit history with
//! control-code sanitization, author interning and metadata extraction.

use crate::types::{CommitSummary, ParentIds};
use gix::ObjectId;
use gix::bstr::ByteSlice;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tigrs_core::CommitOrder;
use tigrs_core::ansi::strip_control_chars;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::{Result, TigError};

/// Specification for commit history traversal and filtering.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RevwalkSpec {
    /// Commits to include in traversal (starting tips).
    ///
    /// An empty list traverses nothing. The implicit "walk from `HEAD`" default
    /// is applied by [`crate::GitEngine::resolve_spec_tips`], which can read
    /// `HEAD` from every supported ref backend.
    pub included: Vec<ObjectId>,
    /// Commits (and their ancestors) to exclude from traversal (`^ref`, `A..B`).
    pub excluded: Vec<ObjectId>,
    /// Pathspecs to filter commits by (only include commits that modified these paths).
    pub pathspecs: Vec<String>,
    /// Human-readable title for the view header (e.g. "main..feature", "HEAD -- src/").
    pub display_title: String,
    /// Commit traversal ordering (`Default`, `Topo`, `Date`, `AuthorDate`, `Reverse`).
    pub order: CommitOrder,
}

/// Counts the commits a walk over `spec` will yield without streaming commit payloads.
///
/// # Errors
///
/// Returns [`TigError::Git`] or [`TigError::Security`] if the hardened `git rev-list`
/// invocation fails or returns unparseable output.
pub fn count_commits_for_spec(work_dir: &Path, spec: &RevwalkSpec) -> Result<usize> {
    count_commits_for_spec_cancellable(work_dir, spec, &CancellationToken::none())
}

/// Cooperatively cancellable variant of [`count_commits_for_spec`].
///
/// # Errors
///
/// Returns [`TigError::Cancelled`] if `cancel` is triggered before completion, or
/// [`TigError::Git`] / [`TigError::Security`] if counting fails.
pub fn count_commits_for_spec_cancellable(
    work_dir: &Path,
    spec: &RevwalkSpec,
    cancel: &CancellationToken,
) -> Result<usize> {
    cancel.check_cancelled()?;
    // An empty tip list walks nothing, and `git rev-list` with no revision
    // arguments is an error rather than an empty walk.
    if spec.included.is_empty() {
        return Ok(0);
    }

    // When pathspecs are present, never shell out to `git rev-list --count -- <pathspecs>`,
    // which invokes C Git's recursive `diff_tree_oid` on unvalidated ancestor tree-DAG bombs.
    // Instead count in-process with our $O(\text{depth})$ Merkle pathspec matcher (which never
    // expands subtrees and agrees 1:1 with `stream_commit_chunks_with_spec`).
    if !spec.pathspecs.is_empty() {
        crate::path_security::verify_discovery_metadata_nonblocking(work_dir)?;
        let repo: gix::Repository = gix::ThreadSafeRepository::discover_opts(
            work_dir,
            gix::discover::upwards::Options::default(),
            |_, _| crate::discovery::isolated_hardened_open_options(),
        )
        .map_err(|e| {
            TigError::Security(format!(
                "Failed to open repository for safe pathspec commit counting: {e}"
            ))
        })?
        .into();
        return count_commits_with_pathspecs_in_repo_cancellable(&repo, spec, cancel);
    }

    let mut cmd = crate::path_security::safe_git_command_metadata_only(work_dir)?;
    cmd.args(["rev-list", "--count"]);
    for id in &spec.included {
        cmd.arg(id.to_string());
    }
    for id in &spec.excluded {
        cmd.arg(format!("^{id}"));
    }

    let output = crate::status::run_command_cancellable(&mut cmd, cancel)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TigError::Git(format!(
            "git rev-list --count failed: {stderr}"
        )));
    }

    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<usize>()
        .map_err(|e| TigError::Git(format!("Unparseable 'git rev-list --count' output: {e}")))
}

/// Counts commits matching a pathspec-filtered [`RevwalkSpec`] in-process using the
/// $O(\text{depth})$ Merkle pathspec matcher without expanding subtrees.
pub(crate) fn count_commits_with_pathspecs_in_repo_cancellable(
    repo: &gix::Repository,
    spec: &RevwalkSpec,
    cancel: &CancellationToken,
) -> Result<usize> {
    cancel.check_cancelled()?;
    if spec.included.is_empty() {
        return Ok(0);
    }
    // Commit counts are order-invariant; avoid inflating and sorting the graph for
    // `AuthorDate`, `Reverse`, or `Topo` walks just to count matching commits.
    let mut count_spec = spec.clone();
    count_spec.order = CommitOrder::Default;
    let mut total = 0usize;
    for batch in stream_commit_chunks_with_spec_inner(
        repo,
        count_spec,
        4096,
        cancel.clone(),
        ParentRewrite::KeepRaw,
    ) {
        total = total.saturating_add(batch?.len());
    }
    Ok(total)
}

impl RevwalkSpec {
    /// Returns whether this walks one tip's complete history, unfiltered.
    ///
    /// Only then does a repository-wide commit count (such as the
    /// commit-graph's) describe the same set of commits the walk will yield.
    /// Any exclusion or pathspec makes that number meaningless as a total.
    #[must_use]
    pub fn is_full_history(&self) -> bool {
        self.included.len() == 1 && self.excluded.is_empty() && self.pathspecs.is_empty()
    }
}

/// Matches a repo-relative path against a git pathspec pattern.
pub fn path_matches(path: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern == "." || pattern == "./" {
        return true;
    }
    let norm_pat = pattern
        .strip_prefix("./")
        .unwrap_or(pattern)
        .trim_end_matches('/');
    let norm_path = path.strip_prefix("./").unwrap_or(path);

    if norm_path == norm_pat {
        return true;
    }
    if norm_path.starts_with(norm_pat)
        && let Some(rest) = norm_path.strip_prefix(norm_pat)
        && rest.starts_with('/')
    {
        return true;
    }
    false
}

/// Looks up a single filename entry inside a Git tree object without heap allocation.
#[inline]
fn find_entry_in_tree(
    repo: &gix::Repository,
    tree_id: ObjectId,
    name: &[u8],
) -> Option<(gix::objs::tree::EntryMode, ObjectId)> {
    if crate::path_security::verify_loose_object_in_repo_nonblocking(repo, tree_id).is_err() {
        return None;
    }
    if repo.find_header(tree_id).is_ok_and(|h| {
        h.kind() != gix::objs::Kind::Tree
            || h.size() > crate::path_security::MAX_SINGLE_TREE_OBJECT_BYTES
    }) {
        return None;
    }
    let obj = repo.find_object(tree_id).ok()?;
    if obj.kind != gix::objs::Kind::Tree {
        return None;
    }
    let tree_iter = gix::objs::TreeRefIter::from_bytes(&obj.data, tree_id.kind());
    for entry_res in tree_iter {
        let entry = entry_res.ok()?;
        if entry.filename == name {
            return Some((entry.mode, entry.oid.to_owned()));
        }
    }
    None
}

/// Checks if a normalized pathspec differs between `old_tree_id` (if any) and `new_tree_id`
/// in $O(\text{depth})$ time by walking down Merkle tree hashes and short-circuiting whenever
/// a parent directory's subtree `ObjectId` is identical (`Phase C`).
fn pathspec_changed_merkle(
    repo: &gix::Repository,
    old_tree_id: Option<ObjectId>,
    new_tree_id: ObjectId,
    pathspec: &str,
) -> bool {
    // Preserve leading/trailing spaces (valid literal filenames in Git); only normalize
    // path separators, `.` segments, and `..` segments cleanly before computing `is_last`.
    let must_be_tree = pathspec.ends_with('/') || pathspec == "." || pathspec.ends_with("/.");
    let mut segs: smallvec::SmallVec<[&str; 8]> = smallvec::SmallVec::new();
    for comp in pathspec.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if segs.pop().is_none() {
                return false;
            }
        } else {
            segs.push(comp);
        }
    }
    if segs.is_empty() {
        return match old_tree_id {
            None => !new_tree_id.is_empty_tree(),
            Some(old_id) => old_id != new_tree_id,
        };
    }
    if old_tree_id == Some(new_tree_id) {
        return false;
    }

    let mut old_curr = old_tree_id;
    let mut new_curr = Some(new_tree_id);

    for (idx, comp) in segs.iter().enumerate() {
        // Merkle DAG short-circuit: if both trees have the exact same subtree ObjectId
        // (or neither has the directory), nothing underneath could possibly differ.
        if old_curr == new_curr {
            return false;
        }
        let is_last = idx + 1 == segs.len();
        let comp_bytes = comp.as_bytes();

        let old_entry = old_curr.and_then(|tid| find_entry_in_tree(repo, tid, comp_bytes));
        let new_entry = new_curr.and_then(|tid| find_entry_in_tree(repo, tid, comp_bytes));

        if is_last {
            if must_be_tree {
                let old_tree = old_entry.filter(|(mode, _)| mode.is_tree() || mode.is_commit());
                let new_tree = new_entry.filter(|(mode, _)| mode.is_tree() || mode.is_commit());
                return old_tree != new_tree;
            }
            return old_entry != new_entry;
        }

        old_curr = old_entry
            .filter(|(mode, _)| mode.is_tree())
            .map(|(_, oid)| oid);
        new_curr = new_entry
            .filter(|(mode, _)| mode.is_tree())
            .map(|(_, oid)| oid);
    }
    false
}

enum PathspecCommitMatch {
    Kept,
    Skipped(ParentIds),
}

impl PathspecCommitMatch {
    #[inline]
    const fn is_kept(&self) -> bool {
        matches!(self, Self::Kept)
    }
}

fn eval_commit_treesame_pathspecs(
    repo: &gix::Repository,
    new_tree_oid: ObjectId,
    parents: &[ObjectId],
    pathspecs: &[String],
) -> PathspecCommitMatch {
    if parents.is_empty() {
        return if pathspecs
            .iter()
            .any(|ps| pathspec_changed_merkle(repo, None, new_tree_oid, ps))
        {
            PathspecCommitMatch::Kept
        } else {
            PathspecCommitMatch::Skipped(ParentIds::new())
        };
    }

    let mut parent_trees =
        smallvec::SmallVec::<[Option<ObjectId>; 2]>::with_capacity(parents.len());
    for parent_id in parents {
        let old_tree_oid =
            crate::path_security::verify_loose_object_in_repo_nonblocking(repo, *parent_id)
                .ok()
                .and_then(|()| repo.find_object(*parent_id).ok())
                .and_then(|p| {
                    gix::objs::CommitRef::from_bytes(&p.data, parent_id.kind())
                        .ok()
                        .map(|c| c.tree())
                });
        parent_trees.push(old_tree_oid);
    }

    // Git TREESAME rule: a commit is kept iff it differs from EVERY parent on at least one
    // pathspec; otherwise retain the TREESAME parent(s) so skipped commits simplify cleanly.
    let mut treesame_parents = ParentIds::new();
    for (&parent_id, &old_tree_oid) in parents.iter().zip(parent_trees.iter()) {
        if !pathspecs
            .iter()
            .any(|ps| pathspec_changed_merkle(repo, old_tree_oid, new_tree_oid, ps))
        {
            treesame_parents.push(parent_id);
        }
    }

    if treesame_parents.is_empty() {
        PathspecCommitMatch::Kept
    } else {
        PathspecCommitMatch::Skipped(treesame_parents)
    }
}

fn commit_treesame_modifies_pathspecs(
    repo: &gix::Repository,
    new_tree_oid: ObjectId,
    parents: &[ObjectId],
    pathspecs: &[String],
) -> bool {
    eval_commit_treesame_pathspecs(repo, new_tree_oid, parents, pathspecs).is_kept()
}

/// Checks if an already loaded commit modified any file matching the given pathspecs.
pub fn commit_object_modifies_pathspecs(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
    parents: &[ObjectId],
    pathspecs: &[String],
) -> bool {
    if pathspecs.is_empty() {
        return true;
    }

    let Ok(new_tree) = commit.tree_id() else {
        return false;
    };
    commit_treesame_modifies_pathspecs(repo, new_tree.detach(), parents, pathspecs)
}

/// Checks if a commit modified any file matching the given pathspecs.
pub fn commit_modifies_pathspecs(
    repo: &gix::Repository,
    commit_id: ObjectId,
    parents: &[ObjectId],
    pathspecs: &[String],
) -> bool {
    if pathspecs.is_empty() {
        return true;
    }

    let Some(commit) =
        crate::path_security::peel_object_to_kind_bounded(repo, commit_id, gix::objs::Kind::Commit)
            .ok()
            .and_then(|o| o.try_into_commit().ok())
    else {
        return false;
    };
    commit_object_modifies_pathspecs(repo, &commit, parents, pathspecs)
}

/// Streams commits starting from `start_id` in topological/date order.
pub fn stream_commit_chunks(
    repo: &gix::Repository,
    start_id: ObjectId,
    chunk_size: usize,
    cancel: CancellationToken,
) -> Result<impl Iterator<Item = Result<Vec<CommitSummary>>> + '_> {
    let spec = RevwalkSpec {
        included: vec![start_id],
        excluded: Vec::new(),
        pathspecs: Vec::new(),
        display_title: start_id.to_hex().to_string(),
        order: CommitOrder::Default,
    };
    stream_commit_chunks_with_spec(repo, spec, chunk_size, cancel)
}

/// Streams commits adhering to a complete [`RevwalkSpec`] (ranges, exclusions, pathspecs,
/// and [`CommitOrder`]).
///
/// The walk starts from exactly the tips named in `spec.included`; a spec with
/// no tips yields no commits. Resolving the implicit `HEAD` default is the
/// caller's responsibility (see [`crate::GitEngine::resolve_spec_tips`]) because
/// `gix` cannot read `HEAD` from the reftable backend.
///
/// Graph traversal is initialized lazily on the first batch with cancellation wired into
/// `gix`'s traversal predicate so non-default sort modes (`Topo`, `Date`, `AuthorDate`,
/// `Reverse`) abort promptly on quit or reload.
pub fn stream_commit_chunks_with_spec(
    repo: &gix::Repository,
    spec: RevwalkSpec,
    chunk_size: usize,
    cancel: CancellationToken,
) -> Result<impl Iterator<Item = Result<Vec<CommitSummary>>> + '_> {
    Ok(stream_commit_chunks_with_spec_inner(
        repo,
        spec,
        chunk_size,
        cancel,
        ParentRewrite::Simplify,
    ))
}

fn stream_commit_chunks_with_spec_inner(
    repo: &gix::Repository,
    spec: RevwalkSpec,
    chunk_size: usize,
    cancel: CancellationToken,
    rewrite_parents: ParentRewrite,
) -> impl Iterator<Item = Result<Vec<CommitSummary>>> + '_ {
    let pathspecs = spec.pathspecs.clone();
    let excluded = spec.excluded.clone();
    let walk_dir = if matches!(spec.order, CommitOrder::Reverse) {
        WalkDirection::Reverse
    } else {
        WalkDirection::Forward
    };
    let sync_repo = (!pathspecs.is_empty()).then(|| repo.clone().into_sync());
    let source = CommitIdSource::Pending(Some(spec));
    CommitChunkIterator {
        repo,
        source,
        chunk_size,
        first_batch_yielded: false,
        cancel,
        finished: false,
        source_exhausted: false,
        walk_dir,
        rewrite_parents,
        excluded,
        authors: AuthorInterner::default(),
        pathspecs,
        sync_repo,
        worker_repos: parking_lot::Mutex::new(Vec::new()),
        pending_kept: std::collections::VecDeque::new(),
        filter_state: HashMap::new(),
    }
}

type WalkInfoIter<'a> =
    Box<dyn Iterator<Item = std::result::Result<gix::revision::walk::Info<'a>, gix::Error>> + 'a>;

/// Lazily initialized source of `(ObjectId, ParentIds)` pairs ordered according to [`CommitOrder`].
///
/// For `AuthorDate` and `Reverse`, only compact OID/parent metadata is buffered while ordering
/// (avoiding full `CommitSummary` inflation across the entire history), and `AuthorDate` runs
/// Kahn's topological sort over the full reachable DAG *before* downstream pathspec filtering so
/// ancestor-descendant edges across filtered-out commits are never severed.
enum CommitIdSource<'a> {
    Pending(Option<RevwalkSpec>),
    Streaming(WalkInfoIter<'a>),
    /// Ordered commit IDs stored in reverse pop order so `pop()` yields commits in O(1)
    /// without reversing or copying into a `VecDeque`.
    Preordered(Vec<(ObjectId, ParentIds)>),
}

impl<'a> CommitIdSource<'a> {
    fn init(
        repo: &'a gix::Repository,
        spec: RevwalkSpec,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        cancel.check_cancelled()?;
        let sorting = match spec.order {
            CommitOrder::Default => gix::revision::walk::Sorting::ByCommitTime(
                gix::revision::walk::CommitTimeOrder::NewestFirst,
            ),
            CommitOrder::AuthorDate => gix::revision::walk::Sorting::BreadthFirst,
            CommitOrder::Topo => gix::revision::walk::Sorting::TopoOrder,
            CommitOrder::Date | CommitOrder::Reverse => gix::revision::walk::Sorting::DateOrder,
        };
        let walk_platform = repo.rev_walk(spec.included).sorting(sorting);
        let walk_platform = if spec.excluded.is_empty() {
            walk_platform
        } else {
            walk_platform.with_hidden(spec.excluded)
        };

        let cancel_pred = cancel.clone();
        let walk = walk_platform
            .selected(move |_| !cancel_pred.is_cancelled())
            .map_err(|err| {
                if cancel.is_cancelled() {
                    TigError::Cancelled
                } else {
                    TigError::Git(format!("Revwalk initialization failed: {err}"))
                }
            })?;
        cancel.check_cancelled()?;

        match spec.order {
            CommitOrder::Default | CommitOrder::Topo | CommitOrder::Date => {
                Ok(Self::Streaming(Box::new(walk)))
            }
            CommitOrder::Reverse => {
                let mut entries: Vec<(ObjectId, ParentIds)> = Vec::new();
                for (step, item) in walk.enumerate() {
                    if step.trailing_zeros() >= 10 {
                        cancel.check_cancelled()?;
                    }
                    match item {
                        Ok(info) => {
                            let parents: ParentIds =
                                info.parent_ids().map(gix::Id::detach).collect();
                            entries.push((info.id, parents));
                        }
                        Err(err) => {
                            if cancel.is_cancelled() {
                                return Err(TigError::Cancelled);
                            }
                            return Err(TigError::Git(format!("Revwalk error: {err}")));
                        }
                    }
                }
                cancel.check_cancelled()?;
                // `walk` yielded newest-first in `DateOrder`; popping from the back yields
                // oldest-first (exact reverse topological order) with zero extra copies.
                Ok(Self::Preordered(entries))
            }
            CommitOrder::AuthorDate => {
                let mut nodes: Vec<(ObjectId, ParentIds, i64)> = Vec::new();
                for (step, item) in walk.enumerate() {
                    if step.trailing_zeros() >= 10 {
                        cancel.check_cancelled()?;
                    }
                    match item {
                        Ok(info) => {
                            let parents: ParentIds =
                                info.parent_ids().map(gix::Id::detach).collect();
                            let obj = repo.find_object(info.id).map_err(|err| {
                                TigError::Git(format!("Failed to load commit {}: {err}", info.id))
                            })?;
                            let author_time = extract_author_time_fast(&obj.data);
                            nodes.push((info.id, parents, author_time));
                        }
                        Err(err) => {
                            if cancel.is_cancelled() {
                                return Err(TigError::Cancelled);
                            }
                            return Err(TigError::Git(format!("Revwalk error: {err}")));
                        }
                    }
                }
                cancel.check_cancelled()?;
                let pop_order = sort_nodes_by_author_date_topo(nodes, cancel)?;
                Ok(Self::Preordered(pop_order))
            }
        }
    }

    fn next_commit(
        &mut self,
        repo: &'a gix::Repository,
        cancel: &CancellationToken,
    ) -> Option<Result<(ObjectId, ParentIds)>> {
        if let Self::Pending(spec_slot) = self {
            let spec = spec_slot.take()?;
            match Self::init(repo, spec, cancel) {
                Ok(ready) => *self = ready,
                Err(err) => return Some(Err(err)),
            }
        }

        match self {
            Self::Pending(_) => None,
            Self::Streaming(walk) => match walk.next() {
                Some(Ok(info)) => {
                    if cancel.is_cancelled() {
                        return Some(Err(TigError::Cancelled));
                    }
                    let parents: ParentIds = info.parent_ids().map(gix::Id::detach).collect();
                    Some(Ok((info.id, parents)))
                }
                Some(Err(err)) => {
                    if cancel.is_cancelled() {
                        Some(Err(TigError::Cancelled))
                    } else {
                        Some(Err(TigError::Git(format!("Revwalk error: {err}"))))
                    }
                }
                None => {
                    if cancel.is_cancelled() {
                        Some(Err(TigError::Cancelled))
                    } else {
                        None
                    }
                }
            },
            Self::Preordered(stack) => stack.pop().map(Ok),
        }
    }
}

/// Fast zero-allocation extractor for `author` Unix timestamp seconds from raw Git commit bytes.
#[inline]
fn extract_author_time_fast(raw: &[u8]) -> i64 {
    let headers = if let Some(pos) = memchr::memmem::find(raw, b"\n\n") {
        &raw[..pos]
    } else {
        raw
    };
    let author_line = if headers.starts_with(b"author ") {
        let end = memchr::memchr(b'\n', headers).unwrap_or(headers.len());
        Some(&headers[7..end])
    } else if let Some(pos) = memchr::memmem::find(headers, b"\nauthor ") {
        let start = pos + 8;
        let rest = &headers[start..];
        let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        Some(&rest[..end])
    } else {
        None
    };
    if let Some(line) = author_line
        && let Some(gt_pos) = memchr::memrchr(b'>', line)
    {
        return parse_ascii_i64(&line[gt_pos + 1..]);
    }
    0
}

/// Topologically orders compact commit nodes so children always precede their parents while
/// prioritizing commits with newer `author_time_secs` (matching `git log --author-date-order`).
///
/// Returns `(ObjectId, ParentIds)` in **reverse** pop order so the caller can `pop()` in O(1).
fn sort_nodes_by_author_date_topo(
    nodes: Vec<(ObjectId, ParentIds, i64)>,
    cancel: &CancellationToken,
) -> Result<Vec<(ObjectId, ParentIds)>> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let len = nodes.len();
    if len <= 1 {
        return Ok(nodes.into_iter().map(|(id, p, _)| (id, p)).collect());
    }

    let mut id_to_idx: HashMap<ObjectId, usize> = HashMap::with_capacity(len);
    for (idx, (id, _, _)) in nodes.iter().enumerate() {
        if idx.trailing_zeros() >= 10 {
            cancel.check_cancelled()?;
        }
        id_to_idx.insert(*id, idx);
    }

    // Track number of in-graph children (`in_degree`) for each commit; a commit is ready
    // once all of its children have been emitted.
    let mut in_degree = vec![0usize; len];
    let mut parent_indices: Vec<smallvec::SmallVec<[usize; 2]>> = Vec::with_capacity(len);
    for (idx, (_, parents, _)) in nodes.iter().enumerate() {
        if idx.trailing_zeros() >= 10 {
            cancel.check_cancelled()?;
        }
        let mut p_idxs = smallvec::SmallVec::<[usize; 2]>::new();
        for pid in parents {
            if let Some(&p_idx) = id_to_idx.get(pid)
                && !p_idxs.contains(&p_idx)
            {
                in_degree[p_idx] += 1;
                p_idxs.push(p_idx);
            }
        }
        parent_indices.push(p_idxs);
    }
    drop(id_to_idx);

    let mut heap: BinaryHeap<(i64, Reverse<usize>)> = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            heap.push((nodes[idx].2, Reverse(idx)));
        }
    }

    let mut order = Vec::with_capacity(len);
    let mut popped = 0usize;
    while let Some((_, Reverse(idx))) = heap.pop() {
        if popped.trailing_zeros() >= 10 {
            cancel.check_cancelled()?;
        }
        popped += 1;
        order.push(idx);
        for &p_idx in &parent_indices[idx] {
            in_degree[p_idx] = in_degree[p_idx].saturating_sub(1);
            if in_degree[p_idx] == 0 {
                heap.push((nodes[p_idx].2, Reverse(p_idx)));
            }
        }
    }
    drop(parent_indices);
    drop(in_degree);

    // Defensive fallback if a corrupt repository contains a commit cycle: emit remaining nodes.
    if order.len() < len {
        let mut emitted = vec![false; len];
        for &idx in &order {
            emitted[idx] = true;
        }
        for (idx, was_emitted) in emitted.into_iter().enumerate() {
            if !was_emitted {
                order.push(idx);
            }
        }
    }

    let mut slots: Vec<Option<(ObjectId, ParentIds)>> =
        nodes.into_iter().map(|(id, p, _)| Some((id, p))).collect();
    let mut pop_stack = Vec::with_capacity(len);
    for idx in order.into_iter().rev() {
        if let Some(entry) = slots[idx].take() {
            pop_stack.push(entry);
        }
    }
    Ok(pop_stack)
}

/// Deduplicates author names across a revwalk.
///
/// Repositories contain vastly more commits than distinct authors, so sharing
/// one allocation per author instead of one per commit removes the single
/// largest contributor to retained memory during a full-history walk.
#[derive(Default)]
struct AuthorInterner {
    seen: HashMap<Box<[u8]>, Arc<str>>,
}

impl AuthorInterner {
    fn intern(&mut self, raw: &[u8]) -> Arc<str> {
        if let Some(existing) = self.seen.get(raw) {
            return Arc::clone(existing);
        }
        let sanitized: Arc<str> = Arc::from(strip_control_chars(&raw.as_bstr().to_str_lossy()));
        self.seen.insert(Box::from(raw), Arc::clone(&sanitized));
        sanitized
    }
}

/// RAII handle returning a warmed thread-local `gix::Repository` to the revwalk worker pool
/// when a Rayon batch finishes so subsequent batches reuse warm pack/tree caches.
struct BorrowedWorkerRepo<'pool> {
    pool: &'pool parking_lot::Mutex<Vec<gix::Repository>>,
    repo: Option<gix::Repository>,
}

impl Drop for BorrowedWorkerRepo<'_> {
    fn drop(&mut self) {
        if let Some(repo) = self.repo.take() {
            let mut pool = self.pool.lock();
            if pool.len() < 32 {
                pool.push(repo);
            }
        }
    }
}

enum FilterState {
    Kept,
    Skipped { parents: ParentIds, resolved: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkDirection {
    Forward,
    Reverse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentRewrite {
    KeepRaw,
    Simplify,
}

struct CommitChunkIterator<'a> {
    repo: &'a gix::Repository,
    source: CommitIdSource<'a>,
    chunk_size: usize,
    first_batch_yielded: bool,
    cancel: CancellationToken,
    finished: bool,
    source_exhausted: bool,
    walk_dir: WalkDirection,
    rewrite_parents: ParentRewrite,
    excluded: Vec<ObjectId>,
    authors: AuthorInterner,
    pathspecs: Vec<String>,
    /// Shared thread-safe repository handle used to materialize pathspec worker repos once.
    sync_repo: Option<gix::ThreadSafeRepository>,
    /// Pool of warmed Rayon worker repositories reused across pathspec batches.
    worker_repos: parking_lot::Mutex<Vec<gix::Repository>>,
    pending_kept: std::collections::VecDeque<ParsedCommitRaw>,
    filter_state: HashMap<ObjectId, FilterState>,
}

/// Parses an ASCII integer timestamp from raw commit header bytes.
#[inline]
fn parse_ascii_i64(bytes: &[u8]) -> i64 {
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && bytes[i] == b'-' {
        neg = true;
        i += 1;
    }
    let mut val: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(i64::from(bytes[i] - b'0'));
        i += 1;
    }
    if neg { -val } else { val }
}

/// Fast SIMD-assisted extractor for raw Git commit object bytes (`Phase C`).
///
/// Extracts `(author_name_bytes, author_timestamp_secs, sanitized_summary)` in a single pass
/// without full `gix::CommitRef` header/GPG/paragraph parsing.
#[inline]
fn extract_commit_metadata_fast(raw: &[u8], time_hint: Option<i64>) -> (&[u8], i64, Box<str>) {
    let (headers, body) = if let Some(pos) = memchr::memmem::find(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[][..])
    };

    let trim_start = body
        .iter()
        .position(|&b| b != b'\r' && b != b'\n')
        .unwrap_or(body.len());
    let body_trimmed = &body[trim_start..];
    let line_end = memchr::memchr(b'\n', body_trimmed).unwrap_or(body_trimmed.len());
    let mut summary_bytes = &body_trimmed[..line_end];
    if let Some(stripped) = summary_bytes.strip_suffix(b"\r") {
        summary_bytes = stripped;
    }

    // Fast path: if summary is pure printable ASCII (0x20..=0x7E), construct Box<str> directly
    // without intermediate Cow/String allocations or control-character stripping passes.
    let summary: Box<str> = if summary_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        Box::from(std::str::from_utf8(summary_bytes).unwrap_or(""))
    } else {
        Box::from(&*strip_control_chars(
            &summary_bytes.as_bstr().to_str_lossy(),
        ))
    };

    let author_line = if headers.starts_with(b"author ") {
        let end = memchr::memchr(b'\n', headers).unwrap_or(headers.len());
        Some(&headers[7..end])
    } else if let Some(pos) = memchr::memmem::find(headers, b"\nauthor ") {
        let start = pos + 8;
        let rest = &headers[start..];
        let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        Some(&rest[..end])
    } else {
        None
    };

    if let Some(line) = author_line
        && let Some(gt_pos) = memchr::memrchr(b'>', line)
        && let Some(lt_pos) = memchr::memrchr(b'<', &line[..gt_pos])
    {
        let mut name_bytes = &line[..lt_pos];
        while name_bytes.last() == Some(&b' ') {
            name_bytes = &name_bytes[..name_bytes.len() - 1];
        }
        let timestamp = if let Some(t) = time_hint {
            t
        } else {
            parse_ascii_i64(&line[gt_pos + 1..])
        };
        return (name_bytes, timestamp, summary);
    }

    (b"<unknown>", time_hint.unwrap_or(0), summary)
}

type ParsedCommitRaw = (
    ObjectId,
    ParentIds,
    smallvec::SmallVec<[u8; 64]>,
    i64,
    Box<str>,
);

enum ParsedCommitEval {
    Kept(ParsedCommitRaw),
    Skipped(ObjectId, ParentIds),
}

/// Inflates and parses a single commit object using a thread-local repository handle.
fn parse_commit_raw(
    repo: &gix::Repository,
    commit_id: ObjectId,
    parents: ParentIds,
    pathspecs: &[String],
) -> std::result::Result<ParsedCommitEval, String> {
    crate::path_security::verify_loose_object_in_repo_nonblocking(repo, commit_id)?;
    let obj = repo
        .find_object(commit_id)
        .map_err(|err| format!("Failed to load commit {commit_id}: {err}"))?;

    if !pathspecs.is_empty() {
        let commit = gix::objs::CommitRef::from_bytes(&obj.data, commit_id.kind())
            .map_err(|err| format!("Corrupt commit {commit_id}: {err}"))?;
        if let PathspecCommitMatch::Skipped(treesame_parents) =
            eval_commit_treesame_pathspecs(repo, commit.tree(), &parents, pathspecs)
        {
            return Ok(ParsedCommitEval::Skipped(commit_id, treesame_parents));
        }
    }

    let (raw_author, author_time_secs, summary) = extract_commit_metadata_fast(&obj.data, None);
    Ok(ParsedCommitEval::Kept((
        commit_id,
        parents,
        smallvec::SmallVec::from_slice(raw_author),
        author_time_secs,
        summary,
    )))
}

impl CommitChunkIterator<'_> {
    fn pull_pathspec_batch(&mut self) -> Result<bool> {
        use rayon::prelude::*;
        const BATCH_TARGET: usize = 512;

        if self.source_exhausted {
            return Ok(false);
        }

        let mut candidates: Vec<(ObjectId, ParentIds)> = Vec::with_capacity(BATCH_TARGET);
        for _ in 0..BATCH_TARGET {
            match self.source.next_commit(self.repo, &self.cancel) {
                Some(Ok(entry)) => candidates.push(entry),
                Some(Err(err)) => return Err(err),
                None => {
                    self.source_exhausted = true;
                    break;
                }
            }
        }

        if candidates.is_empty() {
            return Ok(false);
        }

        let results: Vec<std::result::Result<ParsedCommitEval, String>> = if candidates.len() >= 16
        {
            let sync_repo = self
                .sync_repo
                .get_or_insert_with(|| self.repo.clone().into_sync());
            let sync_repo_ref: &gix::ThreadSafeRepository = sync_repo;
            let worker_pool = &self.worker_repos;
            let pathspecs = &self.pathspecs;
            let cancel = &self.cancel;

            let out = tigrs_core::pool::global_compute_pool().install(|| {
                candidates
                    .into_par_iter()
                    .map_init(
                        || {
                            let repo = worker_pool.lock().pop().unwrap_or_else(|| {
                                let mut tl_repo = sync_repo_ref.to_thread_local();
                                tl_repo.object_cache_size_if_unset(16 * 1024 * 1024);
                                tl_repo.objects.set_pack_cache(|| {
                                    Box::new(gix::odb::pack::cache::lru::MemoryCappedHashmap::new(
                                        16 * 1024 * 1024,
                                    ))
                                });
                                tl_repo
                            });
                            BorrowedWorkerRepo {
                                pool: worker_pool,
                                repo: Some(repo),
                            }
                        },
                        |borrowed, (cid, parents)| {
                            if cancel.is_cancelled() {
                                return Err("__cancelled__".to_string());
                            }
                            let tl_repo = borrowed
                                .repo
                                .as_ref()
                                .expect("worker repository present during map");
                            parse_commit_raw(tl_repo, cid, parents, pathspecs)
                        },
                    )
                    .collect()
            });

            if self.cancel.is_cancelled() {
                return Err(TigError::Cancelled);
            }
            out
        } else {
            candidates
                .into_iter()
                .map(|(cid, parents)| parse_commit_raw(self.repo, cid, parents, &self.pathspecs))
                .collect()
        };

        for res in results {
            match res {
                Ok(ParsedCommitEval::Kept(raw)) => {
                    if self.rewrite_parents == ParentRewrite::Simplify {
                        self.filter_state.insert(raw.0, FilterState::Kept);
                    }
                    self.pending_kept.push_back(raw);
                }
                Ok(ParsedCommitEval::Skipped(cid, treesame_parents)) => {
                    if self.rewrite_parents == ParentRewrite::Simplify {
                        self.filter_state.insert(
                            cid,
                            FilterState::Skipped {
                                parents: treesame_parents,
                                resolved: false,
                            },
                        );
                    }
                }
                Err(err_msg) if err_msg == "__cancelled__" => return Err(TigError::Cancelled),
                Err(err_msg) => return Err(TigError::Git(err_msg)),
            }
        }

        Ok(true)
    }

    fn resolve_single_ancestor(&mut self, root_target: ObjectId) -> Result<ParentIds> {
        if self.excluded.contains(&root_target) {
            return Ok(ParentIds::new());
        }
        match self.filter_state.get(&root_target) {
            Some(FilterState::Kept) => {
                let mut one = ParentIds::new();
                one.push(root_target);
                return Ok(one);
            }
            Some(FilterState::Skipped {
                parents,
                resolved: true,
            }) => return Ok(parents.clone()),
            None if self.walk_dir == WalkDirection::Reverse || self.source_exhausted => {
                return Ok(ParentIds::new());
            }
            _ => {}
        }

        let mut stack: Vec<(ObjectId, bool)> = vec![(root_target, false)];
        let mut visiting: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();

        while let Some((oid, post)) = stack.pop() {
            if self.cancel.is_cancelled() {
                return Err(TigError::Cancelled);
            }
            if self.excluded.contains(&oid) {
                continue;
            }
            while !self.filter_state.contains_key(&oid)
                && self.walk_dir != WalkDirection::Reverse
                && !self.source_exhausted
            {
                if self.cancel.is_cancelled() {
                    return Err(TigError::Cancelled);
                }
                if !self.pull_pathspec_batch()? {
                    break;
                }
            }

            if post {
                visiting.remove(&oid);
                let raw_parents = match self.filter_state.get(&oid) {
                    Some(FilterState::Skipped {
                        parents,
                        resolved: false,
                    }) => parents.clone(),
                    _ => continue,
                };
                let mut merged = ParentIds::new();
                for p in raw_parents {
                    match self.filter_state.get(&p) {
                        Some(FilterState::Kept) => {
                            if !merged.contains(&p) {
                                merged.push(p);
                            }
                        }
                        Some(FilterState::Skipped {
                            parents: gp,
                            resolved: true,
                        }) => {
                            for &anc in gp {
                                if !merged.contains(&anc) {
                                    merged.push(anc);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(FilterState::Skipped {
                    parents: slot,
                    resolved,
                }) = self.filter_state.get_mut(&oid)
                {
                    *slot = merged;
                    *resolved = true;
                }
            } else {
                let children = match self.filter_state.get(&oid) {
                    Some(FilterState::Skipped {
                        parents,
                        resolved: false,
                    }) => parents.clone(),
                    _ => continue,
                };
                if !visiting.insert(oid) {
                    continue;
                }
                stack.push((oid, true));
                for &p in children.iter().rev() {
                    if !visiting.contains(&p) {
                        stack.push((p, false));
                    }
                }
            }
        }

        Ok(match self.filter_state.get(&root_target) {
            Some(FilterState::Kept) => {
                let mut one = ParentIds::new();
                one.push(root_target);
                one
            }
            Some(FilterState::Skipped { parents, .. }) => parents.clone(),
            None => ParentIds::new(),
        })
    }

    fn resolve_parents(&mut self, raw_parents: &[ObjectId]) -> Result<ParentIds> {
        let mut rewritten = ParentIds::new();
        for &p in raw_parents {
            for resolved in self.resolve_single_ancestor(p)? {
                if !rewritten.contains(&resolved) {
                    rewritten.push(resolved);
                }
            }
        }
        Ok(rewritten)
    }
}

impl Iterator for CommitChunkIterator<'_> {
    type Item = Result<Vec<CommitSummary>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }

        if self.cancel.is_cancelled() {
            self.finished = true;
            return Some(Err(TigError::Cancelled));
        }

        let target_chunk_size = if self.first_batch_yielded {
            self.chunk_size.max(1)
        } else {
            self.first_batch_yielded = true;
            self.chunk_size.clamp(1, 64)
        };
        let mut chunk = Vec::with_capacity(target_chunk_size);
        let has_pathspecs = !self.pathspecs.is_empty();

        // Fast-path for unfiltered revwalks: sequential iteration over the warm pack delta cache
        // combined with SIMD commit metadata extraction maximizes delta-base hit rates and keeps TTFF < 25ms.
        if !has_pathspecs {
            while chunk.len() < target_chunk_size {
                if self.cancel.is_cancelled() {
                    if !chunk.is_empty() {
                        // Leave `self.finished = false` so the next `next()` call yields
                        // `Some(Err(TigError::Cancelled))` instead of silent EOF.
                        return Some(Ok(chunk));
                    }
                    self.finished = true;
                    return Some(Err(TigError::Cancelled));
                }

                match self.source.next_commit(self.repo, &self.cancel) {
                    Some(Ok((commit_id, parents))) => match self.repo.find_object(commit_id) {
                        Ok(obj) => {
                            let (raw_author, author_time_secs, summary) =
                                extract_commit_metadata_fast(&obj.data, None);
                            let author_name = self.authors.intern(raw_author);
                            chunk.push(CommitSummary {
                                id: commit_id,
                                parents,
                                author_name,
                                author_time_secs,
                                summary,
                            });
                        }
                        Err(err) => {
                            self.finished = true;
                            return Some(Err(TigError::Git(format!(
                                "Failed to load commit {commit_id}: {err}"
                            ))));
                        }
                    },
                    Some(Err(err)) => {
                        self.finished = true;
                        return Some(Err(err));
                    }
                    None => {
                        self.finished = true;
                        break;
                    }
                }
            }

            return if chunk.is_empty() {
                None
            } else {
                Some(Ok(chunk))
            };
        }

        // Parallel Rayon pathspec-filtered revwalk (`Phase C`) with streaming parent rewriting
        while chunk.len() < target_chunk_size {
            if self.cancel.is_cancelled() {
                if !chunk.is_empty() {
                    // Leave `self.finished = false` so the next `next()` call yields
                    // `Some(Err(TigError::Cancelled))` instead of silent EOF.
                    return Some(Ok(chunk));
                }
                self.finished = true;
                return Some(Err(TigError::Cancelled));
            }

            while self.pending_kept.is_empty() && !self.source_exhausted {
                if self.cancel.is_cancelled() {
                    if !chunk.is_empty() {
                        return Some(Ok(chunk));
                    }
                    self.finished = true;
                    return Some(Err(TigError::Cancelled));
                }
                match self.pull_pathspec_batch() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(err) => {
                        self.finished = true;
                        return Some(Err(err));
                    }
                }
            }

            let Some((commit_id, raw_parents, raw_author, author_time_secs, summary)) =
                self.pending_kept.pop_front()
            else {
                self.finished = true;
                break;
            };

            let parents = if self.rewrite_parents == ParentRewrite::Simplify {
                match self.resolve_parents(&raw_parents) {
                    Ok(rewritten) => rewritten,
                    Err(err) => {
                        if matches!(err, TigError::Cancelled) && !chunk.is_empty() {
                            self.pending_kept.push_front((
                                commit_id,
                                raw_parents,
                                raw_author,
                                author_time_secs,
                                summary,
                            ));
                            return Some(Ok(chunk));
                        }
                        self.finished = true;
                        return Some(Err(err));
                    }
                }
            } else {
                raw_parents
            };

            let author_name = self.authors.intern(&raw_author);
            chunk.push(CommitSummary {
                id: commit_id,
                parents,
                author_name,
                author_time_secs,
                summary,
            });

            if self.pending_kept.is_empty() {
                if self.source_exhausted {
                    self.finished = true;
                    break;
                }
                if !chunk.is_empty() {
                    return Some(Ok(chunk));
                }
            }
        }

        if chunk.is_empty() {
            None
        } else {
            Some(Ok(chunk))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_full_history_rejects_every_kind_of_filter() {
        let tip = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let other = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();

        let full = RevwalkSpec {
            included: vec![tip],
            ..Default::default()
        };
        assert!(full.is_full_history());

        // No tips at all walks nothing, so a repository-wide total is wrong.
        assert!(!RevwalkSpec::default().is_full_history());

        assert!(
            !RevwalkSpec {
                included: vec![tip, other],
                ..Default::default()
            }
            .is_full_history()
        );

        assert!(
            !RevwalkSpec {
                included: vec![tip],
                excluded: vec![other],
                ..Default::default()
            }
            .is_full_history()
        );

        assert!(
            !RevwalkSpec {
                included: vec![tip],
                pathspecs: vec!["src/".to_string()],
                ..Default::default()
            }
            .is_full_history()
        );
    }

    #[test]
    fn test_author_interner_shares_allocations() {
        let mut interner = AuthorInterner::default();
        let a = interner.intern(b"Linus Torvalds");
        let b = interner.intern(b"Linus Torvalds");
        let c = interner.intern(b"Greg Kroah-Hartman");

        assert_eq!(&*a, "Linus Torvalds");
        assert_eq!(&*c, "Greg Kroah-Hartman");
        // The same author must resolve to the very same allocation.
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
        assert_eq!(interner.seen.len(), 2);
    }

    #[test]
    fn test_author_interner_sanitizes() {
        let mut interner = AuthorInterner::default();
        let name = interner.intern(b"Evil\x1b[2JName");
        assert_eq!(&*name, "EvilName");
    }

    #[test]
    fn test_revwalk_spec_default() {
        let spec = RevwalkSpec::default();
        assert!(spec.included.is_empty());
        assert!(spec.excluded.is_empty());
        assert!(spec.pathspecs.is_empty());
        assert!(spec.display_title.is_empty());
    }

    #[test]
    fn test_path_matches() {
        assert!(path_matches("src/main.rs", "src/"));
        assert!(path_matches("src/main.rs", "src"));
        assert!(path_matches("src/sub/mod.rs", "src"));
        assert!(!path_matches("src_other/main.rs", "src"));
        assert!(path_matches("README.md", "README.md"));
        assert!(!path_matches("Cargo.toml", "README.md"));
        assert!(path_matches("any/file.rs", "."));
        assert!(path_matches("any/file.rs", "./"));
        assert!(path_matches("any/file.rs", ""));
        assert!(path_matches("./src/main.rs", "./src"));
        assert!(!path_matches("src/main.rs", "other"));
    }

    fn create_test_repo_with_commits() -> (tempfile::TempDir, gix::Repository, Vec<ObjectId>) {
        use std::fs;
        use std::process::Command;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("git");
            assert!(status.success());
        };

        run(&["init"]);
        run(&["config", "user.name", "Tester"]);
        run(&["config", "user.email", "tester@example.com"]);

        fs::create_dir_all(path.join("src")).expect("mkdir");
        fs::create_dir_all(path.join("docs")).expect("mkdir");

        // Commit 1: src/main.rs
        fs::write(path.join("src/main.rs"), "fn main() {}\n").expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "Commit 1: Add main"]);

        // Commit 2: docs/index.md
        fs::write(path.join("docs/index.md"), "# Documentation\n").expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "Commit 2: Add docs"]);

        // Commit 3: update src/main.rs
        fs::write(
            path.join("src/main.rs"),
            "fn main() { println!(\"Hello\"); }\n",
        )
        .expect("write");
        run(&["add", "."]);
        run(&["commit", "-m", "Commit 3: Update main"]);

        let output = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["log", "--format=%H"])
            .current_dir(path)
            .output()
            .expect("git log");
        let log_str = String::from_utf8(output.stdout).unwrap();
        let oids: Vec<ObjectId> = log_str
            .lines()
            .map(|l| ObjectId::from_hex(l.trim().as_bytes()).unwrap())
            .collect();

        let repo = gix::open(path).expect("open repo");
        (dir, repo, oids)
    }

    #[test]
    fn test_revwalk_with_pathspec_filtering() {
        let (_dir, repo, oids) = create_test_repo_with_commits();
        assert_eq!(oids.len(), 3);

        let (_source, cancel) = CancellationToken::new();

        // Pathspec: ["src/"] -> should only include Commit 3 and Commit 1
        let spec_src = RevwalkSpec {
            included: vec![oids[0]], // HEAD (commit 3)
            excluded: Vec::new(),
            pathspecs: vec!["src/".to_string()],
            display_title: "HEAD -- src/".to_string(),
            order: CommitOrder::Default,
        };

        let iter = stream_commit_chunks_with_spec(&repo, spec_src, 50, cancel.clone()).unwrap();
        let chunks: Vec<Vec<CommitSummary>> = iter.map(|r| r.unwrap()).collect();
        let all_commits: Vec<CommitSummary> = chunks.into_iter().flatten().collect();

        assert_eq!(all_commits.len(), 2);
        assert_eq!(all_commits[0].id, oids[0]); // Commit 3
        assert_eq!(all_commits[1].id, oids[2]); // Commit 1

        // Pathspec: ["docs/"] -> should only include Commit 2
        let spec_docs = RevwalkSpec {
            included: vec![oids[0]],
            excluded: Vec::new(),
            pathspecs: vec!["docs/".to_string()],
            display_title: "HEAD -- docs/".to_string(),
            order: CommitOrder::Default,
        };

        let iter_docs = stream_commit_chunks_with_spec(&repo, spec_docs, 50, cancel).unwrap();
        let chunks_docs: Vec<Vec<CommitSummary>> = iter_docs.map(|r| r.unwrap()).collect();
        let all_docs_commits: Vec<CommitSummary> = chunks_docs.into_iter().flatten().collect();

        assert_eq!(all_docs_commits.len(), 1);
        assert_eq!(all_docs_commits[0].id, oids[1]); // Commit 2
    }

    #[test]
    fn test_revwalk_cancellation_mid_stream() {
        let (_dir, repo, oids) = create_test_repo_with_commits();

        let (source, cancel) = CancellationToken::new();
        // Cancel immediately
        source.cancel();

        let spec = RevwalkSpec {
            included: vec![oids[0]],
            excluded: Vec::new(),
            pathspecs: Vec::new(),
            display_title: "HEAD".to_string(),
            order: CommitOrder::Default,
        };

        let mut iter = stream_commit_chunks_with_spec(&repo, spec, 1, cancel).unwrap();
        // Because token is cancelled, next() should return TigError::Cancelled, then None
        assert!(matches!(iter.next(), Some(Err(TigError::Cancelled))));
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_commit_modifies_pathspecs() {
        let (_dir, repo, oids) = create_test_repo_with_commits();
        // oids: [Commit 3, Commit 2, Commit 1]
        // Commit 2 has parent Commit 1
        let commit2_id = oids[1];
        let commit1_id = oids[2];

        // Commit 2 touched docs/index.md
        assert!(commit_modifies_pathspecs(
            &repo,
            commit2_id,
            &[commit1_id],
            &["docs".to_string()]
        ));
        assert!(!commit_modifies_pathspecs(
            &repo,
            commit2_id,
            &[commit1_id],
            &["src".to_string()]
        ));
        // Empty pathspec matches any commit
        assert!(commit_modifies_pathspecs(
            &repo,
            commit2_id,
            &[commit1_id],
            &[]
        ));
    }

    /// A spec without tips walks nothing. The implicit `HEAD` default belongs to
    /// [`crate::GitEngine::resolve_spec_tips`], which supports every ref backend.
    #[test]
    fn test_revwalk_without_tips_yields_no_commits() {
        let (_dir, repo, _oids) = create_test_repo_with_commits();
        let (_source, cancel) = CancellationToken::new();

        let iter = stream_commit_chunks_with_spec(&repo, RevwalkSpec::default(), 50, cancel)
            .expect("an empty spec must not fail");
        let commits: Vec<CommitSummary> = iter.flat_map(|r| r.unwrap()).collect();

        assert!(commits.is_empty());
    }

    #[test]
    fn test_revwalk_adaptive_first_chunk_clamped_to_64() {
        use std::fmt::Write as _;
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();

        let init = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main", "--ref-format=files"])
            .current_dir(path)
            .status()
            .expect("git init");
        assert!(init.success());

        let mut fi_stream = String::with_capacity(32 * 1024);
        for i in 1..=180_u32 {
            let msg = format!("Commit number {i}");
            let _ = write!(
                fi_stream,
                "commit refs/heads/main\nmark :{i}\nauthor Alice Developer <alice@example.com> {} +0000\ncommitter Alice Developer <alice@example.com> {} +0000\ndata {}\n{msg}\n",
                1_700_000_000 + i,
                1_700_000_000 + i,
                msg.len(),
            );
            if i > 1 {
                let _ = writeln!(fi_stream, "from :{}", i - 1);
            }
            let _ = writeln!(fi_stream, "M 100644 inline file.txt\ndata 4\n{i:03}\n");
        }

        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fast-import", "--quiet"])
            .current_dir(path)
            .stdin(Stdio::piped())
            .spawn()
            .expect("git fast-import");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(fi_stream.as_bytes())
            .expect("write fast-import stream");
        assert!(child.wait().expect("wait fast-import").success());

        let repo = gix::open(path).expect("open gix repo");
        let head_id = repo.head_id().expect("head_id").detach();

        // 1. When chunk_size = 100 (> 64), the first batch is clamped to 64 for fast TTFF,
        //    the second batch uses the full chunk_size (100), and the final batch has the remaining 16.
        let (_src1, cancel1) = CancellationToken::new();
        let spec1 = RevwalkSpec {
            included: vec![head_id],
            excluded: Vec::new(),
            pathspecs: Vec::new(),
            display_title: "HEAD".to_string(),
            order: CommitOrder::Default,
        };
        let chunk_lengths: Vec<usize> = stream_commit_chunks_with_spec(&repo, spec1, 100, cancel1)
            .expect("stream with chunk_size 100")
            .map(|res| res.expect("chunk ok").len())
            .collect();
        assert_eq!(chunk_lengths, vec![64, 100, 16]);

        // 2. When chunk_size = 10 (<= 64), the first batch respects chunk_size (10).
        let (_src2, cancel2) = CancellationToken::new();
        let spec2 = RevwalkSpec {
            included: vec![head_id],
            excluded: Vec::new(),
            pathspecs: Vec::new(),
            display_title: "HEAD".to_string(),
            order: CommitOrder::Default,
        };
        let small_lengths: Vec<usize> = stream_commit_chunks_with_spec(&repo, spec2, 10, cancel2)
            .expect("stream with chunk_size 10")
            .map(|res| res.expect("chunk ok").len())
            .collect();
        assert_eq!(small_lengths.len(), 18);
        assert!(small_lengths.iter().all(|&len| len == 10));
    }

    #[test]
    fn test_commit_modifies_pathspecs_merge_and_root_commits() {
        use std::fs;
        use std::process::Command;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .status()
                .expect("git");
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "alice@example.com"]);
        run(&["config", "user.name", "Alice Developer"]);

        fs::write(path.join("a.txt"), "v1\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-m", "root commit"]);

        run(&["checkout", "-b", "side"]);
        fs::write(path.join("side.txt"), "side\n").unwrap();
        run(&["add", "side.txt"]);
        run(&["commit", "-m", "side commit"]);

        run(&["checkout", "main"]);
        fs::write(path.join("main_only.txt"), "main\n").unwrap();
        run(&["add", "main_only.txt"]);
        run(&["commit", "-m", "main commit"]);

        // Normal merge commit (TREESAME to side for side.txt and TREESAME to main for main_only.txt)
        run(&["merge", "--no-ff", "side", "-m", "merge side into main"]);

        let repo = gix::open(path).unwrap();
        let merge_id = repo.head_id().unwrap().detach();
        let (_src, cancel) = CancellationToken::new();

        // Walking with pathspec "side.txt" should yield only `side commit` (not the clean merge commit, which is TREESAME to parent 2 for side.txt)
        let spec = RevwalkSpec {
            included: vec![merge_id],
            excluded: Vec::new(),
            pathspecs: vec!["side.txt".to_string()],
            display_title: "HEAD -- side.txt".to_string(),
            order: CommitOrder::Default,
        };
        let commits: Vec<CommitSummary> = stream_commit_chunks_with_spec(&repo, spec, 50, cancel)
            .unwrap()
            .flat_map(|r| r.unwrap())
            .collect();
        assert_eq!(commits.len(), 1);
        assert_eq!(&*commits[0].summary, "side commit");
    }

    #[test]
    fn test_revwalk_honors_all_commit_order_modes() {
        use std::fs;
        use std::process::Command;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run_dated = |args: &[&str], author_date: Option<&str>, commit_date: Option<&str>| {
            let mut cmd = Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path);
            if let Some(ad) = author_date {
                cmd.env("GIT_AUTHOR_DATE", ad);
            }
            if let Some(cd) = commit_date {
                cmd.env("GIT_COMMITTER_DATE", cd);
            }
            let st = cmd.status().unwrap();
            assert!(st.success(), "git {args:?} failed");
        };

        run_dated(&["init", "-b", "main"], None, None);
        run_dated(&["config", "user.name", "Alice Developer"], None, None);
        run_dated(&["config", "user.email", "alice@example.com"], None, None);

        // Build a diamond where branch_a has NEWER committer date but OLDER author date
        // than branch_b so Date, AuthorDate, Topo, and Reverse produce distinguishable orders.
        fs::write(path.join("root.txt"), "root\n").unwrap();
        run_dated(&["add", "root.txt"], None, None);
        run_dated(
            &["commit", "-m", "root"],
            Some("1700000000 +0000"),
            Some("1700000000 +0000"),
        );

        run_dated(&["checkout", "-b", "branch_a"], None, None);
        fs::write(path.join("a.txt"), "a1\n").unwrap();
        run_dated(&["add", "a.txt"], None, None);
        run_dated(
            &["commit", "-m", "a1"],
            Some("1700000100 +0000"),
            Some("1700000500 +0000"),
        );

        run_dated(&["checkout", "main"], None, None);
        run_dated(&["checkout", "-b", "branch_b"], None, None);
        fs::write(path.join("b.txt"), "b1\n").unwrap();
        run_dated(&["add", "b.txt"], None, None);
        run_dated(
            &["commit", "-m", "b1"],
            Some("1700000400 +0000"),
            Some("1700000200 +0000"),
        );

        run_dated(&["checkout", "main"], None, None);
        run_dated(
            &["merge", "--no-ff", "branch_a", "-m", "merge_a"],
            Some("1700000600 +0000"),
            Some("1700000600 +0000"),
        );
        run_dated(
            &["merge", "--no-ff", "branch_b", "-m", "merge_b"],
            Some("1700000700 +0000"),
            Some("1700000700 +0000"),
        );

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();
        let walk = |order: CommitOrder| -> Vec<String> {
            let (_src, cancel) = CancellationToken::new();
            let spec = RevwalkSpec {
                included: vec![head],
                order,
                ..Default::default()
            };
            stream_commit_chunks_with_spec(&repo, spec, 2, cancel)
                .unwrap()
                .flat_map(|r| r.unwrap())
                .map(|c| c.summary.into_string())
                .collect()
        };

        let rev = walk(CommitOrder::Reverse);
        assert_eq!(rev.first().map(String::as_str), Some("root"));
        assert_eq!(rev.last().map(String::as_str), Some("merge_b"));

        let by_date = walk(CommitOrder::Date);
        let first_branch_date_pos = by_date.iter().position(|s| s == "a1").unwrap();
        let second_branch_date_pos = by_date.iter().position(|s| s == "b1").unwrap();
        assert!(
            first_branch_date_pos < second_branch_date_pos,
            "DateOrder must prefer newer committer date (a1 before b1), got {by_date:?}"
        );

        let by_author = walk(CommitOrder::AuthorDate);
        assert_eq!(by_author.first().map(String::as_str), Some("merge_b"));
        assert_eq!(by_author.last().map(String::as_str), Some("root"));
        let first_branch_author_pos = by_author.iter().position(|s| s == "a1").unwrap();
        let second_branch_author_pos = by_author.iter().position(|s| s == "b1").unwrap();
        assert!(
            second_branch_author_pos < first_branch_author_pos,
            "AuthorDate must prefer newer author date (b1 before a1), got {by_author:?}"
        );

        let topo = walk(CommitOrder::Topo);
        assert_eq!(topo.len(), 5);
        assert_eq!(topo.first().map(String::as_str), Some("merge_b"));
        assert_eq!(topo.last().map(String::as_str), Some("root"));
    }

    #[test]
    fn test_author_date_with_pathspecs_preserves_topological_order_and_zero_chunk_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let run_dated = |args: &[&str], author_date: Option<&str>| {
            let mut cmd = std::process::Command::new("git");
            cmd.current_dir(path)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args);
            if let Some(d) = author_date {
                cmd.env("GIT_AUTHOR_DATE", d).env("GIT_COMMITTER_DATE", d);
            }
            assert!(cmd.status().unwrap().success(), "git {args:?} failed");
        };

        run_dated(&["init", "-b", "main"], None);
        run_dated(&["config", "user.name", "Alice Developer"], None);
        run_dated(&["config", "user.email", "alice@example.com"], None);

        // C1 (foo.txt, author_time=100) <- C2 (bar.txt, author_time=200) <- C3 (foo.txt, author_time=50).
        // Filtering to `foo.txt` MUST still emit descendant C3 before ancestor C1!
        std::fs::write(path.join("foo.txt"), "v1\n").unwrap();
        run_dated(&["add", "foo.txt"], None);
        run_dated(&["commit", "-m", "c1_foo"], Some("1700000100 +0000"));

        std::fs::write(path.join("bar.txt"), "v1\n").unwrap();
        run_dated(&["add", "bar.txt"], None);
        run_dated(&["commit", "-m", "c2_bar"], Some("1700000200 +0000"));

        std::fs::write(path.join("foo.txt"), "v2\n").unwrap();
        run_dated(&["add", "foo.txt"], None);
        run_dated(&["commit", "-m", "c3_foo"], Some("1700000050 +0000"));

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();

        // 1. AuthorDate + pathspecs preserves ancestor-descendant order (`c3_foo` before `c1_foo`).
        let (_src, cancel) = CancellationToken::new();
        let spec = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["foo.txt".to_string()],
            order: CommitOrder::AuthorDate,
            ..Default::default()
        };
        let summaries: Vec<String> = stream_commit_chunks_with_spec(&repo, spec, 2, cancel)
            .unwrap()
            .flat_map(|r| r.unwrap())
            .map(|c| c.summary.into_string())
            .collect();
        assert_eq!(summaries, vec!["c3_foo", "c1_foo"]);

        // 2. chunk_size == 0 with pathspecs must clamp to >= 1 instead of silently yielding 0 commits.
        let (_src2, cancel2) = CancellationToken::new();
        let spec2 = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["foo.txt".to_string()],
            order: CommitOrder::Default,
            ..Default::default()
        };
        let summaries2: Vec<String> = stream_commit_chunks_with_spec(&repo, spec2, 0, cancel2)
            .unwrap()
            .flat_map(|r| r.unwrap())
            .map(|c| c.summary.into_string())
            .collect();
        assert_eq!(summaries2, vec!["c3_foo", "c1_foo"]);

        // 3. Pre-cancelled AuthorDate / Reverse revwalks must return Err(Cancelled) on first next().
        for order in [
            CommitOrder::AuthorDate,
            CommitOrder::Reverse,
            CommitOrder::Topo,
        ] {
            let (src, cancel) = CancellationToken::new();
            src.cancel();
            let spec_c = RevwalkSpec {
                included: vec![head],
                order,
                ..Default::default()
            };
            let mut iter = stream_commit_chunks_with_spec(&repo, spec_c, 2, cancel).unwrap();
            let first = iter.next();
            assert!(
                matches!(first, Some(Err(TigError::Cancelled))),
                "order {order:?} must return Err(Cancelled), got {first:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_pathspec_filter_includes_multi_pathspec_merges_and_mode_only_changes() {
        use std::os::unix::fs::PermissionsExt as _;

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
        std::fs::write(path.join("a.txt"), "a0\n").unwrap();
        std::fs::write(path.join("b.txt"), "b0\n").unwrap();
        std::fs::write(path.join("script.sh"), "#!/bin/sh\necho hi\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "base"]);

        // Branch 1 modifies `a.txt`, Branch 2 modifies `b.txt`, merge combines both.
        run(&["checkout", "-b", "side"]);
        std::fs::write(path.join("b.txt"), "b1\n").unwrap();
        run(&["commit", "-am", "edit_b"]);

        run(&["checkout", "main"]);
        std::fs::write(path.join("a.txt"), "a1\n").unwrap();
        run(&["commit", "-am", "edit_a"]);

        run(&["merge", "--no-ff", "-m", "merge_ab", "side"]);

        // Mode-only change (`100644` -> `100755`, identical blob OID) on `script.sh`.
        let mut perms = std::fs::metadata(path.join("script.sh"))
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path.join("script.sh"), perms).unwrap();
        run(&["add", "script.sh"]);
        run(&["commit", "-m", "chmod_script"]);

        let repo = gix::open(path).unwrap();
        let head = repo.head_id().unwrap().detach();

        // 1. Multi-pathspec query `["a.txt", "b.txt"]` MUST include `merge_ab` (matches `git log -- a.txt b.txt`).
        let spec_ab = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["a.txt".to_string(), "b.txt".to_string()],
            ..Default::default()
        };
        let ab_summaries: Vec<String> =
            stream_commit_chunks_with_spec(&repo, spec_ab, 16, CancellationToken::none())
                .unwrap()
                .flat_map(|r| r.unwrap())
                .map(|c| c.summary.into_string())
                .collect();
        assert!(
            ab_summaries.iter().any(|s| s == "merge_ab"),
            "multi-pathspec revwalk must include non-TREESAME merge commit, got: {ab_summaries:?}"
        );
        assert!(
            !ab_summaries.iter().any(|s| s == "chmod_script"),
            "unrelated commit must be excluded: {ab_summaries:?}"
        );

        // 2. Pathspec `["script.sh"]` MUST include the `chmod +x` mode-only commit!
        let spec_script = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["script.sh".to_string()],
            ..Default::default()
        };
        let script_summaries: Vec<String> =
            stream_commit_chunks_with_spec(&repo, spec_script, 16, CancellationToken::none())
                .unwrap()
                .flat_map(|r| r.unwrap())
                .map(|c| c.summary.into_string())
                .collect();
        assert_eq!(
            script_summaries,
            vec!["chmod_script", "base"],
            "mode-only chmod +x commit must not be dropped by pathspec filter"
        );

        // 3. Interior `.`, trailing `dir/.`, `dir/./`, `././.`, `..`, and space-padded filenames.
        std::fs::create_dir_all(path.join("dir")).unwrap();
        std::fs::write(path.join("dir/sub.txt"), "sub\n").unwrap();
        std::fs::write(path.join(" padded.txt "), "space\n").unwrap();
        run(&["add", "dir/sub.txt", " padded.txt "]);
        run(&["commit", "-m", "dir_and_padded"]);
        let head = repo.head_id().unwrap().detach();

        for (ps, expected) in [
            ("././a.txt", vec!["edit_a", "base"]),
            ("dir/.", vec!["dir_and_padded"]),
            ("dir/./", vec!["dir_and_padded"]),
            ("dir/sub/../sub.txt", vec!["dir_and_padded"]),
            (" padded.txt ", vec!["dir_and_padded"]),
        ] {
            let spec = RevwalkSpec {
                included: vec![head],
                pathspecs: vec![ps.to_string()],
                ..Default::default()
            };
            let got: Vec<String> =
                stream_commit_chunks_with_spec(&repo, spec, 16, CancellationToken::none())
                    .unwrap()
                    .flat_map(|r| r.unwrap())
                    .map(|c| c.summary.into_string())
                    .collect();
            assert_eq!(got, expected, "pathspec {ps:?} mismatch");
        }

        // `././.` resolves to repo root -> matches all commits.
        let spec_root = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["././.".to_string()],
            ..Default::default()
        };
        let root_count =
            stream_commit_chunks_with_spec(&repo, spec_root, 16, CancellationToken::none())
                .unwrap()
                .flat_map(|r| r.unwrap())
                .count();
        assert!(
            root_count >= 5,
            "././. must match all commits, got {root_count}"
        );
    }

    #[test]
    fn test_round17_default_order_uses_commit_time_not_bfs_on_unbalanced_merge() {
        let dir = tempfile::TempDir::new().unwrap();
        let rp = dir.path();
        let run_at = |args: &[&str], ts: Option<&str>| {
            let mut cmd = std::process::Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(rp);
            if let Some(t) = ts {
                cmd.env("GIT_AUTHOR_DATE", t).env("GIT_COMMITTER_DATE", t);
            }
            let out = cmd.output().expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_at(&["init", "-b", "main"], None);
        run_at(&["config", "user.name", "Tigrs Tester"], None);
        run_at(&["config", "user.email", "tester@example.com"], None);

        std::fs::write(rp.join("base.txt"), "B\n").unwrap();
        run_at(&["add", "."], None);
        run_at(&["commit", "-m", "B"], Some("1700000100 +0000"));

        run_at(&["checkout", "-b", "fix"], None);
        std::fs::write(rp.join("fix.txt"), "F1\n").unwrap();
        run_at(&["add", "."], None);
        run_at(&["commit", "-m", "F1"], Some("1700000150 +0000"));

        run_at(&["checkout", "main"], None);
        for (msg, ts) in [
            ("M1", "1700000200 +0000"),
            ("M2", "1700000300 +0000"),
            ("M3", "1700000400 +0000"),
        ] {
            std::fs::write(rp.join("main.txt"), format!("{msg}\n")).unwrap();
            run_at(&["add", "."], None);
            run_at(&["commit", "-m", msg], Some(ts));
        }

        run_at(
            &["merge", "--no-ff", "fix", "-m", "M"],
            Some("1700000500 +0000"),
        );

        let repo = gix::open(rp).expect("open repo");
        let head = repo.head_id().unwrap().detach();
        let spec = RevwalkSpec {
            included: vec![head],
            order: CommitOrder::Default,
            ..Default::default()
        };
        let summaries: Vec<String> =
            stream_commit_chunks_with_spec(&repo, spec, 16, CancellationToken::none())
                .unwrap()
                .flat_map(|b| b.unwrap())
                .map(|c| c.summary.into_string())
                .collect();
        assert_eq!(
            summaries,
            vec!["M", "M3", "M2", "M1", "F1", "B"],
            "CommitOrder::Default must emit reverse-chronological commit-time order (never BFS emitting B before M1)"
        );
    }

    #[test]
    fn test_round22_pathspec_trailing_slash_and_empty_root_commit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rp = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(rp)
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
        run(&["config", "user.name", "Tigrs Tester"]);
        run(&["config", "user.email", "tester@example.com"]);
        run(&["commit", "--allow-empty", "-m", "empty root"]);
        std::fs::write(rp.join("README.md"), "hello\n").unwrap();
        std::fs::create_dir_all(rp.join("sub")).unwrap();
        std::fs::write(rp.join("sub/a.txt"), "sub\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "add readme and sub"]);

        let repo = gix::open(rp).expect("open");
        let head = repo.head_id().unwrap().detach();

        // Trailing slash on a regular file `README.md/` must match ZERO commits.
        let file_slash: Vec<String> = stream_commit_chunks_with_spec(
            &repo,
            RevwalkSpec {
                included: vec![head],
                pathspecs: vec!["README.md/".to_string()],
                ..Default::default()
            },
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .map(|c| c.summary.into_string())
        .collect();
        assert!(
            file_slash.is_empty(),
            "trailing-slash pathspec README.md/ must not match regular file README.md, got {file_slash:?}"
        );

        // Trailing slash on a real directory `sub/` must match the commit modifying `sub/`.
        let dir_slash: Vec<String> = stream_commit_chunks_with_spec(
            &repo,
            RevwalkSpec {
                included: vec![head],
                pathspecs: vec!["sub/".to_string()],
                ..Default::default()
            },
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .map(|c| c.summary.into_string())
        .collect();
        assert_eq!(dir_slash, vec!["add readme and sub"]);

        // Root pathspec `.` must omit the empty root commit (matching `git log -- .`).
        let dot_commits: Vec<String> = stream_commit_chunks_with_spec(
            &repo,
            RevwalkSpec {
                included: vec![head],
                pathspecs: vec![".".to_string()],
                ..Default::default()
            },
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .map(|c| c.summary.into_string())
        .collect();
        assert_eq!(
            dot_commits,
            vec!["add readme and sub"],
            "pathspec `.` must omit empty root commit"
        );
    }

    #[test]
    fn test_round23_p0_4_gitlink_trailing_slash_and_p0_5_parent_rewriting() {
        let dir = tempfile::TempDir::new().unwrap();
        let rp = dir.path();
        let run = |args: &[&str], ts: &str| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_DATE", ts)
                .env("GIT_COMMITTER_DATE", ts)
                .current_dir(rp)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-b", "main"], "1700000000 +0000");
        run(&["config", "user.name", "Tigrs Tester"], "1700000000 +0000");
        run(
            &["config", "user.email", "tester@example.com"],
            "1700000000 +0000",
        );

        // C0: initial target.txt + unrelated.txt + gitlink sub1
        std::fs::write(rp.join("target.txt"), "v0\n").unwrap();
        std::fs::write(rp.join("unrelated.txt"), "u0\n").unwrap();
        run(&["add", "."], "1700000100 +0000");
        let sub_oid_1 = "1111111111111111111111111111111111111111";
        run(
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid_1},sub"),
            ],
            "1700000100 +0000",
        );
        run(&["commit", "-m", "C0"], "1700000100 +0000");

        // C1: unrelated change only
        std::fs::write(rp.join("unrelated.txt"), "u1\n").unwrap();
        run(&["add", "unrelated.txt"], "1700000200 +0000");
        run(&["commit", "-m", "C1_unrelated"], "1700000200 +0000");

        // C2: update gitlink `sub` + target.txt
        let sub_oid_2 = "2222222222222222222222222222222222222222";
        run(
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid_2},sub"),
            ],
            "1700000300 +0000",
        );
        std::fs::write(rp.join("target.txt"), "v1\n").unwrap();
        run(&["add", "target.txt"], "1700000300 +0000");
        run(&["commit", "-m", "C2_target_and_sub"], "1700000300 +0000");

        // C3: another unrelated commit on main, then branch off C3? Branch off C0 for a clean merge!
        std::fs::write(rp.join("unrelated.txt"), "u3\n").unwrap();
        run(&["add", "unrelated.txt"], "1700000400 +0000");
        run(&["commit", "-m", "C3_unrelated"], "1700000400 +0000");

        let repo = gix::open(rp).unwrap();
        let head = repo.head_id().unwrap().detach();

        // 1. P0-4: Trailing slash `sub/` must match gitlink mode 160000 commits C2 and C0.
        let sub_commits: Vec<String> = stream_commit_chunks_with_spec(
            &repo,
            RevwalkSpec {
                included: vec![head],
                pathspecs: vec!["sub/".to_string()],
                ..Default::default()
            },
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .map(|c| c.summary.into_string())
        .collect();
        assert_eq!(sub_commits, vec!["C2_target_and_sub", "C0"]);

        // 2. P0-5: Filtered commits rewrite parents cleanly to nearest kept ancestor (`C2 -> C0`),
        //    even across unkept intermediate `C1_unrelated` and trailing `C3_unrelated`, AND
        //    `Reverse` order keeps valid rewritten parent links while matching `count`.
        let forward_spec = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["target.txt".to_string()],
            ..Default::default()
        };
        let kept_fwd: Vec<CommitSummary> = stream_commit_chunks_with_spec(
            &repo,
            forward_spec.clone(),
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .collect();
        assert_eq!(kept_fwd.len(), 2);
        assert_eq!(kept_fwd[0].summary.as_ref(), "C2_target_and_sub");
        assert_eq!(kept_fwd[1].summary.as_ref(), "C0");
        assert_eq!(
            kept_fwd[0].parents.as_slice(),
            &[kept_fwd[1].id],
            "P0-5: kept commit must rewrite parent past unkept C1 directly to C0"
        );
        assert!(kept_fwd[1].parents.is_empty());

        let counted = count_commits_with_pathspecs_in_repo_cancellable(
            &repo,
            &forward_spec,
            &CancellationToken::none(),
        )
        .unwrap();
        assert_eq!(counted, 2);

        let rev_spec = RevwalkSpec {
            included: vec![head],
            pathspecs: vec!["target.txt".to_string()],
            order: CommitOrder::Reverse,
            ..Default::default()
        };
        let kept_rev: Vec<CommitSummary> =
            stream_commit_chunks_with_spec(&repo, rev_spec, 16, CancellationToken::none())
                .unwrap()
                .flat_map(|b| b.unwrap())
                .collect();
        assert_eq!(kept_rev.len(), 2);
        assert_eq!(kept_rev[0].summary.as_ref(), "C0");
        assert_eq!(kept_rev[1].summary.as_ref(), "C2_target_and_sub");
        assert_eq!(kept_rev[1].parents.as_slice(), &[kept_rev[0].id]);
    }
}
