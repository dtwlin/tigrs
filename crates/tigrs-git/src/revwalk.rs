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

    // Git default history simplification (`revision.c:try_to_simplify_commit`):
    // a commit is kept iff it differs from EVERY parent on at least one pathspec.
    // Otherwise it is TREESAME to at least one parent and unconditionally collapses
    // to its FIRST TREESAME parent in parent order (regardless of `UNINTERESTING`
    // flags), pruning all other parents from traversal.
    for &parent_id in parents {
        let old_tree_oid =
            crate::path_security::verify_loose_object_in_repo_nonblocking(repo, parent_id)
                .ok()
                .and_then(|()| repo.find_object(parent_id).ok())
                .and_then(|p| {
                    gix::objs::CommitRef::from_bytes(&p.data, parent_id.kind())
                        .ok()
                        .map(|c| c.tree())
                });
        if !pathspecs
            .iter()
            .any(|ps| pathspec_changed_merkle(repo, old_tree_oid, new_tree_oid, ps))
        {
            let mut one = ParentIds::new();
            one.push(parent_id);
            return PathspecCommitMatch::Skipped(one);
        }
    }

    PathspecCommitMatch::Kept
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
    let use_streaming_pruned = !spec.pathspecs.is_empty()
        && spec.excluded.is_empty()
        && matches!(spec.order, CommitOrder::Default);
    let (source, pathspec_walk) = if use_streaming_pruned {
        (
            CommitIdSource::Preordered(Vec::new()),
            Some(StreamingPathspecWalk::Pending(Some(spec))),
        )
    } else {
        (CommitIdSource::Pending(Some(spec)), None)
    };
    CommitChunkIterator {
        repo,
        source,
        pathspec_walk,
        chunk_size,
        first_batch_yielded: false,
        cancel,
        finished: false,
        source_exhausted: false,
        rewrite_parents,
        authors: AuthorInterner::default(),
        pending_kept: std::collections::VecDeque::new(),
        filter_state: HashMap::new(),
    }
}

type WalkInfoIter<'a> =
    Box<dyn Iterator<Item = std::result::Result<gix::revision::walk::Info<'a>, gix::Error>> + 'a>;

/// Lazily initialized source of `(ObjectId, ParentIds)` pairs ordered according to [`CommitOrder`].
///
/// For pathspec walks with range exclusions or non-default ordering (`Date`, `Topo`,
/// `AuthorDate`, `Reverse`), runs Git-faithful parent-pruning history simplification and
/// produces pre-simplified `(ObjectId, ParentIds)` pairs directly in [`Self::Preordered`].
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
        rewrite_parents: ParentRewrite,
    ) -> Result<Self> {
        cancel.check_cancelled()?;
        if !spec.pathspecs.is_empty() {
            let pop_order = collect_pruned_pathspec_commits(repo, &spec, cancel, rewrite_parents)?;
            return Ok(Self::Preordered(pop_order));
        }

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
                let pop_order = sort_nodes_by_time_topo(nodes, cancel)?;
                Ok(Self::Preordered(pop_order))
            }
        }
    }

    fn next_commit(
        &mut self,
        repo: &'a gix::Repository,
        cancel: &CancellationToken,
        rewrite_parents: ParentRewrite,
    ) -> Option<Result<(ObjectId, ParentIds)>> {
        if let Self::Pending(spec_slot) = self {
            let spec = spec_slot.take()?;
            match Self::init(repo, spec, cancel, rewrite_parents) {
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

/// Fast zero-allocation extractor for a Unix timestamp from an `author` or `committer` header.
#[inline]
fn extract_header_time_fast(raw: &[u8], start_prefix: &[u8], nl_prefix: &[u8]) -> i64 {
    let headers = if let Some(pos) = memchr::memmem::find(raw, b"\n\n") {
        &raw[..pos]
    } else {
        raw
    };
    let line = if let Some(rest) = headers.strip_prefix(start_prefix) {
        let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        Some(&rest[..end])
    } else if let Some(pos) = memchr::memmem::find(headers, nl_prefix) {
        let rest = &headers[pos + nl_prefix.len()..];
        let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        Some(&rest[..end])
    } else {
        None
    };
    if let Some(line) = line
        && let Some(gt_pos) = memchr::memrchr(b'>', line)
    {
        return parse_ascii_i64(&line[gt_pos + 1..]);
    }
    0
}

/// Fast zero-allocation extractor for `author` Unix timestamp seconds from raw Git commit bytes.
#[inline]
fn extract_author_time_fast(raw: &[u8]) -> i64 {
    extract_header_time_fast(raw, b"author ", b"\nauthor ")
}

/// Fast zero-allocation extractor for `committer` Unix timestamp seconds from raw Git commit bytes.
#[inline]
fn extract_committer_time_fast(raw: &[u8]) -> i64 {
    extract_header_time_fast(raw, b"committer ", b"\ncommitter ")
}

fn load_commit_object(repo: &gix::Repository, commit_id: ObjectId) -> Result<gix::Object<'_>> {
    crate::path_security::verify_loose_object_in_repo_nonblocking(repo, commit_id)
        .map_err(TigError::Git)?;
    repo.find_object(commit_id)
        .map_err(|err| TigError::Git(format!("Failed to load commit {commit_id}: {err}")))
}

fn load_sorted_shallow_commits(repo: &gix::Repository) -> Vec<ObjectId> {
    let mut shallow: Vec<ObjectId> = repo
        .shallow_commits()
        .ok()
        .flatten()
        .map(|commits| commits.iter().copied().collect())
        .unwrap_or_default();
    shallow.sort_unstable();
    shallow
}

fn parse_commit_tree_and_parents(
    commit_id: ObjectId,
    raw: &[u8],
    shallow: &[ObjectId],
) -> Result<(ObjectId, ParentIds)> {
    let commit = gix::objs::CommitRef::from_bytes(raw, commit_id.kind())
        .map_err(|err| TigError::Git(format!("Corrupt commit {commit_id}: {err}")))?;
    let parents = if !shallow.is_empty() && shallow.binary_search(&commit_id).is_ok() {
        ParentIds::new()
    } else {
        commit.parents().collect()
    };
    Ok((commit.tree(), parents))
}

/// Streaming parent-pruning priority-queue walk for default-ordered pathspec queries without
/// range exclusions. Mirrors Git's `revision.c:try_to_simplify_commit` by following only the
/// first TREESAME parent of any skipped merge commit and pruning all other parents.
enum StreamingPathspecWalk {
    Pending(Option<RevwalkSpec>),
    Active(PathspecPrunedWalk),
}

struct PathspecPrunedWalk {
    heap: std::collections::BinaryHeap<(i64, std::cmp::Reverse<usize>, ObjectId)>,
    visited: std::collections::HashSet<ObjectId>,
    seq: usize,
    shallow: Vec<ObjectId>,
    pathspecs: Vec<String>,
}

impl PathspecPrunedWalk {
    fn init(repo: &gix::Repository, spec: RevwalkSpec, cancel: &CancellationToken) -> Result<Self> {
        cancel.check_cancelled()?;
        let shallow = load_sorted_shallow_commits(repo);
        let mut walk = Self {
            heap: std::collections::BinaryHeap::new(),
            visited: std::collections::HashSet::new(),
            seq: 0,
            shallow,
            pathspecs: spec.pathspecs,
        };
        for tip in spec.included {
            cancel.check_cancelled()?;
            walk.enqueue(repo, tip)?;
        }
        Ok(walk)
    }

    fn enqueue(&mut self, repo: &gix::Repository, oid: ObjectId) -> Result<()> {
        if !self.visited.insert(oid) {
            return Ok(());
        }
        let obj = load_commit_object(repo, oid)?;
        let ctime = extract_committer_time_fast(&obj.data);
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        self.heap.push((ctime, std::cmp::Reverse(seq), oid));
        Ok(())
    }

    fn step_one(
        &mut self,
        repo: &gix::Repository,
        cancel: &CancellationToken,
    ) -> Result<Option<ParsedCommitEval>> {
        let Some((_, _, commit_id)) = self.heap.pop() else {
            return Ok(None);
        };
        cancel.check_cancelled()?;
        let obj = load_commit_object(repo, commit_id)?;
        let (tree_id, parents) =
            parse_commit_tree_and_parents(commit_id, &obj.data, &self.shallow)?;

        if let PathspecCommitMatch::Skipped(treesame_parents) =
            eval_commit_treesame_pathspecs(repo, tree_id, &parents, &self.pathspecs)
        {
            for &parent_id in &treesame_parents {
                self.enqueue(repo, parent_id)?;
            }
            return Ok(Some(ParsedCommitEval::Skipped(commit_id, treesame_parents)));
        }

        for &parent_id in &parents {
            self.enqueue(repo, parent_id)?;
        }
        let (raw_author, author_time_secs, summary) = extract_commit_metadata_fast(&obj.data, None);
        Ok(Some(ParsedCommitEval::Kept((
            commit_id,
            parents,
            smallvec::SmallVec::from_slice(raw_author),
            author_time_secs,
            summary,
        ))))
    }
}

/// Runs a complete parent-pruning pathspec traversal with Git-faithful `UNINTERESTING`
/// propagation (matching `revision.c:limit_list` / `try_to_simplify_commit`), simplifies
/// parents of kept commits, and orders the result according to `spec.order`.
///
/// Returns `(ObjectId, ParentIds)` in **reverse** pop order so `Vec::pop()` yields commits
/// in the exact requested order.
fn collect_pruned_pathspec_commits(
    repo: &gix::Repository,
    spec: &RevwalkSpec,
    cancel: &CancellationToken,
    rewrite_parents: ParentRewrite,
) -> Result<Vec<(ObjectId, ParentIds)>> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    const FLAG_SEEN: u8 = 1;
    const FLAG_UNINTERESTING: u8 = 2;
    const FLAG_POPPED: u8 = 4;
    const SLOP_LIMIT: usize = 5;

    cancel.check_cancelled()?;
    if spec.included.is_empty() {
        return Ok(Vec::new());
    }

    let shallow = load_sorted_shallow_commits(repo);
    let shallow_slice = shallow.as_slice();
    let has_exclusions = !spec.excluded.is_empty();

    let mut flags: HashMap<ObjectId, u8> = HashMap::new();
    let mut heap: BinaryHeap<(i64, Reverse<usize>, ObjectId)> = BinaryHeap::new();
    let mut seq = 0usize;
    let mut interesting_in_heap = 0usize;
    let mut slop = SLOP_LIMIT;
    let mut oldest_interesting_time = i64::MAX;

    for &ex in &spec.excluded {
        cancel.check_cancelled()?;
        let entry = flags.entry(ex).or_insert(0);
        if *entry & FLAG_SEEN == 0 {
            let obj = load_commit_object(repo, ex)?;
            let ctime = extract_committer_time_fast(&obj.data);
            *entry = FLAG_SEEN | FLAG_UNINTERESTING;
            heap.push((ctime, Reverse(seq), ex));
            seq = seq.saturating_add(1);
        } else {
            *entry |= FLAG_UNINTERESTING;
        }
    }

    for &inc in &spec.included {
        cancel.check_cancelled()?;
        let entry = flags.entry(inc).or_insert(0);
        if *entry & FLAG_UNINTERESTING != 0 || *entry & FLAG_SEEN != 0 {
            continue;
        }
        let obj = load_commit_object(repo, inc)?;
        let ctime = extract_committer_time_fast(&obj.data);
        *entry = FLAG_SEEN;
        heap.push((ctime, Reverse(seq), inc));
        seq = seq.saturating_add(1);
        interesting_in_heap += 1;
    }

    let mut kept_raw: Vec<(ObjectId, ParentIds, i64, i64)> = Vec::new();
    let mut kept_set: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
    let mut simplify_next: HashMap<ObjectId, ParentIds> = HashMap::new();
    let mut steps = 0usize;

    while let Some((ctime, _, cid)) = heap.pop() {
        if steps.trailing_zeros() >= 8 {
            cancel.check_cancelled()?;
        }
        steps = steps.saturating_add(1);

        let cur_flags = flags.get(&cid).copied().unwrap_or(0);
        if cur_flags & FLAG_UNINTERESTING != 0 {
            if interesting_in_heap == 0 {
                if ctime < oldest_interesting_time {
                    if slop == 0 {
                        break;
                    }
                    slop -= 1;
                } else {
                    slop = SLOP_LIMIT;
                }
            }
            let Ok(obj) = load_commit_object(repo, cid) else {
                continue;
            };
            let Ok((_, parents)) = parse_commit_tree_and_parents(cid, &obj.data, shallow_slice)
            else {
                continue;
            };
            for parent_id in parents {
                let pf = flags.get(&parent_id).copied().unwrap_or(0);
                if pf & FLAG_UNINTERESTING != 0 {
                    continue;
                }
                if pf & FLAG_SEEN != 0 {
                    flags.insert(parent_id, pf | FLAG_UNINTERESTING);
                    slop = SLOP_LIMIT;
                    if pf & FLAG_POPPED == 0 {
                        interesting_in_heap = interesting_in_heap.saturating_sub(1);
                    } else if let Ok(pobj) = load_commit_object(repo, parent_id) {
                        // Clock-skew safety: `parent_id` was already popped earlier as
                        // interesting; re-push as UNINTERESTING so its ancestors are marked too.
                        let ptime = extract_committer_time_fast(&pobj.data);
                        heap.push((ptime, Reverse(seq), parent_id));
                        seq = seq.saturating_add(1);
                    }
                } else if let Ok(pobj) = load_commit_object(repo, parent_id) {
                    let ptime = extract_committer_time_fast(&pobj.data);
                    flags.insert(parent_id, FLAG_SEEN | FLAG_UNINTERESTING);
                    heap.push((ptime, Reverse(seq), parent_id));
                    seq = seq.saturating_add(1);
                }
            }
            continue;
        }

        if cur_flags & FLAG_POPPED != 0 {
            continue;
        }
        flags.insert(cid, cur_flags | FLAG_POPPED);
        interesting_in_heap = interesting_in_heap.saturating_sub(1);
        oldest_interesting_time = oldest_interesting_time.min(ctime);

        let obj = load_commit_object(repo, cid)?;
        let (tree_id, parents) = parse_commit_tree_and_parents(cid, &obj.data, shallow_slice)?;

        let eval = eval_commit_treesame_pathspecs(repo, tree_id, &parents, &spec.pathspecs);

        match eval {
            PathspecCommitMatch::Kept => {
                let author_time = extract_author_time_fast(&obj.data);
                kept_set.insert(cid);
                kept_raw.push((cid, parents.clone(), ctime, author_time));
                for parent_id in parents {
                    let pf = flags.get(&parent_id).copied().unwrap_or(0);
                    if pf & FLAG_SEEN == 0 {
                        let pobj = load_commit_object(repo, parent_id)?;
                        let ptime = extract_committer_time_fast(&pobj.data);
                        flags.insert(parent_id, FLAG_SEEN);
                        heap.push((ptime, Reverse(seq), parent_id));
                        seq = seq.saturating_add(1);
                        interesting_in_heap += 1;
                    }
                }
            }
            PathspecCommitMatch::Skipped(treesame_parents) => {
                if rewrite_parents == ParentRewrite::Simplify {
                    simplify_next.insert(cid, treesame_parents.clone());
                }
                for parent_id in treesame_parents {
                    let pf = flags.get(&parent_id).copied().unwrap_or(0);
                    if pf & FLAG_SEEN == 0 {
                        let pobj = load_commit_object(repo, parent_id)?;
                        let ptime = extract_committer_time_fast(&pobj.data);
                        flags.insert(parent_id, FLAG_SEEN);
                        heap.push((ptime, Reverse(seq), parent_id));
                        seq = seq.saturating_add(1);
                        interesting_in_heap += 1;
                    }
                }
            }
        }
    }

    cancel.check_cancelled()?;

    if has_exclusions {
        kept_set.retain(|cid| flags.get(cid).copied().unwrap_or(0) & FLAG_UNINTERESTING == 0);
        kept_raw.retain(|(cid, _, _, _)| kept_set.contains(cid));
    }

    let mut resolved_cache: HashMap<ObjectId, ParentIds> = HashMap::new();
    let resolve_parent = |start: ObjectId, cache: &mut HashMap<ObjectId, ParentIds>| -> ParentIds {
        let mut chain = Vec::new();
        let mut cur = start;
        let mut visiting = std::collections::HashSet::new();
        let result = loop {
            if flags.get(&cur).copied().unwrap_or(0) & FLAG_UNINTERESTING != 0 {
                break ParentIds::new();
            }
            if kept_set.contains(&cur) {
                let mut one = ParentIds::new();
                one.push(cur);
                break one;
            }
            if let Some(cached) = cache.get(&cur) {
                break cached.clone();
            }
            if !visiting.insert(cur) {
                break ParentIds::new();
            }
            let Some(next) = simplify_next.get(&cur).and_then(|ps| ps.first().copied()) else {
                break ParentIds::new();
            };
            chain.push(cur);
            cur = next;
        };
        for node in chain {
            cache.insert(node, result.clone());
        }
        result
    };

    let simplified: Vec<(ObjectId, ParentIds, i64, i64)> = kept_raw
        .into_iter()
        .map(|(cid, raw_parents, ctime, atime)| {
            let parents = if rewrite_parents == ParentRewrite::Simplify {
                let mut out = ParentIds::new();
                for p in raw_parents {
                    for anc in resolve_parent(p, &mut resolved_cache) {
                        if !out.contains(&anc) {
                            out.push(anc);
                        }
                    }
                }
                out
            } else {
                raw_parents
            };
            (cid, parents, ctime, atime)
        })
        .collect();

    match spec.order {
        CommitOrder::Default => {
            let mut pop_stack: Vec<(ObjectId, ParentIds)> = simplified
                .into_iter()
                .rev()
                .map(|(id, p, _, _)| (id, p))
                .collect();
            pop_stack.shrink_to_fit();
            Ok(pop_stack)
        }
        CommitOrder::Date => {
            let nodes = simplified
                .into_iter()
                .map(|(id, p, ctime, _)| (id, p, ctime))
                .collect();
            sort_nodes_by_time_topo(nodes, cancel)
        }
        CommitOrder::AuthorDate => {
            let nodes = simplified
                .into_iter()
                .map(|(id, p, _, atime)| (id, p, atime))
                .collect();
            sort_nodes_by_time_topo(nodes, cancel)
        }
        CommitOrder::Topo => {
            let nodes = simplified
                .into_iter()
                .map(|(id, p, _, _)| (id, p))
                .collect();
            sort_nodes_by_topo(nodes, cancel)
        }
        CommitOrder::Reverse => {
            let nodes = simplified
                .into_iter()
                .map(|(id, p, ctime, _)| (id, p, ctime))
                .collect();
            let mut pop_stack = sort_nodes_by_time_topo(nodes, cancel)?;
            pop_stack.reverse();
            Ok(pop_stack)
        }
    }
}

/// Topologically orders compact commit nodes using a LIFO stack so branch chains remain
/// contiguous (matching `git log --topo-order`).
///
/// Returns `(ObjectId, ParentIds)` in **reverse** pop order so the caller can `pop()` in O(1).
fn sort_nodes_by_topo(
    nodes: Vec<(ObjectId, ParentIds)>,
    cancel: &CancellationToken,
) -> Result<Vec<(ObjectId, ParentIds)>> {
    let len = nodes.len();
    if len <= 1 {
        return Ok(nodes);
    }

    let mut id_to_idx: HashMap<ObjectId, usize> = HashMap::with_capacity(len);
    for (idx, (id, _)) in nodes.iter().enumerate() {
        if idx.trailing_zeros() >= 10 {
            cancel.check_cancelled()?;
        }
        id_to_idx.insert(*id, idx);
    }

    let mut in_degree = vec![0usize; len];
    let mut parent_indices: Vec<smallvec::SmallVec<[usize; 2]>> = Vec::with_capacity(len);
    for (idx, (_, parents)) in nodes.iter().enumerate() {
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

    let mut stack: Vec<usize> = Vec::new();
    for idx in (0..len).rev() {
        if in_degree[idx] == 0 {
            stack.push(idx);
        }
    }

    let mut order = Vec::with_capacity(len);
    let mut popped = 0usize;
    while let Some(idx) = stack.pop() {
        if popped.trailing_zeros() >= 10 {
            cancel.check_cancelled()?;
        }
        popped += 1;
        order.push(idx);
        for &p_idx in parent_indices[idx].iter().rev() {
            in_degree[p_idx] = in_degree[p_idx].saturating_sub(1);
            if in_degree[p_idx] == 0 {
                stack.push(p_idx);
            }
        }
    }
    drop(parent_indices);
    drop(in_degree);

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

    let mut slots: Vec<Option<(ObjectId, ParentIds)>> = nodes.into_iter().map(Some).collect();
    let mut pop_stack = Vec::with_capacity(len);
    for idx in order.into_iter().rev() {
        if let Some(entry) = slots[idx].take() {
            pop_stack.push(entry);
        }
    }
    Ok(pop_stack)
}

/// Topologically orders compact commit nodes so children always precede their parents while
/// prioritizing commits with newer timestamps (matching `git log --date-order` / `--author-date-order`).
///
/// Returns `(ObjectId, ParentIds)` in **reverse** pop order so the caller can `pop()` in O(1).
fn sort_nodes_by_time_topo(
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

enum FilterState {
    Kept,
    Skipped { parents: ParentIds, resolved: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentRewrite {
    KeepRaw,
    Simplify,
}

struct CommitChunkIterator<'a> {
    repo: &'a gix::Repository,
    source: CommitIdSource<'a>,
    pathspec_walk: Option<StreamingPathspecWalk>,
    chunk_size: usize,
    first_batch_yielded: bool,
    cancel: CancellationToken,
    finished: bool,
    source_exhausted: bool,
    rewrite_parents: ParentRewrite,
    authors: AuthorInterner,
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

impl CommitChunkIterator<'_> {
    fn pull_pathspec_batch(&mut self) -> Result<bool> {
        const BATCH_TARGET: usize = 512;

        if self.source_exhausted {
            return Ok(false);
        }

        let Some(walk_slot) = self.pathspec_walk.as_mut() else {
            self.source_exhausted = true;
            return Ok(false);
        };

        if let StreamingPathspecWalk::Pending(spec_slot) = walk_slot {
            let Some(spec) = spec_slot.take() else {
                self.source_exhausted = true;
                return Ok(false);
            };
            let active = PathspecPrunedWalk::init(self.repo, spec, &self.cancel)?;
            *walk_slot = StreamingPathspecWalk::Active(active);
        }

        let StreamingPathspecWalk::Active(walk) = walk_slot else {
            self.source_exhausted = true;
            return Ok(false);
        };

        let mut progressed = false;
        for _ in 0..BATCH_TARGET {
            match walk.step_one(self.repo, &self.cancel)? {
                Some(ParsedCommitEval::Kept(raw)) => {
                    progressed = true;
                    if self.rewrite_parents == ParentRewrite::Simplify {
                        self.filter_state.insert(raw.0, FilterState::Kept);
                    }
                    self.pending_kept.push_back(raw);
                }
                Some(ParsedCommitEval::Skipped(cid, treesame_parents)) => {
                    progressed = true;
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
                None => {
                    self.source_exhausted = true;
                    break;
                }
            }
        }

        Ok(progressed)
    }

    fn resolve_single_ancestor(&mut self, root_target: ObjectId) -> Result<ParentIds> {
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
            None if self.source_exhausted => {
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
            while !self.filter_state.contains_key(&oid) && !self.source_exhausted {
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
        let is_streaming_pathspec = self.pathspec_walk.is_some();

        // Fast-path for unfiltered revwalks and pre-filtered pathspec revwalks: sequential
        // iteration over the warm pack delta cache combined with SIMD commit metadata extraction
        // maximizes delta-base hit rates and keeps TTFF < 25ms.
        if !is_streaming_pathspec {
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

                match self
                    .source
                    .next_commit(self.repo, &self.cancel, self.rewrite_parents)
                {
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

    #[test]
    fn test_pathspec_history_simplification_prunes_non_treesame_and_redundant_merge_branches() {
        let dir = tempfile::tempdir().unwrap();
        let run_in = |rp: &Path, args: &[&str], ts: Option<&str>| -> String {
            let mut cmd = std::process::Command::new("git");
            cmd.current_dir(rp)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .args(args);
            if let Some(d) = ts {
                cmd.env("GIT_AUTHOR_DATE", d).env("GIT_COMMITTER_DATE", d);
            }
            let out = cmd.output().expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).to_string()
        };

        // --- Case A: Conflict-resolved merge keeping main's version of foo.txt (TREESAME to P1 only) ---
        let rp_a = dir.path().join("case_a");
        std::fs::create_dir_all(&rp_a).unwrap();
        run_in(&rp_a, &["init", "-b", "main"], None);
        std::fs::write(rp_a.join("foo.txt"), "v0\n").unwrap();
        run_in(&rp_a, &["add", "foo.txt"], None);
        run_in(&rp_a, &["commit", "-m", "C0"], Some("1700000100 +0000"));
        let c0_a = run_in(&rp_a, &["rev-parse", "HEAD"], None)
            .trim()
            .to_string();

        run_in(&rp_a, &["checkout", "-b", "feat"], None);
        std::fs::write(rp_a.join("foo.txt"), "feat_discarded\n").unwrap();
        run_in(&rp_a, &["add", "foo.txt"], None);
        run_in(&rp_a, &["commit", "-m", "C_feat"], Some("1700000200 +0000"));

        run_in(&rp_a, &["checkout", "main"], None);
        std::fs::write(rp_a.join("foo.txt"), "main_kept\n").unwrap();
        run_in(&rp_a, &["add", "foo.txt"], None);
        run_in(&rp_a, &["commit", "-m", "C_main"], Some("1700000300 +0000"));
        let c_main_a = run_in(&rp_a, &["rev-parse", "HEAD"], None)
            .trim()
            .to_string();

        // Merge with `-s ours`: M is TREESAME to P1 (C_main) and differs from P2 (C_feat).
        run_in(
            &rp_a,
            &["merge", "-s", "ours", "--no-ff", "-m", "M_ours", "feat"],
            Some("1700000400 +0000"),
        );
        std::fs::write(rp_a.join("foo.txt"), "tip\n").unwrap();
        run_in(&rp_a, &["add", "foo.txt"], None);
        run_in(&rp_a, &["commit", "-m", "C_tip"], Some("1700000500 +0000"));

        let git_a_count: usize = run_in(
            &rp_a,
            &["rev-list", "--count", "HEAD", "--", "foo.txt"],
            None,
        )
        .trim()
        .parse()
        .unwrap();
        assert_eq!(git_a_count, 3);

        let repo_a = gix::open(&rp_a).unwrap();
        let head_a = repo_a.head_id().unwrap().detach();
        for order in [
            CommitOrder::Default,
            CommitOrder::Date,
            CommitOrder::Topo,
            CommitOrder::AuthorDate,
            CommitOrder::Reverse,
        ] {
            let spec = RevwalkSpec {
                included: vec![head_a],
                pathspecs: vec!["foo.txt".to_string()],
                order,
                ..Default::default()
            };
            let commits: Vec<CommitSummary> =
                stream_commit_chunks_with_spec(&repo_a, spec, 16, CancellationToken::none())
                    .unwrap()
                    .flat_map(|b| b.unwrap())
                    .collect();
            let summaries: Vec<&str> = commits.iter().map(|c| c.summary.as_ref()).collect();
            let expected = if order == CommitOrder::Reverse {
                vec!["C0", "C_main", "C_tip"]
            } else {
                vec!["C_tip", "C_main", "C0"]
            };
            assert_eq!(
                summaries, expected,
                "Case A order={order:?} must prune discarded C_feat"
            );
            let c_tip = commits
                .iter()
                .find(|c| c.summary.as_ref() == "C_tip")
                .unwrap();
            let c_main = commits
                .iter()
                .find(|c| c.summary.as_ref() == "C_main")
                .unwrap();
            let c0 = commits.iter().find(|c| c.summary.as_ref() == "C0").unwrap();
            assert_eq!(c_tip.parents.as_slice(), &[c_main.id]);
            assert_eq!(c_main.parents.as_slice(), &[c0.id]);
            assert!(c0.parents.is_empty());
        }
        assert_eq!(
            count_commits_with_pathspecs_in_repo_cancellable(
                &repo_a,
                &RevwalkSpec {
                    included: vec![head_a],
                    pathspecs: vec!["foo.txt".to_string()],
                    ..Default::default()
                },
                &CancellationToken::none(),
            )
            .unwrap(),
            3
        );
        // Range exclusion `C_main..HEAD -- foo.txt` must return only `C_tip` (count = 1).
        let excl_a_spec = RevwalkSpec {
            included: vec![head_a],
            excluded: vec![ObjectId::from_hex(c_main_a.as_bytes()).unwrap()],
            pathspecs: vec!["foo.txt".to_string()],
            ..Default::default()
        };
        let excl_a: Vec<CommitSummary> = stream_commit_chunks_with_spec(
            &repo_a,
            excl_a_spec.clone(),
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .collect();
        assert_eq!(
            excl_a
                .iter()
                .map(|c| c.summary.as_ref())
                .collect::<Vec<_>>(),
            vec!["C_tip"]
        );
        assert!(excl_a[0].parents.is_empty());
        assert_eq!(
            count_commits_with_pathspecs_in_repo_cancellable(
                &repo_a,
                &excl_a_spec,
                &CancellationToken::none()
            )
            .unwrap(),
            1
        );
        let _ = c0_a;

        // --- Case B: Feature branch edits then reverts foo.txt before --no-ff merge (TREESAME to BOTH P1 & P2) ---
        let rp_b = dir.path().join("case_b");
        std::fs::create_dir_all(&rp_b).unwrap();
        run_in(&rp_b, &["init", "-b", "main"], None);
        std::fs::write(rp_b.join("foo.txt"), "v0\n").unwrap();
        run_in(&rp_b, &["add", "foo.txt"], None);
        run_in(&rp_b, &["commit", "-m", "C0"], Some("1700000100 +0000"));
        let c0_b = run_in(&rp_b, &["rev-parse", "HEAD"], None)
            .trim()
            .to_string();

        run_in(&rp_b, &["checkout", "-b", "feat"], None);
        std::fs::write(rp_b.join("foo.txt"), "temp_edit\n").unwrap();
        run_in(&rp_b, &["add", "foo.txt"], None);
        run_in(
            &rp_b,
            &["commit", "-m", "C_feat1"],
            Some("1700000200 +0000"),
        );
        std::fs::write(rp_b.join("foo.txt"), "v0\n").unwrap();
        run_in(&rp_b, &["add", "foo.txt"], None);
        run_in(
            &rp_b,
            &["commit", "-m", "C_feat2"],
            Some("1700000300 +0000"),
        );

        run_in(&rp_b, &["checkout", "main"], None);
        std::fs::write(rp_b.join("other.txt"), "unrelated\n").unwrap();
        run_in(&rp_b, &["add", "other.txt"], None);
        run_in(&rp_b, &["commit", "-m", "C_main"], Some("1700000400 +0000"));

        run_in(
            &rp_b,
            &["merge", "--no-ff", "-m", "M_reverted", "feat"],
            Some("1700000500 +0000"),
        );
        let m_b = run_in(&rp_b, &["rev-parse", "HEAD"], None)
            .trim()
            .to_string();

        std::fs::write(rp_b.join("foo.txt"), "v1\n").unwrap();
        run_in(&rp_b, &["add", "foo.txt"], None);
        run_in(&rp_b, &["commit", "-m", "C_tip"], Some("1700000600 +0000"));

        let reverted_git_count: usize = run_in(
            &rp_b,
            &["rev-list", "--count", "HEAD", "--", "foo.txt"],
            None,
        )
        .trim()
        .parse()
        .unwrap();
        assert_eq!(reverted_git_count, 2);

        let repo_b = gix::open(&rp_b).unwrap();
        let head_b = repo_b.head_id().unwrap().detach();
        for order in [
            CommitOrder::Default,
            CommitOrder::Date,
            CommitOrder::Topo,
            CommitOrder::AuthorDate,
            CommitOrder::Reverse,
        ] {
            let spec = RevwalkSpec {
                included: vec![head_b],
                pathspecs: vec!["foo.txt".to_string()],
                order,
                ..Default::default()
            };
            let commits: Vec<CommitSummary> =
                stream_commit_chunks_with_spec(&repo_b, spec, 16, CancellationToken::none())
                    .unwrap()
                    .flat_map(|b| b.unwrap())
                    .collect();
            let summaries: Vec<&str> = commits.iter().map(|c| c.summary.as_ref()).collect();
            let expected = if order == CommitOrder::Reverse {
                vec!["C0", "C_tip"]
            } else {
                vec!["C_tip", "C0"]
            };
            assert_eq!(
                summaries, expected,
                "Case B order={order:?} must prune reverted side branch"
            );
            let c_tip = commits
                .iter()
                .find(|c| c.summary.as_ref() == "C_tip")
                .unwrap();
            let c0 = commits.iter().find(|c| c.summary.as_ref() == "C0").unwrap();
            assert_eq!(
                c_tip.parents.as_slice(),
                &[c0.id],
                "Case B order={order:?}: C_tip must have single parent [C0], not fabricated merge"
            );
        }
        assert_eq!(
            count_commits_with_pathspecs_in_repo_cancellable(
                &repo_b,
                &RevwalkSpec {
                    included: vec![head_b],
                    pathspecs: vec!["foo.txt".to_string()],
                    ..Default::default()
                },
                &CancellationToken::none(),
            )
            .unwrap(),
            2
        );
        // Range `C0..M_reverted -- foo.txt` must be completely empty (0 commits).
        let reverted_excl_spec = RevwalkSpec {
            included: vec![ObjectId::from_hex(m_b.as_bytes()).unwrap()],
            excluded: vec![ObjectId::from_hex(c0_b.as_bytes()).unwrap()],
            pathspecs: vec!["foo.txt".to_string()],
            ..Default::default()
        };
        let excl_b: Vec<CommitSummary> = stream_commit_chunks_with_spec(
            &repo_b,
            reverted_excl_spec.clone(),
            16,
            CancellationToken::none(),
        )
        .unwrap()
        .flat_map(|b| b.unwrap())
        .collect();
        assert!(
            excl_b.is_empty(),
            "C0..M_reverted -- foo.txt must be empty, got: {excl_b:?}"
        );
        assert_eq!(
            count_commits_with_pathspecs_in_repo_cancellable(
                &repo_b,
                &reverted_excl_spec,
                &CancellationToken::none()
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn test_metadata_and_topo_sort_edge_cases_including_cycles_and_negative_timestamps() {
        // Negative timestamp, leading spaces, and non-digit termination.
        assert_eq!(parse_ascii_i64(b"   -12345 +0000"), -12_345);
        assert_eq!(parse_ascii_i64(b"1700000000 -0700"), 1_700_000_000);
        assert_eq!(parse_ascii_i64(b"abc"), 0);

        // `author` at byte 0 (no preceding `tree`), leading CRLF before summary, non-ASCII summary.
        let raw_first =
            b"author Alice <a@example.com> 1700000100 +0000\n\n\r\n\r\nhello \xc3\xa9\r\nbody";
        let (author, ts, summary) = extract_commit_metadata_fast(raw_first, None);
        assert_eq!(author, b"Alice");
        assert_eq!(ts, 1_700_000_100);
        assert_eq!(&*summary, "hello é");
        assert_eq!(extract_author_time_fast(raw_first), 1_700_000_100);
        assert_eq!(extract_committer_time_fast(raw_first), 0);

        // Missing author header falls back to `<unknown>` and time_hint.
        let raw_no_author = b"tree 1111111111111111111111111111111111111111\n\nsubject only";
        let (author2, ts2, summary2) = extract_commit_metadata_fast(raw_no_author, Some(999));
        assert_eq!(author2, b"<unknown>");
        assert_eq!(ts2, 999);
        assert_eq!(&*summary2, "subject only");

        // `sort_nodes_by_topo` and `sort_nodes_by_time_topo`: empty, single, diamond, and cycle fallback.
        let tok = CancellationToken::none();
        let id1 = ObjectId::from_bytes_or_panic(&[1u8; 20]);
        let id2 = ObjectId::from_bytes_or_panic(&[2u8; 20]);
        let id3 = ObjectId::from_bytes_or_panic(&[3u8; 20]);

        assert!(sort_nodes_by_topo(vec![], &tok).unwrap().is_empty());
        assert_eq!(
            sort_nodes_by_topo(vec![(id1, ParentIds::new())], &tok)
                .unwrap()
                .len(),
            1
        );

        // Artificial cycle id1 <-> id2 plus root id3 must still emit all 3 nodes without hanging.
        let cycle_topo = sort_nodes_by_topo(
            vec![
                (id1, smallvec::smallvec![id2]),
                (id2, smallvec::smallvec![id1]),
                (id3, ParentIds::new()),
            ],
            &tok,
        )
        .unwrap();
        assert_eq!(cycle_topo.len(), 3);

        let cycle_time = sort_nodes_by_time_topo(
            vec![
                (id1, smallvec::smallvec![id2], 200),
                (id2, smallvec::smallvec![id1], 100),
                (id3, ParentIds::new(), 300),
            ],
            &tok,
        )
        .unwrap();
        assert_eq!(cycle_time.len(), 3);
        // Pop order is reversed, so highest-priority non-cyclic node id3 pops first (at back).
        assert_eq!(cycle_time.last().unwrap().0, id3);

        // Pre-cancelled token aborts topo sorts.
        let (src, ctok) = CancellationToken::new();
        src.cancel();
        assert!(matches!(
            sort_nodes_by_topo(
                vec![(id1, smallvec::smallvec![id2]), (id2, ParentIds::new())],
                &ctok
            ),
            Err(TigError::Cancelled)
        ));
        assert!(matches!(
            sort_nodes_by_time_topo(
                vec![
                    (id1, smallvec::smallvec![id2], 200),
                    (id2, ParentIds::new(), 100)
                ],
                &ctok
            ),
            Err(TigError::Cancelled)
        ));
    }

    #[test]
    fn test_revwalk_count_pathspecs_clock_skew_exclusions_and_deep_ancestor_resolution() {
        use std::fmt::Write as _;
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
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
        run(&["config", "user.name", "Revwalk Tester"]);
        run(&["config", "user.email", "revwalk@example.com"]);

        // Build 540 linear commits via fast-import:
        // Commit 1 touches `target.rs` (ts=1700000001).
        // Commits 2..=539 touch `noise.txt` (crossing the 512-commit BATCH_TARGET inside `resolve_single_ancestor`).
        // Commit 540 touches `target.rs` (ts=1700000600).
        // Also create a clock-skewed branch `excluded_br` whose commit has an OLDER timestamp
        // than its parent so `collect_pruned_pathspec_commits` exercises clock-skew re-push!
        let mut fi = String::with_capacity(128 * 1024);
        let _ = write!(
            fi,
            "blob\nmark :1\ndata 3\nv1\n\ncommit refs/heads/main\nmark :2\n\
             author T <t@example.com> 1700000001 +0000\ncommitter T <t@example.com> 1700000001 +0000\n\
             data 8\ntarget 1\nM 100644 :1 target.rs\n"
        );
        let mut prev = 2usize;
        let mut next = 3usize;
        for i in 2..=539usize {
            let bm = next;
            let cm = next + 1;
            next += 2;
            let body = format!("noise {i}\n");
            let msg = format!("noise {i}");
            let ts = 1_700_000_000 + i;
            let _ = write!(
                fi,
                "blob\nmark :{bm}\ndata {}\n{}\ncommit refs/heads/main\nmark :{cm}\n\
                 author T <t@example.com> {ts} +0000\ncommitter T <t@example.com> {ts} +0000\n\
                 data {}\n{}\nfrom :{prev}\nM 100644 :{bm} noise.txt\n",
                body.len(),
                body,
                msg.len(),
                msg
            );
            prev = cm;
        }
        // Excluded branch tip with intentionally older committer timestamp (clock skew) pointing at commit 2.
        let excl_mark = next;
        next += 1;
        let _ = write!(
            fi,
            "commit refs/heads/excluded_br\nmark :{excl_mark}\n\
             author T <t@example.com> 1699999000 +0000\ncommitter T <t@example.com> 1699999000 +0000\n\
             data 12\nexcluded tip\nfrom :2\n"
        );
        let final_blob = next;
        let final_commit = next + 1;
        let _ = write!(
            fi,
            "blob\nmark :{final_blob}\ndata 3\nv2\n\ncommit refs/heads/main\nmark :{final_commit}\n\
             author T <t@example.com> 1700000600 +0000\ncommitter T <t@example.com> 1700000600 +0000\n\
             data 8\ntarget 2\nfrom :{prev}\nM 100644 :{final_blob} target.rs\n"
        );

        let mut child = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fast-import", "--quiet"])
            .current_dir(path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn fast-import");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(fi.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());

        let head = ObjectId::from_hex(run(&["rev-parse", "main"]).as_bytes()).unwrap();
        let excl = ObjectId::from_hex(run(&["rev-parse", "excluded_br"]).as_bytes()).unwrap();
        let repo = gix::open(path).unwrap();

        // 1. Streaming pathspec walk across >512 skipped commits must rewrite target 2's parent to target 1.
        let spec = RevwalkSpec {
            included: vec![head],
            excluded: Vec::new(),
            pathspecs: vec!["target.rs".to_string()],
            display_title: "target.rs".to_string(),
            order: CommitOrder::Default,
        };
        let commits: Vec<CommitSummary> =
            stream_commit_chunks_with_spec(&repo, spec.clone(), 10, CancellationToken::none())
                .unwrap()
                .flat_map(|b| b.unwrap())
                .collect();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].summary.as_ref(), "target 2");
        assert_eq!(commits[1].summary.as_ref(), "target 1");
        assert_eq!(commits[0].parents.as_slice(), &[commits[1].id]);

        // 2. Direct `count_commits_for_spec` with pathspecs uses safe in-process repo discovery.
        assert_eq!(count_commits_for_spec(path, &spec).unwrap(), 2);

        // 3. Pathspec walk with clock-skewed exclusion excludes `target 1` across ALL order modes.
        for order in [
            CommitOrder::Default,
            CommitOrder::Date,
            CommitOrder::AuthorDate,
            CommitOrder::Topo,
            CommitOrder::Reverse,
        ] {
            let excl_spec = RevwalkSpec {
                included: vec![head],
                excluded: vec![excl],
                pathspecs: vec!["target.rs".to_string()],
                display_title: "excl".to_string(),
                order,
            };
            let res: Vec<CommitSummary> =
                stream_commit_chunks_with_spec(&repo, excl_spec, 10, CancellationToken::none())
                    .unwrap()
                    .flat_map(|b| b.unwrap())
                    .collect();
            assert_eq!(res.len(), 1, "order={order:?}");
            assert_eq!(res[0].summary.as_ref(), "target 2");
            assert!(
                res[0].parents.is_empty(),
                "excluded ancestor must be pruned"
            );
        }

        // 4. Reverse and AuthorDate cancellation aborts promptly.
        for order in [CommitOrder::Reverse, CommitOrder::AuthorDate] {
            let (src, ctok) = CancellationToken::new();
            src.cancel();
            let mut it = stream_commit_chunks_with_spec(
                &repo,
                RevwalkSpec {
                    included: vec![head],
                    order,
                    ..Default::default()
                },
                10,
                ctok,
            )
            .unwrap();
            assert!(matches!(it.next(), Some(Err(TigError::Cancelled))));
        }
    }

    #[test]
    fn test_round3_treesame_merge_with_excluded_second_parent_follows_first_treesame() {
        use std::io::Write as _;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path();
        let run = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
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
        // DAG where merge M has P1 (reverted foo.txt back to R's state) and P2 (untouched foo.txt):
        // M is TREESAME to BOTH P1 and P2 on `foo.txt`.
        // `a_older` (ts < M) and `a_newer` (ts > M) both descend from P2, testing exclusion
        // determinism regardless of commit-timestamp ordering in the priority queue.
        let fi = "\
blob\nmark :1\ndata 5\nbase\n\n\
blob\nmark :2\ndata 8\nchanged\n\n\
blob\nmark :3\ndata 5\nside\n\n\
blob\nmark :4\ndata 4\nold\n\n\
blob\nmark :5\ndata 4\nnew\n\n\
commit refs/heads/root\nmark :10\n\
author T <t@example.com> 1700001000 +0000\ncommitter T <t@example.com> 1700001000 +0000\n\
data 1\nR\nM 100644 :1 foo.txt\n\
commit refs/heads/main\nmark :11\n\
author T <t@example.com> 1700001001 +0000\ncommitter T <t@example.com> 1700001001 +0000\n\
data 1\nK\nfrom :10\nM 100644 :2 foo.txt\n\
commit refs/heads/main\nmark :12\n\
author T <t@example.com> 1700001002 +0000\ncommitter T <t@example.com> 1700001002 +0000\n\
data 2\nP1\nfrom :11\nM 100644 :1 foo.txt\n\
commit refs/heads/side\nmark :13\n\
author T <t@example.com> 1700001003 +0000\ncommitter T <t@example.com> 1700001003 +0000\n\
data 2\nP2\nfrom :10\nM 100644 :3 other.txt\n\
commit refs/heads/a_older\nmark :14\n\
author T <t@example.com> 1700001004 +0000\ncommitter T <t@example.com> 1700001004 +0000\n\
data 7\nA_older\nfrom :13\nM 100644 :4 a_old.txt\n\
commit refs/heads/main\nmark :15\n\
author T <t@example.com> 1700001005 +0000\ncommitter T <t@example.com> 1700001005 +0000\n\
data 1\nM\nfrom :12\nmerge :13\nM 100644 :1 foo.txt\nM 100644 :3 other.txt\n\
commit refs/heads/a_newer\nmark :16\n\
author T <t@example.com> 1700002000 +0000\ncommitter T <t@example.com> 1700002000 +0000\n\
data 7\nA_newer\nfrom :13\nM 100644 :5 a_new.txt\n";

        let mut child = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fast-import", "--quiet"])
            .current_dir(path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn fast-import");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(fi.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());

        let m_oid = ObjectId::from_hex(run(&["rev-parse", "main"]).as_bytes()).unwrap();
        let repo = gix::open(path).unwrap();

        for excl_ref in ["side", "a_older", "a_newer"] {
            let excl_oid = ObjectId::from_hex(run(&["rev-parse", excl_ref]).as_bytes()).unwrap();
            let git_out = run(&[
                "rev-list",
                "--format=%s",
                &format!("{excl_ref}..main"),
                "--",
                "foo.txt",
            ]);
            let git_subjects: Vec<&str> = git_out
                .lines()
                .filter(|l| !l.starts_with("commit "))
                .collect();
            assert_eq!(
                git_subjects,
                vec!["P1", "K"],
                "sanity check git rev-list for {excl_ref}"
            );

            for order in [CommitOrder::Default, CommitOrder::Date, CommitOrder::Topo] {
                let spec = RevwalkSpec {
                    included: vec![m_oid],
                    excluded: vec![excl_oid],
                    pathspecs: vec!["foo.txt".to_string()],
                    display_title: format!("{excl_ref}..main -- foo.txt"),
                    order,
                };
                let got: Vec<String> =
                    stream_commit_chunks_with_spec(&repo, spec, 10, CancellationToken::none())
                        .unwrap()
                        .flat_map(|b| b.unwrap())
                        .map(|c| c.summary.to_string())
                        .collect();
                assert_eq!(
                    got,
                    vec!["P1".to_string(), "K".to_string()],
                    "TREESAME merge must unconditionally follow first TREESAME parent P1 (excl={excl_ref}, order={order:?})"
                );
            }
        }
    }
}
