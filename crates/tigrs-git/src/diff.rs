// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Commit, tree, and working-tree diff computation, hunk extraction, and diffstat calculation.

use crate::userdiff::{DriverResolver, FuncMatcher};
use gix::ObjectId;
use gix::bstr::ByteSlice;
use gix::diff::blob::InternedInput;
use gix::diff::blob::platform::prepare_diff::Operation;
use gix::diff::blob::unified_diff::{
    ConsumeHunk, ContextSize, DiffLineKind as GixDiffLineKind, HunkHeader,
};
use std::rc::Rc;
use std::sync::Arc;
use tigrs_core::ansi::strip_control_chars;
use tigrs_core::error::{Result, TigError};

/// Maximum blob size (in bytes) loaded for diff computation (50 MB).
pub const MAX_DIFF_BLOB_BYTES: usize = 50 * 1024 * 1024;

/// Maximum total added + deleted blob entries eligible for similarity rename scoring in a single
/// tree-to-tree or tree-to-index diff. Above this count, rename detection degrades cleanly to
/// exact-OID (100% identical) matching so `gix-diff`'s per-item `Signature` table cannot OOM.
pub(crate) const MAX_SIMILARITY_RENAME_ITEMS: usize = 256;

/// Maximum size (in bytes) of any individual candidate blob for similarity rename scoring (2 MiB).
pub(crate) const MAX_SIMILARITY_SINGLE_BLOB_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum cumulative candidate blob size (in bytes) hashed across a single similarity rename
/// pass (16 MiB).
pub(crate) const MAX_SIMILARITY_TOTAL_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum lines per file eligible for in-process line diffing (matches `status.rs`).
const MAX_DIFF_LINES_PER_FILE: usize = 100_000;

/// Maximum cumulative rendered hunk lines retained across a single [`CommitDiff`].
const MAX_COMMIT_DIFF_TOTAL_LINES: usize = 200_000;

/// Maximum cumulative rendered hunk text bytes retained across a single [`CommitDiff`] (64 MiB).
const MAX_COMMIT_DIFF_TOTAL_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of [`FileDiff`] entries retained in a single [`CommitDiff`].
const MAX_COMMIT_DIFF_FILES: usize = 100_000;

/// Represents the status of a changed file in a commit diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileChangeStatus {
    /// File was created.
    Added,
    /// File was deleted.
    Deleted,
    /// File content or mode was modified.
    Modified,
    /// File was renamed from another path.
    Renamed {
        /// Source path before rename.
        source_path: String,
        /// Similarity percentage (0..100).
        similarity_pct: u32,
    },
    /// File was copied from another path.
    Copied {
        /// Source path copied from.
        source_path: String,
        /// Similarity percentage (0..100).
        similarity_pct: u32,
    },
    /// Entry type changed (e.g. file to symlink).
    TypeChanged,
}

/// A line in a diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLineKind {
    /// Unchanged context line.
    Context,
    /// Added line (+).
    Add,
    /// Removed line (-).
    Remove,
}

/// A single line in a diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkLine {
    /// Whether this is an addition, deletion, or context line.
    pub kind: DiffLineKind,
    /// Text content of the line without line terminator.
    pub content: String,
    /// True when this is the final line of its side's blob and that blob does
    /// not end in a newline. Git renders `\ No newline at end of file` after it.
    pub no_newline_at_eof: bool,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<HunkLine>() == 32);

/// A unified diff hunk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffHunk {
    /// 1-based start line in the old file.
    pub old_start: u32,
    /// Number of lines in the old hunk.
    pub old_len: u32,
    /// 1-based start line in the new file.
    pub new_start: u32,
    /// Number of lines in the new hunk.
    pub new_len: u32,
    /// Enclosing "function" line shown after the `@@ ... @@` marker, if any.
    pub func_context: Option<String>,
    /// Lines comprising the hunk.
    pub lines: Vec<HunkLine>,
    /// Sparse original raw bytes for lines whose sanitized display `content` differs
    /// from the exact on-disk bytes (e.g., form-feed `0x0c` or non-UTF-8 bytes), stored
    /// in ascending `line_idx` order so clean lines pay zero per-line memory overhead.
    pub raw_lines: Vec<(usize, Box<[u8]>)>,
}

impl DiffHunk {
    /// Records the exact raw byte payload for `line_idx` only when it differs from `sanitized`.
    pub(crate) fn record_raw_line(&mut self, line_idx: usize, sanitized: &str, raw: &[u8]) {
        if sanitized.as_bytes() != raw {
            self.raw_lines
                .push((line_idx, raw.to_vec().into_boxed_slice()));
        }
    }

    /// Returns the original raw bytes for `line_idx` if recorded, or falls back to
    /// `self.lines[line_idx].content.as_bytes()`.
    #[must_use]
    pub fn raw_line_bytes(&self, line_idx: usize) -> &[u8] {
        if let Ok(pos) = self
            .raw_lines
            .binary_search_by_key(&line_idx, |(idx, _)| *idx)
        {
            &self.raw_lines[pos].1
        } else {
            self.lines
                .get(line_idx)
                .map_or(&[], |l| l.content.as_bytes())
        }
    }
}

/// Diff for a single file in a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    /// Relative path of the file in the repository.
    pub path: String,
    /// Original unsanitized raw path bytes when they differ from `path.as_bytes()`.
    pub raw_path: Option<Box<[u8]>>,
    /// Original unsanitized raw source path bytes for renames/copies when different from `source_path`.
    pub raw_old_path: Option<Box<[u8]>>,
    /// Kind of change (addition, deletion, modification, rename).
    pub status: FileChangeStatus,
    /// Old object ID, if available.
    pub old_id: Option<ObjectId>,
    /// New object ID, if available.
    pub new_id: Option<ObjectId>,
    /// Old file mode, if available.
    pub old_mode: Option<u32>,
    /// New file mode, if available.
    pub new_mode: Option<u32>,
    /// True if either side is detected as binary.
    pub is_binary: bool,
    /// True when `.gitattributes` marks this path `linguist-generated`.
    pub is_generated: bool,
    /// Number of added lines.
    pub additions: usize,
    /// Number of deleted lines.
    pub deletions: usize,
    /// Diff hunks for text files.
    pub hunks: Vec<DiffHunk>,
}

impl Default for FileDiff {
    fn default() -> Self {
        Self {
            path: String::new(),
            raw_path: None,
            raw_old_path: None,
            status: FileChangeStatus::Modified,
            old_id: None,
            new_id: None,
            old_mode: None,
            new_mode: None,
            is_binary: false,
            is_generated: false,
            additions: 0,
            deletions: 0,
            hunks: Vec::new(),
        }
    }
}

impl FileDiff {
    /// Returns the exact raw repository-relative path bytes for patch synthesis and staging.
    #[must_use]
    pub fn raw_path_bytes(&self) -> &[u8] {
        self.raw_path.as_deref().unwrap_or(self.path.as_bytes())
    }

    /// Returns the exact raw source path bytes for renames/copies, or [`Self::raw_path_bytes`]
    /// for in-place changes.
    #[must_use]
    pub fn raw_old_path_bytes(&self) -> &[u8] {
        if let Some(raw_old) = self.raw_old_path.as_deref() {
            raw_old
        } else {
            match &self.status {
                FileChangeStatus::Renamed { source_path, .. }
                | FileChangeStatus::Copied { source_path, .. } => source_path.as_bytes(),
                _ => self.raw_path_bytes(),
            }
        }
    }
}

/// Aggregated diff statistics for a commit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiffSummaryStats {
    /// Total number of files changed.
    pub files_changed: usize,
    /// Total insertions across all files.
    pub insertions: usize,
    /// Total deletions across all files.
    pub deletions: usize,
}

/// Semantic kind of a synthetic working-tree diff created from status entries.
///
/// Carried alongside the canonical English [`CommitDiff::title`] so the UI can
/// localize synthetic working-tree headings (including per-file titles) without
/// breaking internal equality checks or string matching on `CommitDiff::title`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntheticDiffKind {
    /// Section diff for all staged changes (`"Staged changes"`).
    StagedSection,
    /// Section diff for all unstaged changes (`"Unstaged changes"`).
    UnstagedSection,
    /// Section diff for all untracked changes (`"Untracked changes"`).
    UntrackedSection,
    /// Section diff for all unmerged paths (`"Unmerged paths"`).
    UnmergedSection,
    /// Single-file staged diff (`"Changes to be committed: <path>"`).
    StagedFile(String),
    /// Single-file unstaged diff (`"Changes not staged for commit: <path>"`).
    UnstagedFile(String),
    /// Single-file untracked diff (`"Untracked file: <path>"`).
    UntrackedFile(String),
    /// Single-file unmerged diff (`"Unmerged path: <path>"`).
    UnmergedFile(String),
}

impl SyntheticDiffKind {
    /// Returns `true` when this synthetic diff compares against the live working tree
    /// (`Unstaged`, `Untracked`, or `Unmerged`), rather than staged index blobs.
    #[must_use]
    pub const fn is_worktree_backed(&self) -> bool {
        matches!(
            self,
            Self::UnstagedSection
                | Self::UntrackedSection
                | Self::UnmergedSection
                | Self::UnstagedFile(_)
                | Self::UntrackedFile(_)
                | Self::UnmergedFile(_)
        )
    }

    /// Returns the canonical English title corresponding to this synthetic diff kind.
    #[must_use]
    pub fn canonical_title(&self) -> String {
        match self {
            Self::StagedSection => "Staged changes".to_string(),
            Self::UnstagedSection => "Unstaged changes".to_string(),
            Self::UntrackedSection => "Untracked changes".to_string(),
            Self::UnmergedSection => "Unmerged paths".to_string(),
            Self::StagedFile(path) => format!("Changes to be committed: {path}"),
            Self::UnstagedFile(path) => format!("Changes not staged for commit: {path}"),
            Self::UntrackedFile(path) => format!("Untracked file: {path}"),
            Self::UnmergedFile(path) => format!("Unmerged path: {path}"),
        }
    }
}

/// Full diff information for a single commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitDiff {
    /// Object ID of the commit.
    pub commit_id: ObjectId,
    /// Parent commit IDs.
    pub parent_ids: Vec<ObjectId>,
    /// Author name.
    pub author_name: Arc<str>,
    /// Author email.
    pub author_email: Arc<str>,
    /// Formatted author date (e.g. "Tue Jul 28 01:00:47 2026 +0200").
    pub author_date: String,
    /// Committer name.
    pub committer_name: Arc<str>,
    /// Committer email.
    pub committer_email: Arc<str>,
    /// Formatted committer date.
    pub committer_date: String,
    /// Commit subject (first line of commit message).
    pub title: Arc<str>,
    /// Remaining body of the commit message, if non-empty.
    pub body: Option<String>,
    /// List of file diffs.
    pub files: Vec<FileDiff>,
    /// Aggregated diff statistics.
    pub stats: DiffSummaryStats,
    /// True when this commit is a shallow boundary ("grafted") commit whose
    /// parent history is unavailable locally.
    pub is_shallow: bool,
    /// Present for synthetic working-tree status diffs so the UI can localize
    /// section and per-file headings without matching on `title`.
    pub synthetic_kind: Option<SyntheticDiffKind>,
}

/// Counts lines in a blob using Git's tokenization: a trailing newline does not
/// start a new line, and an empty blob has zero lines.
fn count_lines(buf: &[u8]) -> u32 {
    if buf.is_empty() {
        return 0;
    }
    let newlines = u32::try_from(memchr::memchr_iter(b'\n', buf).count()).unwrap_or(u32::MAX);
    if buf.ends_with(b"\n") {
        newlines
    } else {
        newlines.saturating_add(1)
    }
}

/// Whether a blob is non-empty and lacks a trailing newline.
fn lacks_trailing_newline(buf: &[u8]) -> bool {
    !buf.is_empty() && !buf.ends_with(b"\n")
}

/// Splits a blob into lines with terminators removed, matching Git's tokenizer.
pub fn split_lines(buf: &[u8]) -> Vec<&[u8]> {
    if buf.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<&[u8]> = buf.split(|&b| b == b'\n').collect();
    // A trailing newline yields a final empty element that is not a real line.
    if buf.ends_with(b"\n") {
        out.pop();
    }
    out
}

/// Splits a blob into lines keeping each line's trailing `\n` attached.
///
/// Used as the token stream for `InternedInput` so that a final line without a
/// trailing newline (`b"line2"`) does not intern to the same token as a line
/// ending in a newline (`b"line2\n"`).
fn split_lines_inclusive(buf: &[u8]) -> Vec<&[u8]> {
    if buf.is_empty() {
        return Vec::new();
    }
    buf.split_inclusive(|&b| b == b'\n').collect()
}

/// Finds the function context Git attaches to a hunk starting at
/// `hunk_start_1based` in the old file.
///
/// The scan runs backwards from the line immediately preceding the hunk all
/// the way to the start of the file, and is deliberately *not* bounded by the
/// previous hunk: verified against `git diff-tree`, two hunks 20 lines apart
/// with only one identifier line above them both report that same name.
///
/// To avoid `O(N^2)` rescanning when a file has many hunks, `last_func_scan`
/// memoizes `(highest_scanned_idx, result_at_or_above_idx)` so each line index
/// in `old_lines` is evaluated against `matcher` at most once (`O(N)` total).
fn find_func_context(
    matcher: &FuncMatcher,
    old_lines: &[&[u8]],
    hunk_start_1based: u32,
    last_func_scan: &mut Option<(usize, Option<String>)>,
    cancel: &tigrs_core::cancel::CancellationToken,
) -> Option<String> {
    let first_idx = usize::try_from(hunk_start_1based).ok()?.checked_sub(1)?;
    let start_idx = first_idx.checked_sub(1)?;
    let mut idx = start_idx;
    let result = loop {
        if (start_idx - idx).is_multiple_of(1024) && cancel.is_cancelled() {
            return None;
        }
        if let Some((prev_scanned_idx, ref prev_result)) = *last_func_scan
            && idx <= prev_scanned_idx
        {
            break prev_result.clone();
        }
        if let Some(found) = old_lines.get(idx).and_then(|line| matcher.find(line)) {
            break Some(strip_control_chars(&found).into_owned());
        }
        let Some(next_idx) = idx.checked_sub(1) else {
            break None;
        };
        idx = next_idx;
    };
    *last_func_scan = Some((start_idx, result.clone()));
    result
}

/// Validates a single loose object OID non-blockingly across `obj_dirs` when its
/// two-hex-digit fanout directory exists on disk.
#[inline]
fn verify_loose_oid(
    obj_dirs: &[std::path::PathBuf],
    has_loose_bucket: &[bool; 256],
    oid: ObjectId,
) -> Result<()> {
    if !has_loose_bucket[usize::from(oid.as_bytes()[0])] {
        return Ok(());
    }
    crate::path_security::verify_loose_object_nonblocking(obj_dirs, oid).map_err(TigError::Security)
}

/// Returns `true` when `objects/info/alternates` exists (as any filesystem entry) under
/// `repo.common_dir()` or `repo.git_dir()`.
#[inline]
fn repo_has_alternates_file(repo: &gix::Repository) -> bool {
    repo.common_dir()
        .join("objects")
        .join("info")
        .join("alternates")
        .symlink_metadata()
        .is_ok()
        || repo
            .git_dir()
            .join("objects")
            .join("info")
            .join("alternates")
            .symlink_metadata()
            .is_ok()
}

/// Returns `true` when `oid` refers to a blob whose declared object header
/// exceeds `max_bytes`, avoiding zlib inflation of oversized blobs.
fn blob_header_exceeds_limit(
    repo: &gix::Repository,
    oid: Option<ObjectId>,
    max_bytes: usize,
) -> bool {
    oid.and_then(|id| repo.find_header(id).ok())
        .is_some_and(|h| h.kind() == gix::object::Kind::Blob && h.size() > max_bytes as u64)
}

/// Builds a whole-file add or delete hunk for a single blob, validating loose-object
/// safety, object header size, per-file line limit, and cumulative `CommitDiff` budget
/// before inflating/rendering the payload.
fn whole_blob_hunks_checked(
    repo: &gix::Repository,
    obj_dirs: &[std::path::PathBuf],
    has_loose_bucket: &[bool; 256],
    oid: Option<ObjectId>,
    is_add: bool,
    remaining_lines: &mut usize,
    remaining_bytes: &mut usize,
) -> Result<(bool, Vec<DiffHunk>, usize)> {
    let Some(id) = oid else {
        return Ok((false, Vec::new(), 0));
    };
    verify_loose_oid(obj_dirs, has_loose_bucket, id)?;
    if *remaining_lines == 0 || *remaining_bytes == 0 {
        return Ok((false, Vec::new(), 0));
    }
    if blob_header_exceeds_limit(repo, Some(id), MAX_DIFF_BLOB_BYTES) {
        return Ok((true, Vec::new(), 0));
    }
    let Ok(obj) = repo.find_object(id) else {
        return Ok((false, Vec::new(), 0));
    };
    if obj.data.len() > MAX_DIFF_BLOB_BYTES
        || crate::tree::is_binary_data(&obj.data)
        || count_lines_exceeds(&obj.data, MAX_DIFF_LINES_PER_FILE)
    {
        return Ok((true, Vec::new(), 0));
    }
    let (hunks, count) =
        whole_file_hunk_bounded(&obj.data, is_add, remaining_lines, remaining_bytes);
    Ok((false, hunks, count))
}

/// Builds a single-line submodule add or delete hunk.
fn submodule_single_side_hunk(oid: ObjectId, is_add: bool) -> DiffHunk {
    let kind = if is_add {
        DiffLineKind::Add
    } else {
        DiffLineKind::Remove
    };
    DiffHunk {
        old_start: u32::from(!is_add),
        old_len: u32::from(!is_add),
        new_start: u32::from(is_add),
        new_len: u32::from(is_add),
        func_context: None,
        lines: vec![HunkLine {
            kind,
            content: format!("Subproject commit {oid}"),
            no_newline_at_eof: false,
        }],
        raw_lines: Vec::new(),
    }
}

/// Returns `true` if `buf` contains strictly more than `max_lines` newline-delimited lines,
/// scanning with zero heap allocations and short-circuiting immediately at `max_lines + 1`.
fn count_lines_exceeds(buf: &[u8], max_lines: usize) -> bool {
    if buf.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for _ in memchr::memchr_iter(b'\n', buf) {
        count += 1;
        if count > max_lines {
            return true;
        }
    }
    if !buf.ends_with(b"\n") {
        count += 1;
    }
    count > max_lines
}

/// Builds the single hunk representing an entire blob being added or removed, bounded by
/// `remaining_lines` and `remaining_bytes` so shared-blob multi-entry commits cannot exhaust RAM.
///
/// Used for type changes, where Git renders the old object as a full deletion
/// and the new object as a full addition rather than diffing them against each
/// other. Returns the hunk list and the number of lines involved.
fn whole_file_hunk_bounded(
    buf: &[u8],
    is_add: bool,
    remaining_lines: &mut usize,
    remaining_bytes: &mut usize,
) -> (Vec<DiffHunk>, usize) {
    if buf.is_empty() || *remaining_lines == 0 || *remaining_bytes == 0 {
        return (Vec::new(), 0);
    }
    let lines = split_lines(buf);
    if lines.is_empty() {
        return (Vec::new(), 0);
    }
    let no_newline = lacks_trailing_newline(buf);
    let total_count = lines.len();
    let last_idx = total_count - 1;
    let take_cap = total_count.min(*remaining_lines);

    let mut raw_lines = Vec::new();
    let mut hunk_lines = Vec::with_capacity(take_cap.min(4_096));
    for (i, line) in lines.iter().take(take_cap).enumerate() {
        let content = String::from_utf8_lossy(line).to_string();
        let is_non_utf8 = content.as_bytes() != *line;
        let line_bytes = content
            .len()
            .saturating_add(if is_non_utf8 { line.len() } else { 0 });
        if line_bytes > *remaining_bytes {
            *remaining_bytes = 0;
            break;
        }
        *remaining_bytes = remaining_bytes.saturating_sub(line_bytes);
        *remaining_lines = remaining_lines.saturating_sub(1);
        if is_non_utf8 {
            raw_lines.push((i, line.to_vec().into_boxed_slice()));
        }
        hunk_lines.push(HunkLine {
            kind: if is_add {
                DiffLineKind::Add
            } else {
                DiffLineKind::Remove
            },
            content,
            no_newline_at_eof: i == last_idx && no_newline,
        });
        if *remaining_lines == 0 || *remaining_bytes == 0 {
            break;
        }
    }

    let count = hunk_lines.len();
    if count == 0 {
        return (Vec::new(), 0);
    }
    let len = u32::try_from(count).unwrap_or(u32::MAX);
    let hunk = if is_add {
        DiffHunk {
            old_start: 1,
            old_len: 0,
            new_start: 1,
            new_len: len,
            func_context: None,
            lines: hunk_lines,
            raw_lines,
        }
    } else {
        DiffHunk {
            old_start: 1,
            old_len: len,
            new_start: 1,
            new_len: 0,
            func_context: None,
            lines: hunk_lines,
            raw_lines,
        }
    };
    (vec![hunk], count)
}

/// Helper adapter to collect hunks from `gix::diff::blob::UnifiedDiff`.
struct HunkCollector<'a> {
    hunks: Vec<DiffHunk>,
    additions: usize,
    deletions: usize,
    /// Lines of the old blob, split on `\n` only so `\r` is preserved.
    old_lines: Vec<&'a [u8]>,
    /// Lines of the new blob, split on `\n` only so `\r` is preserved.
    new_lines: Vec<&'a [u8]>,
    /// Total line count of the old blob, for end-of-file detection.
    old_total_lines: u32,
    /// Total line count of the new blob, for end-of-file detection.
    new_total_lines: u32,
    /// Old blob is non-empty and lacks a trailing newline.
    old_no_newline: bool,
    /// New blob is non-empty and lacks a trailing newline.
    new_no_newline: bool,
    /// The funcname matcher this file's `diff` attribute selected.
    matcher: Rc<FuncMatcher>,
    /// Memoized `(highest_scanned_idx, cached_func_context)` for `O(N)` backward scanning.
    last_func_scan: Option<(usize, Option<String>)>,
    /// Cooperative cancellation token checked across hunks and backward scans.
    cancel: &'a tigrs_core::cancel::CancellationToken,
    /// Remaining cumulative rendered line budget across the owning `CommitDiff`.
    remaining_lines: &'a mut usize,
    /// Remaining cumulative rendered text byte budget across the owning `CommitDiff`.
    remaining_bytes: &'a mut usize,
}

/// Reads the original raw bytes for a 1-based line number from a split source blob.
///
/// `gix`'s tokenizer strips a trailing `\r` along with `\n`, whereas Git treats
/// a lone `\r` as ordinary line content and echoes it into patches.
fn source_raw<'b>(lines: &[&'b [u8]], line_no: u32) -> Option<&'b [u8]> {
    let idx = usize::try_from(line_no).ok()?.checked_sub(1)?;
    lines.get(idx).copied()
}

impl ConsumeHunk for HunkCollector<'_> {
    type Out = (Vec<DiffHunk>, usize, usize);

    fn consume_hunk(
        &mut self,
        header: HunkHeader,
        lines: &[(GixDiffLineKind, &[u8])],
    ) -> std::io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "diff cancelled",
            ));
        }
        if *self.remaining_lines == 0 || *self.remaining_bytes == 0 {
            return Ok(());
        }
        let mut hunk_lines = Vec::with_capacity(lines.len().min(*self.remaining_lines).min(4_096));
        let mut raw_lines = Vec::new();

        // Track absolute line numbers for two reasons: to locate the final line
        // of each side (the only place Git prints the no-newline marker), and to
        // recover each line's original bytes from the source blob.
        let mut old_line = header.before_hunk_start;
        let mut new_line = header.after_hunk_start;

        for (kind, token_bytes) in lines {
            if *self.remaining_lines == 0 || *self.remaining_bytes == 0 {
                break;
            }
            let hunk_kind = match kind {
                GixDiffLineKind::Context => DiffLineKind::Context,
                GixDiffLineKind::Add => DiffLineKind::Add,
                GixDiffLineKind::Remove => DiffLineKind::Remove,
            };

            let (raw_opt, no_newline_at_eof) = match hunk_kind {
                DiffLineKind::Add => {
                    let is_last = new_line == self.new_total_lines;
                    let raw = source_raw(&self.new_lines, new_line);
                    new_line = new_line.saturating_add(1);
                    (raw, is_last && self.new_no_newline)
                }
                DiffLineKind::Remove => {
                    let is_last = old_line == self.old_total_lines;
                    let raw = source_raw(&self.old_lines, old_line);
                    old_line = old_line.saturating_add(1);
                    (raw, is_last && self.old_no_newline)
                }
                DiffLineKind::Context => {
                    // A context line is the last line of both sides at once; the
                    // marker is emitted when either side lacks the newline.
                    let is_last_old = old_line == self.old_total_lines;
                    let is_last_new = new_line == self.new_total_lines;
                    let raw = source_raw(&self.old_lines, old_line);
                    old_line = old_line.saturating_add(1);
                    new_line = new_line.saturating_add(1);
                    (
                        raw,
                        (is_last_old && self.old_no_newline)
                            || (is_last_new && self.new_no_newline),
                    )
                }
            };

            let raw_bytes =
                raw_opt.unwrap_or_else(|| token_bytes.strip_suffix(b"\n").unwrap_or(token_bytes));
            let content = String::from_utf8_lossy(raw_bytes).into_owned();
            let is_non_utf8 = content.as_bytes() != raw_bytes;
            let line_bytes =
                content
                    .len()
                    .saturating_add(if is_non_utf8 { raw_bytes.len() } else { 0 });
            if line_bytes > *self.remaining_bytes {
                *self.remaining_bytes = 0;
                break;
            }
            *self.remaining_bytes = self.remaining_bytes.saturating_sub(line_bytes);
            *self.remaining_lines = self.remaining_lines.saturating_sub(1);

            match hunk_kind {
                DiffLineKind::Add => self.additions += 1,
                DiffLineKind::Remove => self.deletions += 1,
                DiffLineKind::Context => {}
            }
            if is_non_utf8 {
                raw_lines.push((hunk_lines.len(), raw_bytes.to_vec().into_boxed_slice()));
            }

            hunk_lines.push(HunkLine {
                kind: hunk_kind,
                content,
                no_newline_at_eof,
            });
        }

        if hunk_lines.is_empty() {
            return Ok(());
        }

        let func_context = find_func_context(
            &self.matcher,
            &self.old_lines,
            header.before_hunk_start,
            &mut self.last_func_scan,
            self.cancel,
        );

        let emitted_old_len = u32::try_from(
            hunk_lines
                .iter()
                .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Remove))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let emitted_new_len = u32::try_from(
            hunk_lines
                .iter()
                .filter(|l| matches!(l.kind, DiffLineKind::Context | DiffLineKind::Add))
                .count(),
        )
        .unwrap_or(u32::MAX);

        self.hunks.push(DiffHunk {
            old_start: header.before_hunk_start,
            old_len: emitted_old_len,
            new_start: header.after_hunk_start,
            new_len: emitted_new_len,
            func_context,
            lines: hunk_lines,
            raw_lines,
        });
        Ok(())
    }

    fn finish(self) -> Self::Out {
        (self.hunks, self.additions, self.deletions)
    }
}

/// Extracts the first-line subject (`title`) and the complete remaining commit
/// message (`body`, preserving all body paragraphs and Git trailers) from the
/// raw commit message bytes.
///
/// Note: `gix::objs::commit::MessageRef::body()` returns a `BodyRef` whose
/// `Deref`/`as_bytes()` strips the trailing Git trailer paragraph (`Signed-off-by:`,
/// `Change-Id:`, `Reviewed-by:`, `Tested-by:`, etc.) and whose `title` spans up to
/// the first `\n\n` rather than the first `\n`. Parsing `message_raw()` directly
/// guarantees that the entire commit message is preserved verbatim.
#[must_use]
pub fn parse_commit_title_and_body(raw_message: &[u8]) -> (Arc<str>, Option<String>) {
    let raw_str = String::from_utf8_lossy(raw_message);
    let trimmed = raw_str.trim_start_matches(['\r', '\n']).trim_end();
    if trimmed.is_empty() {
        return (Arc::from(""), None);
    }

    let (first_line, remainder) = match trimmed.split_once('\n') {
        Some((first, rest)) => (first.trim_end_matches('\r').trim(), Some(rest)),
        None => (trimmed.trim(), None),
    };

    let title: Arc<str> = Arc::from(&*strip_control_chars(first_line));
    let body = remainder
        .map(|rest| {
            let after_sep = rest
                .strip_prefix("\r\n")
                .or_else(|| rest.strip_prefix('\n'))
                .unwrap_or(rest)
                .trim_end();
            strip_control_chars(after_sep).into_owned()
        })
        .filter(|b| !b.trim().is_empty());

    (title, body)
}

/// Returns `true` when `commit_id` is listed as a shallow boundary ("grafted")
/// commit in the repository's `shallow` file.
pub(crate) fn is_shallow_boundary_commit(repo: &gix::Repository, commit_id: ObjectId) -> bool {
    repo.shallow_commits()
        .ok()
        .flatten()
        .is_some_and(|commits| commits.binary_search(&commit_id).is_ok())
}

/// Resolves the source path of `target_path` in `parent_oid` when `commit_oid` renamed it
/// relative to `parent_oid` (supporting non-first merge parents without computing file hunks).
pub(crate) fn resolve_rename_source_between_commits(
    repo: &gix::Repository,
    parent_oid: ObjectId,
    commit_oid: ObjectId,
    target_path: &str,
) -> Option<String> {
    use gix::objs::FindHeader as _;

    let obj_dirs = crate::path_security::verify_objects_and_alternates_nonblocking(
        repo.git_dir(),
        repo.common_dir(),
    )
    .ok()?;
    crate::path_security::verify_loose_object_nonblocking(&obj_dirs, parent_oid).ok()?;
    crate::path_security::verify_loose_object_nonblocking(&obj_dirs, commit_oid).ok()?;

    let parent_commit = crate::path_security::peel_object_to_kind_bounded(
        repo,
        parent_oid,
        gix::objs::Kind::Commit,
    )
    .ok()?
    .try_into_commit()
    .ok()?;
    if parent_commit.id != parent_oid {
        crate::path_security::verify_loose_object_nonblocking(&obj_dirs, parent_commit.id).ok()?;
    }
    let commit = crate::path_security::peel_object_to_kind_bounded(
        repo,
        commit_oid,
        gix::objs::Kind::Commit,
    )
    .ok()?
    .try_into_commit()
    .ok()?;
    if commit.id != commit_oid {
        crate::path_security::verify_loose_object_nonblocking(&obj_dirs, commit.id).ok()?;
    }

    let old_tree_id = parent_commit.tree_id().ok()?.detach();
    let new_tree_id = commit.tree_id().ok()?.detach();
    if old_tree_id == new_tree_id {
        return None;
    }

    let cancel = tigrs_core::CancellationToken::none();
    crate::path_security::verify_tree_diff_dag_bounded_in_repo(
        repo,
        old_tree_id,
        new_tree_id,
        &cancel,
    )
    .ok()?;

    let has_loose_bucket = crate::blame::scan_loose_object_buckets(&obj_dirs);

    let old_tree = if old_tree_id.is_empty_tree() {
        repo.empty_tree()
    } else {
        repo.find_tree(old_tree_id).ok()?
    };
    let new_tree = if new_tree_id.is_empty_tree() {
        repo.empty_tree()
    } else {
        repo.find_tree(new_tree_id).ok()?
    };

    let empty_index = gix::index::State::new(repo.object_hash());
    let rewrite_attr_stack = repo
        .attributes_only(
            &empty_index,
            gix::worktree::stack::state::attributes::Source::IdMapping,
        )
        .ok()?;
    let mut rewrite_cache = gix::diff::resource_cache(
        repo,
        gix::diff::blob::pipeline::Mode::ToGit,
        rewrite_attr_stack.detach(),
        gix::diff::blob::pipeline::WorktreeRoots::default(),
    )
    .ok()?;

    let rewrites = {
        let mut pre_changes = old_tree.changes().ok()?;
        pre_changes.options(|opts| {
            opts.track_rewrites(None);
        });
        let mut pre_del = 0usize;
        let mut pre_add = 0usize;
        let mut pre_bytes = 0u64;
        let mut over_budget = false;
        let mut pre_sec_err = false;
        let _ = pre_changes.for_each_to_obtain_tree_with_cache(
            &new_tree,
            &mut rewrite_cache,
            |change| {
                if !change.entry_mode().is_blob_or_symlink() {
                    return Ok(std::ops::ControlFlow::Continue(()));
                }
                let oid = match change {
                    gix::object::tree::diff::Change::Addition { id, .. } => {
                        pre_add += 1;
                        id.detach()
                    }
                    gix::object::tree::diff::Change::Deletion { id, .. } => {
                        pre_del += 1;
                        id.detach()
                    }
                    _ => {
                        return Ok(std::ops::ControlFlow::Continue(()));
                    }
                };
                if pre_del.saturating_add(pre_add) > MAX_SIMILARITY_RENAME_ITEMS {
                    over_budget = true;
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                if verify_loose_oid(&obj_dirs, &has_loose_bucket, oid).is_err() {
                    pre_sec_err = true;
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                match repo.objects.try_header(&oid) {
                    Ok(Some(hdr)) if hdr.size <= MAX_SIMILARITY_SINGLE_BLOB_BYTES => {
                        pre_bytes = pre_bytes.saturating_add(hdr.size);
                        if pre_bytes > MAX_SIMILARITY_TOTAL_BLOB_BYTES {
                            over_budget = true;
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                    _ => {
                        over_budget = true;
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                }
                Ok(std::ops::ControlFlow::Continue(()))
            },
        );
        if pre_sec_err {
            return None;
        }
        if !over_budget && pre_del > 0 && pre_add > 0 {
            gix::diff::Rewrites {
                copies: None,
                percentage: Some(0.5),
                limit: MAX_SIMILARITY_RENAME_ITEMS,
                track_empty: false,
            }
        } else {
            gix::diff::Rewrites {
                copies: None,
                percentage: None,
                limit: 0,
                track_empty: false,
            }
        }
    };

    let mut changes = old_tree.changes().ok()?;
    changes.options(|opts| {
        opts.track_rewrites(Some(rewrites));
    });
    let target_bytes = target_path.as_bytes();
    let mut found: Option<String> = None;
    let _ = changes.for_each_to_obtain_tree_with_cache(&new_tree, &mut rewrite_cache, |change| {
        if let gix::object::tree::diff::Change::Rewrite {
            location,
            source_location,
            source_entry_mode,
            ..
        } = change
            && location.as_ref() as &[u8] == target_bytes
            && (source_entry_mode.is_blob() || source_entry_mode.is_link())
        {
            found = std::str::from_utf8(source_location.as_ref())
                .ok()
                .map(str::to_string);
            return Ok(std::ops::ControlFlow::Break(()));
        }
        Ok(std::ops::ControlFlow::Continue(()))
    });
    found
}

/// Computes the full commit diff for the given `commit_id`.
pub fn compute_commit_diff(repo: &gix::Repository, commit_id: ObjectId) -> Result<CommitDiff> {
    compute_commit_diff_cancellable(repo, commit_id, &tigrs_core::CancellationToken::none())
}

/// Cancellable variant of [`compute_commit_diff`].
pub fn compute_commit_diff_cancellable(
    repo: &gix::Repository,
    commit_id: ObjectId,
    cancel: &tigrs_core::CancellationToken,
) -> Result<CommitDiff> {
    cancel.check_cancelled()?;
    // When `objects/info/alternates` is present, resolve and validate all reachable object
    // directories up front so `commit_id` and `first_parent` loose objects in alternates are
    // checked against `MAX_LOOSE_OBJ_BYTES`. When no alternates file exists, validate them
    // directly in repo `objects/` so empty commits (`old_tree_id == new_tree_id`) short-circuit
    // without touching unrelated loose objects.
    let mut prechecked_obj_dirs = if repo_has_alternates_file(repo) {
        Some(
            crate::path_security::verify_objects_and_alternates_nonblocking(
                repo.git_dir(),
                repo.common_dir(),
            )
            .map_err(TigError::Security)?,
        )
    } else {
        None
    };
    let verify_commit_loose = |oid: ObjectId, dirs: Option<&[std::path::PathBuf]>| -> Result<()> {
        if let Some(obj_dirs) = dirs {
            crate::path_security::verify_loose_object_nonblocking(obj_dirs, oid)
                .map_err(TigError::Security)
        } else {
            crate::path_security::verify_loose_object_in_repo_nonblocking(repo, oid)
                .map_err(TigError::Security)
        }
    };
    verify_commit_loose(commit_id, prechecked_obj_dirs.as_deref())?;
    let commit_obj = crate::path_security::peel_object_to_kind_bounded(
        repo,
        commit_id,
        gix::objs::Kind::Commit,
    )?;
    let commit = commit_obj
        .try_into_commit()
        .map_err(|e| TigError::Git(format!("Commit {commit_id} not found: {e}")))?;
    if commit.id != commit_id {
        verify_commit_loose(commit.id, prechecked_obj_dirs.as_deref())?;
    }
    let commit_id = commit.id;

    let raw_message = commit
        .message_raw()
        .map_err(|e| TigError::Git(format!("Failed to parse commit message: {e}")))?;
    let (title, body) = parse_commit_title_and_body(raw_message.as_ref());

    let author = commit
        .author()
        .map_err(|e| TigError::Git(format!("Failed to parse author: {e}")))?;
    let author_name: Arc<str> = Arc::from(&*strip_control_chars(&author.name.to_str_lossy()));
    let author_email: Arc<str> = Arc::from(&*strip_control_chars(&author.email.to_str_lossy()));
    let author_date = author.time().map_or_else(
        |_| String::new(),
        |t| t.format_or_unix(gix::date::time::format::DEFAULT),
    );

    let committer = commit
        .committer()
        .map_err(|e| TigError::Git(format!("Failed to parse committer: {e}")))?;
    let committer_name: Arc<str> = Arc::from(&*strip_control_chars(&committer.name.to_str_lossy()));
    let committer_email: Arc<str> =
        Arc::from(&*strip_control_chars(&committer.email.to_str_lossy()));
    let committer_date = committer.time().map_or_else(
        |_| String::new(),
        |t| t.format_or_unix(gix::date::time::format::DEFAULT),
    );

    let build_shallow_diff = || {
        Ok(CommitDiff {
            commit_id,
            parent_ids: Vec::new(),
            author_name: Arc::clone(&author_name),
            author_email: Arc::clone(&author_email),
            author_date: author_date.clone(),
            committer_name: Arc::clone(&committer_name),
            committer_email: Arc::clone(&committer_email),
            committer_date: committer_date.clone(),
            title: Arc::clone(&title),
            body: body.clone(),
            files: Vec::new(),
            stats: DiffSummaryStats::default(),
            is_shallow: true,
            synthetic_kind: None,
        })
    };

    let parent_ids: Vec<ObjectId> = commit.parent_ids().map(gix::Id::detach).collect();

    // Shallow boundary ("grafted") commits list parent hashes in their raw header
    // whose objects were intentionally omitted by a shallow clone. Diffing their
    // full tree against the empty tree would misattribute the entire repository
    // snapshot to the boundary commit and can exhaust memory on large repos.
    // Note: `git clone --depth=1` on a 1-commit repository also records that true
    // root commit in `.git/shallow`; checking `!parent_ids.is_empty()` ensures
    // genuine root commits still compute their initial diff normally.
    if !parent_ids.is_empty() && is_shallow_boundary_commit(repo, commit_id) {
        return build_shallow_diff();
    }

    // In Git / tig, diff is computed against the first parent, or empty tree for root commits.
    let old_tree_id = match parent_ids.first() {
        Some(first_parent) => {
            verify_commit_loose(*first_parent, prechecked_obj_dirs.as_deref())?;
            if let Err(e) = repo.find_header(*first_parent) {
                if repo.is_shallow().unwrap_or(false) && e.is_not_found() {
                    return build_shallow_diff();
                }
                return Err(TigError::Git(format!(
                    "Parent commit {first_parent} not found: {e}"
                )));
            }
            let parent_commit = crate::path_security::peel_object_to_kind_bounded(
                repo,
                *first_parent,
                gix::objs::Kind::Commit,
            )?
            .try_into_commit()
            .map_err(|e| TigError::Git(format!("Parent commit {first_parent} not found: {e}")))?;
            if parent_commit.id != *first_parent {
                verify_commit_loose(parent_commit.id, prechecked_obj_dirs.as_deref())?;
            }
            parent_commit
                .tree_id()
                .map_err(|e| TigError::Git(format!("Failed to read parent tree: {e}")))?
                .detach()
        }
        None => ObjectId::empty_tree(repo.object_hash()),
    };
    let new_tree_id = commit
        .tree_id()
        .map_err(|e| TigError::Git(format!("Failed to read commit tree: {e}")))?
        .detach();

    if old_tree_id == new_tree_id {
        return Ok(CommitDiff {
            commit_id,
            parent_ids,
            author_name,
            author_email,
            author_date,
            committer_name,
            committer_email,
            committer_date,
            title,
            body,
            files: Vec::new(),
            stats: DiffSummaryStats::default(),
            is_shallow: false,
            synthetic_kind: None,
        });
    }

    crate::path_security::verify_tree_diff_dag_bounded_in_repo(
        repo,
        old_tree_id,
        new_tree_id,
        cancel,
    )?;

    let obj_dirs = match prechecked_obj_dirs.take() {
        Some(dirs) => dirs,
        None => crate::path_security::verify_objects_and_alternates_nonblocking(
            repo.git_dir(),
            repo.common_dir(),
        )
        .map_err(TigError::Security)?,
    };
    let has_loose_bucket = crate::blame::scan_loose_object_buckets(&obj_dirs);

    let old_tree = if old_tree_id.is_empty_tree() {
        repo.empty_tree()
    } else {
        repo.find_tree(old_tree_id)
            .map_err(|e| TigError::Git(format!("Failed to read parent tree: {e}")))?
    };
    let new_tree = if new_tree_id.is_empty_tree() {
        repo.empty_tree()
    } else {
        repo.find_tree(new_tree_id)
            .map_err(|e| TigError::Git(format!("Failed to read commit tree: {e}")))?
    };

    let empty_index = gix::index::State::new(repo.object_hash());
    let mut checked_attr_dirs = std::collections::HashSet::new();
    let work_dir = repo.workdir();
    if let Some(wd) = work_dir {
        crate::path_security::verify_worktree_gitattributes_for_path_cached(
            wd,
            b"",
            &mut checked_attr_dirs,
        )?;
    }
    let attr_stack = if work_dir.is_some() {
        repo.attributes_only(
            &empty_index,
            gix::worktree::stack::state::attributes::Source::WorktreeThenIdMapping,
        )
    } else {
        crate::path_security::verify_git_index_and_shared_indexes_nonblocking(repo.git_dir())?;
        let index = repo
            .index_or_empty()
            .map_err(|e| TigError::Git(format!("Failed to read index: {e}")))?;
        repo.attributes_only(
            &index,
            gix::worktree::stack::state::attributes::Source::IdMapping,
        )
    }
    .map_err(|e| TigError::Git(format!("Failed to build attribute stack: {e}")))?;
    let mut cache = gix::diff::resource_cache(
        repo,
        gix::diff::blob::pipeline::Mode::ToGit,
        attr_stack.detach(),
        gix::diff::blob::pipeline::WorktreeRoots::default(),
    )
    .map_err(|e| TigError::Git(format!("Failed to create diff resource cache: {e}")))?;
    // Lazily constructed `IdMapping`-only resource cache used when a historical changed path's
    // parent directory is currently a symlink or `.git` in the worktree.
    let mut id_only_cache: Option<gix::diff::blob::Platform> = None;

    // Explicit `IdMapping`-only rewrite resource cache backed by an empty index so
    // `for_each_to_obtain_tree_with_cache` never invokes `repo.diff_resource_cache()` ->
    // `index_or_load_from_head_or_empty()` (which would otherwise open an unvalidated
    // `.git/index` or inflate an unvalidated `HEAD^{tree}` DAG bomb on bare/indexless repos).
    let rewrite_attr_stack = repo
        .attributes_only(
            &empty_index,
            gix::worktree::stack::state::attributes::Source::IdMapping,
        )
        .map_err(|e| TigError::Git(format!("Failed to build rewrite attribute stack: {e}")))?;
    let mut rewrite_cache = gix::diff::resource_cache(
        repo,
        gix::diff::blob::pipeline::Mode::ToGit,
        rewrite_attr_stack.detach(),
        gix::diff::blob::pipeline::WorktreeRoots::default(),
    )
    .map_err(|e| TigError::Git(format!("Failed to create rewrite diff resource cache: {e}")))?;

    // Pre-pass with rewrite tracking disabled (pure tree streaming + object header sizes, zero
    // blob inflation) to decide whether similarity rename tracking fits safely within memory/CPU
    // budgets. Above `MAX_SIMILARITY_RENAME_ITEMS` or `MAX_SIMILARITY_TOTAL_BLOB_BYTES`, degrade
    // cleanly to exact-OID (100%) renames so `gix-diff`'s per-item basename `Signature` loop
    // (which bypasses `renameLimit`) cannot OOM or hang uninterruptibly.
    let rewrites = {
        use gix::objs::FindHeader as _;
        let mut pre_changes = old_tree
            .changes()
            .map_err(|e| TigError::Git(format!("Failed to initialize tree diff pre-check: {e}")))?;
        pre_changes.options(|opts| {
            opts.track_rewrites(None);
        });
        let mut pre_del = 0usize;
        let mut pre_add = 0usize;
        let mut pre_bytes = 0u64;
        let mut over_budget = false;
        let mut pre_cancelled = false;
        let mut pre_sec_err: Option<TigError> = None;
        let _ = pre_changes.for_each_to_obtain_tree_with_cache(
            &new_tree,
            &mut rewrite_cache,
            |change| {
                if cancel.is_cancelled() {
                    pre_cancelled = true;
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                if !change.entry_mode().is_blob_or_symlink() {
                    return Ok(std::ops::ControlFlow::Continue(()));
                }
                let oid = match change {
                    gix::object::tree::diff::Change::Addition { id, .. } => {
                        pre_add += 1;
                        id.detach()
                    }
                    gix::object::tree::diff::Change::Deletion { id, .. } => {
                        pre_del += 1;
                        id.detach()
                    }
                    _ => return Ok(std::ops::ControlFlow::Continue(())),
                };
                if pre_del.saturating_add(pre_add) > MAX_SIMILARITY_RENAME_ITEMS {
                    over_budget = true;
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                if let Err(err) = verify_loose_oid(&obj_dirs, &has_loose_bucket, oid) {
                    pre_sec_err = Some(err);
                    return Ok(std::ops::ControlFlow::Break(()));
                }
                match repo.objects.try_header(&oid) {
                    Ok(Some(hdr)) if hdr.size <= MAX_SIMILARITY_SINGLE_BLOB_BYTES => {
                        pre_bytes = pre_bytes.saturating_add(hdr.size);
                        if pre_bytes > MAX_SIMILARITY_TOTAL_BLOB_BYTES {
                            over_budget = true;
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                    _ => {
                        over_budget = true;
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                }
                Ok(std::ops::ControlFlow::Continue(()))
            },
        );
        if let Some(err) = pre_sec_err {
            return Err(err);
        }
        if pre_cancelled || cancel.is_cancelled() {
            return Err(TigError::Cancelled);
        }
        if !over_budget && pre_del > 0 && pre_add > 0 {
            gix::diff::Rewrites {
                copies: None,
                percentage: Some(0.5),
                limit: MAX_SIMILARITY_RENAME_ITEMS,
                track_empty: false,
            }
        } else {
            gix::diff::Rewrites {
                copies: None,
                percentage: None,
                limit: 0,
                track_empty: false,
            }
        }
    };

    let mut old_changes = old_tree
        .changes()
        .map_err(|e| TigError::Git(format!("Failed to initialize tree diff: {e}")))?;
    old_changes.options(|opts| {
        opts.track_rewrites(Some(rewrites));
    });

    // Built once: it holds the gitattributes stack and a cache of compiled
    // driver regexes, both far too expensive to rebuild per file.
    let mut drivers = DriverResolver::try_new(repo)?;

    let mut files = Vec::new();
    let mut total_insertions = 0;
    let mut total_deletions = 0;
    let mut remaining_diff_lines = MAX_COMMIT_DIFF_TOTAL_LINES;
    let mut remaining_diff_bytes = MAX_COMMIT_DIFF_TOTAL_TEXT_BYTES;
    let mut cancelled = false;
    let mut security_err: Option<TigError> = None;

    let walk_res =
        old_changes.for_each_to_obtain_tree_with_cache(&new_tree, &mut rewrite_cache, |change| {
            if cancel.is_cancelled() {
                cancelled = true;
                return Ok(std::ops::ControlFlow::Break(()));
            }
            if files.len() >= MAX_COMMIT_DIFF_FILES {
                return Ok(std::ops::ControlFlow::Break(()));
            }
            // Ignore directory tree entries; process blobs, symlinks, and submodule commits (0o160000).
            if change.entry_mode().is_tree() {
                return Ok(std::ops::ControlFlow::Continue(()));
            }

            let loc_bytes: &[u8] = change.location().as_ref();
            let path = strip_control_chars(&change.location().to_str_lossy()).into_owned();
            let raw_path =
                (loc_bytes != path.as_bytes()).then(|| loc_bytes.to_vec().into_boxed_slice());
            let (status, raw_old_path, old_id, new_id, old_mode, new_mode) = match change {
                gix::object::tree::diff::Change::Addition { entry_mode, id, .. } => (
                    FileChangeStatus::Added,
                    None,
                    None,
                    Some(id.detach()),
                    None,
                    Some(u32::from(entry_mode.value())),
                ),
                gix::object::tree::diff::Change::Deletion { entry_mode, id, .. } => (
                    FileChangeStatus::Deleted,
                    None,
                    Some(id.detach()),
                    None,
                    Some(u32::from(entry_mode.value())),
                    None,
                ),
                gix::object::tree::diff::Change::Modification {
                    previous_entry_mode,
                    previous_id,
                    entry_mode,
                    id,
                    ..
                } => {
                    let st = if (previous_entry_mode.value() & 0o170_000)
                        == (entry_mode.value() & 0o170_000)
                    {
                        FileChangeStatus::Modified
                    } else {
                        FileChangeStatus::TypeChanged
                    };
                    (
                        st,
                        None,
                        Some(previous_id.detach()),
                        Some(id.detach()),
                        Some(u32::from(previous_entry_mode.value())),
                        Some(u32::from(entry_mode.value())),
                    )
                }
                gix::object::tree::diff::Change::Rewrite {
                    source_location,
                    source_entry_mode,
                    source_id,
                    entry_mode,
                    id,
                    copy,
                    similarity,
                    ..
                } => {
                    let pct = similarity.map_or(100, |s| u32::from(s.percentage()));
                    let src_bytes: &[u8] = source_location.as_ref();
                    let clean_source_path =
                        strip_control_chars(&source_location.to_str_lossy()).into_owned();
                    let raw_src = (src_bytes != clean_source_path.as_bytes())
                        .then(|| src_bytes.to_vec().into_boxed_slice());
                    let st = if copy {
                        FileChangeStatus::Copied {
                            source_path: clean_source_path,
                            similarity_pct: pct,
                        }
                    } else {
                        FileChangeStatus::Renamed {
                            source_path: clean_source_path,
                            similarity_pct: pct,
                        }
                    };
                    (
                        st,
                        raw_src,
                        Some(source_id.detach()),
                        Some(id.detach()),
                        Some(u32::from(source_entry_mode.value())),
                        Some(u32::from(entry_mode.value())),
                    )
                }
            };

            let src_loc_bytes: Option<&[u8]> = match change {
                gix::object::tree::diff::Change::Rewrite {
                    source_location, ..
                } => Some(source_location.as_ref()),
                _ => None,
            };
            let mut use_primary_cache = true;
            if let Some(wd) = work_dir {
                match crate::path_security::verify_worktree_gitattributes_for_path_cached(
                    wd,
                    loc_bytes,
                    &mut checked_attr_dirs,
                ) {
                    Ok(crate::path_security::WorktreeAttrSafety::SafeForWorktree) => {}
                    Ok(crate::path_security::WorktreeAttrSafety::UseIdMappingOnly) => {
                        use_primary_cache = false;
                    }
                    Err(err) => {
                        security_err = Some(err);
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                }
                if let Some(src_bytes) = src_loc_bytes {
                    match crate::path_security::verify_worktree_gitattributes_for_path_cached(
                        wd,
                        src_bytes,
                        &mut checked_attr_dirs,
                    ) {
                        Ok(crate::path_security::WorktreeAttrSafety::SafeForWorktree) => {}
                        Ok(crate::path_security::WorktreeAttrSafety::UseIdMappingOnly) => {
                            use_primary_cache = false;
                        }
                        Err(err) => {
                            security_err = Some(err);
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                }
            }

            let is_generated = match drivers.try_is_linguist_generated_bytes(loc_bytes) {
                Ok(v) => v,
                Err(err) => {
                    security_err = Some(err);
                    return Ok(std::ops::ControlFlow::Break(()));
                }
            };
            let mut hunks = Vec::new();
            let mut additions = 0;
            let mut deletions = 0;
            let mut is_binary = false;

            let is_type_change = match (old_mode, new_mode) {
                (Some(o), Some(n)) => (o & 0o170_000) != (n & 0o170_000),
                _ => false,
            };
            let old_is_sub = old_mode == Some(0o160_000);
            let new_is_sub = new_mode == Some(0o160_000);

            // Git never renders a type change (file <-> symlink, file <-> submodule, or
            // symlink <-> submodule) as a single modification; it splits the change into a
            // full deletion of the old object followed by a full addition of the new one,
            // evaluating binary/size status independently for each side.
            if is_type_change {
                let (del_is_binary, del_hunks, del_count) = if old_is_sub {
                    if let Some(oid) = old_id {
                        (false, vec![submodule_single_side_hunk(oid, false)], 1)
                    } else {
                        (false, Vec::new(), 0)
                    }
                } else {
                    match whole_blob_hunks_checked(
                        repo,
                        &obj_dirs,
                        &has_loose_bucket,
                        old_id,
                        false,
                        &mut remaining_diff_lines,
                        &mut remaining_diff_bytes,
                    ) {
                        Ok(res) => res,
                        Err(err) => {
                            security_err = Some(err);
                            cache.clear_resource_cache_keep_allocation();
                            if let Some(ref mut id_cache) = id_only_cache {
                                id_cache.clear_resource_cache_keep_allocation();
                            }
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                };

                let (add_is_binary, add_hunks, add_count) = if new_is_sub {
                    if let Some(oid) = new_id {
                        (false, vec![submodule_single_side_hunk(oid, true)], 1)
                    } else {
                        (false, Vec::new(), 0)
                    }
                } else {
                    match whole_blob_hunks_checked(
                        repo,
                        &obj_dirs,
                        &has_loose_bucket,
                        new_id,
                        true,
                        &mut remaining_diff_lines,
                        &mut remaining_diff_bytes,
                    ) {
                        Ok(res) => res,
                        Err(err) => {
                            security_err = Some(err);
                            cache.clear_resource_cache_keep_allocation();
                            if let Some(ref mut id_cache) = id_only_cache {
                                id_cache.clear_resource_cache_keep_allocation();
                            }
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                };

                total_deletions += del_count;
                total_insertions += add_count;

                files.push(FileDiff {
                    path: path.clone(),
                    raw_path: raw_path.clone(),
                    raw_old_path: None,
                    status: FileChangeStatus::Deleted,
                    old_id,
                    new_id: None,
                    old_mode,
                    new_mode: None,
                    is_binary: del_is_binary,
                    is_generated,
                    additions: 0,
                    deletions: del_count,
                    hunks: del_hunks,
                });
                files.push(FileDiff {
                    path,
                    raw_path,
                    raw_old_path: None,
                    status: FileChangeStatus::Added,
                    old_id: None,
                    new_id,
                    old_mode: None,
                    new_mode,
                    is_binary: add_is_binary,
                    is_generated,
                    additions: add_count,
                    deletions: 0,
                    hunks: add_hunks,
                });

                cache.clear_resource_cache_keep_allocation();
                if let Some(ref mut id_cache) = id_only_cache {
                    id_cache.clear_resource_cache_keep_allocation();
                }
                return Ok(std::ops::ControlFlow::Continue(()));
            }

            if old_id.is_some() && old_id == new_id {
                // Pure mode change (e.g. chmod +x) or 100% identical rename/copy (including
                // pure submodule renames `git mv sub1 sub2`): contents/OID are identical, so
                // emit no hunk and never fabricate a no-op Subproject diff or false binary notice.
            } else if old_is_sub || new_is_sub {
                let mut sub_lines = Vec::new();
                if let (true, Some(oid)) = (old_is_sub, old_id) {
                    sub_lines.push(HunkLine {
                        kind: DiffLineKind::Remove,
                        content: format!("Subproject commit {oid}"),
                        no_newline_at_eof: false,
                    });
                    deletions += 1;
                }
                if let (true, Some(oid)) = (new_is_sub, new_id) {
                    sub_lines.push(HunkLine {
                        kind: DiffLineKind::Add,
                        content: format!("Subproject commit {oid}"),
                        no_newline_at_eof: false,
                    });
                    additions += 1;
                }
                hunks.push(DiffHunk {
                    old_start: u32::from(old_is_sub),
                    old_len: u32::from(old_is_sub),
                    new_start: u32::from(new_is_sub),
                    new_len: u32::from(new_is_sub),
                    func_context: None,
                    lines: sub_lines,
                    raw_lines: Vec::new(),
                });
            } else if remaining_diff_lines == 0 || remaining_diff_bytes == 0 {
                // Cumulative CommitDiff line/byte budget reached; emit file summary without
                // inflating further blobs or accumulating unbounded `HunkLine` allocations.
            } else {
                for oid in [old_id, new_id].into_iter().flatten() {
                    if let Err(err) = verify_loose_oid(&obj_dirs, &has_loose_bucket, oid) {
                        security_err = Some(err);
                        cache.clear_resource_cache_keep_allocation();
                        if let Some(ref mut id_cache) = id_only_cache {
                            id_cache.clear_resource_cache_keep_allocation();
                        }
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                }
                if blob_header_exceeds_limit(repo, old_id, MAX_DIFF_BLOB_BYTES)
                    || blob_header_exceeds_limit(repo, new_id, MAX_DIFF_BLOB_BYTES)
                {
                    is_binary = true;
                } else {
                    let active_cache: Option<&mut gix::diff::blob::Platform> = if use_primary_cache
                    {
                        Some(&mut cache)
                    } else {
                        if id_only_cache.is_none()
                            && let Ok(id_stack) = repo.attributes_only(
                                &empty_index,
                                gix::worktree::stack::state::attributes::Source::IdMapping,
                            )
                            && let Ok(c) = gix::diff::resource_cache(
                                repo,
                                gix::diff::blob::pipeline::Mode::ToGit,
                                id_stack.detach(),
                                gix::diff::blob::pipeline::WorktreeRoots::default(),
                            )
                        {
                            id_only_cache = Some(c);
                        }
                        id_only_cache.as_mut()
                    };
                    if let Some(active_cache) = active_cache
                        && let Ok(diff_platform) = change.diff(active_cache)
                    {
                        diff_platform
                            .resource_cache
                            .options
                            .skip_internal_diff_if_external_is_configured = false;
                        if let Ok(prep) = diff_platform.resource_cache.prepare_diff() {
                            match prep.operation {
                                Operation::InternalDiff { algorithm, .. } => {
                                    // Git only prints `\ No newline at end of file` for
                                    // the final line of a side, so the collector needs
                                    // both the line count and the terminator state of
                                    // each blob to place the marker correctly.
                                    let old_buf = prep.old.data.as_slice().unwrap_or_default();
                                    let new_buf = prep.new.data.as_slice().unwrap_or_default();

                                    if old_buf.len() > MAX_DIFF_BLOB_BYTES
                                        || new_buf.len() > MAX_DIFF_BLOB_BYTES
                                        || count_lines_exceeds(old_buf, MAX_DIFF_LINES_PER_FILE)
                                        || count_lines_exceeds(new_buf, MAX_DIFF_LINES_PER_FILE)
                                    {
                                        is_binary = true;
                                    } else if old_buf.is_empty() {
                                        let (h, a) = whole_file_hunk_bounded(
                                            new_buf,
                                            true,
                                            &mut remaining_diff_lines,
                                            &mut remaining_diff_bytes,
                                        );
                                        hunks = h;
                                        additions = a;
                                    } else if new_buf.is_empty() {
                                        let (h, d) = whole_file_hunk_bounded(
                                            old_buf,
                                            false,
                                            &mut remaining_diff_lines,
                                            &mut remaining_diff_bytes,
                                        );
                                        hunks = h;
                                        deletions = d;
                                    } else {
                                        let old_lines = split_lines(old_buf);
                                        let new_lines = split_lines(new_buf);
                                        let old_tokens = split_lines_inclusive(old_buf);
                                        let new_tokens = split_lines_inclusive(new_buf);

                                        // Tokenize here rather than using `prep.interned_input()`:
                                        // `gix`'s line tokenizer strips a trailing `\r` along with
                                        // the `\n`, so `foo\r\n` and `foo\n` intern to the *same*
                                        // token and a pure LF->CRLF conversion produces no hunks at
                                        // all. Git treats `\r` as ordinary content, so the lines
                                        // must differ. Furthermore, keeping the trailing `\n` on
                                        // each token ensures that an EOF line without a trailing
                                        // newline (`"foo"`) does not intern to the same token as a
                                        // newline-terminated line (`"foo\n"`).
                                        let mut input: InternedInput<&[u8]> =
                                            InternedInput::default();
                                        input.update_before(old_tokens.iter().copied());
                                        input.update_after(new_tokens.iter().copied());

                                        let diff = gix::diff::blob::diff_with_slider_heuristics(
                                            algorithm, &input,
                                        );
                                        let matcher = match drivers.try_matcher_for_bytes(loc_bytes)
                                        {
                                            Ok(m) => m,
                                            Err(err) => {
                                                security_err = Some(err);
                                                active_cache.clear_resource_cache_keep_allocation();
                                                return Ok(std::ops::ControlFlow::Break(()));
                                            }
                                        };
                                        let collector = HunkCollector {
                                            hunks: Vec::new(),
                                            additions: 0,
                                            deletions: 0,
                                            old_total_lines: count_lines(old_buf),
                                            new_total_lines: count_lines(new_buf),
                                            old_no_newline: lacks_trailing_newline(old_buf),
                                            new_no_newline: lacks_trailing_newline(new_buf),
                                            old_lines,
                                            new_lines,
                                            matcher,
                                            last_func_scan: None,
                                            cancel,
                                            remaining_lines: &mut remaining_diff_lines,
                                            remaining_bytes: &mut remaining_diff_bytes,
                                        };
                                        let unified = gix::diff::blob::UnifiedDiff::new(
                                            &diff,
                                            &input,
                                            collector,
                                            ContextSize::symmetrical(3),
                                        );

                                        match unified.consume() {
                                            Ok((h, a, d)) => {
                                                hunks = h;
                                                additions = a;
                                                deletions = d;
                                            }
                                            Err(err)
                                                if err.kind()
                                                    == std::io::ErrorKind::Interrupted
                                                    || cancel.is_cancelled() =>
                                            {
                                                cancelled = true;
                                                active_cache.clear_resource_cache_keep_allocation();
                                                return Ok(std::ops::ControlFlow::Break(()));
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                }
                                Operation::SourceOrDestinationIsBinary => {
                                    is_binary = true;
                                }
                                Operation::ExternalCommand { .. } | Operation::NeitherExists => {}
                            }
                        }
                    }
                }
            }

            total_insertions += additions;
            total_deletions += deletions;

            files.push(FileDiff {
                path,
                raw_path,
                raw_old_path,
                status,
                old_id,
                new_id,
                old_mode,
                new_mode,
                is_binary,
                is_generated,
                additions,
                deletions,
                hunks,
            });

            cache.clear_resource_cache_keep_allocation();
            if let Some(ref mut id_cache) = id_only_cache {
                id_cache.clear_resource_cache_keep_allocation();
            }
            Ok(std::ops::ControlFlow::Continue(()))
        });

    if let Some(err) = security_err {
        return Err(err);
    }
    if cancelled || cancel.is_cancelled() {
        return Err(TigError::Cancelled);
    }

    walk_res.map_err(|e| TigError::Git(format!("Diff traversal failed: {e}")))?;

    // Git emits patch entries in path order. Its tree walk recurses in place, so
    // a byte-wise compare of full paths reproduces it exactly: a directory's
    // children are reached through the `/` separator, which sorts below every
    // character that could follow the directory name in a sibling's name
    // (`sub/inner.txt` precedes `sub_file.txt`). `gix` instead yields all
    // entries of a tree level before descending, so the order must be restored.
    //
    // Renames sort under their *destination* path — verified against `git
    // diff-tree -M`, where a `zzz.txt -> aaa.txt` rename is printed before an
    // unrelated `mmm.txt` modification. The sort is stable, so the
    // deletion/addition pair synthesized for a type change keeps its order.
    files.sort_by(|a, b| a.raw_path_bytes().cmp(b.raw_path_bytes()));

    let files_changed = files
        .iter()
        .enumerate()
        .filter(|(idx, f)| *idx == 0 || files[*idx - 1].raw_path_bytes() != f.raw_path_bytes())
        .count();
    let stats = DiffSummaryStats {
        files_changed,
        insertions: total_insertions,
        deletions: total_deletions,
    };

    Ok(CommitDiff {
        commit_id,
        parent_ids,
        author_name,
        author_email,
        author_date,
        committer_name,
        committer_email,
        committer_date,
        title,
        body,
        files,
        stats,
        is_shallow: false,
        synthetic_kind: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;
    use std::process::Command;
    use tempfile::TempDir;

    fn create_test_repo() -> (TempDir, gix::ObjectId, gix::ObjectId) {
        let dir = TempDir::new().unwrap();
        let path = dir.path();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.name", "Diff Author"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.email", "author@example.com"])
            .current_dir(path)
            .output()
            .unwrap();

        // Commit 1: Initial commit with two files
        let file1 = path.join("file1.txt");
        let mut f1 = File::create(&file1).unwrap();
        writeln!(f1, "Hello world\nLine 2\nLine 3").unwrap();

        let file2 = path.join("file2.txt");
        let mut f2 = File::create(&file2).unwrap();
        writeln!(f2, "Constant content").unwrap();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "commit",
                "-m",
                "Initial commit\n\nDetailed explanation of commit.",
            ])
            .current_dir(path)
            .output()
            .unwrap();

        let rev1 = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let hex1 = String::from_utf8_lossy(&rev1.stdout).trim().to_string();
        let c1 = gix::ObjectId::from_hex(hex1.as_bytes()).unwrap();

        // Commit 2: Modify file1, delete file2, add file3
        let mut f1_mod = File::create(&file1).unwrap();
        writeln!(f1_mod, "Hello world modified\nLine 2\nLine 3\nLine 4 added").unwrap();

        fs::remove_file(&file2).unwrap();

        let file3 = path.join("file3.txt");
        let mut f3 = File::create(&file3).unwrap();
        writeln!(f3, "Brand new file").unwrap();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "-A"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "Second commit"])
            .current_dir(path)
            .output()
            .unwrap();

        let rev2 = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let hex2 = String::from_utf8_lossy(&rev2.stdout).trim().to_string();
        let c2 = gix::ObjectId::from_hex(hex2.as_bytes()).unwrap();

        (dir, c1, c2)
    }

    #[test]
    fn test_compute_diff_initial_root_commit() {
        let (dir, c1, _c2) = create_test_repo();
        let repo = gix::open(dir.path()).unwrap();

        let diff = compute_commit_diff(&repo, c1).expect("diff c1");
        assert_eq!(diff.commit_id, c1);
        assert!(diff.parent_ids.is_empty());
        assert_eq!(&*diff.author_name, "Diff Author");
        assert_eq!(&*diff.author_email, "author@example.com");
        assert_eq!(&*diff.title, "Initial commit");
        assert_eq!(
            diff.body.as_deref(),
            Some("Detailed explanation of commit.")
        );
        assert_eq!(diff.stats.files_changed, 2);
        assert!(diff.stats.insertions > 0);
        assert_eq!(diff.stats.deletions, 0);

        for file in &diff.files {
            assert_eq!(file.status, FileChangeStatus::Added);
            assert!(!file.hunks.is_empty());
        }
    }

    #[test]
    fn test_compute_diff_modifications_additions_deletions() {
        let (dir, c1, c2) = create_test_repo();
        let repo = gix::open(dir.path()).unwrap();

        let diff = compute_commit_diff(&repo, c2).expect("diff c2");
        assert_eq!(diff.commit_id, c2);
        assert_eq!(diff.parent_ids, vec![c1]);
        assert_eq!(&*diff.title, "Second commit");
        assert_eq!(diff.stats.files_changed, 3);

        let mut modified = false;
        let mut added = false;
        let mut deleted = false;

        for file in &diff.files {
            match file.status {
                FileChangeStatus::Modified => {
                    assert_eq!(file.path, "file1.txt");
                    assert!(file.additions > 0);
                    assert!(file.deletions > 0);
                    modified = true;
                }
                FileChangeStatus::Added => {
                    assert_eq!(file.path, "file3.txt");
                    assert!(file.additions > 0);
                    assert_eq!(file.deletions, 0);
                    added = true;
                }
                FileChangeStatus::Deleted => {
                    assert_eq!(file.path, "file2.txt");
                    assert_eq!(file.additions, 0);
                    assert!(file.deletions > 0);
                    deleted = true;
                }
                _ => {}
            }
        }

        assert!(modified, "file1.txt should be modified");
        assert!(added, "file3.txt should be added");
        assert!(deleted, "file2.txt should be deleted");
    }

    #[test]
    fn test_compute_diff_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.name", "Diff Author"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.email", "author@example.com"])
            .current_dir(path)
            .output()
            .unwrap();

        let original = path.join("original.txt");
        fs::write(
            &original,
            "Significant content that stays mostly the same\nLine 2\nLine 3\nLine 4\n",
        )
        .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "First"])
            .current_dir(path)
            .output()
            .unwrap();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["mv", "original.txt", "renamed.txt"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "Rename"])
            .current_dir(path)
            .output()
            .unwrap();

        let rev = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let hex = String::from_utf8_lossy(&rev.stdout).trim().to_string();
        let c = gix::ObjectId::from_hex(hex.as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let diff = compute_commit_diff(&repo, c).expect("diff rename");
        assert_eq!(diff.files.len(), 1);
        let f = &diff.files[0];
        assert_eq!(f.path, "renamed.txt");
        match &f.status {
            FileChangeStatus::Renamed {
                source_path,
                similarity_pct,
            } => {
                assert_eq!(source_path, "original.txt");
                assert!(*similarity_pct >= 90);
            }
            other => panic!("Expected Renamed status, got {other:?}"),
        }
    }

    #[test]
    fn test_compute_diff_binary_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path();

        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-b", "main"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.name", "Diff Author"])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["config", "user.email", "author@example.com"])
            .current_dir(path)
            .output()
            .unwrap();

        let bin_file = path.join("image.bin");
        fs::write(&bin_file, b"GIF89a\x00\x00\x01\x00\x80\x00\x00\x00").unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["add", "."])
            .current_dir(path)
            .output()
            .unwrap();
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "Add binary"])
            .current_dir(path)
            .output()
            .unwrap();

        let rev = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "HEAD"])
            .current_dir(path)
            .output()
            .unwrap();
        let hex = String::from_utf8_lossy(&rev.stdout).trim().to_string();
        let c = gix::ObjectId::from_hex(hex.as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let diff = compute_commit_diff(&repo, c).expect("diff binary");
        assert_eq!(diff.files.len(), 1);
        assert!(
            diff.files[0].is_binary,
            "GIF/binary content must be detected as binary"
        );
        assert!(
            diff.files[0].hunks.is_empty(),
            "Binary files must not have text hunks"
        );
    }

    #[test]
    fn test_complete_commit_message_preserves_trailers() {
        let sample = b"net: socket: make receive ring buffer capacity configurable\n\n\
Previously the ring buffer used a fixed array of 4096 bytes,\n\
which could overflow under high packet burst loads.\n\n\
SKIP_CI: Flaky integration suite on arm64 runner\n\
Manual verification complete\n\
Tested: on local testbed https://ci.example.com/runs/10492\n\
with benchmark profile https://git.example.com/perf/profiles/42\n\
Issue-Id: 100200\n\
Issue-Id: 100201\n\
Change-Id: I1234567890abcdef1234567890abcdef12345678\n\
Signed-off-by: Alice Developer <alice@example.com>\n";

        let (title, body) = parse_commit_title_and_body(sample);
        assert_eq!(
            &*title,
            "net: socket: make receive ring buffer capacity configurable"
        );
        let body = body.expect("body must be present");
        assert!(body.contains("Previously the ring buffer used a fixed array of 4096 bytes"));
        assert!(body.contains("SKIP_CI: Flaky integration suite on arm64 runner"));
        assert!(body.contains("Manual verification complete"));
        assert!(body.contains("Tested: on local testbed"));
        assert!(body.contains("Issue-Id: 100200"));
        assert!(body.contains("Change-Id: I1234567890abcdef1234567890abcdef12345678"));
        assert!(body.contains("Signed-off-by: Alice Developer <alice@example.com>"));
    }

    #[test]
    fn test_commit_diff_eof_newline_changes_and_patch_roundtrip() {
        use crate::patch::{IndexAbbrev, format_patch};

        let dir = TempDir::new().unwrap();
        let path = dir.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);

        // 1. Initial commit without trailing newline.
        let file = path.join("no_nl.txt");
        fs::write(&file, b"line1\nline2").unwrap();
        git(&["add", "no_nl.txt"]);
        git(&["commit", "-m", "initial without trailing newline"]);

        // 2. Commit that only adds a trailing newline at EOF.
        fs::write(&file, b"line1\nline2\n").unwrap();
        git(&["add", "no_nl.txt"]);
        git(&["commit", "-m", "add trailing newline"]);
        let c_nl_hex = git(&["rev-parse", "HEAD"]);
        let c_nl = gix::ObjectId::from_hex(c_nl_hex.as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let diff_nl = compute_commit_diff(&repo, c_nl).expect("diff eof newline");
        assert_eq!(diff_nl.files.len(), 1);
        assert_eq!(
            diff_nl.files[0].hunks.len(),
            1,
            "adding trailing newline must produce a hunk"
        );
        let patch_nl = format_patch(&diff_nl, IndexAbbrev::Full);
        assert!(
            patch_nl.contains("-line2\n\\ No newline at end of file\n+line2\n"),
            "unexpected patch for adding EOF newline:\n{patch_nl}"
        );

        // 3. Reset back to no-newline state, then append line3 after no-newline line2.
        fs::write(&file, b"line1\nline2").unwrap();
        git(&["add", "no_nl.txt"]);
        git(&["commit", "-m", "back to no newline"]);
        fs::write(&file, b"line1\nline2\nline3\n").unwrap();
        git(&["add", "no_nl.txt"]);
        git(&["commit", "-m", "append line3 after no-newline line2"]);
        let c_append_hex = git(&["rev-parse", "HEAD"]);
        let c_append = gix::ObjectId::from_hex(c_append_hex.as_bytes()).unwrap();

        let diff_append = compute_commit_diff(&repo, c_append).expect("diff append after no-nl");
        let patch_append = format_patch(&diff_append, IndexAbbrev::Full);
        assert!(
            patch_append.contains("-line2\n\\ No newline at end of file\n+line2\n+line3\n"),
            "unexpected patch for appending after no-newline EOF:\n{patch_append}"
        );

        // Verify git apply --reverse and forward roundtrip on the generated patch.
        crate::stage::apply_patch(path, &patch_append, true, false)
            .expect("reverse apply generated patch");
        assert_eq!(fs::read(&file).unwrap(), b"line1\nline2");
        crate::stage::apply_patch(path, &patch_append, false, false)
            .expect("forward apply generated patch");
        assert_eq!(fs::read(&file).unwrap(), b"line1\nline2\nline3\n");
    }

    #[test]
    fn test_compute_commit_diff_shallow_boundary_commit() {
        let base_dir = TempDir::new().unwrap();
        let upstream = base_dir.path().join("upstream");
        let shallow = base_dir.path().join("shallow");
        fs::create_dir_all(&upstream).unwrap();

        let git = |dir: &std::path::Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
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

        // 1. Build an upstream repository with 3 commits so a --depth=1 clone
        //    produces a genuine shallow boundary commit whose parent is absent.
        git(&upstream, &["init", "-b", "main"]);
        git(&upstream, &["config", "user.name", "Alice Developer"]);
        git(&upstream, &["config", "user.email", "alice@example.com"]);

        fs::write(upstream.join("base.txt"), "line 1\nline 2\n").unwrap();
        git(&upstream, &["add", "base.txt"]);
        git(&upstream, &["commit", "-m", "initial upstream commit"]);

        fs::write(upstream.join("extra.txt"), "extra line\n").unwrap();
        git(&upstream, &["add", "extra.txt"]);
        git(&upstream, &["commit", "-m", "second upstream commit"]);

        fs::write(upstream.join("base.txt"), "line 1\nline 2 updated\n").unwrap();
        git(&upstream, &["add", "base.txt"]);
        git(
            &upstream,
            &[
                "commit",
                "-m",
                "third upstream commit\n\nDetailed upstream rationale.\n\nSigned-off-by: Alice Developer <alice@example.com>",
            ],
        );
        let boundary_hex = git(&upstream, &["rev-parse", "HEAD"]);
        let boundary_oid = gix::ObjectId::from_hex(boundary_hex.as_bytes()).unwrap();

        // 2. Shallow-clone via file:// so git writes .git/shallow and omits parent commits.
        let upstream_url = format!("file://{}", upstream.display());
        git(
            base_dir.path(),
            &[
                "clone",
                "--depth=1",
                &upstream_url,
                shallow.to_str().unwrap(),
            ],
        );
        assert!(
            shallow.join(".git/shallow").is_file(),
            "shallow clone must create .git/shallow"
        );

        // 3. Add a local commit on top of the shallow boundary commit.
        git(&shallow, &["config", "user.name", "Bob Maintainer"]);
        git(&shallow, &["config", "user.email", "bob@example.com"]);
        fs::write(
            shallow.join("base.txt"),
            "line 1\nline 2 updated\nlocal patch\n",
        )
        .unwrap();
        git(&shallow, &["add", "base.txt"]);
        git(&shallow, &["commit", "-m", "apply local patch"]);
        let head_hex = git(&shallow, &["rev-parse", "HEAD"]);
        let head_oid = gix::ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        // 4. Open through tigrs's discovery + diff + blame pipeline.
        let (repo, _info) =
            crate::discovery::discover_repository(Some(&shallow)).expect("discover shallow repo");

        let boundary_diff = compute_commit_diff(&repo, boundary_oid)
            .expect("shallow boundary commit diff must succeed");
        assert!(boundary_diff.is_shallow);
        assert!(boundary_diff.parent_ids.is_empty());
        assert!(boundary_diff.files.is_empty());
        assert_eq!(boundary_diff.title.as_ref(), "third upstream commit");
        assert_eq!(boundary_diff.author_name.as_ref(), "Alice Developer");
        assert_eq!(boundary_diff.author_email.as_ref(), "alice@example.com");
        let body = boundary_diff.body.as_deref().unwrap_or("");
        assert!(body.contains("Detailed upstream rationale."));
        assert!(body.contains("Signed-off-by: Alice Developer <alice@example.com>"));

        let head_diff =
            compute_commit_diff(&repo, head_oid).expect("child commit diff must succeed");
        assert!(!head_diff.is_shallow);
        assert_eq!(head_diff.parent_ids, vec![boundary_oid]);
        assert_eq!(head_diff.files.len(), 1);
        assert_eq!(head_diff.files[0].path, "base.txt");
        assert_eq!(head_diff.stats.insertions, 1);

        // 5. Blame on the shallow clone must strip the missing parent at the shallow boundary.
        let blame = crate::blame::compute_blame(&repo, Some(&shallow), head_oid, "base.txt")
            .expect("blame on shallow clone");
        assert_eq!(blame.lines.len(), 3);
        assert_eq!(blame.lines[0].commit_id, boundary_oid);
        assert_eq!(
            blame.lines[0].parent_commit_id, None,
            "shallow boundary blame lines must not expose missing parent OID"
        );
        assert_eq!(blame.lines[2].commit_id, head_oid);
        assert_eq!(blame.lines[2].parent_commit_id, Some(boundary_oid));

        // 6. GitEngine must not pin shallow diffs permanently: unshallowing the repo
        //    must expose the real parent and diff without restarting the engine.
        let mut engine = crate::GitEngine::open(Some(&shallow)).expect("open shallow engine");
        let cached_boundary = engine
            .compute_commit_diff(boundary_oid)
            .expect("cached shallow boundary diff");
        assert!(cached_boundary.is_shallow);
        assert!(cached_boundary.files.is_empty());
        assert!(
            engine.get_cached_diff(&boundary_oid).is_none(),
            "shallow boundary diff must not be pinned in the immutable commit diff cache"
        );

        git(&shallow, &["fetch", "--unshallow"]);
        assert!(
            !shallow.join(".git/shallow").exists(),
            "git fetch --unshallow must remove .git/shallow"
        );
        let _ = engine.purge_worktree_caches();
        let unshallowed = engine
            .compute_commit_diff(boundary_oid)
            .expect("commit diff after unshallow");
        assert!(!unshallowed.is_shallow);
        assert_eq!(unshallowed.parent_ids.len(), 1);
        assert_eq!(unshallowed.files.len(), 1);
        assert_eq!(unshallowed.files[0].path, "base.txt");
    }

    #[test]
    fn test_compute_commit_diff_single_commit_shallow_clone_preserves_root_diff() {
        let base_dir = TempDir::new().unwrap();
        let upstream = base_dir.path().join("upstream");
        let shallow = base_dir.path().join("shallow");
        fs::create_dir_all(&upstream).unwrap();

        let git = |dir: &std::path::Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(dir)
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

        git(&upstream, &["init", "-b", "main"]);
        git(&upstream, &["config", "user.name", "Alice Developer"]);
        git(&upstream, &["config", "user.email", "alice@example.com"]);
        fs::write(upstream.join("root.txt"), "hello root\nsecond line\n").unwrap();
        git(&upstream, &["add", "root.txt"]);
        git(&upstream, &["commit", "-m", "only root commit"]);
        let root_hex = git(&upstream, &["rev-parse", "HEAD"]);
        let root_oid = gix::ObjectId::from_hex(root_hex.as_bytes()).unwrap();

        let upstream_url = format!("file://{}", upstream.display());
        git(
            base_dir.path(),
            &[
                "clone",
                "--depth=1",
                &upstream_url,
                shallow.to_str().unwrap(),
            ],
        );
        // Git writes `.git/shallow` even for a 1-commit `--depth=1` clone.
        assert!(shallow.join(".git/shallow").is_file());

        let (repo, _info) =
            crate::discovery::discover_repository(Some(&shallow)).expect("discover repo");
        let diff = compute_commit_diff(&repo, root_oid).expect("root commit diff must succeed");
        assert!(
            !diff.is_shallow,
            "genuine 0-parent root commit must not be marked shallow even if listed in .git/shallow"
        );
        assert!(diff.parent_ids.is_empty());
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].path, "root.txt");
        assert_eq!(diff.stats.insertions, 2);
    }

    #[test]
    fn test_cancel_during_unified_consume_never_caches_empty_hunk_diff() {
        let dir = TempDir::new().unwrap();
        let repo_path = dir.path();

        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(repo_path)
                .output()
                .expect("run git");
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);

        // Build a large single-file diff with many distinct hunks so `unified.consume()`
        // spends measurable time iterating `HunkCollector::consume_hunk`.
        let mut v1 = String::with_capacity(256 * 1024);
        let mut v2 = String::with_capacity(256 * 1024);
        for i in 0..12_000usize {
            use std::fmt::Write as _;
            let _ = writeln!(v1, "line_{i:05}_content_alpha");
            if i % 10 == 0 {
                let _ = writeln!(v2, "line_{i:05}_content_beta_modified");
            } else {
                let _ = writeln!(v2, "line_{i:05}_content_alpha");
            }
        }
        fs::write(repo_path.join("big.txt"), &v1).unwrap();
        git(&["add", "big.txt"]);
        git(&["commit", "-m", "v1"]);

        fs::write(repo_path.join("big.txt"), &v2).unwrap();
        git(&["add", "big.txt"]);
        git(&["commit", "-m", "v2"]);
        let head_hex = git(&["rev-parse", "HEAD"]);
        let head_oid = gix::ObjectId::from_hex(head_hex.as_bytes()).unwrap();

        // First measure how long the uncancelled diff takes so we pick a cancel delay
        // right in the middle of `unified.consume()`.
        let probe_engine = crate::GitEngine::open(Some(repo_path)).unwrap();
        let t0 = std::time::Instant::now();
        let full = probe_engine.compute_commit_diff(head_oid).unwrap();
        let full_dur = t0.elapsed();
        assert_eq!(full.files.len(), 1);
        assert_eq!(full.stats.insertions, 1_200);
        assert!(!full.files[0].hunks.is_empty());

        // Sweep cancellation delays across the diff duration (including immediate step=0);
        // no cancelled attempt may ever return `Ok` with 0 hunks or poison the diff cache.
        let mut saw_cancelled = false;
        for step in 0..=20u32 {
            let engine = crate::GitEngine::open(Some(repo_path)).unwrap();
            let (cancel_src, token) = tigrs_core::CancellationToken::new();
            let delay = full_dur * step / 25;
            let canceller = std::thread::spawn(move || {
                std::thread::sleep(delay);
                cancel_src.cancel();
            });

            let res = engine.compute_commit_diff_cancellable(head_oid, &token);
            let _ = canceller.join();

            match res {
                Err(TigError::Cancelled) => {
                    saw_cancelled = true;
                    // Subsequent uncancelled cached lookup must return the full diff,
                    // never a poisoned 0-hunk entry.
                    let after = engine
                        .compute_commit_diff(head_oid)
                        .expect("uncancelled diff after cancel");
                    assert_eq!(after.files.len(), 1);
                    assert_eq!(after.stats.insertions, 1_200);
                    assert!(!after.files[0].hunks.is_empty());
                }
                Ok(diff) => {
                    assert_eq!(
                        diff.stats.insertions, 1_200,
                        "cancelled unified.consume() must not return Ok with truncated/0-hunk diff (step={step})"
                    );
                    assert!(
                        !diff.files[0].hunks.is_empty(),
                        "cancelled unified.consume() must not return Ok with empty hunks (step={step})"
                    );
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(
            saw_cancelled,
            "expected at least one cancellation during diff sweep (full_dur={full_dur:?})"
        );
    }

    /// Wraps `payload` in a valid single-block stored (uncompressed) zlib stream.
    fn zlib_stored(payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).expect("payload fits u16");
        let nlen = !len;
        let mut out = Vec::with_capacity(payload.len() + 11);
        out.extend_from_slice(&[0x78, 0x01, 0x01]);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(payload);
        let (mut s1, mut s2) = (1u32, 0u32);
        for &b in payload {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
        out
    }

    #[test]
    fn test_chmod_plus_x_is_modified_not_type_changed() {
        let dir = TempDir::new().unwrap();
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
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);

        fs::write(path.join("run.sh"), "#!/bin/sh\necho ok\n").unwrap();
        git(&["add", "run.sh"]);
        git(&["commit", "-m", "initial"]);

        git(&["update-index", "--chmod=+x", "run.sh"]);
        git(&["commit", "-m", "chmod +x"]);
        let head = gix::ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let (repo, _) = crate::discovery::discover_repository(Some(path)).unwrap();
        let diff = compute_commit_diff(&repo, head).expect("compute chmod diff");
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].status, FileChangeStatus::Modified);
        assert_eq!(diff.files[0].old_mode, Some(0o100_644));
        assert_eq!(diff.files[0].new_mode, Some(0o100_755));
    }

    #[test]
    fn test_file_submodule_swap_emits_delete_and_add_hunks() {
        let dir = TempDir::new().unwrap();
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

        fs::write(path.join("target"), "alpha\nbeta\n").unwrap();
        git(&["add", "target"]);
        git(&["commit", "-m", "add regular file"]);
        let sub_oid = git(&["rev-parse", "HEAD"]);

        // 1. Replace regular file with submodule gitlink (100644 -> 160000).
        git(&["rm", "--cached", "target"]);
        git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid},target"),
        ]);
        git(&["commit", "-m", "replace file with submodule"]);
        let c_file_to_sub =
            gix::ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        // 2. Replace submodule gitlink back with regular file (160000 -> 100644).
        git(&["rm", "--cached", "target"]);
        fs::write(path.join("target"), "gamma\ndelta\n").unwrap();
        git(&["add", "target"]);
        git(&["commit", "-m", "replace submodule with file"]);
        let c_sub_to_file =
            gix::ObjectId::from_hex(git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let (repo, _) = crate::discovery::discover_repository(Some(path)).unwrap();

        let diff_f2s = compute_commit_diff(&repo, c_file_to_sub).expect("file->sub diff");
        assert_eq!(
            diff_f2s.files.len(),
            2,
            "file -> submodule swap must split into deletion + addition"
        );
        assert_eq!(diff_f2s.files[0].status, FileChangeStatus::Deleted);
        assert_eq!(diff_f2s.files[0].old_mode, Some(0o100_644));
        assert_eq!(diff_f2s.files[0].deletions, 2);
        assert_eq!(diff_f2s.files[0].hunks[0].lines[0].content, "alpha");
        assert_eq!(diff_f2s.files[0].hunks[0].lines[1].content, "beta");
        assert_eq!(diff_f2s.files[1].status, FileChangeStatus::Added);
        assert_eq!(diff_f2s.files[1].new_mode, Some(0o160_000));
        assert_eq!(diff_f2s.files[1].additions, 1);
        assert_eq!(
            diff_f2s.files[1].hunks[0].lines[0].content,
            format!("Subproject commit {sub_oid}")
        );
        assert_eq!(diff_f2s.stats.deletions, 2);
        assert_eq!(diff_f2s.stats.insertions, 1);

        let expected_f2s = git(&[
            "diff-tree",
            "-p",
            "--full-index",
            "--no-commit-id",
            &c_file_to_sub.to_string(),
        ]);
        let actual_f2s = crate::patch::format_patch(&diff_f2s, crate::patch::IndexAbbrev::Full);
        assert_eq!(actual_f2s.trim(), expected_f2s.trim());

        let diff_s2f = compute_commit_diff(&repo, c_sub_to_file).expect("sub->file diff");
        assert_eq!(
            diff_s2f.files.len(),
            2,
            "submodule -> file swap must split into deletion + addition"
        );
        assert_eq!(diff_s2f.files[0].status, FileChangeStatus::Deleted);
        assert_eq!(diff_s2f.files[0].old_mode, Some(0o160_000));
        assert_eq!(diff_s2f.files[0].deletions, 1);
        assert_eq!(
            diff_s2f.files[0].hunks[0].lines[0].content,
            format!("Subproject commit {sub_oid}")
        );
        assert_eq!(diff_s2f.files[1].status, FileChangeStatus::Added);
        assert_eq!(diff_s2f.files[1].new_mode, Some(0o100_644));
        assert_eq!(diff_s2f.files[1].additions, 2);
        assert_eq!(diff_s2f.files[1].hunks[0].lines[0].content, "gamma");
        assert_eq!(diff_s2f.files[1].hunks[0].lines[1].content, "delta");
        assert_eq!(diff_s2f.stats.deletions, 1);
        assert_eq!(diff_s2f.stats.insertions, 2);

        let expected_s2f = git(&[
            "diff-tree",
            "-p",
            "--full-index",
            "--no-commit-id",
            &c_sub_to_file.to_string(),
        ]);
        let actual_s2f = crate::patch::format_patch(&diff_s2f, crate::patch::IndexAbbrev::Full);
        assert_eq!(actual_s2f.trim(), expected_s2f.trim());
    }

    #[test]
    fn test_diff_checks_blob_header_size_before_inflating() {
        let dir = TempDir::new().unwrap();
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

        // Write a tiny loose object whose Git header declares 60 MB (> MAX_DIFF_BLOB_BYTES),
        // with only 1 byte of body. `find_header` reads only the header and reports 60 MB,
        // whereas inflating the full blob fails (proving pre-inflation check ran first).
        let huge_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let obj_dir = path.join(".git/objects").join(&huge_hex[..2]);
        fs::create_dir_all(&obj_dir).unwrap();
        let raw_header = format!("blob {}\0x", MAX_DIFF_BLOB_BYTES + 10_000_000);
        fs::write(
            obj_dir.join(&huge_hex[2..]),
            zlib_stored(raw_header.as_bytes()),
        )
        .unwrap();

        let tree_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["mktree", "--missing"])
            .current_dir(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                writeln!(
                    child.stdin.as_mut().unwrap(),
                    "100644 blob {huge_hex}\thuge.bin"
                )?;
                child.wait_with_output()
            })
            .expect("mktree");
        assert!(
            tree_out.status.success(),
            "mktree failed: {}",
            String::from_utf8_lossy(&tree_out.stderr)
        );
        let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        let commit_hex = git(&["commit-tree", &tree_oid, "-m", "add huge blob"]);
        let commit_oid = gix::ObjectId::from_hex(commit_hex.as_bytes()).unwrap();

        let (repo, _) = crate::discovery::discover_repository(Some(path)).unwrap();
        let diff = compute_commit_diff(&repo, commit_oid).expect("diff with oversized blob");
        assert_eq!(diff.files.len(), 1);
        assert!(
            diff.files[0].is_binary,
            "oversized blob header must mark file binary before inflating payload"
        );
        assert!(diff.files[0].hunks.is_empty());
    }

    #[test]
    fn test_diff_pure_mode_change_and_rename_on_oversized_blob_not_binary() {
        let dir = TempDir::new().unwrap();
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
        let mktree = |entry: &str| -> String {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["mktree", "--missing"])
                .current_dir(path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write as _;
                    writeln!(child.stdin.as_mut().unwrap(), "{entry}")?;
                    child.wait_with_output()
                })
                .expect("mktree");
            assert!(
                out.status.success(),
                "mktree failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Alice Developer"]);
        git(&["config", "user.email", "alice@example.com"]);

        let huge_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let obj_dir = path.join(".git/objects").join(&huge_hex[..2]);
        fs::create_dir_all(&obj_dir).unwrap();
        let raw_header = format!("blob {}\0x", MAX_DIFF_BLOB_BYTES + 10_000_000);
        fs::write(
            obj_dir.join(&huge_hex[2..]),
            zlib_stored(raw_header.as_bytes()),
        )
        .unwrap();

        let t1 = mktree(&format!("100644 blob {huge_hex}\thuge.bin"));
        let c1 = git(&["commit-tree", &t1, "-m", "initial huge"]);

        // 1. Pure chmod +x on the oversized blob (same OID, same file type).
        let t2 = mktree(&format!("100755 blob {huge_hex}\thuge.bin"));
        let c2 = git(&["commit-tree", &t2, "-p", &c1, "-m", "chmod +x huge"]);
        let c2_oid = gix::ObjectId::from_hex(c2.as_bytes()).unwrap();

        // 2. 100% rename of the oversized blob (same OID, same file type).
        let t3 = mktree(&format!("100755 blob {huge_hex}\thuge_renamed.bin"));
        let c3 = git(&["commit-tree", &t3, "-p", &c2, "-m", "rename huge"]);
        let c3_oid = gix::ObjectId::from_hex(c3.as_bytes()).unwrap();

        let (repo, _) = crate::discovery::discover_repository(Some(path)).unwrap();

        let chmod_diff = compute_commit_diff(&repo, c2_oid).expect("chmod diff");
        assert_eq!(chmod_diff.files.len(), 1);
        assert!(!chmod_diff.files[0].is_binary);
        assert_eq!(chmod_diff.files[0].old_mode, Some(0o100_644));
        assert_eq!(chmod_diff.files[0].new_mode, Some(0o100_755));
        assert!(chmod_diff.files[0].hunks.is_empty());
        let chmod_patch = crate::patch::format_patch(&chmod_diff, crate::patch::IndexAbbrev::Full);
        assert!(
            !chmod_patch.contains("Binary files"),
            "pure mode change must not emit Binary files differ:\n{chmod_patch}"
        );

        let rename_diff = compute_commit_diff(&repo, c3_oid).expect("rename diff");
        assert_eq!(rename_diff.files.len(), 1);
        assert!(!rename_diff.files[0].is_binary);
        assert!(rename_diff.files[0].hunks.is_empty());
        let rename_patch =
            crate::patch::format_patch(&rename_diff, crate::patch::IndexAbbrev::Full);
        assert!(
            !rename_patch.contains("Binary files"),
            "100% rename must not emit Binary files differ:\n{rename_patch}"
        );
    }

    #[test]
    fn test_hunk_collector_aborts_deterministically_on_cancellation() {
        let old_lines: Vec<&[u8]> = vec![b"line1", b"line2", b"line3", b"line4"];
        let new_lines: Vec<&[u8]> = vec![b"line1", b"line2_mod", b"line3", b"line4_mod"];
        let (cancel_src, token) = tigrs_core::CancellationToken::new();

        let mut rem_lines = MAX_COMMIT_DIFF_TOTAL_LINES;
        let mut rem_bytes = MAX_COMMIT_DIFF_TOTAL_TEXT_BYTES;
        let mut collector = HunkCollector {
            hunks: Vec::new(),
            additions: 0,
            deletions: 0,
            old_lines,
            new_lines,
            old_total_lines: 4,
            new_total_lines: 4,
            old_no_newline: false,
            new_no_newline: false,
            matcher: Rc::new(FuncMatcher::default_matcher()),
            last_func_scan: None,
            cancel: &token,
            remaining_lines: &mut rem_lines,
            remaining_bytes: &mut rem_bytes,
        };

        let h1 = HunkHeader {
            before_hunk_start: 1,
            before_hunk_len: 2,
            after_hunk_start: 1,
            after_hunk_len: 2,
        };
        let lines1: &[(GixDiffLineKind, &[u8])] = &[
            (GixDiffLineKind::Context, b"line1\n"),
            (GixDiffLineKind::Remove, b"line2\n"),
            (GixDiffLineKind::Add, b"line2_mod\n"),
        ];
        collector
            .consume_hunk(h1, lines1)
            .expect("first hunk before cancel succeeds");
        assert_eq!(collector.hunks.len(), 1);

        // Cancel deterministically before the second hunk is consumed.
        cancel_src.cancel();
        let h2 = HunkHeader {
            before_hunk_start: 3,
            before_hunk_len: 2,
            after_hunk_start: 3,
            after_hunk_len: 2,
        };
        let lines2: &[(GixDiffLineKind, &[u8])] = &[
            (GixDiffLineKind::Context, b"line3\n"),
            (GixDiffLineKind::Remove, b"line4\n"),
            (GixDiffLineKind::Add, b"line4_mod\n"),
        ];
        let err = collector
            .consume_hunk(h2, lines2)
            .expect_err("second hunk after cancel must fail with Interrupted");
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(
            collector.hunks.len(),
            1,
            "cancelled consume_hunk must not append partial hunks"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_binary_file_and_symlink_typechange_splits_and_exposes_symlink_target() {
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

        // Commit 1: binary file `entry`.
        std::fs::write(path.join("entry"), b"\x00\x01\x02\x03PNG\x00binary").unwrap();
        run(&["add", "entry"]);
        run(&["commit", "-m", "add binary entry"]);

        // Commit 2: replace binary file with symlink `entry -> dest/target.bin`.
        std::fs::remove_file(path.join("entry")).unwrap();
        std::os::unix::fs::symlink("dest/target.bin", path.join("entry")).unwrap();
        run(&["add", "entry"]);
        run(&["commit", "-m", "binary to symlink"]);

        // Commit 3: replace symlink back with binary file.
        std::fs::remove_file(path.join("entry")).unwrap();
        std::fs::write(path.join("entry"), b"\x00\xff\xfe\x00binary2").unwrap();
        run(&["add", "entry"]);
        run(&["commit", "-m", "symlink to binary"]);

        let repo = gix::open(path).unwrap();
        let c3 = repo.head_id().unwrap().detach();
        let c2 = repo
            .find_commit(c3)
            .unwrap()
            .parent_ids()
            .next()
            .unwrap()
            .detach();

        // c2: binary Deleted + symlink Added (with visible target hunk!).
        let d2 = compute_commit_diff(&repo, c2).unwrap();
        assert_eq!(
            d2.files.len(),
            2,
            "binary -> symlink must split into 2 FileDiffs: {:?}",
            d2.files
        );
        assert_eq!(d2.files[0].status, FileChangeStatus::Deleted);
        assert!(d2.files[0].is_binary);
        assert_eq!(d2.files[0].old_mode, Some(0o100_644));
        assert_eq!(d2.files[1].status, FileChangeStatus::Added);
        assert!(!d2.files[1].is_binary);
        assert_eq!(d2.files[1].new_mode, Some(0o120_000));
        assert_eq!(d2.files[1].hunks.len(), 1);
        assert_eq!(d2.files[1].hunks[0].lines[0].content, "dest/target.bin");

        // c3: symlink Deleted (with visible target hunk!) + binary Added.
        let d3 = compute_commit_diff(&repo, c3).unwrap();
        assert_eq!(
            d3.files.len(),
            2,
            "symlink -> binary must split into 2 FileDiffs: {:?}",
            d3.files
        );
        assert_eq!(d3.files[0].status, FileChangeStatus::Deleted);
        assert!(!d3.files[0].is_binary);
        assert_eq!(d3.files[0].old_mode, Some(0o120_000));
        assert_eq!(d3.files[0].hunks[0].lines[0].content, "dest/target.bin");
        assert_eq!(d3.files[1].status, FileChangeStatus::Added);
        assert!(d3.files[1].is_binary);
        assert_eq!(d3.files[1].new_mode, Some(0o100_644));
    }

    #[test]
    fn test_hunk_collector_truncation_adjusts_header_lengths() {
        let cancel = tigrs_core::CancellationToken::none();
        let mut rem_lines = 2usize;
        let mut rem_bytes = 64 * 1024usize;
        let mut collector = HunkCollector {
            hunks: Vec::new(),
            additions: 0,
            deletions: 0,
            old_lines: vec![b"ctx1", b"old2", b"ctx3"],
            new_lines: vec![b"ctx1", b"new2", b"ctx3"],
            old_total_lines: 3,
            new_total_lines: 3,
            old_no_newline: false,
            new_no_newline: false,
            matcher: Rc::new(FuncMatcher::default_matcher()),
            last_func_scan: None,
            cancel: &cancel,
            remaining_lines: &mut rem_lines,
            remaining_bytes: &mut rem_bytes,
        };
        let hdr = HunkHeader {
            before_hunk_start: 1,
            before_hunk_len: 3,
            after_hunk_start: 1,
            after_hunk_len: 3,
        };
        let lines: &[(GixDiffLineKind, &[u8])] = &[
            (GixDiffLineKind::Context, b"ctx1\n"),
            (GixDiffLineKind::Remove, b"old2\n"),
            (GixDiffLineKind::Add, b"new2\n"),
            (GixDiffLineKind::Context, b"ctx3\n"),
        ];
        collector.consume_hunk(hdr, lines).unwrap();
        assert_eq!(collector.hunks.len(), 1);
        // Only 2 lines (`ctx1` Context + `old2` Remove) fit in `rem_lines = 2`.
        assert_eq!(collector.hunks[0].lines.len(), 2);
        assert_eq!(collector.hunks[0].old_len, 2);
        assert_eq!(collector.hunks[0].new_len, 1);
    }

    #[test]
    fn test_compute_commit_diff_peels_annotated_tag_oids() {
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
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Alice Developer"]);
        run(&["config", "user.email", "alice@example.com"]);
        std::fs::write(path.join("release.txt"), "v1.0\n").unwrap();
        run(&["add", "release.txt"]);
        run(&["commit", "-m", "release v1.0"]);
        run(&["tag", "-a", "v1.0", "-m", "Annotated v1.0 tag"]);

        let eng = crate::engine::GitEngine::open(Some(path)).unwrap();
        let head_oid = eng.head_commit_id().unwrap();
        let tag_oid = eng.resolve_revision("v1.0").unwrap();
        assert_ne!(tag_oid, head_oid, "v1.0 must resolve to annotated tag OID");

        let diff = eng
            .compute_commit_diff(tag_oid)
            .expect("commit_diff on annotated tag OID must peel to commit");
        assert_eq!(diff.commit_id, head_oid);
        assert_eq!(diff.title.as_ref(), "release v1.0");
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].path, "release.txt");
    }

    #[test]
    fn test_synthetic_diff_kind_file_diff_raw_paths_hunk_raw_lines_and_message_parsing() {
        // 1. All 8 SyntheticDiffKind variants: `is_worktree_backed` and `canonical_title`.
        let cases = [
            (SyntheticDiffKind::StagedSection, false, "Staged changes"),
            (SyntheticDiffKind::UnstagedSection, true, "Unstaged changes"),
            (
                SyntheticDiffKind::UntrackedSection,
                true,
                "Untracked changes",
            ),
            (SyntheticDiffKind::UnmergedSection, true, "Unmerged paths"),
            (
                SyntheticDiffKind::StagedFile("a.rs".into()),
                false,
                "Changes to be committed: a.rs",
            ),
            (
                SyntheticDiffKind::UnstagedFile("b.rs".into()),
                true,
                "Changes not staged for commit: b.rs",
            ),
            (
                SyntheticDiffKind::UntrackedFile("c.rs".into()),
                true,
                "Untracked file: c.rs",
            ),
            (
                SyntheticDiffKind::UnmergedFile("d.rs".into()),
                true,
                "Unmerged path: d.rs",
            ),
        ];
        for (kind, expected_wt, expected_title) in cases {
            assert_eq!(kind.is_worktree_backed(), expected_wt, "{kind:?}");
            assert_eq!(kind.canonical_title(), expected_title, "{kind:?}");
        }

        // 2. `FileDiff::raw_path_bytes` and `raw_old_path_bytes`.
        let renamed_raw = FileDiff {
            path: "dst.txt".into(),
            raw_path: Some(b"dst\xff.txt".to_vec().into_boxed_slice()),
            raw_old_path: Some(b"src\xff.txt".to_vec().into_boxed_slice()),
            status: FileChangeStatus::Renamed {
                source_path: "src.txt".into(),
                similarity_pct: 95,
            },
            ..Default::default()
        };
        assert_eq!(renamed_raw.raw_path_bytes(), b"dst\xff.txt");
        assert_eq!(renamed_raw.raw_old_path_bytes(), b"src\xff.txt");

        let copied_clean = FileDiff {
            path: "copy.txt".into(),
            status: FileChangeStatus::Copied {
                source_path: "orig.txt".into(),
                similarity_pct: 90,
            },
            ..Default::default()
        };
        assert_eq!(copied_clean.raw_old_path_bytes(), b"orig.txt");

        // 3. `DiffHunk::record_raw_line` & `raw_line_bytes` (clean, dirty, and out-of-bounds).
        let mut hunk = DiffHunk {
            lines: vec![
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "clean".into(),
                    no_newline_at_eof: false,
                },
                HunkLine {
                    kind: DiffLineKind::Add,
                    content: "dirty".into(),
                    no_newline_at_eof: false,
                },
            ],
            ..Default::default()
        };
        hunk.record_raw_line(0, "clean", b"clean");
        hunk.record_raw_line(1, "dirty", b"dirty\x1b[31m");
        assert_eq!(hunk.raw_lines.len(), 1);
        assert_eq!(hunk.raw_line_bytes(0), b"clean");
        assert_eq!(hunk.raw_line_bytes(1), b"dirty\x1b[31m");
        assert_eq!(hunk.raw_line_bytes(99), b"");

        // 4. `parse_commit_title_and_body`: empty, whitespace-only, CRLF, trailing blank lines.
        assert_eq!(parse_commit_title_and_body(b""), (Arc::from(""), None));
        assert_eq!(
            parse_commit_title_and_body(b"\r\n\n   \n"),
            (Arc::from(""), None)
        );
        assert_eq!(
            parse_commit_title_and_body(b"\r\nsubject\r\n\r\nbody line\r\n"),
            (Arc::from("subject"), Some("body line".to_string()))
        );
        assert_eq!(
            parse_commit_title_and_body(b"subject only\n\n   \n"),
            (Arc::from("subject only"), None)
        );

        // 5. `whole_file_hunk_bounded` enforces line & byte limits cleanly.
        let mut rem_l = 2usize;
        let mut rem_b = 1024usize;
        let (hunks, count) =
            whole_file_hunk_bounded(b"l1\nl2\nl3\nl4\n", true, &mut rem_l, &mut rem_b);
        assert_eq!(count, 2);
        assert_eq!(rem_l, 0);
        assert_eq!(hunks[0].new_len, 2);
        assert!(!hunks[0].lines[1].no_newline_at_eof);

        let mut rem_lines2 = 10usize;
        let mut rem_bytes2 = 5usize;
        let (hunks2, count2) =
            whole_file_hunk_bounded(b"1234567890\n", false, &mut rem_lines2, &mut rem_bytes2);
        assert_eq!(count2, 0);
        assert!(hunks2.is_empty());
        assert_eq!(rem_bytes2, 0);
    }

    #[test]
    fn test_compute_commit_diff_on_bare_repository_and_memoized_func_context() {
        let work = tempfile::TempDir::new().unwrap();
        let bare = tempfile::TempDir::new().unwrap();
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
        };

        run(work.path(), &["init", "-b", "main"]);
        run(work.path(), &["config", "user.name", "Bare Diff Tester"]);
        run(work.path(), &["config", "user.email", "bare@example.com"]);
        let mut content_v1 = String::from("fn shared_header() {\n");
        for i in 1..=30 {
            use std::fmt::Write as _;
            let _ = writeln!(content_v1, "    let x_{i} = {i};");
        }
        content_v1.push_str("}\n");
        fs::write(work.path().join("code.rs"), &content_v1).unwrap();
        run(work.path(), &["add", "code.rs"]);
        run(work.path(), &["commit", "-m", "v1"]);

        // Two far-apart edits inside the same function exercise memoized backward scan in `find_func_context`.
        let content_v2 = content_v1
            .replace("let x_5 = 5;", "let x_5 = 500;")
            .replace("let x_25 = 25;", "let x_25 = 2500;");
        fs::write(work.path().join("code.rs"), &content_v2).unwrap();
        run(work.path(), &["add", "code.rs"]);
        run(work.path(), &["commit", "-m", "v2"]);

        run(
            bare.path(),
            &["clone", "--bare", work.path().to_str().unwrap(), "."],
        );
        let (bare_repo, info) = crate::discovery::discover_repository(Some(bare.path())).unwrap();
        assert!(info.is_bare);
        let head = bare_repo.head_id().unwrap().detach();
        let diff = compute_commit_diff(&bare_repo, head).expect("bare repo commit diff");
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].hunks.len(), 2);
        assert_eq!(
            diff.files[0].hunks[0].func_context.as_deref(),
            Some("fn shared_header() {")
        );
        assert_eq!(
            diff.files[0].hunks[1].func_context.as_deref(),
            Some("fn shared_header() {")
        );
    }

    #[test]
    fn test_round3_pure_submodule_rename_emits_no_hunks_or_stats() {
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
        run(&["config", "user.name", "Submodule Tester"]);
        run(&["config", "user.email", "sub@example.com"]);
        fs::write(path.join("README.md"), "hello\n").unwrap();
        run(&["add", "README.md"]);
        run(&["commit", "-m", "root"]);
        let sub_oid_1 = run(&["rev-parse", "HEAD"]);

        // Add gitlink `sub1` pointing at `sub_oid_1`.
        run(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid_1},sub1"),
        ]);
        run(&["commit", "-m", "add sub1"]);
        let sub_oid_2 = run(&["rev-parse", "HEAD"]);

        // Pure submodule rename: same gitlink OID, path `sub1` -> `sub2`.
        run(&["update-index", "--force-remove", "sub1"]);
        run(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid_1},sub2"),
        ]);
        run(&["commit", "-m", "rename sub1 to sub2"]);
        let rename_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        // Submodule OID update: `sub_oid_1` -> `sub_oid_2` at `sub2`.
        run(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid_2},sub2"),
        ]);
        run(&["commit", "-m", "update sub2"]);
        let update_oid = ObjectId::from_hex(run(&["rev-parse", "HEAD"]).as_bytes()).unwrap();

        let repo = gix::open(path).unwrap();
        let rename_diff = compute_commit_diff(&repo, rename_oid).expect("rename diff");
        assert_eq!(rename_diff.files.len(), 1);
        assert_eq!(rename_diff.files[0].path, "sub2");
        assert_eq!(
            rename_diff.files[0].status,
            FileChangeStatus::Renamed {
                source_path: "sub1".to_string(),
                similarity_pct: 100,
            }
        );
        assert!(
            rename_diff.files[0].hunks.is_empty(),
            "pure submodule rename must emit no hunks, got: {:?}",
            rename_diff.files[0].hunks
        );
        assert_eq!(rename_diff.files[0].additions, 0);
        assert_eq!(rename_diff.files[0].deletions, 0);
        assert_eq!(rename_diff.stats.insertions, 0);
        assert_eq!(rename_diff.stats.deletions, 0);

        let rendered_patch =
            crate::patch::format_patch(&rename_diff, crate::patch::IndexAbbrev::Full);
        assert!(rendered_patch.contains("rename from sub1"));
        assert!(rendered_patch.contains("rename to sub2"));
        assert!(
            !rendered_patch.contains("Subproject commit"),
            "pure submodule rename patch must not contain Subproject commit hunk:\n{rendered_patch}"
        );

        let update_diff = compute_commit_diff(&repo, update_oid).expect("update diff");
        assert_eq!(update_diff.files.len(), 1);
        assert_eq!(update_diff.files[0].hunks.len(), 1);
        assert_eq!(update_diff.files[0].additions, 1);
        assert_eq!(update_diff.files[0].deletions, 1);
    }

    #[test]
    fn test_diff_helpers_empty_budgets_non_utf8_and_func_context_miss() {
        let cancel = tigrs_core::CancellationToken::none();
        assert_eq!(count_lines(b""), 0);
        assert!(split_lines(b"").is_empty());
        assert!(split_lines_inclusive(b"").is_empty());

        let mut rl = 10usize;
        let mut rb = 1024usize;
        let (empty_hunks, empty_cnt) = whole_file_hunk_bounded(b"", true, &mut rl, &mut rb);
        assert!(empty_hunks.is_empty());
        assert_eq!(empty_cnt, 0);

        // Non-UTF-8 line records raw bytes in `whole_file_hunk_bounded`.
        let (raw_hunks, raw_cnt) = whole_file_hunk_bounded(b"bad \xff\n", true, &mut rl, &mut rb);
        assert_eq!(raw_cnt, 1);
        assert_eq!(raw_hunks[0].raw_line_bytes(0), b"bad \xff");

        // `find_func_context` returns `None` when reaching index 0 or when pre-cancelled.
        let matcher = FuncMatcher::default_matcher();
        let mut last_scan = None;
        assert_eq!(
            find_func_context(&matcher, &[b"  a", b"  b"], 3, &mut last_scan, &cancel),
            None
        );
        let (cancel_src, cancelled_tok) = tigrs_core::CancellationToken::new();
        cancel_src.cancel();
        let mut last_scan_cancel = None;
        assert_eq!(
            find_func_context(
                &matcher,
                &[b"fn main()"],
                2,
                &mut last_scan_cancel,
                &cancelled_tok
            ),
            None
        );

        let hdr = HunkHeader {
            before_hunk_start: 1,
            before_hunk_len: 0,
            after_hunk_start: 1,
            after_hunk_len: 1,
        };

        // `HunkCollector` skips when `remaining_lines == 0`.
        let mut zero_lines = 0usize;
        let mut big_bytes = 1024usize;
        let mut col_zero = HunkCollector {
            hunks: Vec::new(),
            additions: 0,
            deletions: 0,
            old_lines: Vec::new(),
            new_lines: vec![b"abc"],
            old_total_lines: 0,
            new_total_lines: 1,
            old_no_newline: false,
            new_no_newline: false,
            matcher: Rc::new(FuncMatcher::default_matcher()),
            last_func_scan: None,
            cancel: &cancel,
            remaining_lines: &mut zero_lines,
            remaining_bytes: &mut big_bytes,
        };
        col_zero
            .consume_hunk(hdr, &[(GixDiffLineKind::Add, b"abc\n")])
            .unwrap();
        assert!(col_zero.hunks.is_empty());

        // `HunkCollector` drops empty hunk when first line exceeds `remaining_bytes`.
        let mut ten_lines = 10usize;
        let mut tiny_bytes = 2usize;
        let mut col_tiny = HunkCollector {
            hunks: Vec::new(),
            additions: 0,
            deletions: 0,
            old_lines: Vec::new(),
            new_lines: vec![b"abcdef"],
            old_total_lines: 0,
            new_total_lines: 1,
            old_no_newline: false,
            new_no_newline: false,
            matcher: Rc::new(FuncMatcher::default_matcher()),
            last_func_scan: None,
            cancel: &cancel,
            remaining_lines: &mut ten_lines,
            remaining_bytes: &mut tiny_bytes,
        };
        col_tiny
            .consume_hunk(hdr, &[(GixDiffLineKind::Add, b"abcdef\n")])
            .unwrap();
        assert!(col_tiny.hunks.is_empty());
        assert_eq!(tiny_bytes, 0);

        // `HunkCollector` retains raw bytes for non-UTF-8 added lines.
        let mut ten_lines2 = 10usize;
        let mut big_bytes2 = 1024usize;
        let mut col_raw = HunkCollector {
            hunks: Vec::new(),
            additions: 0,
            deletions: 0,
            old_lines: Vec::new(),
            new_lines: vec![b"hi \xff"],
            old_total_lines: 0,
            new_total_lines: 1,
            old_no_newline: false,
            new_no_newline: false,
            matcher: Rc::new(FuncMatcher::default_matcher()),
            last_func_scan: None,
            cancel: &cancel,
            remaining_lines: &mut ten_lines2,
            remaining_bytes: &mut big_bytes2,
        };
        col_raw
            .consume_hunk(hdr, &[(GixDiffLineKind::Add, b"hi \xff\n")])
            .unwrap();
        assert_eq!(col_raw.hunks[0].raw_line_bytes(0), b"hi \xff");

        // `whole_blob_hunks_checked` covers `oid = None`, exhausted budget, and missing OID.
        let (dir, _, _) = create_test_repo();
        let repo = gix::open(dir.path()).unwrap();
        let buckets = [false; 256];
        let mut budget_lines = 10usize;
        let mut budget_bytes = 1024usize;
        let (bin_none, hunks_none, count_none) = whole_blob_hunks_checked(
            &repo,
            &[],
            &buckets,
            None,
            true,
            &mut budget_lines,
            &mut budget_bytes,
        )
        .unwrap();
        assert!(!bin_none && hunks_none.is_empty() && count_none == 0);

        let null_oid = ObjectId::null(gix::hash::Kind::Sha1);
        let mut zero_budget_lines = 0usize;
        let (bin_zero, hunks_zero, count_zero) = whole_blob_hunks_checked(
            &repo,
            &[],
            &buckets,
            Some(null_oid),
            true,
            &mut zero_budget_lines,
            &mut budget_bytes,
        )
        .unwrap();
        assert!(!bin_zero && hunks_zero.is_empty() && count_zero == 0);

        let (bin_miss, hunks_miss, count_miss) = whole_blob_hunks_checked(
            &repo,
            &[],
            &buckets,
            Some(null_oid),
            true,
            &mut budget_lines,
            &mut budget_bytes,
        )
        .unwrap();
        assert!(!bin_miss && hunks_miss.is_empty() && count_miss == 0);
    }

    #[test]
    fn test_resolve_rename_source_edge_cases_and_missing_parent_diff() {
        use std::fmt::Write as _;

        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let run = |args: &[&str], stdin_data: Option<&[u8]>| -> String {
            let mut cmd = Command::new("git");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .args(args)
                .current_dir(root)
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
        let oid_of = |hex: &str| ObjectId::from_hex(hex.as_bytes()).unwrap();

        run(&["init", "-b", "main"], None);
        run(&["config", "user.name", "Alice Developer"], None);
        run(&["config", "user.email", "alice@example.com"], None);
        run(&["commit", "--allow-empty", "-m", "empty"], None);
        let c_empty_hex = run(&["rev-parse", "HEAD"], None);
        let c_empty = oid_of(&c_empty_hex);

        let blob_a = run(
            &["hash-object", "-w", "--stdin"],
            Some(b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n"),
        );
        let blob_a_sim = run(
            &["hash-object", "-w", "--stdin"],
            Some(b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8_mod\n"),
        );
        let tree_alpha = run(
            &["mktree"],
            Some(format!("100644 blob {blob_a}\ta.txt\n").as_bytes()),
        );
        let tree_beta = run(
            &["mktree"],
            Some(format!("100644 blob {blob_a}\tb.txt\n").as_bytes()),
        );
        let commit_alpha_hex = run(&["commit-tree", &tree_alpha, "-m", "a"], None);
        let commit_alpha_dup_hex = run(&["commit-tree", &tree_alpha, "-m", "a2"], None);
        let commit_beta_hex = run(&["commit-tree", &tree_beta, "-m", "b"], None);
        let commit_alpha = oid_of(&commit_alpha_hex);
        let commit_alpha_dup = oid_of(&commit_alpha_dup_hex);
        let commit_beta = oid_of(&commit_beta_hex);

        run(&["tag", "-a", "tp", "-m", "tag p", &commit_alpha_hex], None);
        run(&["tag", "-a", "tc", "-m", "tag c", &commit_beta_hex], None);
        let parent_tag = oid_of(&run(&["rev-parse", "tp"], None));
        let child_tag = oid_of(&run(&["rev-parse", "tc"], None));

        let repo = gix::open(root).unwrap();

        // Same tree, empty parent, empty child all return `None`; annotated tags peel.
        assert_eq!(
            resolve_rename_source_between_commits(&repo, commit_alpha, commit_alpha_dup, "a.txt"),
            None
        );
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_empty, commit_alpha, "a.txt"),
            None
        );
        assert_eq!(
            resolve_rename_source_between_commits(&repo, commit_alpha, c_empty, "a.txt"),
            None
        );
        assert_eq!(
            resolve_rename_source_between_commits(&repo, parent_tag, child_tag, "b.txt").as_deref(),
            Some("a.txt")
        );

        // Non-UTF-8 source filename returns `None` (created via `mktree`, no FS write).
        let t_raw_old = run(
            &["mktree"],
            Some(format!("100644 blob {blob_a}\t\"old_\\377.txt\"\n").as_bytes()),
        );
        let c_raw_old = oid_of(&run(&["commit-tree", &t_raw_old, "-m", "raw"], None));
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_raw_old, commit_beta, "b.txt"),
            None
        );

        // Submodule `160000` rename is ignored.
        let t_sub_old = run(
            &["mktree"],
            Some(format!("160000 commit {c_empty_hex}\told_sub\n").as_bytes()),
        );
        let t_sub_new = run(
            &["mktree"],
            Some(format!("160000 commit {c_empty_hex}\tnew_sub\n").as_bytes()),
        );
        let c_sub_old = oid_of(&run(&["commit-tree", &t_sub_old, "-m", "so"], None));
        let c_sub_new = oid_of(&run(&["commit-tree", &t_sub_new, "-m", "sn"], None));
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_sub_old, c_sub_new, "new_sub"),
            None
        );

        // Exceeding `MAX_SIMILARITY_RENAME_ITEMS` degrades to exact-OID-only rename matching.
        let mut old_many = format!("100644 blob {blob_a}\tsim_old.txt\n");
        let mut new_many = format!("100644 blob {blob_a_sim}\tsim_new.txt\n");
        let blob_exact = run(&["hash-object", "-w", "--stdin"], Some(b"unique exact\n"));
        let blob_pad_old = run(&["hash-object", "-w", "--stdin"], Some(b"pad_old\n"));
        let blob_pad_new = run(&["hash-object", "-w", "--stdin"], Some(b"pad_new\n"));
        let _ = writeln!(old_many, "100644 blob {blob_exact}\tex_old.txt");
        let _ = writeln!(new_many, "100644 blob {blob_exact}\tex_new.txt");
        for i in 0..=(MAX_SIMILARITY_RENAME_ITEMS / 2) {
            let _ = writeln!(old_many, "100644 blob {blob_pad_old}\tdel_{i:03}.txt");
            let _ = writeln!(new_many, "100644 blob {blob_pad_new}\tadd_{i:03}.txt");
        }
        let t_many_old = run(&["mktree"], Some(old_many.as_bytes()));
        let t_many_new = run(&["mktree"], Some(new_many.as_bytes()));
        let c_many_old = oid_of(&run(&["commit-tree", &t_many_old, "-m", "mo"], None));
        let c_many_new = oid_of(&run(&["commit-tree", &t_many_new, "-m", "mn"], None));
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_many_old, c_many_new, "ex_new.txt")
                .as_deref(),
            Some("ex_old.txt")
        );
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_many_old, c_many_new, "sim_new.txt"),
            None
        );

        // Single candidate blob exceeding `MAX_SIMILARITY_SINGLE_BLOB_BYTES` also disables similarity.
        let big_zeros = vec![b'z'; usize::try_from(MAX_SIMILARITY_SINGLE_BLOB_BYTES).unwrap() + 1];
        let blob_big = run(&["hash-object", "-w", "--stdin"], Some(&big_zeros));
        let t_big_old = run(
            &["mktree"],
            Some(
                format!("100644 blob {blob_big}\tbig.bin\n100644 blob {blob_a}\tsim_old.txt\n")
                    .as_bytes(),
            ),
        );
        let t_big_new = run(
            &["mktree"],
            Some(format!("100644 blob {blob_a_sim}\tsim_new.txt\n").as_bytes()),
        );
        let c_big_old = oid_of(&run(&["commit-tree", &t_big_old, "-m", "bo"], None));
        let c_big_new = oid_of(&run(&["commit-tree", &t_big_new, "-m", "bn"], None));
        assert_eq!(
            resolve_rename_source_between_commits(&repo, c_big_old, c_big_new, "sim_new.txt"),
            None
        );

        // Non-shallow missing parent commit returns `TigError::Git`.
        let c_gone_hex = run(&["commit-tree", &tree_alpha, "-m", "gone"], None);
        let c_orphan = oid_of(&run(
            &["commit-tree", &tree_beta, "-p", &c_gone_hex, "-m", "child"],
            None,
        ));
        let gone_path = root
            .join(".git/objects")
            .join(&c_gone_hex[..2])
            .join(&c_gone_hex[2..]);
        fs::remove_file(&gone_path).unwrap();
        let miss_err = compute_commit_diff(&repo, c_orphan).expect_err("missing parent");
        assert!(matches!(miss_err, TigError::Git(_)), "{miss_err:?}");

        // Unix-only: FIFO loose candidate blob fails closed to `None`, and worktree symlink
        // replacing a historical file's parent dir falls back cleanly to `IdMappingOnly`.
        #[cfg(unix)]
        {
            let fifo_blob = run(&["hash-object", "-w", "--stdin"], Some(b"fifo target\n"));
            let tree_fifo_old = run(
                &["mktree"],
                Some(format!("100644 blob {fifo_blob}\tf.txt\n").as_bytes()),
            );
            let tree_fifo_new = run(
                &["mktree"],
                Some(format!("100644 blob {blob_a}\tg.txt\n").as_bytes()),
            );
            let commit_fifo_old = oid_of(&run(&["commit-tree", &tree_fifo_old, "-m", "fo"], None));
            let commit_fifo_new = oid_of(&run(&["commit-tree", &tree_fifo_new, "-m", "fn"], None));
            let fifo_obj = root
                .join(".git/objects")
                .join(&fifo_blob[..2])
                .join(&fifo_blob[2..]);
            fs::remove_file(&fifo_obj).unwrap();
            let mk = Command::new("mkfifo").arg(&fifo_obj).status().unwrap();
            assert!(mk.success());
            assert_eq!(
                resolve_rename_source_between_commits(
                    &repo,
                    commit_fifo_old,
                    commit_fifo_new,
                    "g.txt"
                ),
                None
            );
            let _ = fs::remove_file(&fifo_obj);

            fs::create_dir_all(root.join("hist")).unwrap();
            fs::write(root.join("hist/file.txt"), "v1\n").unwrap();
            run(&["add", "hist/file.txt"], None);
            run(&["commit", "-m", "h1"], None);
            fs::write(root.join("hist/file.txt"), "v2\n").unwrap();
            run(&["add", "hist/file.txt"], None);
            run(&["commit", "-m", "h2"], None);
            let h2 = oid_of(&run(&["rev-parse", "HEAD"], None));
            fs::remove_dir_all(root.join("hist")).unwrap();
            let outside = TempDir::new().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("hist")).unwrap();
            let h2_diff = compute_commit_diff(&repo, h2).expect("id-mapping fallback");
            assert_eq!(h2_diff.files.len(), 1);
        }
    }
}
