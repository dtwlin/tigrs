// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Interactive revision log view presenting rich commit metadata and diffstat summary changes.
//!
//! Provides on-par upstream Tig log view (`src/log.c`) parity:
//! - Full commit header (`commit <id>`, `Merge: ...`, `Author: ...`, `Date: ...`)
//! - Complete commit message (subject and body)
//! - Per-commit summary changes (diffstat file list with scaled additions `+` in green
//!   and deletions `-` in red, plus binary markers)
//! - Summary line (`X files changed, Y insertions(+), Z deletions(-)`)
//! - Interactive navigation, commit jumping, search, and opening diffs (`Enter`) or files (`e`).

use super::ViewportCursor;
use crate::canvas::{Canvas, CellAttrs, RenderContext};
use std::io::Write;
use tigrs_core::error::Result;
use tigrs_git::{CommitDiff, ObjectId};
use unicode_width::UnicodeWidthStr;

/// Maximum width allocated to the file path column in diffstat lines.
pub const MAX_DIFFSTAT_PATH_WIDTH: usize = 50;

/// Maximum number of `+` and `-` glyphs rendered in the diffstat bar.
pub const MAX_DIFFSTAT_BAR_WIDTH: usize = 35;

/// Semantic classification of each rendered line in the log view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogLineKind {
    /// Commit header line: `commit <oid> (<ref_names>)`
    Commit {
        /// Commit object ID.
        oid: ObjectId,
        /// Formatted reference decoration suffix.
        refs: String,
    },
    /// Merge parent line: `Merge: <id1> <id2>`
    Merge {
        /// Parent commit object IDs of the merge commit.
        parents: Vec<ObjectId>,
    },
    /// Author line: `Author: <name> <<email>>` (or `Committer:` when `committer` option is enabled)
    Author {
        /// Author display name.
        name: String,
        /// Author email address.
        email: String,
        /// Committer display name.
        committer_name: String,
        /// Committer email address.
        committer_email: String,
    },
    /// Date line: `Date:   <formatted_date>` (or `CommitDate:` when `committer` option is enabled)
    Date {
        /// Formatted author timestamp string.
        date: String,
        /// Formatted committer timestamp string.
        committer_date: String,
    },
    /// Commit subject: indented 4 spaces
    Subject(String),
    /// Commit body line: indented 4 spaces
    Body(String),
    /// Commit trailer / metadata tag line: indented 4 spaces
    Trailer(String),
    /// Diffstat file line:
    /// ` <path> | <count> <plus_bars><minus_bars>` or ` <path> | Bin`
    DiffStatFile {
        /// Repository-relative file path.
        path: String,
        /// Total changed lines (`additions + deletions`).
        count: usize,
        /// Scaled count of `+` histogram bars.
        plus_count: usize,
        /// Scaled count of `-` histogram bars.
        minus_count: usize,
        /// Whether the file is binary.
        is_binary: bool,
        /// Resolved blob object ID (old blob for deleted files, new/old blob otherwise).
        blob_oid: Option<ObjectId>,
        /// Whether the file was deleted in this commit.
        is_deleted: bool,
        /// Whether the entry is a Git submodule gitlink (`0o160000`).
        is_submodule: bool,
    },
    /// Diffstat aggregate summary line:
    /// ` <N> files changed, <X> insertions(+), <Y> deletions(-)`
    DiffStatSummary(String),
    /// Blank separating line
    Empty,
}

/// A single logical line inside the log view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Associated commit object ID.
    pub commit_id: ObjectId,
    /// Semantic line kind.
    pub kind: LogLineKind,
    /// Relative path if this line corresponds to a diffstat file entry.
    pub file_path: Option<String>,
    /// Unformatted plain-text representation (used for searching and layout width).
    pub raw_text: String,
}

/// Interactive log view displaying rich commit history and diffstat summary changes.
#[derive(Debug)]
pub struct LogView {
    /// Per-commit line blocks so [`Self::fill_commit_diff`] replaces a commit block in
    /// $O(1)$ without splicing a flat `Vec<LogLine>`.
    blocks: Vec<Vec<LogLine>>,
    /// Per-block sparse map from in-block line index to exact raw repository path bytes
    /// whenever a diffstat entry's raw bytes differ from its sanitized display `file_path`.
    block_raw_paths: Vec<std::collections::HashMap<usize, Box<[u8]>>>,
    /// Parallel flag indicating whether each block is still an unfilled placeholder.
    is_placeholder: Vec<bool>,
    /// Total number of logical lines across all blocks.
    total_lines: usize,
    nav: ViewportCursor,
    /// Starting line index for each commit block in `blocks`.
    commit_indices: Vec<usize>,
    /// Fast O(1) lookup from commit OID to index within `blocks` / `commit_indices`.
    commit_pos_by_id: std::collections::HashMap<ObjectId, usize>,
    /// First parent commit OID recorded per loaded commit (used by `ViewBlame` on deleted files).
    first_parent_by_commit: std::collections::HashMap<ObjectId, Option<ObjectId>>,
    branch_name: String,
    locale: tigrs_core::Locale,
}

impl LogView {
    /// Creates an empty `LogView` with English display locale.
    pub fn new(branch_name: impl Into<String>) -> Self {
        Self::new_with_locale(branch_name, tigrs_core::Locale::En)
    }

    /// Creates an empty `LogView` localized for `locale`.
    pub fn new_with_locale(branch_name: impl Into<String>, locale: tigrs_core::Locale) -> Self {
        let raw_branch = branch_name.into();
        Self {
            blocks: Vec::new(),
            block_raw_paths: Vec::new(),
            is_placeholder: Vec::new(),
            total_lines: 0,
            nav: ViewportCursor::new(),
            commit_indices: Vec::new(),
            commit_pos_by_id: std::collections::HashMap::new(),
            first_parent_by_commit: std::collections::HashMap::new(),
            branch_name: tigrs_core::ansi::strip_control_chars(&raw_branch).into_owned(),
            locale,
        }
    }

    /// Associated branch or reference name.
    pub fn branch_name(&self) -> &str {
        &self.branch_name
    }

    /// Updates the displayed branch or revision title.
    pub fn set_branch_name(&mut self, branch_name: impl Into<String>) {
        let raw_branch = branch_name.into();
        self.branch_name = tigrs_core::ansi::strip_control_chars(&raw_branch).into_owned();
    }

    /// Returns commit IDs whose blocks are still unfilled placeholders awaiting background diffstat loading.
    #[must_use]
    pub fn placeholder_commit_ids(&self) -> Vec<ObjectId> {
        self.blocks
            .iter()
            .zip(self.is_placeholder.iter())
            .filter_map(|(block, &is_ph)| {
                is_ph.then(|| block.first().map(|l| l.commit_id)).flatten()
            })
            .collect()
    }

    /// Total number of lines.
    pub fn line_count(&self) -> usize {
        self.total_lines
    }

    /// Whether the log view contains any lines.
    pub fn is_empty(&self) -> bool {
        self.total_lines == 0
    }

    /// Currently selected row index.
    pub fn cursor(&self) -> usize {
        self.nav.cursor()
    }

    /// Current vertical scroll offset.
    pub fn scroll_offset(&self) -> usize {
        self.nav.scroll_offset()
    }

    fn block_and_offset(&self, index: usize) -> Option<(usize, usize)> {
        if index >= self.total_lines || self.blocks.is_empty() {
            return None;
        }
        let block_pos = self
            .commit_indices
            .partition_point(|&start| start <= index)
            .saturating_sub(1);
        let start = *self.commit_indices.get(block_pos)?;
        let in_block = index.checked_sub(start)?;
        if in_block < self.blocks.get(block_pos)?.len() {
            Some((block_pos, in_block))
        } else {
            None
        }
    }

    fn selected_raw_path_override(&self) -> Option<&[u8]> {
        let (block_pos, in_block) = self.block_and_offset(self.nav.cursor())?;
        self.block_raw_paths
            .get(block_pos)?
            .get(&in_block)
            .map(Box::as_ref)
    }

    /// Returns the logical line at `index` in $O(\log C)$ time via commit block offsets.
    pub fn line_at(&self, index: usize) -> Option<&LogLine> {
        let (block_pos, in_block) = self.block_and_offset(index)?;
        self.blocks.get(block_pos)?.get(in_block)
    }

    /// Iterates over all logical lines across all commit blocks in display order.
    pub fn iter_lines(&self) -> impl Iterator<Item = &LogLine> {
        self.blocks.iter().flat_map(|block| block.iter())
    }

    /// Returns the currently selected line, if any.
    pub fn selected_line(&self) -> Option<&LogLine> {
        self.line_at(self.nav.cursor())
    }

    /// Returns the commit ID associated with the current cursor position.
    pub fn selected_commit_id(&self) -> Option<ObjectId> {
        self.selected_line().map(|l| l.commit_id)
    }

    /// Returns the file path and commit ID if the cursor is currently resting on a diffstat file line.
    pub fn selected_file(&self) -> Option<(&str, ObjectId)> {
        let line = self.selected_line()?;
        line.file_path.as_deref().map(|path| (path, line.commit_id))
    }

    /// Returns all commit indices in the view.
    pub fn commit_indices(&self) -> &[usize] {
        &self.commit_indices
    }

    /// Returns the first parent commit ID recorded for `commit_id`, if loaded and non-root.
    #[must_use]
    pub fn first_parent_of(&self, commit_id: ObjectId) -> Option<ObjectId> {
        self.first_parent_by_commit
            .get(&commit_id)
            .copied()
            .flatten()
    }

    /// Clears all lines and resets the cursor.
    pub fn clear(&mut self) {
        self.blocks.clear();
        self.block_raw_paths.clear();
        self.is_placeholder.clear();
        self.total_lines = 0;
        self.commit_indices.clear();
        self.commit_pos_by_id.clear();
        self.first_parent_by_commit.clear();
        self.nav.reset();
    }

    /// Appends a lightweight commit header placeholder row with no diffstat yet.
    ///
    /// `commit_indices` is updated immediately so `jump_to_commit` works before
    /// diffstats are streamed in via [`Self::fill_commit_diff`].
    pub fn append_commit_placeholder(&mut self, commit_id: ObjectId, ref_names: Option<&[String]>) {
        let start_idx = self.total_lines;
        let commit_pos = self.blocks.len();
        self.commit_indices.push(start_idx);
        self.commit_pos_by_id.insert(commit_id, commit_pos);

        let refs_str = match ref_names {
            Some(names) if !names.is_empty() => {
                let joined = names.join(", ");
                format!(" ({})", tigrs_core::ansi::strip_control_chars(&joined))
            }
            _ => String::new(),
        };
        let commit_text = format!("commit {commit_id}{refs_str}");
        let block = vec![
            LogLine {
                commit_id,
                kind: LogLineKind::Commit {
                    oid: commit_id,
                    refs: refs_str,
                },
                file_path: None,
                raw_text: commit_text,
            },
            LogLine {
                commit_id,
                kind: LogLineKind::Empty,
                file_path: None,
                raw_text: String::new(),
            },
        ];
        self.total_lines += block.len();
        self.blocks.push(block);
        self.block_raw_paths.push(std::collections::HashMap::new());
        self.is_placeholder.push(true);
    }

    /// Replaces a placeholder commit block (or updates an existing block) with full diffstat lines.
    ///
    /// Swaps the commit's line block in place without splicing a flat line buffer, updates
    /// subsequent `commit_indices`, and shifts `cursor`/`scroll_offset` when the updated
    /// commit lies above the active cursor so the viewport remains anchored.
    pub fn fill_commit_diff(&mut self, diff: &CommitDiff, ref_names: Option<&[String]>) -> bool {
        let commit_id = diff.commit_id;
        let Some(&commit_pos) = self.commit_pos_by_id.get(&commit_id) else {
            self.append_commit_diff(diff, ref_names);
            return true;
        };

        let start_idx = self.commit_indices[commit_pos];
        let old_len = self.blocks[commit_pos].len();
        let end_idx = start_idx + old_len;
        let (new_lines, new_raw_paths) = Self::build_commit_lines(diff, ref_names, self.locale);
        let new_len = new_lines.len();
        self.first_parent_by_commit
            .insert(commit_id, diff.parent_ids.first().copied());

        self.blocks[commit_pos] = new_lines;
        self.block_raw_paths[commit_pos] = new_raw_paths;
        if let Some(flag) = self.is_placeholder.get_mut(commit_pos) {
            *flag = false;
        }
        self.total_lines = self
            .total_lines
            .saturating_sub(old_len)
            .saturating_add(new_len);

        let delta = new_len as isize - old_len as isize;
        if delta != 0 {
            for idx in &mut self.commit_indices[commit_pos + 1..] {
                *idx = (*idx as isize + delta).max(0) as usize;
            }
            if end_idx <= self.nav.cursor() {
                self.nav.cursor = (self.nav.cursor as isize + delta).max(0) as usize;
                // Keep the selected commit anchored at its current viewport row even
                // when `scroll_offset` started at 0 before placeholders above it expanded.
                self.nav.scroll_offset = (self.nav.scroll_offset as isize + delta)
                    .max(0)
                    .min(self.nav.cursor as isize)
                    as usize;
            } else if start_idx <= self.nav.cursor() && self.nav.cursor() < end_idx {
                let block_last = start_idx + new_len.saturating_sub(1);
                if self.nav.cursor > block_last {
                    self.nav.cursor = block_last;
                }
                if self.nav.scroll_offset > self.nav.cursor {
                    self.nav.scroll_offset = self.nav.cursor;
                }
            } else if end_idx <= self.nav.scroll_offset() {
                self.nav.scroll_offset = (self.nav.scroll_offset as isize + delta).max(0) as usize;
            } else if self.total_lines > 0 {
                let max_idx = self.total_lines - 1;
                if self.nav.cursor > max_idx {
                    self.nav.cursor = max_idx;
                }
                if self.nav.scroll_offset > self.nav.cursor {
                    self.nav.scroll_offset = self.nav.cursor;
                }
            }
        }
        true
    }

    /// Appends a commit diff and its diffstat summary changes to the log view.
    pub fn append_commit_diff(&mut self, diff: &CommitDiff, ref_names: Option<&[String]>) {
        let start_idx = self.total_lines;
        let commit_pos = self.blocks.len();
        self.commit_indices.push(start_idx);
        self.commit_pos_by_id.insert(diff.commit_id, commit_pos);
        self.first_parent_by_commit
            .insert(diff.commit_id, diff.parent_ids.first().copied());
        let (block, raw_paths) = Self::build_commit_lines(diff, ref_names, self.locale);
        self.total_lines += block.len();
        self.blocks.push(block);
        self.block_raw_paths.push(raw_paths);
        self.is_placeholder.push(false);
    }

    fn build_commit_lines(
        diff: &CommitDiff,
        ref_names: Option<&[String]>,
        locale: tigrs_core::Locale,
    ) -> (Vec<LogLine>, std::collections::HashMap<usize, Box<[u8]>>) {
        let cat = crate::i18n::catalog(locale);
        let commit_id = diff.commit_id;
        let mut lines = Vec::new();
        let mut raw_paths = std::collections::HashMap::new();

        // 1. Commit Header: `commit <oid> (<ref_names>)`
        let refs_str = {
            let mut decorations: Vec<&str> = Vec::new();
            if diff.is_shallow {
                decorations.push(cat.chrome.grafted);
            }
            if let Some(names) = ref_names {
                decorations.extend(names.iter().map(String::as_str));
            }
            if decorations.is_empty() {
                String::new()
            } else {
                let joined = decorations.join(", ");
                format!(" ({})", tigrs_core::ansi::strip_control_chars(&joined))
            }
        };
        let commit_text = format!("commit {commit_id}{refs_str}");
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Commit {
                oid: commit_id,
                refs: refs_str,
            },
            file_path: None,
            raw_text: commit_text,
        });

        // 2. Merge Header (if 2+ parents)
        if diff.parent_ids.len() > 1 {
            let p_hexes: Vec<String> = diff
                .parent_ids
                .iter()
                .map(|p| {
                    let hex = p.to_hex().to_string();
                    hex[..7.min(hex.len())].to_string()
                })
                .collect();
            let merge_text = format!("Merge: {}", p_hexes.join(" "));
            lines.push(LogLine {
                commit_id,
                kind: LogLineKind::Merge {
                    parents: diff.parent_ids.clone(),
                },
                file_path: None,
                raw_text: merge_text,
            });
        }

        // 3. Author Line
        let safe_author_name =
            tigrs_core::ansi::strip_control_chars(&diff.author_name).into_owned();
        let safe_author_email =
            tigrs_core::ansi::strip_control_chars(&diff.author_email).into_owned();
        let safe_committer_name =
            tigrs_core::ansi::strip_control_chars(&diff.committer_name).into_owned();
        let safe_committer_email =
            tigrs_core::ansi::strip_control_chars(&diff.committer_email).into_owned();
        let author_text = format!("Author: {safe_author_name} <{safe_author_email}>");
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Author {
                name: safe_author_name,
                email: safe_author_email,
                committer_name: safe_committer_name,
                committer_email: safe_committer_email,
            },
            file_path: None,
            raw_text: author_text,
        });

        // 4. Date Line
        let safe_author_date =
            tigrs_core::ansi::strip_control_chars(&diff.author_date).into_owned();
        let safe_committer_date =
            tigrs_core::ansi::strip_control_chars(&diff.committer_date).into_owned();
        let date_text = format!("Date:   {safe_author_date}");
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Date {
                date: safe_author_date,
                committer_date: safe_committer_date,
            },
            file_path: None,
            raw_text: date_text,
        });

        // 5. Blank line before commit message
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Empty,
            file_path: None,
            raw_text: String::new(),
        });

        // 6. Subject (indented 4 spaces)
        let safe_title = tigrs_core::ansi::strip_control_chars(&diff.title).into_owned();
        let subject_text = format!("    {safe_title}");
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Subject(safe_title),
            file_path: None,
            raw_text: subject_text,
        });

        // 7. Body (if present)
        if let Some(ref body) = diff.body {
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                lines.push(LogLine {
                    commit_id,
                    kind: LogLineKind::Empty,
                    file_path: None,
                    raw_text: String::new(),
                });
                let safe_lines: Vec<String> = trimmed
                    .lines()
                    .map(|l| tigrs_core::ansi::strip_control_chars(l).into_owned())
                    .collect();
                let clean_refs: Vec<&str> = safe_lines
                    .iter()
                    .map(|l| l.strip_prefix("    ").unwrap_or(l.as_str()))
                    .collect();
                let trailer_flags = crate::diff::classify_commit_body_lines(&clean_refs);
                for (safe_line, is_trailer) in safe_lines.into_iter().zip(trailer_flags) {
                    let text = if safe_line.is_empty() {
                        String::new()
                    } else {
                        format!("    {safe_line}")
                    };
                    let kind = if is_trailer && !safe_line.trim().is_empty() {
                        LogLineKind::Trailer(safe_line)
                    } else {
                        LogLineKind::Body(safe_line)
                    };
                    lines.push(LogLine {
                        commit_id,
                        kind,
                        file_path: None,
                        raw_text: text,
                    });
                }
            }
        }

        // 8. Diffstat summary changes (if files are present) or shallow boundary note
        if diff.is_shallow && diff.files.is_empty() {
            lines.push(LogLine {
                commit_id,
                kind: LogLineKind::Empty,
                file_path: None,
                raw_text: String::new(),
            });
            let note = cat.diff.shallow_boundary_notice.to_string();
            lines.push(LogLine {
                commit_id,
                kind: LogLineKind::DiffStatSummary(note.clone()),
                file_path: None,
                raw_text: note,
            });
        } else if !diff.files.is_empty() {
            // Blank line between commit message and diffstat
            lines.push(LogLine {
                commit_id,
                kind: LogLineKind::Empty,
                file_path: None,
                raw_text: String::new(),
            });

            // Determine column widths
            let max_path_len = diff
                .files
                .iter()
                .map(|f| {
                    UnicodeWidthStr::width(tigrs_core::ansi::strip_control_chars(&f.path).as_ref())
                })
                .max()
                .unwrap_or(0)
                .min(MAX_DIFFSTAT_PATH_WIDTH);

            let max_count = diff
                .files
                .iter()
                .map(|f| f.additions.saturating_add(f.deletions))
                .max()
                .unwrap_or(0);
            let count_width = format!("{max_count}").len().max(1);

            for file in &diff.files {
                let path = tigrs_core::ansi::strip_control_chars(&file.path).into_owned();
                let path_w = UnicodeWidthStr::width(path.as_str());
                let pad = " ".repeat(max_path_len.saturating_sub(path_w));
                let file_path_clone = Some(path.clone());
                let is_deleted = matches!(file.status, tigrs_git::FileChangeStatus::Deleted);
                let is_submodule =
                    file.new_mode == Some(0o160_000) || file.old_mode == Some(0o160_000);
                let blob_oid = if is_deleted {
                    file.old_id
                } else {
                    file.new_id.or(file.old_id)
                }
                .filter(|oid| !oid.is_null() && *oid != ObjectId::empty_tree(oid.kind()));

                let raw_bytes = file.raw_path_bytes();
                if raw_bytes != path.as_bytes() {
                    raw_paths.insert(lines.len(), raw_bytes.to_vec().into_boxed_slice());
                }

                if file.is_binary {
                    let raw_text = format!(" {path}{pad} | {}", cat.views.log_bin);
                    lines.push(LogLine {
                        commit_id,
                        kind: LogLineKind::DiffStatFile {
                            path: path.clone(),
                            count: 0,
                            plus_count: 0,
                            minus_count: 0,
                            is_binary: true,
                            blob_oid,
                            is_deleted,
                            is_submodule,
                        },
                        file_path: file_path_clone,
                        raw_text,
                    });
                } else {
                    let total = file.additions.saturating_add(file.deletions);
                    let (plus_count, minus_count) =
                        scale_diffstat_bars(file.additions, file.deletions, MAX_DIFFSTAT_BAR_WIDTH);
                    let bars = format!("{}{}", "+".repeat(plus_count), "-".repeat(minus_count));
                    let raw_text = format!(" {path}{pad} | {total:>count_width$} {bars}");
                    lines.push(LogLine {
                        commit_id,
                        kind: LogLineKind::DiffStatFile {
                            path: path.clone(),
                            count: total,
                            plus_count,
                            minus_count,
                            is_binary: false,
                            blob_oid,
                            is_deleted,
                            is_submodule,
                        },
                        file_path: file_path_clone,
                        raw_text,
                    });
                }
            }

            // Summary line
            let files_changed = diff.stats.files_changed.max(diff.files.len());
            let summary_text = crate::i18n::format_diffstat_summary(
                locale,
                files_changed,
                diff.stats.insertions,
                diff.stats.deletions,
                false,
            );

            lines.push(LogLine {
                commit_id,
                kind: LogLineKind::DiffStatSummary(summary_text.clone()),
                file_path: None,
                raw_text: summary_text,
            });
        }

        // Blank line separating this commit from the next
        lines.push(LogLine {
            commit_id,
            kind: LogLineKind::Empty,
            file_path: None,
            raw_text: String::new(),
        });
        (lines, raw_paths)
    }

    /// Moves cursor down by `n` lines.
    pub fn move_down(&mut self, n: usize, visible_height: usize) {
        self.nav.move_down_by(n, self.total_lines, visible_height);
    }

    /// Moves cursor up by `n` lines.
    pub fn move_up(&mut self, n: usize, visible_height: usize) {
        self.nav.move_up_by(n, visible_height);
    }

    /// Moves cursor page down.
    pub fn page_down(&mut self, visible_height: usize) {
        self.nav.page_down(self.total_lines, visible_height);
    }

    /// Moves cursor page up.
    pub fn page_up(&mut self, visible_height: usize) {
        self.nav.page_up(visible_height);
    }

    /// Scrolls to the very top.
    pub fn home(&mut self) {
        self.nav.scroll_top();
    }

    /// Scrolls to the very end.
    pub fn end(&mut self, visible_height: usize) {
        self.nav.scroll_bottom(self.total_lines, visible_height);
    }

    /// Sets cursor to a specific line index.
    pub fn set_cursor(&mut self, pos: usize, visible_height: usize) {
        self.nav.set_cursor(pos, self.total_lines, visible_height);
    }

    /// Scrolls viewport down by `n` lines while keeping cursor inside viewport.
    pub fn scroll_line_down(&mut self, n: usize, visible_height: usize) {
        self.nav
            .scroll_line_down(n, self.total_lines, visible_height);
    }

    /// Scrolls viewport up by `n` lines while keeping cursor inside viewport.
    pub fn scroll_line_up(&mut self, n: usize, visible_height: usize) {
        self.nav.scroll_line_up(n, visible_height);
    }

    /// Jumps cursor to the commit header with object ID matching `id`, aligning
    /// the commit header near the top of the viewport so its message and diffstat
    /// are immediately visible.
    pub fn jump_to_commit(&mut self, id: &ObjectId, visible_height: usize) -> bool {
        let Some(&commit_pos) = self.commit_pos_by_id.get(id) else {
            return false;
        };
        let Some(&idx) = self.commit_indices.get(commit_pos) else {
            return false;
        };
        self.nav.cursor = idx;
        self.nav.scroll_offset = if visible_height > 0 {
            idx.min(self.total_lines.saturating_sub(visible_height))
        } else {
            idx
        };
        self.nav.adjust_scroll(visible_height);
        true
    }

    /// Moves the cursor to the diffstat row matching `path` within commit `id`, if present.
    pub fn jump_to_commit_file(
        &mut self,
        id: &ObjectId,
        path: &str,
        visible_height: usize,
    ) -> bool {
        let Some(&commit_pos) = self.commit_pos_by_id.get(id) else {
            return false;
        };
        let Some(&start_idx) = self.commit_indices.get(commit_pos) else {
            return false;
        };
        let end_idx = self
            .commit_indices
            .get(commit_pos + 1)
            .copied()
            .unwrap_or(self.total_lines);
        for idx in start_idx..end_idx {
            if self
                .line_at(idx)
                .is_some_and(|l| l.commit_id == *id && l.file_path.as_deref() == Some(path))
            {
                self.nav.cursor = idx;
                self.nav.scroll_offset = if visible_height > 0 {
                    idx.min(self.total_lines.saturating_sub(visible_height))
                } else {
                    idx
                };
                self.nav.adjust_scroll(visible_height);
                return true;
            }
        }
        false
    }

    /// Returns searchable text for a line index.
    pub fn row_text(&self, idx: usize) -> Option<String> {
        self.line_at(idx).map(|l| l.raw_text.clone())
    }

    /// Renders the log view with title bar, content lines, and status bar.
    pub fn render<W: Write>(&self, w: &mut W, width: usize, height: usize) -> Result<()> {
        crate::canvas::render_view_to_writer(
            self,
            w,
            width.min(u16::MAX as usize) as u16,
            height.min(u16::MAX as usize) as u16,
            &crate::options::ViewOptions::default(),
            &crate::term_cap::TerminalCapabilities::default(),
        )
    }

    fn render_to_canvas(&self, canvas: &mut Canvas<'_>, ctx: &RenderContext<'_>) {
        let width = canvas.width();
        let height = canvas.height();
        if width == 0 || height == 0 {
            return;
        }

        let content_height = height.saturating_sub(2);
        let start = self.scroll_offset();
        let end = (start + content_height).min(self.total_lines);

        // 1. Title bar (Row 0)
        let cat = crate::i18n::catalog(ctx.options.locale());
        let selected_short_oid = self.selected_commit_id().map(|oid| {
            let hex = oid.to_hex().to_string();
            hex[..7.min(hex.len())].to_string()
        });
        let title_raw = match selected_short_oid {
            Some(short_oid) => {
                let cur = if self.total_lines == 0 {
                    0
                } else {
                    self.cursor() + 1
                };
                crate::i18n::fmt::fmt4(
                    cat.views.log_title_commit,
                    &self.branch_name,
                    &short_oid,
                    &cur.to_string(),
                    &self.total_lines.to_string(),
                )
            }
            None => crate::i18n::fmt::fmt1(cat.views.log_title_empty, &self.branch_name),
        };
        super::chrome::render_title_bar(canvas, ctx, &title_raw, None);

        // 2. Viewport Content (Rows 1 .. height - 1)
        let base_style = ctx.base_style();
        if self.total_lines == 0 {
            super::chrome::render_empty_placeholder(
                canvas,
                ctx,
                content_height,
                cat.views.log_empty,
            );
        } else {
            let mut block_pos = self
                .commit_indices
                .partition_point(|&s| s <= start)
                .saturating_sub(1);
            let mut in_block = self
                .commit_indices
                .get(block_pos)
                .map_or(0, |&s| start.saturating_sub(s));

            for row_idx in 0..content_height {
                let y = row_idx + 1;
                let item_idx = start + row_idx;

                if item_idx < end {
                    while block_pos < self.blocks.len() && in_block >= self.blocks[block_pos].len()
                    {
                        block_pos += 1;
                        in_block = 0;
                    }
                    if let Some(line) = self.blocks.get(block_pos).and_then(|b| b.get(in_block)) {
                        let is_selected = item_idx == self.cursor();
                        if is_selected {
                            let cur_style = ctx.cursor_style();
                            canvas.fill_row(y, cur_style);
                            let text = Self::display_line_text(line, ctx.options.committer);
                            canvas.put_str(0, y, &text, cur_style);
                        } else {
                            canvas.fill_row(y, base_style);
                            Self::render_styled_line(canvas, y, line, ctx);
                        }
                    } else {
                        canvas.fill_row(y, base_style);
                    }
                    in_block += 1;
                } else {
                    canvas.fill_row(y, base_style);
                }
            }
        }

        // 3. Status bar (Row height - 1)
        let total = self.total_lines;
        let current = if total == 0 { 0 } else { self.cursor() + 1 };
        let pct = (current * 100).checked_div(total).unwrap_or(100);
        let cur_s = current.to_string();
        let tot_s = total.to_string();
        let pct_s = pct.to_string();
        let status_left = if let Some((file, _)) = self.selected_file() {
            crate::i18n::fmt::fmt5(
                cat.views.log_status_file,
                &self.branch_name,
                &cur_s,
                &tot_s,
                &pct_s,
                file,
            )
        } else {
            crate::i18n::fmt::fmt4(
                cat.views.log_status_plain,
                &self.branch_name,
                &cur_s,
                &tot_s,
                &pct_s,
            )
        };
        super::chrome::render_status_bar(canvas, ctx, &status_left, None);
    }

    fn display_line_text(line: &LogLine, show_committer: bool) -> std::borrow::Cow<'_, str> {
        if show_committer {
            match &line.kind {
                LogLineKind::Author {
                    committer_name,
                    committer_email,
                    ..
                } => {
                    return std::borrow::Cow::Owned(format!(
                        "Committer: {committer_name} <{committer_email}>"
                    ));
                }
                LogLineKind::Date { committer_date, .. } => {
                    return std::borrow::Cow::Owned(format!("CommitDate: {committer_date}"));
                }
                _ => {}
            }
        }
        std::borrow::Cow::Borrowed(&line.raw_text)
    }

    /// Renders a single non-selected line directly onto `canvas` using `UiPalette` colors.
    fn render_styled_line(
        canvas: &mut Canvas<'_>,
        y: usize,
        line: &LogLine,
        ctx: &RenderContext<'_>,
    ) {
        let p = ctx.palette;
        let base = ctx.base_style();
        match &line.kind {
            LogLineKind::Commit { oid, refs } => {
                let prefix_style = ctx.semantic_style(p.status_staged_fg, CellAttrs::BOLD, false);
                let oid_style = ctx.semantic_style(p.commit_id_fg, CellAttrs::BOLD, false);
                let refs_style = ctx.semantic_style(p.ref_head_fg, CellAttrs::BOLD, false);
                let mut col = canvas.put_str(0, y, "commit ", prefix_style);
                let oid_hex = oid.to_string();
                col += canvas.put_str(col, y, &oid_hex, oid_style);
                if !refs.is_empty() {
                    canvas.put_str(col, y, refs, refs_style);
                }
            }
            LogLineKind::Merge { .. } | LogLineKind::DiffStatSummary(_) => {
                let st = ctx.semantic_style(p.author_fg, CellAttrs::empty(), false);
                canvas.put_str(0, y, &line.raw_text, st);
            }
            LogLineKind::Author {
                committer_name,
                committer_email,
                ..
            } => {
                let prefix_st = ctx.semantic_style(p.author_fg, CellAttrs::empty(), false);
                if ctx.options.committer {
                    let col = canvas.put_str(0, y, "Committer: ", prefix_st);
                    let rest = format!("{committer_name} <{committer_email}>");
                    canvas.put_str(col, y, &rest, base);
                } else {
                    let col = canvas.put_str(0, y, "Author: ", prefix_st);
                    let rest = line.raw_text.strip_prefix("Author: ").unwrap_or("");
                    canvas.put_str(col, y, rest, base);
                }
            }
            LogLineKind::Date { committer_date, .. } => {
                let prefix_st = ctx.semantic_style(p.date_fg, CellAttrs::empty(), false);
                if ctx.options.committer {
                    let col = canvas.put_str(0, y, "CommitDate: ", prefix_st);
                    canvas.put_str(col, y, committer_date, base);
                } else {
                    let col = canvas.put_str(0, y, "Date:   ", prefix_st);
                    let rest = line.raw_text.strip_prefix("Date:   ").unwrap_or("");
                    canvas.put_str(col, y, rest, base);
                }
            }
            LogLineKind::Subject(_) => {
                let st = if ctx.options.no_color {
                    base.add_attrs(CellAttrs::BOLD)
                } else {
                    let mut s = p.diff_message_title;
                    s.bg = s.bg.or(p.canvas_bg);
                    s
                };
                canvas.put_str(0, y, &line.raw_text, st);
            }
            LogLineKind::Body(_) => {
                canvas.put_str(0, y, &line.raw_text, base);
            }
            LogLineKind::Trailer(_) => {
                let st = ctx.semantic_style(p.commit_id_fg, CellAttrs::empty(), false);
                canvas.put_str(0, y, &line.raw_text, st);
            }
            LogLineKind::DiffStatFile {
                path,
                plus_count,
                minus_count,
                is_binary,
                ..
            } => {
                let path_prefix_end = 1 + path.len();
                if let Some(rest) = line.raw_text.get(path_prefix_end..)
                    && let Some(rel_pipe) = rest.find('|')
                {
                    let pipe_pos = path_prefix_end + rel_pipe;
                    let before_pipe = &line.raw_text[..pipe_pos];
                    let after_pipe = &line.raw_text[pipe_pos + 1..];

                    let (mut col, truncated) =
                        canvas.put_str_max_checked(0, y, before_pipe, canvas.width(), base);
                    if truncated || col >= canvas.width() {
                        return;
                    }
                    col += canvas.put_char(col, y, '|', ctx.muted_style(false));

                    if *is_binary {
                        let bin_st = ctx.semantic_style(p.ref_stash_fg, CellAttrs::empty(), false);
                        canvas.put_str(col, y, after_pipe, bin_st);
                    } else {
                        let total_bars = plus_count.saturating_add(*minus_count);
                        let count_part_len = after_pipe.len().saturating_sub(total_bars);
                        let count_part = &after_pipe[..count_part_len];
                        col += canvas.put_str(col, y, count_part, base);

                        if *plus_count > 0 {
                            let plus_st =
                                ctx.semantic_style(p.status_staged_fg, CellAttrs::empty(), false);
                            let rem = canvas.width().saturating_sub(col);
                            let n = (*plus_count).min(rem);
                            canvas.fill_rect(col, y, n, 1, '+', plus_st);
                            col += n;
                        }
                        if *minus_count > 0 {
                            let minus_st =
                                ctx.semantic_style(p.status_unstaged_fg, CellAttrs::empty(), false);
                            let rem = canvas.width().saturating_sub(col);
                            let n = (*minus_count).min(rem);
                            canvas.fill_rect(col, y, n, 1, '-', minus_st);
                        }
                    }
                } else {
                    canvas.put_str(0, y, &line.raw_text, base);
                }
            }
            LogLineKind::Empty => {}
        }
    }
}

/// Computes the number of `+` and `-` glyphs for the diffstat bar, scaling down
/// proportionally if `additions + deletions > max_bar_width`.
pub fn scale_diffstat_bars(
    additions: usize,
    deletions: usize,
    max_bar_width: usize,
) -> (usize, usize) {
    let add_u128 = additions as u128;
    let del_u128 = deletions as u128;
    let max_u128 = max_bar_width as u128;
    let total = add_u128.saturating_add(del_u128);
    if total == 0 || max_bar_width == 0 {
        return (0, 0);
    }
    if total <= max_u128 {
        return (additions, deletions);
    }

    let plus = if additions > 0 {
        ((add_u128.saturating_mul(max_u128) / total) as usize).max(1)
    } else {
        0
    };
    let minus = if deletions > 0 {
        ((del_u128.saturating_mul(max_u128) / total) as usize).max(1)
    } else {
        0
    };

    if plus.saturating_add(minus) > max_bar_width {
        if plus >= minus {
            (max_bar_width.saturating_sub(minus), minus)
        } else {
            (plus, max_bar_width.saturating_sub(plus))
        }
    } else {
        (plus, minus)
    }
}

impl super::View for LogView {
    fn kind(&self) -> crate::app::layout::ViewKind {
        crate::app::layout::ViewKind::Log
    }

    fn line_count(&self) -> usize {
        self.line_count()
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

    fn is_row_selectable(&self, index: usize) -> bool {
        self.line_at(index)
            .is_some_and(|l| !matches!(l.kind, LogLineKind::Empty))
    }

    fn matches_search(
        &self,
        index: usize,
        pat: &crate::search::SearchPattern,
        _locale: tigrs_core::Locale,
    ) -> bool {
        let Some(line) = self.line_at(index) else {
            return false;
        };
        if pat.is_match(&line.raw_text) {
            return true;
        }
        if matches!(
            line.kind,
            LogLineKind::Author { .. } | LogLineKind::Date { .. }
        ) {
            let committer_text = Self::display_line_text(line, true);
            return pat.is_match(&committer_text);
        }
        false
    }

    fn selected_commit_id(&self) -> Option<tigrs_git::ObjectId> {
        self.selected_commit_id()
    }

    fn selected_file_target(&self) -> Option<super::SelectedFileTarget> {
        let line = self.selected_line()?;
        let display_path = line.file_path.as_deref()?;
        let path = if let Some(raw) = self.selected_raw_path_override() {
            std::str::from_utf8(raw).ok()?.to_string()
        } else {
            display_path.to_string()
        };
        let (blob_oid, is_deleted, is_submodule) = match &line.kind {
            LogLineKind::DiffStatFile {
                blob_oid,
                is_deleted,
                is_submodule,
                ..
            } => (*blob_oid, *is_deleted, *is_submodule),
            _ => (None, false, false),
        };
        Some(super::SelectedFileTarget::File {
            path,
            commit_id: Some(line.commit_id),
            blob_oid,
            line: None,
            is_submodule,
            is_deleted,
        })
    }

    fn populate_macro_context(&self, ctx: &mut tigrs_core::macro_ctx::MacroContext) {
        if let Some((path, _)) = self.selected_file() {
            ctx.file = (self.selected_raw_path_override().is_none()
                && tigrs_core::ansi::strip_control_chars(path) == path)
                .then(|| path.to_string());
        }
        if let Some(line) = self.selected_line() {
            ctx.text = Some(line.raw_text.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tigrs_git::{DiffSummaryStats, FileChangeStatus, FileDiff};

    fn sample_commit_diff() -> CommitDiff {
        let oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let parent = ObjectId::from_hex(b"0000000000000000000000000000000000000000").unwrap();
        CommitDiff {
            is_shallow: false,
            synthetic_kind: None,
            commit_id: oid,
            parent_ids: vec![parent],
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Mon Jan 1 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Mon Jan 1 12:00:00 2026 +0000".to_string(),
            title: Arc::from("feat(core): implement log view summary changes"),
            body: Some(
                "This commit adds full summary changes parity.\nIt scales diffstats correctly."
                    .to_string(),
            ),
            files: vec![
                FileDiff {
                    path: "src/log.rs".to_string(),
                    status: FileChangeStatus::Modified,
                    old_id: None,
                    new_id: None,
                    old_mode: None,
                    new_mode: None,
                    is_binary: false,
                    additions: 25,
                    deletions: 5,
                    hunks: Vec::new(),
                    ..Default::default()
                },
                FileDiff {
                    path: "images/logo.png".to_string(),
                    status: FileChangeStatus::Added,
                    old_id: None,
                    new_id: None,
                    old_mode: None,
                    new_mode: None,
                    is_binary: true,
                    additions: 0,
                    deletions: 0,
                    hunks: Vec::new(),
                    ..Default::default()
                },
            ],
            stats: DiffSummaryStats {
                files_changed: 2,
                insertions: 25,
                deletions: 5,
            },
        }
    }

    #[test]
    fn test_scale_diffstat_bars() {
        assert_eq!(scale_diffstat_bars(10, 5, 35), (10, 5));
        assert_eq!(scale_diffstat_bars(0, 0, 35), (0, 0));
        assert_eq!(scale_diffstat_bars(100, 0, 35), (35, 0));
        assert_eq!(scale_diffstat_bars(0, 100, 35), (0, 35));
        let (p, m) = scale_diffstat_bars(500, 500, 35);
        assert!(p + m <= 35);
        assert!(p > 0 && m > 0);
    }

    #[test]
    fn test_log_view_commit_formatting_and_summary_changes() {
        let mut view = LogView::new("main");
        assert!(view.is_empty());
        assert_eq!(view.branch_name(), "main");

        let diff = sample_commit_diff();
        let ref_names = vec!["HEAD".to_string(), "main".to_string()];
        view.append_commit_diff(&diff, Some(&ref_names));

        assert!(!view.is_empty());
        assert_eq!(view.commit_indices().len(), 1);
        assert_eq!(view.selected_commit_id(), Some(diff.commit_id));

        // Check header line
        let first_line = view.line_at(0).unwrap();
        assert!(first_line.raw_text.contains("commit 1111111"));
        assert!(first_line.raw_text.contains("(HEAD, main)"));

        // Check author and date
        assert!(
            view.iter_lines()
                .any(|l| l.raw_text.contains("Author: Alice Developer"))
        );
        assert!(
            view.iter_lines()
                .any(|l| l.raw_text.contains("Date:   Mon Jan 1"))
        );

        // Check subject and body
        assert!(
            view.iter_lines()
                .any(|l| l.raw_text.contains("feat(core): implement log view"))
        );
        assert!(
            view.iter_lines()
                .any(|l| l.raw_text.contains("This commit adds full summary"))
        );

        // Check diffstat file lines
        let stat_file = view
            .iter_lines()
            .find(|l| l.file_path.as_deref() == Some("src/log.rs"))
            .unwrap();
        assert!(stat_file.raw_text.contains("src/log.rs"));
        assert!(stat_file.raw_text.contains('|'));
        assert!(stat_file.raw_text.contains("30"));
        assert!(stat_file.raw_text.contains('+'));
        assert!(stat_file.raw_text.contains('-'));

        // Check binary file line
        let bin_file = view
            .iter_lines()
            .find(|l| l.file_path.as_deref() == Some("images/logo.png"))
            .unwrap();
        assert!(bin_file.raw_text.contains("images/logo.png"));
        assert!(bin_file.raw_text.contains("Bin"));

        // Check diffstat summary line
        let summary_line = view
            .iter_lines()
            .find(|l| matches!(l.kind, LogLineKind::DiffStatSummary(_)))
            .unwrap();
        assert!(
            summary_line
                .raw_text
                .contains("2 files changed, 25 insertions(+), 5 deletions(-)")
        );
    }

    #[test]
    fn test_log_view_navigation_and_selection() {
        let mut view = LogView::new("main");
        let diff = sample_commit_diff();
        view.append_commit_diff(&diff, None);

        let total = view.line_count();
        assert!(total > 5);

        // Move down and up
        view.move_down(2, 20);
        assert_eq!(view.cursor(), 2);
        view.move_up(1, 20);
        assert_eq!(view.cursor(), 1);

        // Home and end
        view.end(20);
        assert_eq!(view.cursor(), total - 1);
        view.home();
        assert_eq!(view.cursor(), 0);

        // Selected file when resting on a diffstat line
        let stat_idx = view
            .iter_lines()
            .position(|l| l.file_path.as_deref() == Some("src/log.rs"))
            .unwrap();
        view.set_cursor(stat_idx, 20);
        assert_eq!(view.selected_file(), Some(("src/log.rs", diff.commit_id)));

        // Jump to commit
        let jumped = view.jump_to_commit(&diff.commit_id, 20);
        assert!(jumped);
        assert_eq!(view.cursor(), 0);
    }

    #[test]
    fn test_log_view_render_to_buffer() {
        let mut view = LogView::new("main");
        let diff = sample_commit_diff();
        view.append_commit_diff(&diff, Some(&["main".to_string()]));

        let mut buf = Vec::new();
        let res = view.render(&mut buf, 80, 24);
        assert!(res.is_ok());
        let output = String::from_utf8_lossy(&buf);
        assert!(output.contains("[log]"));
        assert!(output.contains("commit 1111111"));
        assert!(output.contains("src/log.rs"));
        assert!(output.contains("2 files changed"));
    }

    #[test]
    fn test_log_view_merge_commits_clear_and_navigation() {
        let mut view = LogView::new("main");
        let mut diff1 = sample_commit_diff();
        // Add 2 parents to test Merge header rendering
        diff1.parent_ids = vec![
            ObjectId::from_bytes_or_panic(&[0xaa; 20]),
            ObjectId::from_bytes_or_panic(&[0xbb; 20]),
        ];
        view.append_commit_diff(&diff1, None);

        // Append second commit with deletions-only stats
        let mut diff2 = sample_commit_diff();
        diff2.commit_id = ObjectId::from_bytes_or_panic(&[0x22; 20]);
        diff2.stats.insertions = 0;
        diff2.stats.deletions = 7;
        view.append_commit_diff(&diff2, None);

        // Append third commit with 0 insertions and 0 deletions
        let mut diff3 = sample_commit_diff();
        diff3.commit_id = ObjectId::from_bytes_or_panic(&[0x33; 20]);
        diff3.stats.insertions = 0;
        diff3.stats.deletions = 0;
        view.append_commit_diff(&diff3, None);

        // Render and verify Merge line is rendered
        let mut buf = Vec::new();
        view.render(&mut buf, 80, 40).unwrap();
        let out = String::from_utf8_lossy(&buf);
        assert!(out.contains("Merge: aaaaaaa bbbbbbb"));
        assert!(out.contains("7 deletions(-)"));

        // Page down / up and scroll down / up
        view.page_down(5);
        assert!(view.cursor() > 0);
        view.page_up(5);
        view.scroll_line_down(2, 5);
        assert!(view.scroll_offset() > 0);
        view.scroll_line_up(1, 5);

        // Clear
        view.clear();
        assert_eq!(view.line_count(), 0);
    }

    #[test]
    fn test_log_view_commit_trailer_classification_and_highlight() {
        let mut view = LogView::new("main");
        let mut diff = sample_commit_diff();
        diff.body = Some(
            "Detailed explanation of the fix.\nNote: this body line is not a trailer.\n\nTested: cargo test --workspace\nTracker-Bug-Id: 424242\nChange-Id: I1234567890abcdef\nSigned-off-by: Alice Developer <alice@example.com>".to_string(),
        );
        view.append_commit_diff(&diff, None);

        assert!(view.iter_lines().any(|l| {
            matches!(&l.kind, LogLineKind::Body(s) if s == "Note: this body line is not a trailer.")
        }));
        for expected_trailer in [
            "Tested: cargo test --workspace",
            "Tracker-Bug-Id: 424242",
            "Change-Id: I1234567890abcdef",
            "Signed-off-by: Alice Developer <alice@example.com>",
        ] {
            assert!(
                view.iter_lines().any(|l| {
                    matches!(&l.kind, LogLineKind::Trailer(s) if s == expected_trailer)
                }),
                "Expected trailer line {expected_trailer:?} to be classified as LogLineKind::Trailer"
            );
        }
    }

    #[test]
    fn test_log_view_shallow_commit_grafted_header_and_top_aligned_jump() {
        let mut view = LogView::new("main");
        let top_diff = sample_commit_diff();
        view.append_commit_diff(&top_diff, Some(&["main".to_string()]));

        let shallow_oid = ObjectId::from_bytes_or_panic(&[0x77; 20]);
        let shallow_diff = CommitDiff {
            is_shallow: true,
            synthetic_kind: None,
            commit_id: shallow_oid,
            parent_ids: Vec::new(),
            author_name: Arc::from("Bob Maintainer"),
            author_email: Arc::from("bob@example.com"),
            author_date: "Tue Jan 2 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Bob Maintainer"),
            committer_email: Arc::from("bob@example.com"),
            committer_date: "Tue Jan 2 12:00:00 2026 +0000".to_string(),
            title: Arc::from("shallow boundary commit subject"),
            body: Some(
                "Detailed shallow commit body.\n\nSigned-off-by: Bob Maintainer <bob@example.com>"
                    .to_string(),
            ),
            files: Vec::new(),
            stats: DiffSummaryStats::default(),
        };
        view.append_commit_diff(&shallow_diff, Some(&["v1.0".to_string()]));

        assert!(view.jump_to_commit(&shallow_oid, 10));
        let shallow_start = view.commit_indices()[1];
        assert_eq!(view.cursor(), shallow_start);
        assert!(
            view.scroll_offset() <= shallow_start && view.scroll_offset() + 10 >= shallow_start + 5,
            "Jumping to shallow commit must bring its header and body into the viewport (start={shallow_start}, scroll={})",
            view.scroll_offset()
        );

        let mut buf = Vec::new();
        view.render(&mut buf, 100, 14).unwrap();
        let raw_rendered = String::from_utf8_lossy(&buf);
        let rendered = tigrs_core::ansi::strip_control_chars(&raw_rendered);
        assert!(
            rendered.contains("(grafted, v1.0)"),
            "Missing grafted header:\n{rendered}"
        );
        assert!(
            rendered.contains("Author: Bob Maintainer"),
            "Missing author:\n{rendered}"
        );
        assert!(
            rendered.contains("shallow boundary commit subject"),
            "Missing subject:\n{rendered}"
        );
        assert!(
            rendered.contains("shallow boundary commit; parent history not available locally"),
            "Missing shallow notice:\n{rendered}"
        );
    }

    #[test]
    fn test_log_view_fill_commit_diff_keeps_jumped_commit_anchored_from_scroll_zero() {
        let mut view = LogView::new("main");
        let oid_a = ObjectId::from_bytes_or_panic(&[0x11; 20]);
        let oid_b = ObjectId::from_bytes_or_panic(&[0x22; 20]);
        let oid_c = ObjectId::from_bytes_or_panic(&[0x33; 20]);
        let shallow_oid = ObjectId::from_bytes_or_panic(&[0x44; 20]);

        // Seed 3 placeholders above the target shallow commit so total lines initially
        // fit inside a 24-row viewport (`scroll_offset == 0` after `jump_to_commit`).
        view.append_commit_placeholder(oid_a, None);
        view.append_commit_placeholder(oid_b, None);
        view.append_commit_placeholder(oid_c, None);

        let shallow_diff = CommitDiff {
            is_shallow: true,
            synthetic_kind: None,
            commit_id: shallow_oid,
            parent_ids: Vec::new(),
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Tue Jan 2 12:00:00 2026 +0000".to_string(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Tue Jan 2 12:00:00 2026 +0000".to_string(),
            title: Arc::from("anchored shallow commit"),
            body: Some("Body paragraph.".to_string()),
            files: Vec::new(),
            stats: DiffSummaryStats::default(),
        };
        view.append_commit_diff(&shallow_diff, None);

        let visible_height = 24;
        assert!(view.jump_to_commit(&shallow_oid, visible_height));
        assert_eq!(view.scroll_offset(), 0);
        let initial_visual_row = view.cursor() - view.scroll_offset();

        // Simulate async `log_task` expanding placeholders above the cursor.
        for oid in [oid_c, oid_b, oid_a] {
            let mut full = sample_commit_diff();
            full.commit_id = oid;
            view.fill_commit_diff(&full, None);
        }

        let new_shallow_start = view.commit_indices()[3];
        assert_eq!(view.cursor(), new_shallow_start);
        assert_eq!(
            view.cursor() - view.scroll_offset(),
            initial_visual_row,
            "Expanding commits above cursor must keep jumped-to commit anchored in viewport"
        );
        assert!(
            view.scroll_offset() <= new_shallow_start
                && new_shallow_start < view.scroll_offset() + visible_height
        );
    }

    #[test]
    fn test_log_view_block_storage_streaming_and_shrink_clamp() {
        let mut view = LogView::new("main");
        let mut oids = Vec::new();
        for i in 0u8..50 {
            let mut bytes = [0u8; 20];
            bytes[0] = i + 1;
            let oid = ObjectId::from_bytes_or_panic(&bytes);
            oids.push(oid);
            view.append_commit_placeholder(oid, None);
        }
        assert_eq!(view.line_count(), 100);

        // Jump to middle commit and expand commits both above and below it.
        assert!(view.jump_to_commit(&oids[25], 20));
        for &oid in &oids {
            let mut full = sample_commit_diff();
            full.commit_id = oid;
            view.fill_commit_diff(&full, None);
        }
        assert_eq!(view.selected_commit_id(), Some(oids[25]));
        assert_eq!(view.cursor(), view.commit_indices()[25]);
        assert_eq!(view.line_count(), view.iter_lines().count());

        // Move cursor to the last line of commit 25, then replace commit 25 with a shorter diff.
        let block_start = view.commit_indices()[25];
        let block_end = view.commit_indices()[26];
        view.set_cursor(block_end - 1, 20);
        assert_eq!(view.selected_commit_id(), Some(oids[25]));

        let mut shorter = sample_commit_diff();
        shorter.commit_id = oids[25];
        shorter.body = None;
        shorter.files.clear();
        view.fill_commit_diff(&shorter, None);
        assert_eq!(
            view.selected_commit_id(),
            Some(oids[25]),
            "shrinking the active commit block must keep cursor clamped inside that commit"
        );
        assert!(view.cursor() >= block_start && view.cursor() < view.commit_indices()[26]);
    }

    #[test]
    fn test_log_view_branch_name_row_text_empty_placeholder_and_committer_rendering() {
        let mut empty = LogView::new("main");
        empty.set_branch_name("release/v2");
        assert_eq!(empty.row_text(0), None);
        let mut buf = Vec::new();
        empty.render(&mut buf, 0, 0).unwrap();
        let mut term = crate::headless::HeadlessTerminal::new(60, 6);
        empty.render(&mut term, 60, 6).unwrap();
        assert!(term.line_text(0).contains("release/v2"));

        let mut view = LogView::new("main");
        let mut diff = sample_commit_diff();
        diff.committer_name = Arc::from("Release Bot");
        diff.committer_email = Arc::from("bot@example.com");
        view.append_commit_diff(&diff, None);
        assert!(view.row_text(0).is_some());

        let opts = crate::options::ViewOptions {
            committer: true,
            ..Default::default()
        };
        let caps = crate::term_cap::TerminalCapabilities::default();
        let palette = opts.ui_palette();
        let diff_theme = opts.diff_theme(&caps);
        let ctx = RenderContext {
            options: &opts,
            palette: &palette,
            diff_theme: &diff_theme,
            caps: &caps,
            is_active_pane: true,
        };
        let mut grid = crate::canvas::ScreenGrid::new(80, 12);
        let mut table = crate::canvas::GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            view.render_to_canvas(&mut canvas, &ctx);
        }
        let all: String = (0..12)
            .map(|y| {
                grid.row(y)
                    .unwrap()
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all.contains("Committer:"));
    }

    #[test]
    fn test_log_view_jump_to_commit_file_placeholder_scroll_and_no_color_render() {
        use crate::canvas::{Canvas, GraphemeTable, RenderContext, ScreenGrid};
        use crate::view::View as _;

        let oid1 = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
        let oid2 = ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap();
        let oid3 = ObjectId::from_hex(b"3333333333333333333333333333333333333333").unwrap();
        let missing = ObjectId::from_hex(b"9999999999999999999999999999999999999999").unwrap();

        let mut d1 = sample_commit_diff();
        d1.commit_id = oid1;
        d1.files = vec![FileDiff {
            path: "src/one.rs".to_string(),
            status: FileChangeStatus::Modified,
            additions: 3,
            deletions: 1,
            ..Default::default()
        }];
        let mut d2 = sample_commit_diff();
        d2.commit_id = oid2;
        d2.files = vec![FileDiff {
            path: "src/two.rs".to_string(),
            status: FileChangeStatus::Modified,
            additions: 1,
            deletions: 4,
            ..Default::default()
        }];

        let mut lv = LogView::new("main");
        assert!(!lv.jump_to_commit(&missing, 10));
        assert!(!lv.jump_to_commit_file(&missing, "src/one.rs", 10));
        assert!(!lv.is_row_selectable(0));
        assert!(!lv.matches_search(
            999,
            &crate::search::SearchPattern::new("x", None),
            tigrs_core::Locale::En,
        ));

        // Render empty & zero-size view cleanly with `no_color`.
        let opts_nc = crate::options::ViewOptions {
            no_color: true,
            ..Default::default()
        };
        let caps = crate::term_cap::TerminalCapabilities::default();
        let pal = opts_nc.ui_palette();
        let dt = opts_nc.diff_theme(&caps);
        let ctx_nc = RenderContext {
            options: &opts_nc,
            palette: &pal,
            diff_theme: &dt,
            caps: &caps,
            is_active_pane: true,
        };
        let mut gt = GraphemeTable::new();
        let mut g0 = ScreenGrid::new(0, 0);
        lv.render_to_canvas(&mut Canvas::new(&mut g0, &mut gt), &ctx_nc);
        let mut ge = ScreenGrid::new(40, 6);
        lv.render_to_canvas(&mut Canvas::new(&mut ge, &mut gt), &ctx_nc);

        lv.append_commit_placeholder(oid1, None);
        lv.append_commit_diff(&d2, None);
        lv.append_commit_placeholder(oid3, None);

        // Placeholder commit does not match diffstat files yet.
        assert!(!lv.jump_to_commit_file(&oid1, "src/one.rs", 10));

        // Jump scrolled past placeholder, then expand placeholder above `scroll_offset`.
        assert!(lv.jump_to_commit(&oid2, 0));
        let scroll_before = lv.scroll_offset();
        assert!(lv.fill_commit_diff(&d1, None));
        assert!(lv.scroll_offset() > scroll_before);

        // Missing file in `oid1` must not jump into `oid2`'s `src/two.rs`.
        assert!(!lv.jump_to_commit_file(&oid1, "src/two.rs", 10));
        assert!(lv.jump_to_commit_file(&oid1, "src/one.rs", 10));
        assert_eq!(
            lv.line_at(lv.cursor()).and_then(|l| l.file_path.as_deref()),
            Some("src/one.rs")
        );
        assert!(lv.jump_to_commit_file(&oid1, "src/one.rs", 0));

        // Shrink commit block beneath the cursor & scroll offset.
        lv.nav.cursor = lv.total_lines - 1;
        lv.nav.scroll_offset = lv.total_lines - 1;
        let mut d2_small = d2.clone();
        d2_small.files.clear();
        d2_small.body = None;
        assert!(lv.fill_commit_diff(&d2_small, None));
        assert!(lv.cursor() < lv.total_lines);
        assert!(lv.scroll_offset() <= lv.cursor());

        // `is_row_selectable` rejects `Empty` spacer lines.
        let empty_idx = (0..lv.total_lines)
            .find(|&i| {
                lv.line_at(i)
                    .is_some_and(|l| matches!(l.kind, LogLineKind::Empty))
            })
            .expect("expected empty spacer in LogView");
        assert!(lv.is_row_selectable(0));
        assert!(!lv.is_row_selectable(empty_idx));

        // Render populated `LogView` with `no_color` and narrow truncation width.
        let mut gn = ScreenGrid::new(6, 10);
        lv.render_to_canvas(&mut Canvas::new(&mut gn, &mut gt), &ctx_nc);
        let mut gw = ScreenGrid::new(80, 12);
        lv.render_to_canvas(&mut Canvas::new(&mut gw, &mut gt), &ctx_nc);

        // `scale_diffstat_bars` rounding clamp when `plus + minus > max_bar_width`.
        assert_eq!(scale_diffstat_bars(10, 5, 1), (0, 1));
        assert_eq!(scale_diffstat_bars(5, 10, 1), (0, 1));
    }
}
