// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Per-commit highlight metadata, author interning entries, and subject classification
//! for [`MainView`](super::MainView).

use std::sync::Arc;

/// Bitflag: commit is reachable from `HEAD` (`P5`).
pub const FLAG_REACHABLE_FROM_HEAD: u8 = 1 << 0;
/// Bitflag: commit is ahead of upstream (`↑` unpushed, `P6`).
pub const FLAG_UNPUSHED: u8 = 1 << 1;
/// Bitflag: commit is on a non-HEAD branch not yet merged into upstream (`P6`).
pub const FLAG_UNMERGED: u8 = 1 << 2;
/// Bitflag: commit was authored by the current Git user (`"me"`, `P3`).
pub const FLAG_IS_ME: u8 = 1 << 3;
/// Bitflag: commit subject contains an issue/PR reference (`#123` or `GH-123`, `P9`).
pub const FLAG_HAS_ISSUE_REF: u8 = 1 << 4;

/// Precomputed semantic classification of a commit subject line (`P9` & `P11`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum SubjectRuleKind {
    /// Standard commit subject without special prefix.
    #[default]
    Normal = 0,
    /// `fixup!`, `squash!`, or `amend!` interactive rebase commit (`P9`).
    FixupSquash = 1,
    /// `Revert "..."` or `revert:` commit (`P9`).
    Revert = 2,
    /// `WIP`, `wip:`, or `DO NOT MERGE` commit (`P9`).
    Wip = 3,
    /// Conventional commit with breaking change marker `type(scope)!:` (`P9`).
    BreakingConventional = 4,
    /// Conventional commit prefix `type(scope):` or `type:` (`P9`).
    Conventional = 5,
    /// Merge commit boilerplate `Merge branch ...` / `Merge pull request ...` (`P11`).
    MergeCommit = 6,
}

/// Compact 8-byte per-commit highlight metadata stored in a parallel side-table in [`super::MainView`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitHighlightMeta {
    /// Interned author ID resolved via [`super::MainView::author_entry`] ($O(1)$ integer equality for same-author spotlight).
    pub author_id: u32,
    /// Precomputed semantic subject rule classification (`P9` & `P11`).
    pub subject_kind: SubjectRuleKind,
    /// Bitset flags (`FLAG_REACHABLE_FROM_HEAD`, `FLAG_UNPUSHED`, `FLAG_UNMERGED`, `FLAG_IS_ME`, `FLAG_HAS_ISSUE_REF`).
    pub flags: u8,
}

/// Interned author metadata entry in [`super::MainView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorEntry {
    /// Canonical author name.
    pub name: Arc<str>,
    /// Deterministic 0..9 hue index from [`fnv1a_author_hash`].
    pub hue_idx: u8,
    /// Total number of loaded commits by this author ($O(1)$ status bar readout in `P2`).
    pub commit_count: u32,
    /// Whether this author matches the current Git user (`P3`).
    pub is_me: bool,
}

/// Computes a deterministic 0..9 hue bucket index for `author` using 64-bit FNV-1a (`P1`).
#[must_use]
pub fn fnv1a_author_hash(author: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in author.trim().bytes() {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h as usize) % 10
}

/// Maps a commit timestamp (`commit_time_secs`) relative to `now_secs` into one of 6 age heat buckets (`P7`):
/// `0`: `< 1h`, `1`: `< 24h` (today), `2`: `< 7d` (this week), `3`: `< 30d` (this month), `4`: `< 1y` (this year), `5`: `>= 1y` (older).
#[must_use]
pub const fn date_heat_bucket(commit_time_secs: i64, now_secs: i64) -> usize {
    let age = now_secs.saturating_sub(commit_time_secs);
    if age < 3_600 {
        0
    } else if age < 86_400 {
        1
    } else if age < 604_800 {
        2
    } else if age < 2_592_000 {
        3
    } else if age < 31_536_000 {
        4
    } else {
        5
    }
}

/// Classifies a commit subject line into a [`SubjectRuleKind`] and whether it contains a `#123` issue reference (`P9`, `P11`).
#[must_use]
pub fn classify_subject(summary: &str, is_merge: bool) -> (SubjectRuleKind, bool) {
    let trimmed = summary.trim_start();
    let has_issue = contains_issue_token(trimmed);

    if trimmed.starts_with("fixup!")
        || trimmed.starts_with("squash!")
        || trimmed.starts_with("amend!")
    {
        return (SubjectRuleKind::FixupSquash, has_issue);
    }
    if trimmed.starts_with("Revert \"") || trimmed.starts_with("revert:") {
        return (SubjectRuleKind::Revert, has_issue);
    }
    if trimmed.starts_with("WIP:")
        || trimmed.starts_with("WIP ")
        || trimmed == "WIP"
        || trimmed.starts_with("wip:")
        || trimmed.starts_with("DO NOT MERGE")
    {
        return (SubjectRuleKind::Wip, has_issue);
    }
    if is_merge
        || trimmed.starts_with("Merge branch ")
        || trimmed.starts_with("Merge pull request ")
        || trimmed.starts_with("Merge remote-tracking ")
        || trimmed.starts_with("Merge tag ")
    {
        return (SubjectRuleKind::MergeCommit, has_issue);
    }
    if let Some((prefix_len, is_breaking)) = conventional_prefix_len(trimmed)
        && prefix_len > 0
    {
        return (
            if is_breaking {
                SubjectRuleKind::BreakingConventional
            } else {
                SubjectRuleKind::Conventional
            },
            has_issue,
        );
    }
    (SubjectRuleKind::Normal, has_issue)
}

/// Returns `Some((colon_inclusive_len, is_breaking))` if `s` begins with a Conventional Commit prefix (`feat(scope)!:`).
#[must_use]
pub fn conventional_prefix_len(s: &str) -> Option<(usize, bool)> {
    const TYPES: &[&str] = &[
        "feat", "fix", "refactor", "perf", "docs", "test", "chore", "build", "ci", "style",
    ];
    let colon_pos = s.find(':')?;
    if colon_pos > 28 {
        return None;
    }
    let head = &s[..colon_pos];
    let (head_no_bang, is_breaking) = if let Some(stripped) = head.strip_suffix('!') {
        (stripped, true)
    } else {
        (head, false)
    };
    let type_part = if let Some(paren_idx) = head_no_bang.find('(') {
        if !head_no_bang.ends_with(')') {
            return None;
        }
        &head_no_bang[..paren_idx]
    } else {
        head_no_bang
    };
    if TYPES.iter().any(|&t| t.eq_ignore_ascii_case(type_part)) {
        Some((colon_pos + 1, is_breaking))
    } else {
        None
    }
}

fn contains_issue_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1].is_ascii_digit() {
            return true;
        }
        i += 1;
    }
    false
}
