// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Line run alignment algorithms for word-diff intra-line highlighting
//! and side-by-side row pairing.
//!
//! Provides `AlignPolicy::Similarity` and `AlignPolicy::Positional`.

use crate::options::WordDiffPairing;

/// Maximum line run length for O(N*M) similarity alignment to adhere to the <= 1ms budget.
pub const MAX_ALIGN_RUN_LEN: usize = 64;

/// Maximum single-line byte length for similarity alignment before falling back to positional alignment.
const MAX_ALIGN_LINE_BYTES: usize = 4096;

/// Maximum tokens extracted per line for similarity scoring.
const MAX_ALIGN_TOKENS_PER_LINE: usize = 256;

/// Strategy used to pair removed lines with added lines in a hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignPolicy {
    /// Similarity-based pairing using token overlap, matching asymmetric additions and removals.
    Similarity,
    /// 1:1 index-based positional pairing (diff-highlight legacy style).
    Positional,
}

impl From<WordDiffPairing> for AlignPolicy {
    fn from(p: WordDiffPairing) -> Self {
        match p {
            WordDiffPairing::Similarity => Self::Similarity,
            WordDiffPairing::Positional => Self::Positional,
        }
    }
}

/// Tokenizes a line into sorted lightweight word slices (capped at `MAX_ALIGN_TOKENS_PER_LINE`)
/// for O(|a| + |b|) multiset Jaccard similarity comparison.
fn tokenize(s: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        if c.is_alphanumeric() || c == '_' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(st) = start.take() {
            tokens.push(&s[st..i]);
            if tokens.len() >= MAX_ALIGN_TOKENS_PER_LINE {
                break;
            }
        }
    }
    if let Some(st) = start
        && tokens.len() < MAX_ALIGN_TOKENS_PER_LINE
    {
        tokens.push(&s[st..]);
    }
    tokens.sort_unstable();
    tokens
}

/// Computes normalized multiset Jaccard token overlap similarity between two pre-tokenized,
/// sorted lines in `0.0..=1.0` via an O(|a| + |b|) two-pointer merge.
#[allow(clippy::cast_precision_loss)]
fn token_similarity(a: &str, tok_a: &[&str], b: &str, tok_b: &[&str]) -> f64 {
    if a == b {
        return 1.0;
    }
    if tok_a.is_empty() && tok_b.is_empty() {
        return 1.0;
    }
    if tok_a.is_empty() || tok_b.is_empty() {
        return 0.0;
    }

    let mut matches = 0usize;
    let mut ia = 0usize;
    let mut ib = 0usize;
    while ia < tok_a.len() && ib < tok_b.len() {
        match tok_a[ia].cmp(tok_b[ib]) {
            std::cmp::Ordering::Equal => {
                matches += 1;
                ia += 1;
                ib += 1;
            }
            std::cmp::Ordering::Less => ia += 1,
            std::cmp::Ordering::Greater => ib += 1,
        }
    }

    let union = tok_a.len() + tok_b.len() - matches;
    if union == 0 {
        0.0
    } else {
        (matches as f64) / (union as f64)
    }
}

/// Minimum similarity threshold to consider two lines a modification pair rather than separate delete/add.
const MIN_SIMILARITY_THRESHOLD: f64 = 0.35;

/// Aligns a contiguous run of removed lines against a contiguous run of added lines.
///
/// Returns a sequence of paired rows `(Option<old_idx>, Option<new_idx>)` in document order.
#[must_use]
pub fn align_runs(
    old_lines: &[&str],
    new_lines: &[&str],
    policy: AlignPolicy,
) -> Vec<(Option<usize>, Option<usize>)> {
    if old_lines.is_empty() {
        return (0..new_lines.len()).map(|j| (None, Some(j))).collect();
    }
    if new_lines.is_empty() {
        return (0..old_lines.len()).map(|i| (Some(i), None)).collect();
    }

    // Fall back to positional if run is excessive, any line is oversized, or positional policy is requested
    if policy == AlignPolicy::Positional
        || old_lines.len() > MAX_ALIGN_RUN_LEN
        || new_lines.len() > MAX_ALIGN_RUN_LEN
        || old_lines.iter().any(|l| l.len() > MAX_ALIGN_LINE_BYTES)
        || new_lines.iter().any(|l| l.len() > MAX_ALIGN_LINE_BYTES)
    {
        return align_positional(old_lines.len(), new_lines.len());
    }

    align_similarity(old_lines, new_lines)
}

/// Positional alignment: zips min(`len_a`, `len_b`), then appends remainders.
fn align_positional(len_a: usize, len_b: usize) -> Vec<(Option<usize>, Option<usize>)> {
    let min_len = len_a.min(len_b);
    let mut out = Vec::with_capacity(len_a.max(len_b));

    for i in 0..min_len {
        out.push((Some(i), Some(i)));
    }
    for i in min_len..len_a {
        out.push((Some(i), None));
    }
    for j in min_len..len_b {
        out.push((None, Some(j)));
    }
    out
}

/// Similarity alignment using Needleman-Wunsch global sequence alignment.
///
/// Pre-tokenizes each input line once and caches the pairwise similarity matrix so
/// neither forward DP nor traceback repeats tokenization or token-overlap scoring.
fn align_similarity(old_lines: &[&str], new_lines: &[&str]) -> Vec<(Option<usize>, Option<usize>)> {
    let n = old_lines.len();
    let m = new_lines.len();

    let old_tokens: Vec<Vec<&str>> = old_lines.iter().map(|s| tokenize(s)).collect();
    let new_tokens: Vec<Vec<&str>> = new_lines.iter().map(|s| tokenize(s)).collect();

    let cols = m + 1;
    let gap_penalty = -0.25;
    let mut dp = vec![0.0f64; (n + 1) * cols];
    let mut sims = vec![0.0f64; n * m];

    for i in 1..=n {
        #[allow(clippy::cast_precision_loss)]
        let score = (i as f64) * gap_penalty;
        dp[i * cols] = score;
    }
    for (j, cell) in dp.iter_mut().enumerate().take(m + 1).skip(1) {
        #[allow(clippy::cast_precision_loss)]
        let score = (j as f64) * gap_penalty;
        *cell = score;
    }

    for i in 1..=n {
        let old_line = old_lines[i - 1];
        let tok_a = &old_tokens[i - 1];
        let sim_row = (i - 1) * m;
        let dp_row = i * cols;
        let dp_prev = (i - 1) * cols;

        for j in 1..=m {
            let sim = token_similarity(old_line, tok_a, new_lines[j - 1], &new_tokens[j - 1]);
            sims[sim_row + (j - 1)] = sim;
            let match_score = if sim >= MIN_SIMILARITY_THRESHOLD {
                sim
            } else {
                -0.5
            };

            let score_diag = dp[dp_prev + (j - 1)] + match_score;
            let score_up = dp[dp_prev + j] + gap_penalty;
            let score_left = dp[dp_row + (j - 1)] + gap_penalty;

            dp[dp_row + j] = score_diag.max(score_up).max(score_left);
        }
    }

    // Traceback using the cached similarity matrix (zero recomputation).
    let mut i = n;
    let mut j = m;
    let mut rev_out = Vec::with_capacity(n + m);

    while i > 0 || j > 0 {
        if i > 0 && j > 0 {
            let sim = sims[(i - 1) * m + (j - 1)];
            let match_score = if sim >= MIN_SIMILARITY_THRESHOLD {
                sim
            } else {
                -0.5
            };
            let diag = dp[(i - 1) * cols + (j - 1)] + match_score;

            if (dp[i * cols + j] - diag).abs() < 1e-6 && sim >= MIN_SIMILARITY_THRESHOLD {
                rev_out.push((Some(i - 1), Some(j - 1)));
                i -= 1;
                j -= 1;
                continue;
            }
        }

        if i > 0
            && (j == 0 || (dp[i * cols + j] - (dp[(i - 1) * cols + j] + gap_penalty)).abs() < 1e-6)
        {
            rev_out.push((Some(i - 1), None));
            i -= 1;
        } else if j > 0 {
            rev_out.push((None, Some(j - 1)));
            j -= 1;
        }
    }

    rev_out.reverse();
    rev_out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_align_empty_runs() {
        assert_eq!(
            align_runs(&[], &["a"], AlignPolicy::Similarity),
            vec![(None, Some(0))]
        );
        assert_eq!(
            align_runs(&["a"], &[], AlignPolicy::Similarity),
            vec![(Some(0), None)]
        );
        assert_eq!(align_runs(&[], &[], AlignPolicy::Similarity), vec![]);
    }

    #[test]
    fn test_align_positional() {
        let old = ["one", "two", "three"];
        let new = ["one modified", "two modified"];
        let res = align_runs(&old, &new, AlignPolicy::Positional);
        assert_eq!(
            res,
            vec![(Some(0), Some(0)), (Some(1), Some(1)), (Some(2), None),]
        );
    }

    #[test]
    fn test_align_similarity_diff_highlight_failure_case() {
        // Classic git diff-highlight failure case documented in its README:
        // Removed: ["one", "two", "three", "four"]
        // Added:   ["two 2", "three 3", "four 4", "five 5"]
        let old = ["one", "two", "three", "four"];
        let new = ["two 2", "three 3", "four 4", "five 5"];

        let res = align_runs(&old, &new, AlignPolicy::Similarity);

        // Under similarity, "one" is removed standalone,
        // while "two" pairs with "two 2", "three" with "three 3", "four" with "four 4",
        // and "five 5" is added standalone!
        assert_eq!(
            res,
            vec![
                (Some(0), None),    // "one" deleted
                (Some(1), Some(0)), // "two" -> "two 2"
                (Some(2), Some(1)), // "three" -> "three 3"
                (Some(3), Some(2)), // "four" -> "four 4"
                (None, Some(3)),    // "five 5" added
            ]
        );
    }

    #[test]
    fn test_align_similarity_punctuation_duplicates_and_large_fallback() {
        // Punctuation-only lines have empty token lists and match each other,
        // while never pairing against non-empty token lines.
        let res = align_runs(
            &["{", "let a = 1;"],
            &["}", "let a = 2;"],
            AlignPolicy::Similarity,
        );
        assert_eq!(res, vec![(Some(0), Some(0)), (Some(1), Some(1))]);

        // Repeated identical tokens obey exact multiset Jaccard matching.
        let ta = tokenize("foo foo bar");
        let tb = tokenize("foo baz qux");
        let sim = token_similarity("foo foo bar", &ta, "foo baz qux", &tb);
        // 1 match out of (3 + 3 - 1) = 5 union tokens
        assert!((sim - 0.2).abs() < 1e-9);

        // Runs exceeding MAX_ALIGN_RUN_LEN fall back deterministically to positional alignment.
        let large_old: Vec<&str> = vec!["alpha"; MAX_ALIGN_RUN_LEN + 1];
        let large_new: Vec<&str> = vec!["beta"; MAX_ALIGN_RUN_LEN + 2];
        let fallback = align_runs(&large_old, &large_new, AlignPolicy::Similarity);
        assert_eq!(fallback.len(), MAX_ALIGN_RUN_LEN + 2);
        assert_eq!(fallback[0], (Some(0), Some(0)));
        assert_eq!(
            fallback[MAX_ALIGN_RUN_LEN + 1],
            (None, Some(MAX_ALIGN_RUN_LEN + 1))
        );
    }
}
