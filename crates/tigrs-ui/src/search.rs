// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Cancellable progressive search engine and active match tracking for tigrs.
//!
//! Provides regex and smart-case pattern matching, forward and backward directional
//! searching with wrap-around detection, cooperative cancellation via [`CancellationToken`],
//! and in-line visual match highlighting.

use tigrs_core::cancel::CancellationToken;

/// Number of items searched between cancellation flag checks to guarantee responsive UI.
const CANCELLATION_CHECK_INTERVAL: usize = 256;

/// The direction of a search query traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchDirection {
    /// Search forward from cursor toward end, wrapping to beginning.
    Forward,
    /// Search backward from cursor toward beginning, wrapping to end.
    Backward,
}

impl SearchDirection {
    /// Returns the inverted direction.
    #[must_use]
    pub fn reverse(self) -> Self {
        match self {
            Self::Forward => Self::Backward,
            Self::Backward => Self::Forward,
        }
    }

    /// Returns `true` if searching forward.
    #[must_use]
    pub fn is_forward(self) -> bool {
        matches!(self, Self::Forward)
    }
}

/// A compiled search pattern supporting regex with graceful literal fallback.
#[derive(Clone, Debug)]
pub struct SearchPattern {
    /// Raw unparsed query string entered by the user.
    raw: String,
    /// Whether matching is case-sensitive.
    case_sensitive: bool,
    /// Precompiled regex if the pattern is a valid regular expression.
    regex: Option<regex::Regex>,
}

impl PartialEq for SearchPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw && self.case_sensitive == other.case_sensitive
    }
}

impl Eq for SearchPattern {}

impl SearchPattern {
    /// Creates a new search pattern.
    ///
    /// If `case_sensitive` is `None`, smart-case is applied: the query is
    /// case-sensitive if it contains any uppercase characters, and case-insensitive
    /// otherwise. If regex compilation fails, literal string search is used as a fallback.
    #[must_use]
    pub fn new(query: &str, case_sensitive: Option<bool>) -> Self {
        let is_case_sensitive =
            case_sensitive.unwrap_or_else(|| query.chars().any(char::is_uppercase));

        let regex = regex::RegexBuilder::new(query)
            .case_insensitive(!is_case_sensitive)
            .build()
            .or_else(|_| {
                regex::RegexBuilder::new(&regex::escape(query))
                    .case_insensitive(!is_case_sensitive)
                    .build()
            })
            .ok();

        Self {
            raw: query.to_string(),
            case_sensitive: is_case_sensitive,
            regex,
        }
    }

    /// Returns the raw search query string.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Returns `true` if the search is case-sensitive.
    #[must_use]
    pub fn is_case_sensitive(&self) -> bool {
        self.case_sensitive
    }

    /// Returns `true` if `text` matches this search pattern.
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        if let Some(ref re) = self.regex {
            re.is_match(text)
        } else if self.case_sensitive {
            text.contains(&self.raw)
        } else {
            text.to_ascii_lowercase()
                .contains(&self.raw.to_ascii_lowercase())
        }
    }

    /// Returns `true` if `id`'s hex representation (40 chars for SHA-1, 64 chars for SHA-256)
    /// matches this search pattern without allocating a heap `String`.
    #[must_use]
    pub fn is_match_oid(&self, id: &tigrs_git::ObjectId) -> bool {
        let mut buf = [0u8; 64];
        let hex_len = id.kind().len_in_hex().min(buf.len());
        let mut slice: &mut [u8] = &mut buf[..hex_len];
        if id.write_hex_to(&mut slice).is_ok()
            && let Ok(s) = std::str::from_utf8(&buf[..hex_len])
        {
            return self.is_match(s);
        }
        false
    }

    /// Finds all non-overlapping matching byte ranges `(start, end)` in `text`.
    #[must_use]
    pub fn find_matches(&self, text: &str) -> Vec<(usize, usize)> {
        if self.raw.is_empty() {
            return Vec::new();
        }

        if let Some(ref re) = self.regex {
            re.find_iter(text)
                .filter(|m| !m.is_empty())
                .map(|m| (m.start(), m.end()))
                .collect()
        } else {
            let mut matches = Vec::new();
            if self.case_sensitive {
                let mut start = 0;
                while let Some(pos) = text[start..].find(&self.raw) {
                    let match_start = start + pos;
                    let match_end = match_start + self.raw.len();
                    matches.push((match_start, match_end));
                    start = match_end;
                }
            } else {
                let needle = self.raw.to_ascii_lowercase();
                let haystack = text.to_ascii_lowercase();
                let mut start = 0;
                while let Some(pos) = haystack[start..].find(&needle) {
                    let match_start = start + pos;
                    let match_end = match_start + needle.len();
                    matches.push((match_start, match_end));
                    start = match_end;
                }
            }
            matches
        }
    }
}

/// The result of executing a search across a sequence of items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchResult {
    /// A matching item was found at the given index.
    Found {
        /// Index of the matching item.
        index: usize,
        /// Whether the search had to wrap around the beginning or end of the collection.
        wrapped: bool,
    },
    /// No item in the collection matched the search pattern.
    NotFound,
    /// Search was aborted early via [`CancellationToken`].
    Cancelled,
}

/// Active search configuration stored in application state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSearch {
    /// The active pattern being searched.
    pub pattern: SearchPattern,
    /// The current search direction.
    pub direction: SearchDirection,
}

impl ActiveSearch {
    /// Creates a new active search.
    #[must_use]
    pub fn new(query: &str, direction: SearchDirection) -> Self {
        Self {
            pattern: SearchPattern::new(query, None),
            direction,
        }
    }
}

/// Progressively searches an indexed collection of items, checking for cancellation periodically.
///
/// Iterates across items in the specified direction starting from `start_cursor`. If no match
/// is found before reaching the edge, wraps around to check the remaining items.
pub fn search_items<F>(
    total_count: usize,
    start_cursor: usize,
    direction: SearchDirection,
    pattern: &SearchPattern,
    token: Option<&CancellationToken>,
    item_matches: F,
) -> SearchResult
where
    F: FnMut(usize, &SearchPattern) -> bool,
{
    search_items_with_wrap(
        total_count,
        start_cursor,
        direction,
        pattern,
        true,
        token,
        item_matches,
    )
}

/// Progressively searches an indexed collection of items, optionally wrapping around
/// boundaries when `wrap` is `true`, and checking for cancellation periodically.
pub fn search_items_with_wrap<F>(
    total_count: usize,
    start_cursor: usize,
    direction: SearchDirection,
    pattern: &SearchPattern,
    wrap: bool,
    token: Option<&CancellationToken>,
    mut item_matches: F,
) -> SearchResult
where
    F: FnMut(usize, &SearchPattern) -> bool,
{
    if total_count == 0 || pattern.raw().is_empty() {
        return SearchResult::NotFound;
    }

    let start = start_cursor.min(total_count - 1);
    let mut checked_count = 0;

    match direction {
        SearchDirection::Forward => {
            // First phase: (start + 1 .. total_count)
            for idx in (start + 1)..total_count {
                checked_count += 1;
                if checked_count % CANCELLATION_CHECK_INTERVAL == 0
                    && let Some(tok) = token
                    && tok.is_cancelled()
                {
                    return SearchResult::Cancelled;
                }
                if item_matches(idx, pattern) {
                    return SearchResult::Found {
                        index: idx,
                        wrapped: false,
                    };
                }
            }

            if !wrap {
                return SearchResult::NotFound;
            }

            // Second phase: wrap around from 0 up to start
            for idx in 0..=start {
                checked_count += 1;
                if checked_count % CANCELLATION_CHECK_INTERVAL == 0
                    && let Some(tok) = token
                    && tok.is_cancelled()
                {
                    return SearchResult::Cancelled;
                }
                if item_matches(idx, pattern) {
                    return SearchResult::Found {
                        index: idx,
                        wrapped: true,
                    };
                }
            }
        }
        SearchDirection::Backward => {
            // First phase: (0 .. start).rev()
            if start > 0 {
                for idx in (0..start).rev() {
                    checked_count += 1;
                    if checked_count % CANCELLATION_CHECK_INTERVAL == 0
                        && let Some(tok) = token
                        && tok.is_cancelled()
                    {
                        return SearchResult::Cancelled;
                    }
                    if item_matches(idx, pattern) {
                        return SearchResult::Found {
                            index: idx,
                            wrapped: false,
                        };
                    }
                }
            }

            if !wrap {
                return SearchResult::NotFound;
            }

            // Second phase: wrap around from (start .. total_count).rev()
            for idx in (start..total_count).rev() {
                checked_count += 1;
                if checked_count % CANCELLATION_CHECK_INTERVAL == 0
                    && let Some(tok) = token
                    && tok.is_cancelled()
                {
                    return SearchResult::Cancelled;
                }
                if item_matches(idx, pattern) {
                    return SearchResult::Found {
                        index: idx,
                        wrapped: true,
                    };
                }
            }
        }
    }

    SearchResult::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_pattern_smart_case() {
        let pat_lower = SearchPattern::new("hello", None);
        assert!(!pat_lower.is_case_sensitive());
        assert!(pat_lower.is_match("Hello World"));
        assert!(pat_lower.is_match("HELLO WORLD"));
        assert!(pat_lower.is_match("hello world"));

        let pat_upper = SearchPattern::new("Hello", None);
        assert!(pat_upper.is_case_sensitive());
        assert!(pat_upper.is_match("Hello World"));
        assert!(!pat_upper.is_match("hello world"));
    }

    #[test]
    fn test_search_pattern_regex_and_fallback() {
        let pat_regex = SearchPattern::new(r"feat\(\w+\):", None);
        assert!(pat_regex.is_match("feat(ui): add search"));
        assert!(!pat_regex.is_match("fix: nothing"));

        // Invalid regex syntax falls back to escaped literal matching (supporting Unicode case-folding).
        let pat_invalid = SearchPattern::new("[unclosed", None);
        assert!(pat_invalid.is_match("test [unclosed tag"));
        assert!(pat_invalid.is_match("test [UNCLOSED tag"));
        assert!(!pat_invalid.is_match("test [other tag"));

        // Unicode case-insensitive matching works even on invalid-regex literal fallback.
        let pat_unicode = SearchPattern::new("[café", None);
        assert!(pat_unicode.is_match("menu [CAFÉ item"));
        assert_eq!(
            pat_unicode.find_matches("menu [CAFÉ item"),
            vec![(5, 5 + "[CAFÉ".len())]
        );
    }

    #[test]
    fn test_search_items_forward_and_wrap() {
        let items = ["apple", "banana", "cherry", "date", "banana 2"];
        let pat = SearchPattern::new("banana", None);

        // Start at 0, finds banana at 1 without wrapping
        let res = search_items(
            items.len(),
            0,
            SearchDirection::Forward,
            &pat,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(
            res,
            SearchResult::Found {
                index: 1,
                wrapped: false
            }
        );

        // Start at 1, finds banana 2 at 4 without wrapping
        let res = search_items(
            items.len(),
            1,
            SearchDirection::Forward,
            &pat,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(
            res,
            SearchResult::Found {
                index: 4,
                wrapped: false
            }
        );

        // Start at 4, wraps around and finds banana at 1
        let res = search_items(
            items.len(),
            4,
            SearchDirection::Forward,
            &pat,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(
            res,
            SearchResult::Found {
                index: 1,
                wrapped: true
            }
        );

        // Not found
        let pat_missing = SearchPattern::new("orange", None);
        let res = search_items(
            items.len(),
            0,
            SearchDirection::Forward,
            &pat_missing,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(res, SearchResult::NotFound);
    }

    #[test]
    fn test_search_items_backward_and_wrap() {
        let items = ["banana 1", "apple", "cherry", "banana 2"];
        let pat = SearchPattern::new("banana", None);

        // Start at 3, finds banana 1 at 0 without wrapping
        let res = search_items(
            items.len(),
            3,
            SearchDirection::Backward,
            &pat,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(
            res,
            SearchResult::Found {
                index: 0,
                wrapped: false
            }
        );

        // Start at 0, wraps around and finds banana 2 at 3
        let res = search_items(
            items.len(),
            0,
            SearchDirection::Backward,
            &pat,
            None,
            |idx, p| p.is_match(items[idx]),
        );
        assert_eq!(
            res,
            SearchResult::Found {
                index: 3,
                wrapped: true
            }
        );
    }

    #[test]
    fn test_search_cancellation() {
        let items: Vec<String> = (0..1000).map(|i| format!("item {i}")).collect();
        let pat = SearchPattern::new("item 999", None);

        let (source, token) = CancellationToken::new();
        source.cancel();

        let res = search_items(
            items.len(),
            0,
            SearchDirection::Forward,
            &pat,
            Some(&token),
            |idx, p| p.is_match(&items[idx]),
        );
        assert_eq!(res, SearchResult::Cancelled);

        // Backward search cancellation
        let res_back = search_items(
            items.len(),
            items.len() - 1,
            SearchDirection::Backward,
            &pat,
            Some(&token),
            |idx, p| p.is_match(&items[idx]),
        );
        assert_eq!(res_back, SearchResult::Cancelled);
    }

    #[test]
    fn test_search_direction_and_active_search() {
        assert_eq!(
            SearchDirection::Forward.reverse(),
            SearchDirection::Backward
        );
        assert_eq!(
            SearchDirection::Backward.reverse(),
            SearchDirection::Forward
        );
        assert!(SearchDirection::Forward.is_forward());
        assert!(!SearchDirection::Backward.is_forward());

        let active = ActiveSearch::new("needle", SearchDirection::Backward);
        assert_eq!(active.direction, SearchDirection::Backward);
        assert_eq!(active.pattern.raw, "needle");

        // Zero items search
        let res = search_items(
            0,
            0,
            SearchDirection::Forward,
            &active.pattern,
            None,
            |_idx, _p| true,
        );
        assert_eq!(res, SearchResult::NotFound);
    }

    #[test]
    fn test_search_pattern_equality_and_literal_matching() {
        let p1 = SearchPattern::new("test", None);
        let p2 = SearchPattern::new("test", None);
        let p3 = SearchPattern::new("Test", None);
        assert_eq!(p1, p2);
        assert_ne!(p1, p3);

        // Literal fallback pattern (invalid regex)
        let lit_case_insensitive = SearchPattern::new("[bracket", None);
        assert_eq!(
            lit_case_insensitive
                .find_matches("start [bracket middle [BRACKET end")
                .len(),
            2
        );
        // Must not treat `[` as a regex character class.
        assert!(
            lit_case_insensitive
                .find_matches("start b middle r end")
                .is_empty()
        );

        let lit_case_sensitive = SearchPattern::new("[Bracket", None);
        assert_eq!(
            lit_case_sensitive
                .find_matches("start [bracket middle [Bracket end")
                .len(),
            1
        );

        // Empty pattern, regex empty matches, is_match_oid, and wrap=false forward/backward bounds
        let empty = SearchPattern::new("", None);
        assert!(empty.find_matches("anything").is_empty());
        let re_pat = SearchPattern::new(r"foo\d+", None);
        assert_eq!(re_pat.find_matches("foo1 bar foo22").len(), 2);

        let oid =
            tigrs_git::ObjectId::from_hex(b"abcdef1234567890abcdef1234567890abcdef12").unwrap();
        assert!(SearchPattern::new("abcdef1", None).is_match_oid(&oid));
        assert!(!SearchPattern::new("zzzzzz", None).is_match_oid(&oid));

        let rows = ["hit", "miss", "miss"];
        let p = SearchPattern::new("hit", None);
        assert_eq!(
            search_items_with_wrap(
                rows.len(),
                1,
                SearchDirection::Forward,
                &p,
                false,
                None,
                |i, pat| pat.is_match(rows[i])
            ),
            SearchResult::NotFound
        );
        assert_eq!(
            search_items_with_wrap(
                rows.len(),
                0,
                SearchDirection::Backward,
                &p,
                false,
                None,
                |i, pat| pat.is_match(rows[i])
            ),
            SearchResult::NotFound
        );
    }

    #[test]
    fn test_search_literal_fallback_without_regex_oid_and_wrap_cancellation() {
        // Explicit `regex: None` literal fallback (reachable when escaped pattern exceeds regex size limit).
        let cs = SearchPattern {
            raw: "Ab".to_string(),
            case_sensitive: true,
            regex: None,
        };
        assert!(cs.is_match("xxAb yyAb"));
        assert!(!cs.is_match("xxab"));
        assert_eq!(cs.find_matches("xxAb yyAb"), vec![(2, 4), (7, 9)]);
        assert!(cs.find_matches("none").is_empty());

        let ci = SearchPattern {
            raw: "Ab".to_string(),
            case_sensitive: false,
            regex: None,
        };
        assert!(ci.is_match("xxab"));
        assert!(!ci.is_match("zzzz"));
        assert_eq!(ci.find_matches("ab AB aB"), vec![(0, 2), (3, 5), (6, 8)]);

        let empty = SearchPattern {
            raw: String::new(),
            case_sensitive: false,
            regex: None,
        };
        assert!(empty.find_matches("abc").is_empty());

        // `is_match_oid` covers both SHA-1 (40 hex) and SHA-256 (64 hex).
        let sha1 =
            tigrs_git::ObjectId::from_hex(b"deadbeef0123456789abcdef0123456789abcdef").unwrap();
        let sha256 = tigrs_git::ObjectId::from_hex(
            b"0123456789abcdef0123456789abcdef0123456789abcdefcafebabe00001111",
        )
        .unwrap();
        assert!(SearchPattern::new("deadbeef", None).is_match_oid(&sha1));
        assert!(!SearchPattern::new("cafebabe", None).is_match_oid(&sha1));
        assert!(SearchPattern::new("cafebabe", None).is_match_oid(&sha256));
        assert!(!SearchPattern::new("deadbeef", None).is_match_oid(&sha256));

        // Cancellation triggered during phase 2 (wrapped slice) in both directions.
        let pat = SearchPattern::new("needle", None);
        let (src, tok) = CancellationToken::new();
        src.cancel();
        assert_eq!(
            search_items(
                300,
                250,
                SearchDirection::Forward,
                &pat,
                Some(&tok),
                |_, _| false
            ),
            SearchResult::Cancelled
        );
        assert_eq!(
            search_items(
                300,
                50,
                SearchDirection::Backward,
                &pat,
                Some(&tok),
                |_, _| false
            ),
            SearchResult::Cancelled
        );
    }
}
