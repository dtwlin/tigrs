// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Git's userdiff drivers: the per-language patterns that produce the function
//! context shown after `@@ ... @@` in a hunk header.
//!
//! Git resolves the `diff` attribute for a path (`*.c diff=cpp` and friends in
//! `.gitattributes`) and uses that driver's `xfuncname` pattern instead of its
//! generic fallback. Without this, every hunk header in a repository that sets
//! the attribute is wrong — on the Linux kernel that was 86% of all observed
//! divergences from `git`.
//!
//! The matching rules reproduced here are xdiff's `ff_regexp` and `def_ff`.

use crate::userdiff_table::BUILTIN_DRIVERS;
use regex::bytes::{Regex, RegexBuilder};

/// Maximum bytes of function context Git copies into a hunk header.
///
/// This is the size of xdiff's stack buffer in `xdl_emit_hunk_hdr`.
pub const FUNC_CONTEXT_MAX: usize = 80;

/// One alternative of a driver's funcname pattern.
///
/// Git stores the alternatives newline-separated in a single string and tries
/// them in order; an alternative prefixed with `!` rejects the line outright
/// rather than accepting it.
struct Alternative {
    negate: bool,
    regex: Regex,
}

/// Selects the line that becomes a hunk's function context.
pub struct FuncMatcher {
    kind: Kind,
}

/// How a matcher decides, kept private so the compiled regexes are an
/// implementation detail.
enum Kind {
    /// xdiff's `def_ff`: any line starting with an identifier character.
    Default,
    /// A driver's `xfuncname` alternatives, in Git's order.
    Patterns(Vec<Alternative>),
}

impl FuncMatcher {
    /// The generic matcher Git uses when no `diff` driver applies.
    pub fn default_matcher() -> Self {
        Self {
            kind: Kind::Default,
        }
    }

    /// Looks up a builtin driver by the value of the `diff` attribute.
    ///
    /// Returns `None` for names Git does not know, which is also what Git does:
    /// an unknown driver falls back to the default matcher.
    pub fn builtin(name: &str) -> Option<Self> {
        let driver = BUILTIN_DRIVERS.iter().find(|d| d.name == name)?;
        Self::from_patterns(driver.funcname, driver.case_insensitive)
    }

    /// Compiles an explicit list of alternatives, e.g. from `diff.<name>.xfuncname`.
    ///
    /// Returns `None` if any alternative fails to compile. Git's patterns are
    /// POSIX extended regular expressions; the few constructs Rust's engine
    /// spells differently are translated by `translate_pattern`. Failing the
    /// whole driver rather than silently dropping one alternative keeps the
    /// fallback behaviour predictable: a bad pattern means the default matcher,
    /// not a subtly wrong one.
    pub fn from_patterns(patterns: &[&str], case_insensitive: bool) -> Option<Self> {
        let mut out = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            let (negate, body) = match pattern.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, *pattern),
            };
            let regex = RegexBuilder::new(&translate_pattern(body))
                .case_insensitive(case_insensitive)
                .size_limit(256 * 1024)
                .dfa_size_limit(256 * 1024)
                .build()
                .ok()?;
            out.push(Alternative { negate, regex });
        }
        (!out.is_empty()).then_some(FuncMatcher {
            kind: Kind::Patterns(out),
        })
    }

    /// Returns the function context for `line`, or `None` if it is not a
    /// function line.
    ///
    /// `line` must already have its newline removed; a trailing `\r` is
    /// stripped here because xdiff excludes it from the match.
    pub fn find(&self, line: &[u8]) -> Option<String> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let matched = match &self.kind {
            Kind::Default => {
                // xdiff's `def_ff` takes the whole line when it starts with an
                // identifier character.
                let first = *line.first()?;
                if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
                    return None;
                }
                line
            }
            Kind::Patterns(alternatives) => {
                let captures = alternatives.iter().find_map(|alternative| {
                    alternative
                        .regex
                        .captures(line)
                        .map(|caps| (alternative.negate, caps))
                });
                let (negate, caps) = captures?;
                if negate {
                    return None;
                }
                // Git prefers the first capture group when the pattern has one,
                // so a driver can match on context while reporting only part of
                // the line. Otherwise the whole match is used — note that this
                // is the *match*, not the line.
                let m = caps.get(1).or_else(|| caps.get(0))?;
                &line[m.start()..m.end()]
            }
        };

        // Truncate first, strip trailing whitespace second. The reverse order
        // leaves a stray space on signatures that were cut mid-argument.
        let mut capped = &matched[..matched.len().min(FUNC_CONTEXT_MAX)];
        if let Err(err) = std::str::from_utf8(capped)
            && err.error_len().is_none()
        {
            capped = &capped[..err.valid_up_to()];
        }
        let mut end = capped.len();
        while end > 0 && capped[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        Some(String::from_utf8_lossy(&capped[..end]).to_string())
    }
}

/// Rewrites the POSIX/GNU constructs Git's patterns use into the equivalents
/// Rust's regex engine understands.
///
/// Two differences matter in practice:
///
/// * `\<` and `\>` are GNU word boundaries, which Rust spells `\b`.
/// * In a POSIX bracket expression a `]` in first position is a literal
///   (`[][:alnum:]]` is "a right bracket or an alphanumeric"), while Rust
///   reads it as an empty class and refuses to compile. Git's `csharp`, `java`
///   and `objc` drivers all rely on this, so the bracket is escaped instead.
///
/// Everything else — alternation, repetition, POSIX classes like
/// `[[:alpha:]]` — is already common to both engines.
fn translate_pattern(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push('\\');
                match chars.next() {
                    // GNU word boundaries, outside classes only: inside a
                    // bracket expression POSIX treats a backslash literally.
                    Some('<' | '>') if !in_class => {
                        out.pop();
                        out.push_str(r"\b");
                    }
                    Some(next) => out.push(next),
                    None => {}
                }
            }
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    chars.next();
                    out.push('^');
                }
                // A `]` here is a literal member of the class, not its end.
                if chars.peek() == Some(&']') {
                    chars.next();
                    out.push_str(r"\]");
                }
            }
            '[' if in_class => {
                if chars.peek() == Some(&':') {
                    // A POSIX class like `[:alnum:]` — copy through to its close.
                    out.push('[');
                    for inner in chars.by_ref() {
                        out.push(inner);
                        if inner == ']' {
                            break;
                        }
                    }
                } else {
                    // Rust reads a nested `[` as a class union; POSIX reads a
                    // literal bracket.
                    out.push_str(r"\[");
                }
            }
            // Rust gives doubled `&` and `~` set-operator meanings inside a
            // class that POSIX does not have.
            '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            ']' if in_class => {
                in_class = false;
                out.push(']');
            }
            other => out.push(other),
        }
    }
    out
}

/// Resolves each path's `diff` attribute to the matcher Git would use.
///
/// One instance serves a whole commit diff: the attribute stack and the
/// compiled regexes are both expensive enough that rebuilding them per file
/// would dominate the diff itself.
pub struct DriverResolver<'repo> {
    repo: &'repo gix::Repository,
    /// Worktree-backed attribute stack (`Source::WorktreeThenIdMapping`), used only for paths
    /// validated by [`crate::path_security::verify_worktree_gitattributes_for_path_cached`].
    worktree_stack: Option<gix::AttributeStack<'repo>>,
    /// Safe fallback attribute stack (`Source::IdMapping`) that never touches worktree files
    /// (used for bare repos and for historical paths whose worktree parent is now a symlink/`.git`).
    id_stack: Option<gix::AttributeStack<'repo>>,
    /// Worktree directories whose `.gitattributes` were already verified non-blockingly.
    checked_attr_dirs: std::collections::HashSet<std::path::PathBuf>,
    outcome: gix::attrs::search::Outcome,
    /// Compiled matchers by driver name. `None` records a name that has no
    /// usable pattern, so it is not looked up again.
    by_name: std::collections::HashMap<String, Option<std::rc::Rc<FuncMatcher>>>,
    /// Number of distinct repository-configured custom drivers compiled so far.
    custom_drivers_compiled: usize,
    default: std::rc::Rc<FuncMatcher>,
}

impl<'repo> DriverResolver<'repo> {
    /// Builds a resolver for `repo`, non-blockingly validating `<worktree>/.gitattributes`
    /// upfront so planted FIFOs, devices, or oversized files fail closed with
    /// [`tigrs_core::error::TigError::Security`].
    pub fn try_new(repo: &'repo gix::Repository) -> tigrs_core::error::Result<Self> {
        use gix::worktree::stack::state::attributes::Source;

        let mut checked_attr_dirs = std::collections::HashSet::new();
        let empty_index = gix::index::State::new(repo.object_hash());
        let (worktree_stack, id_stack) = if let Some(wd) = repo.workdir() {
            crate::path_security::verify_worktree_gitattributes_for_path_cached(
                wd,
                b"",
                &mut checked_attr_dirs,
            )?;
            let wt = repo
                .attributes_only(&empty_index, Source::WorktreeThenIdMapping)
                .ok();
            let id = repo.attributes_only(&empty_index, Source::IdMapping).ok();
            (wt, id)
        } else {
            crate::path_security::verify_git_index_and_shared_indexes_nonblocking(repo.git_dir())?;
            let id = repo
                .index_or_empty()
                .ok()
                .and_then(|index| repo.attributes_only(&index, Source::IdMapping).ok());
            (None, id)
        };

        let mut outcome = gix::attrs::search::Outcome::default();
        outcome.initialize_with_selection(
            &gix::attrs::search::MetadataCollection::default(),
            ["diff", "linguist-generated"],
        );

        Ok(Self {
            repo,
            worktree_stack,
            id_stack,
            checked_attr_dirs,
            outcome,
            by_name: std::collections::HashMap::new(),
            custom_drivers_compiled: 0,
            default: std::rc::Rc::new(FuncMatcher::default_matcher()),
        })
    }

    /// Builds a resolver for `repo`.
    ///
    /// Attributes come from the worktree when there is one, falling back to `IdMapping`-only
    /// attributes if worktree root `.gitattributes` fails non-blocking security validation.
    pub fn new(repo: &'repo gix::Repository) -> Self {
        if let Ok(resolver) = Self::try_new(repo) {
            resolver
        } else {
            use gix::worktree::stack::state::attributes::Source;
            let empty_index = gix::index::State::new(repo.object_hash());
            let id_stack = repo.attributes_only(&empty_index, Source::IdMapping).ok();
            let mut outcome = gix::attrs::search::Outcome::default();
            outcome.initialize_with_selection(
                &gix::attrs::search::MetadataCollection::default(),
                ["diff", "linguist-generated"],
            );
            Self {
                repo,
                worktree_stack: None,
                id_stack,
                checked_attr_dirs: std::collections::HashSet::new(),
                outcome,
                by_name: std::collections::HashMap::new(),
                custom_drivers_compiled: 0,
                default: std::rc::Rc::new(FuncMatcher::default_matcher()),
            }
        }
    }

    /// Selects the safe attribute stack for `rela_path` after validating all parent `.gitattributes`
    /// files non-blockingly, falling back to `id_stack` when a parent component is a symlink or `.git`.
    fn lookup_attributes(&mut self, rela_path: &[u8]) -> tigrs_core::error::Result<bool> {
        let use_worktree = if let Some(wd) = self.repo.workdir()
            && self.worktree_stack.is_some()
        {
            crate::path_security::verify_worktree_gitattributes_for_path_cached(
                wd,
                rela_path,
                &mut self.checked_attr_dirs,
            )? == crate::path_security::WorktreeAttrSafety::SafeForWorktree
        } else {
            false
        };
        let stack = if use_worktree {
            self.worktree_stack.as_mut()
        } else {
            self.id_stack.as_mut()
        };
        let Some(stack) = stack else {
            return Ok(false);
        };
        let Ok(platform) = stack.at_entry(
            gix::bstr::BStr::new(rela_path),
            Some(gix::index::entry::Mode::FILE),
        ) else {
            return Ok(false);
        };
        self.outcome.reset();
        platform.matching_attributes(&mut self.outcome);
        Ok(true)
    }

    /// Returns the matcher for `rela_path` based on `.gitattributes`, failing closed with
    /// [`tigrs_core::error::TigError::Security`] on unsafe `.gitattributes`.
    pub fn try_matcher_for_bytes(
        &mut self,
        rela_path: &[u8],
    ) -> tigrs_core::error::Result<std::rc::Rc<FuncMatcher>> {
        let Some(name) = self.try_driver_name_bytes(rela_path)? else {
            return Ok(self.default.clone());
        };
        if let Some(cached) = self.by_name.get(&name) {
            return Ok(cached.clone().unwrap_or_else(|| self.default.clone()));
        }
        let matcher = self.compile(&name).map(std::rc::Rc::new);
        self.by_name.insert(name, matcher.clone());
        Ok(matcher.unwrap_or_else(|| self.default.clone()))
    }

    /// Returns the matcher for `rela_path` based on `.gitattributes`.
    pub fn matcher_for(&mut self, rela_path: &str) -> std::rc::Rc<FuncMatcher> {
        self.try_matcher_for_bytes(rela_path.as_bytes())
            .unwrap_or_else(|_| self.default.clone())
    }

    /// Returns `true` when `rela_path` has the `linguist-generated` attribute set in `.gitattributes`,
    /// failing closed with [`tigrs_core::error::TigError::Security`] on unsafe `.gitattributes`.
    pub fn try_is_linguist_generated_bytes(
        &mut self,
        rela_path: &[u8],
    ) -> tigrs_core::error::Result<bool> {
        if !self.lookup_attributes(rela_path)? {
            return Ok(false);
        }
        for attr in self.outcome.iter_selected() {
            if attr.assignment.name.as_str() == "linguist-generated" {
                use gix::attrs::StateRef;
                use gix::bstr::ByteSlice;
                return Ok(match attr.assignment.state {
                    StateRef::Set => true,
                    StateRef::Value(v) => {
                        let s = v.as_bstr().to_str_lossy();
                        s.eq_ignore_ascii_case("true") || s == "1"
                    }
                    StateRef::Unset | StateRef::Unspecified => false,
                });
            }
        }
        Ok(false)
    }

    /// Returns `true` when `rela_path` has the `linguist-generated` attribute set in `.gitattributes`.
    pub fn is_linguist_generated(&mut self, rela_path: &str) -> bool {
        self.try_is_linguist_generated_bytes(rela_path.as_bytes())
            .unwrap_or(false)
    }

    /// Reads the value of the `diff` attribute for `rela_path`, if it has one.
    fn try_driver_name_bytes(
        &mut self,
        rela_path: &[u8],
    ) -> tigrs_core::error::Result<Option<String>> {
        if !self.lookup_attributes(rela_path)? {
            return Ok(None);
        }
        let Some(attr) = self
            .outcome
            .iter_selected()
            .find(|a| a.assignment.name.as_str() == "diff")
        else {
            return Ok(None);
        };
        Ok(attr.assignment.state.as_bstr().map(ToString::to_string))
    }

    /// Compiles the driver called `name`.
    ///
    /// A user-configured `diff.<name>.xfuncname` wins over a builtin of the
    /// same name, matching Git's precedence.
    ///
    /// Both `name` (chosen by a `.gitattributes` entry) and the pattern (read
    /// from the repository's own configuration) are attacker-controlled in a
    /// hostile repository, and every newline in the value costs one additional
    /// regex compilation. The two bounds below keep that work proportionate;
    /// an oversized value is simply ignored, which falls back to the builtin or
    /// default matcher. Git itself compiles `xfuncname` as a single regex, so
    /// no realistic configuration comes close to these limits.
    fn compile(&mut self, name: &str) -> Option<FuncMatcher> {
        /// Largest repository-supplied pattern value that is compiled at all.
        const MAX_PATTERN_BYTES: usize = 8 * 1024;
        /// Largest number of newline-separated alternatives that is compiled.
        const MAX_ALTERNATIVES: usize = 32;
        /// Maximum distinct repository-supplied custom drivers compiled per resolver
        /// to bound total NFA/DFA memory in adversarial multi-driver repositories.
        const MAX_CUSTOM_DRIVERS: usize = 64;

        if self.custom_drivers_compiled < MAX_CUSTOM_DRIVERS {
            let configured = self
                .repo
                .config_snapshot()
                .string_by("diff", Some(name.into()), "xfuncname")
                .map(|value| value.to_string())
                .filter(|value| value.len() <= MAX_PATTERN_BYTES);
            if let Some(pattern) = configured {
                self.custom_drivers_compiled += 1;
                let trimmed = pattern.trim_end_matches(['\r', '\n']);
                let alternatives: Vec<&str> = trimmed
                    .split('\n')
                    .map(|line| line.strip_suffix('\r').unwrap_or(line))
                    .filter(|line| !line.is_empty())
                    .collect();
                if !alternatives.is_empty()
                    && alternatives.len() <= MAX_ALTERNATIVES
                    && let Some(matcher) = FuncMatcher::from_patterns(&alternatives, false)
                {
                    return Some(matcher);
                }
            }
        }
        FuncMatcher::builtin(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matcher_accepts_identifier_starts() {
        let m = FuncMatcher::default_matcher();
        assert_eq!(m.find(b"int main(void)").as_deref(), Some("int main(void)"));
        assert_eq!(m.find(b"_start:").as_deref(), Some("_start:"));
        assert_eq!(m.find(b"$var = 1").as_deref(), Some("$var = 1"));
        assert_eq!(m.find(b"\tindented()"), None);
        assert_eq!(m.find(b"}"), None);
        assert_eq!(m.find(b""), None);
    }

    #[test]
    fn trailing_cr_is_excluded_from_the_context() {
        let m = FuncMatcher::default_matcher();
        assert_eq!(
            m.find(b"int main(void)\r").as_deref(),
            Some("int main(void)")
        );
    }

    #[test]
    fn truncation_happens_before_whitespace_is_stripped() {
        let m = FuncMatcher::default_matcher();
        // 78 identifier bytes, then a space, then more: the cut at 80 exposes a
        // trailing space that must then be removed.
        let line = format!("{}{}", "a".repeat(79), " tail");
        let got = m.find(line.as_bytes()).unwrap();
        assert_eq!(got.len(), 79, "expected the exposed space to be stripped");
        assert!(!got.ends_with(' '));
    }

    #[test]
    fn negative_alternatives_reject_the_line() {
        // Mirrors the shape of Git's drivers: reject labels, accept the rest.
        let m = FuncMatcher::from_patterns(&["!^[ \t]*case", "^[A-Za-z].*"], false).unwrap();
        assert_eq!(m.find(b"\tcase 1:"), None);
        assert_eq!(m.find(b"int main(void)").as_deref(), Some("int main(void)"));
    }

    #[test]
    fn first_capture_group_wins_over_the_whole_match() {
        let m = FuncMatcher::from_patterns(&["^prefix: (.*)$"], false).unwrap();
        assert_eq!(m.find(b"prefix: body").as_deref(), Some("body"));
    }

    #[test]
    fn case_insensitive_drivers_match_either_case() {
        let m = FuncMatcher::from_patterns(&["^(function.*)"], true).unwrap();
        assert_eq!(m.find(b"FUNCTION Foo").as_deref(), Some("FUNCTION Foo"));
    }

    #[test]
    fn gnu_word_boundaries_are_translated() {
        assert_eq!(translate_pattern(r"\<word\>"), r"\bword\b");
        assert_eq!(translate_pattern(r"\[literal\]"), r"\[literal\]");
        let m = FuncMatcher::from_patterns(&[r"^.*\<fn\>.*$"], false).unwrap();
        assert_eq!(m.find(b"pub fn foo()").as_deref(), Some("pub fn foo()"));
    }

    #[test]
    fn posix_leading_bracket_in_a_class_is_a_literal() {
        // Straight from git's java driver; Rust's engine rejects this as-is.
        let translated = translate_pattern(r"[][[:alnum:]@_.]");
        assert_eq!(translated, r"[\]\[[:alnum:]@_.]");
        let re = Regex::new(&translated).expect("translated pattern compiles");
        assert!(re.is_match(b"]"), "a literal ] is a member of the class");
        assert!(re.is_match(b"["), "so is a literal [");
        assert!(re.is_match(b"x"), "and alphanumerics");
    }

    #[test]
    fn every_builtin_driver_compiles() {
        for driver in crate::userdiff_table::BUILTIN_DRIVERS {
            assert!(
                FuncMatcher::builtin(driver.name).is_some(),
                "driver {} failed to compile",
                driver.name
            );
        }
    }

    #[test]
    fn rust_driver_matches_impl_blocks_not_inner_functions() {
        let m = FuncMatcher::builtin("rust").expect("rust is a builtin driver");
        assert_eq!(m.find(b"impl Thread {").as_deref(), Some("impl Thread {"));
        assert_eq!(m.find(b"pub fn foo() {").as_deref(), Some("pub fn foo() {"));
        assert_eq!(m.find(b"    let x = 1;"), None);
    }

    #[test]
    fn cpp_driver_rejects_labels() {
        let m = FuncMatcher::builtin("cpp").expect("cpp is a builtin driver");
        assert_eq!(
            m.find(b"static void foo(int x)").as_deref(),
            Some("static void foo(int x)")
        );
        assert_eq!(m.find(b"out:"), None, "labels are not function headers");
    }

    #[test]
    fn python_driver_matches_def_and_class() {
        let m = FuncMatcher::builtin("python").expect("python is a builtin driver");
        assert_eq!(m.find(b"def main():").as_deref(), Some("def main():"));
        assert_eq!(m.find(b"class Foo:").as_deref(), Some("class Foo:"));
        assert_eq!(m.find(b"x = 1"), None);
    }

    #[test]
    fn unknown_driver_names_have_no_matcher() {
        assert!(FuncMatcher::builtin("definitely-not-a-driver").is_none());
    }

    #[test]
    fn oversized_repository_xfuncname_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        gix::init(root).expect("init repo");
        std::fs::write(root.join(".gitattributes"), "* diff=hostile\n").expect("write attributes");
        std::fs::write(root.join("file.txt"), "int main(void)\n").expect("write file");

        // 33 alternatives (one over the cap), none of which match an ordinary C
        // function header. If the cap were missing, `find` below would return
        // `None` because the custom driver would win over the default matcher.
        let mut config = String::from("[diff \"hostile\"]\n\txfuncname = \"");
        for _ in 0..33 {
            config.push_str("^ZZZNOPE\\n");
        }
        config.push_str("\"\n");
        let config_path = root.join(".git").join("config");
        let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
        std::fs::write(&config_path, format!("{existing}{config}")).expect("write config");

        let repo = gix::open(root).expect("open repo");
        let mut resolver = DriverResolver::new(&repo);
        let matcher = resolver.matcher_for("file.txt");
        assert_eq!(
            matcher.find(b"int main(void)").as_deref(),
            Some("int main(void)"),
            "an oversized xfuncname must fall back to the default matcher"
        );
    }

    #[test]
    fn xfuncname_with_trailing_newline_does_not_suppress_hunk_headers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        gix::init(root).expect("init repo");
        std::fs::write(root.join(".gitattributes"), "*.custom diff=custom\n")
            .expect("write attributes");
        let config_path = root.join(".git").join("config");
        let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
        std::fs::write(
            &config_path,
            format!("{existing}\n[diff \"custom\"]\n\txfuncname = \"^fn [a-z_]+\\n\"\n"),
        )
        .expect("write config");

        let repo = gix::open(root).expect("open repo");
        let mut resolver = DriverResolver::new(&repo);
        let matcher = resolver.matcher_for("demo.custom");
        assert_eq!(
            matcher.find(b"fn my_handler(x) {").as_deref(),
            Some("fn my_handler"),
            "trailing newline in xfuncname must not generate a blank-line alternative"
        );
        assert_eq!(
            matcher.find(b"    let x = 1;"),
            None,
            "non-matching body lines must not match an empty trailing alternative"
        );
    }

    #[test]
    fn test_translate_pattern_and_multibyte_truncation_and_empty_patterns() {
        // Empty patterns or invalid regex return None.
        assert!(FuncMatcher::from_patterns(&[], false).is_none());
        assert!(FuncMatcher::from_patterns(&["[unclosed"], false).is_none());

        // Escapes inside bracket classes: `&`, `~`, negated leading `]`, literal `\<` inside class.
        assert_eq!(translate_pattern(r"[^]a&~]"), r"[^\]a\&\~]");
        assert_eq!(translate_pattern(r"[\<x]"), r"[\<x]");
        let re = Regex::new(&translate_pattern(r"[a&~]+")).expect("compiles");
        assert!(re.is_match(b"&&~~"));

        // Truncating at FUNC_CONTEXT_MAX (80) mid-UTF-8 char backs up cleanly without U+FFFD.
        let m = FuncMatcher::default_matcher();
        // 79 ASCII bytes + 3-byte '€' = 82 bytes; 80th byte lands inside '€'.
        let line = format!("{}€tail", "a".repeat(79));
        let got = m.find(line.as_bytes()).expect("matches");
        assert_eq!(got, "a".repeat(79));
        assert!(!got.contains('\u{fffd}'));
    }

    #[test]
    fn test_driver_resolver_linguist_generated_caching_bare_and_custom_driver_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        gix::init(root).expect("init repo");
        std::fs::write(
            root.join(".gitattributes"),
            concat!(
                "*.pb.go linguist-generated\n",
                "*.gen.rs linguist-generated=true\n",
                "*.GEN2 linguist-generated=TRUE\n",
                "*.one linguist-generated=1\n",
                "*.no linguist-generated=false\n",
                "*.unset -linguist-generated\n",
                "*.rs diff=rust\n",
                "*.unk diff=no_such_driver\n",
            ),
        )
        .expect("write .gitattributes");

        let repo = gix::open(root).expect("open repo");
        let mut resolver = DriverResolver::try_new(&repo).expect("try_new");

        assert!(resolver.is_linguist_generated("api/foo.pb.go"));
        assert!(resolver.is_linguist_generated("src/out.gen.rs"));
        assert!(resolver.is_linguist_generated("file.GEN2"));
        assert!(resolver.is_linguist_generated("file.one"));
        assert!(!resolver.is_linguist_generated("file.no"));
        assert!(!resolver.is_linguist_generated("file.unset"));
        assert!(!resolver.is_linguist_generated("src/normal.rs"));

        // Repeated lookups reuse cached Rc<FuncMatcher> for both known and unknown drivers.
        let m1 = resolver.matcher_for("src/a.rs");
        let m2 = resolver.matcher_for("src/b.rs");
        assert!(std::rc::Rc::ptr_eq(&m1, &m2));
        let u1 = resolver.matcher_for("a.unk");
        let u2 = resolver.matcher_for("b.unk");
        assert!(std::rc::Rc::ptr_eq(&u1, &u2));

        // Bare repo uses IdMapping-only attribute stack cleanly without error.
        let bare_dir = tempfile::tempdir().expect("bare tempdir");
        gix::init_bare(bare_dir.path()).expect("init bare");
        let bare_repo = gix::open(bare_dir.path()).expect("open bare");
        let mut bare_resolver = DriverResolver::try_new(&bare_repo).expect("bare try_new");
        assert!(!bare_resolver.is_linguist_generated("anything.rs"));
        assert_eq!(
            bare_resolver
                .matcher_for("anything.rs")
                .find(b"fn top()")
                .as_deref(),
            Some("fn top()")
        );

        // Custom driver compilation cap (MAX_CUSTOM_DRIVERS = 64): 65th distinct custom driver
        // falls back to builtin/default rather than compiling unbounded custom regexes.
        let cap_dir = tempfile::tempdir().expect("cap tempdir");
        gix::init(cap_dir.path()).expect("init cap repo");
        let mut attrs = String::new();
        let mut cfg = std::fs::read_to_string(cap_dir.path().join(".git/config")).unwrap();
        for i in 0..66 {
            use std::fmt::Write as _;
            let _ = writeln!(attrs, "*.d{i} diff=drv{i}");
            let _ = writeln!(cfg, "[diff \"drv{i}\"]\n\txfuncname = \"^CUSTOM_ONLY_{i}\"");
        }
        std::fs::write(cap_dir.path().join(".gitattributes"), &attrs).unwrap();
        std::fs::write(cap_dir.path().join(".git/config"), &cfg).unwrap();

        let cap_repo = gix::open(cap_dir.path()).unwrap();
        let mut cap_resolver = DriverResolver::new(&cap_repo);
        // First 64 custom drivers compile and match only their custom pattern (rejecting default).
        assert_eq!(cap_resolver.matcher_for("f.d0").find(b"int main()"), None);
        assert_eq!(
            cap_resolver
                .matcher_for("f.d0")
                .find(b"CUSTOM_ONLY_0 hit")
                .as_deref(),
            Some("CUSTOM_ONLY_0")
        );
        for i in 1..64 {
            let _ = cap_resolver.matcher_for(&format!("f.d{i}"));
        }
        // 65th custom driver exceeds MAX_CUSTOM_DRIVERS and falls back to default matcher.
        assert_eq!(
            cap_resolver
                .matcher_for("f.d64")
                .find(b"int main()")
                .as_deref(),
            Some("int main()")
        );
    }
}
