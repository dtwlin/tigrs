// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Lazy syntax highlighting and theme engine using `syntect` + `two-face`.
//!
//! Maintains 0 MB memory cost at rest.
//! Syntax sets (200+ languages) and themes (25+ dark/light palettes) are
//! initialized strictly on first use via `LazyLock`.

use crate::Color;
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;
use syntect::highlighting::{
    FontStyle, HighlightIterator, HighlightState, Highlighter, Theme, ThemeSet,
};
use syntect::parsing::{ParseState, ScopeStack, SyntaxSet};
use syntect::util::as_24_bit_terminal_escaped;

static CORE_SYNTAX_SET: LazyLock<SyntaxSet> = LazyLock::new(SyntaxSet::load_defaults_newlines);
static SYNTAX_SET: LazyLock<SyntaxSet> = LazyLock::new(two_face::syntax::extra_newlines);
static LAZY_EXTRA_THEMES: LazyLock<two_face::theme::EmbeddedLazyThemeSet> =
    LazyLock::new(two_face::theme::extra);
static LAZY_THEME_INDEX: LazyLock<HashMap<String, two_face::theme::EmbeddedThemeName>> =
    LazyLock::new(|| {
        let mut index = HashMap::new();
        for &theme_name in two_face::theme::EmbeddedLazyThemeSet::theme_names() {
            index.insert(normalize_theme_key(theme_name.as_name()), theme_name);
        }
        for (alias, target) in THEME_ALIASES {
            if let Some(&embedded) = index.get(&normalize_theme_key(target)) {
                index.entry((*alias).to_string()).or_insert(embedded);
            }
        }
        index
    });
static THEME_SET: LazyLock<ThemeSet> = LazyLock::new(|| {
    let mut ts: ThemeSet = two_face::theme::extra().into();
    let defaults = ThemeSet::load_defaults();
    for (name, theme) in defaults.themes {
        ts.themes.entry(name).or_insert(theme);
    }
    ts
});
static THEME_INDEX: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let ts = &*THEME_SET;
    let mut index: HashMap<String, &'static str> = ts
        .themes
        .keys()
        .map(|k| (normalize_theme_key(k), k.as_str()))
        .collect();
    // Aliases never shadow a real theme of the same normalized name.
    for (alias, target) in THEME_ALIASES {
        if let Some((canonical, _)) = ts.themes.get_key_value(*target) {
            index.entry((*alias).to_string()).or_insert(canonical);
        }
    }
    index
});

/// Popular user-friendly aliases mapped to canonical `syntect` theme names.
const THEME_ALIASES: &[(&str, &str)] = &[
    ("monokai", "Monokai Extended"),
    ("gruvbox", "gruvbox-dark"),
    ("solarized", "Solarized (dark)"),
    ("onehalf", "OneHalfDark"),
    ("onehalfdark", "OneHalfDark"),
    ("vscode", "DarkNeon"),
    ("vscodedark", "DarkNeon"),
    ("visualstudiodark", "DarkNeon"),
    ("githubdark", "TwoDark"),
    ("catppuccin", "Catppuccin Mocha"),
    ("catppuccinmocha", "Catppuccin Mocha"),
];

/// Maximum line count to run full syntax highlighting on a single file.
/// Larger files fall back to plain text for instant rendering and bounded memory.
pub const MAX_HIGHLIGHT_LINES: usize = 10_000;

/// Maximum byte length of a single line (excluding trailing `\r`/`\n`) to highlight.
/// Longer lines (such as minified bundles) are returned unhighlighted without growing
/// the internal line buffer or advancing `syntect` parser state.
pub const MAX_HIGHLIGHT_LINE_BYTES: usize = 16_384;

/// Initial number of lines eagerly highlighted when opening a blob or blame view.
pub const INITIAL_HIGHLIGHT_LINES: usize = 128;

/// Maximum number of additional lines highlighted synchronously within a single
/// render frame by [`LazySyntaxCache`]. Large jumps (e.g., `G` on a 9,000-line
/// file) highlight incrementally across frames without stalling UI input.
pub const DEFAULT_HIGHLIGHT_FRAME_BUDGET: usize = 1_024;

/// Maximum cumulative diff lines across an entire `CommitDiff` to highlight eagerly with `syntect`.
/// Prevents multi-file diffs (e.g. 60+ modified files totaling 30,000+ lines) from stalling
/// on single-threaded regex highlighting while keeping typical multi-file commits fully highlighted.
pub const MAX_DIFF_HIGHLIGHT_TOTAL_LINES: usize = 2_500;

/// Maximum cumulative diff lines across an entire `CommitDiff` to run intra-line word diff on.
pub const MAX_DIFF_WORD_DIFF_TOTAL_LINES: usize = 1_000;

/// Default syntax theme name.
pub const DEFAULT_SYNTAX_THEME: &str = "Dracula";

/// A styled character range produced by the syntax highlighter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxSpan {
    /// Start character index (0-based, relative to line text).
    pub start: u32,
    /// End character index (exclusive, relative to line text).
    pub end: u32,
    /// Syntax token foreground color.
    pub fg: Color,
    /// Optional bold modifier from syntax scope.
    pub bold: bool,
    /// Optional italic modifier from syntax scope.
    pub italic: bool,
}

/// Returns the lazily initialized `SyntaxSet` containing 200+ language grammars.
pub fn syntax_set() -> &'static SyntaxSet {
    &SYNTAX_SET
}

/// Returns the lazily initialized `ThemeSet` combining `two-face` extra themes and `syntect` defaults.
pub fn theme_set() -> &'static ThemeSet {
    &THEME_SET
}

fn normalize_theme_key(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns the lazily built index mapping normalized theme names and aliases to
/// canonical theme names.
///
/// Built once on first lookup so that fuzzy resolution is O(1) instead of
/// re-normalizing every one of the ~30 catalog entries on each call.
fn theme_index() -> &'static HashMap<String, &'static str> {
    &THEME_INDEX
}

/// Resolves a theme name (exact, case-insensitive, or popular alias) to its canonical name and `Theme`.
#[must_use]
pub fn resolve_theme(name: &str) -> Option<(&'static str, &'static Theme)> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(&embedded) = LAZY_THEME_INDEX.get(&normalize_theme_key(trimmed)) {
        return Some((embedded.as_name(), LAZY_EXTRA_THEMES.get(embedded)));
    }
    let ts = theme_set();
    if let Some((k, v)) = ts.themes.get_key_value(trimmed) {
        return Some((k.as_str(), v));
    }
    let canonical = *theme_index().get(&normalize_theme_key(trimmed))?;
    let (k, v) = ts.themes.get_key_value(canonical)?;
    Some((k.as_str(), v))
}

/// Returns all available theme names sorted alphabetically.
#[must_use]
pub fn available_theme_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = theme_set().themes.keys().map(String::as_str).collect();
    names.sort_unstable_by_key(|a| a.to_ascii_lowercase());
    names
}

/// Returns the canonical theme name for `name`, or `DEFAULT_SYNTAX_THEME` if unrecognized.
#[must_use]
pub fn canonical_theme_name(name: &str) -> &'static str {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case(DEFAULT_SYNTAX_THEME) {
        return DEFAULT_SYNTAX_THEME;
    }
    if !trimmed.is_empty()
        && let Some(&embedded) = LAZY_THEME_INDEX.get(&normalize_theme_key(trimmed))
    {
        return embedded.as_name();
    }
    resolve_theme(name).map_or(DEFAULT_SYNTAX_THEME, |(k, _)| k)
}

/// Returns the next theme name in the catalog after `current`.
#[must_use]
pub fn next_theme_name(current: &str) -> &'static str {
    let names = available_theme_names();
    if names.is_empty() {
        return DEFAULT_SYNTAX_THEME;
    }
    let canonical = canonical_theme_name(current);
    let idx = names.iter().position(|&n| n == canonical).unwrap_or(0);
    names[(idx + 1) % names.len()]
}

/// Gets the default theme ("Dracula" or fallback).
pub fn default_theme() -> &'static Theme {
    LAZY_EXTRA_THEMES.get(two_face::theme::EmbeddedThemeName::Dracula)
}

/// Gets the theme matching `name` or falls back to `default_theme()`.
pub fn get_theme(name: &str) -> &'static Theme {
    if name.trim().eq_ignore_ascii_case(DEFAULT_SYNTAX_THEME) {
        return default_theme();
    }
    resolve_theme(name).map_or_else(default_theme, |(_, t)| t)
}

fn find_syntax_and_set(
    path: &str,
) -> Option<(
    &'static syntect::parsing::SyntaxReference,
    &'static SyntaxSet,
)> {
    let ext_opt = Path::new(path).extension().and_then(|ext| ext.to_str());
    let name_opt = Path::new(path).file_name().and_then(|name| name.to_str());
    let core = &*CORE_SYNTAX_SET;
    let core_ext = match ext_opt {
        Some(ext) if ext.eq_ignore_ascii_case("h") => Some("c"),
        other => other,
    };
    if let Some(syntax) = core_ext
        .and_then(|ext| core.find_syntax_by_extension(ext))
        .or_else(|| name_opt.and_then(|name| core.find_syntax_by_token(name)))
        && !std::ptr::eq(syntax, core.find_syntax_plain_text())
    {
        return Some((syntax, core));
    }
    let extra = syntax_set();
    let syntax = ext_opt
        .and_then(|ext| extra.find_syntax_by_extension(ext))
        .or_else(|| name_opt.and_then(|name| extra.find_syntax_by_token(name)))?;
    if std::ptr::eq(syntax, extra.find_syntax_plain_text()) {
        return None;
    }
    Some((syntax, extra))
}

fn find_core_diff_syntax(
    path: &str,
) -> Option<(
    &'static syntect::parsing::SyntaxReference,
    &'static SyntaxSet,
)> {
    let ext_opt = Path::new(path).extension().and_then(|ext| ext.to_str());
    let name_opt = Path::new(path).file_name().and_then(|name| name.to_str());
    if let Some(ext) = ext_opt {
        let lower = ext.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "md" | "markdown" | "adoc" | "asciidoc" | "rst" | "org" | "txt" | "text"
        ) {
            return None;
        }
    }
    let mapped_ext = ext_opt.map(|ext| match ext.to_ascii_lowercase().as_str() {
        "h" => "c",
        "toml" | "ini" | "cfg" | "conf" => "yaml",
        "ts" | "tsx" | "mts" | "cts" | "jsx" | "mjs" | "cjs" => "js",
        "kt" | "kts" => "scala",
        "swift" | "zig" => "rs",
        _ => ext,
    });
    let core = &*CORE_SYNTAX_SET;
    let syntax = mapped_ext
        .and_then(|ext| core.find_syntax_by_extension(ext))
        .or_else(|| name_opt.and_then(|name| core.find_syntax_by_token(name)))?;
    if std::ptr::eq(syntax, core.find_syntax_plain_text()) {
        return None;
    }
    Some((syntax, core))
}

/// Strips at most a single trailing `\r\n` or `\n` line ending.
///
/// Using a single-ending strip instead of `trim_end_matches` prevents an unbounded flood
/// of trailing `\r`/`\n` bytes from bypassing [`MAX_HIGHLIGHT_LINE_BYTES`].
#[inline]
fn strip_single_line_ending(line: &str) -> &str {
    line.strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line)
}

/// Context for incremental, streaming syntax highlighting across sequential lines.
pub struct IncrementalHighlighter {
    theme: &'static Theme,
    highlighter: Highlighter<'static>,
    parse_state: ParseState,
    highlight_state: HighlightState,
    syntax_set: &'static SyntaxSet,
    line_buf: String,
}

impl Clone for IncrementalHighlighter {
    fn clone(&self) -> Self {
        Self {
            theme: self.theme,
            highlighter: Highlighter::new(self.theme),
            parse_state: self.parse_state.clone(),
            highlight_state: self.highlight_state.clone(),
            syntax_set: self.syntax_set,
            line_buf: String::new(),
        }
    }
}

impl std::fmt::Debug for IncrementalHighlighter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncrementalHighlighter").finish()
    }
}

impl IncrementalHighlighter {
    fn from_syntax_and_theme(
        syntax: &'static syntect::parsing::SyntaxReference,
        syntax_set: &'static SyntaxSet,
        theme: &'static Theme,
    ) -> Self {
        let highlighter = Highlighter::new(theme);
        let parse_state = ParseState::new(syntax);
        let highlight_state = HighlightState::new(&highlighter, ScopeStack::new());
        Self {
            theme,
            highlighter,
            parse_state,
            highlight_state,
            syntax_set,
            line_buf: String::new(),
        }
    }

    /// Creates a new incremental highlighter for the specified file path using the default theme.
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self::with_theme(path, DEFAULT_SYNTAX_THEME)
    }

    /// Creates a new incremental highlighter for the specified file path and theme name.
    #[must_use]
    pub fn with_theme(path: &str, theme_name: &str) -> Self {
        let theme = get_theme(theme_name);
        let (syntax, ss) = find_syntax_and_set(path).unwrap_or_else(|| {
            let core = &*CORE_SYNTAX_SET;
            (core.find_syntax_plain_text(), core)
        });
        Self::from_syntax_and_theme(syntax, ss, theme)
    }

    /// Creates a new incremental highlighter for diff views if `path` matches a supported language grammar.
    ///
    /// Uses `CORE_SYNTAX_SET` with lightweight extension aliases so diff rendering avoids
    /// deserializing the 200+ grammar `two-face` catalog or compiling multi-embedded prose grammars.
    #[must_use]
    pub fn with_theme_if_supported(path: &str, theme_name: &str) -> Option<Self> {
        let (syntax, ss) = find_core_diff_syntax(path)?;
        let theme = get_theme(theme_name);
        Some(Self::from_syntax_and_theme(syntax, ss, theme))
    }

    fn prepare_line_buf(&mut self, trimmed: &str) {
        self.line_buf.clear();
        let needed = trimmed.len() + 1;
        if self.line_buf.capacity() < needed {
            let target = self
                .line_buf
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(MAX_HIGHLIGHT_LINE_BYTES + 1);
            self.line_buf.reserve_exact(target);
        }
        self.line_buf.push_str(trimmed);
        self.line_buf.push('\n');
    }

    /// Highlights the next line in the sequence, returning structured `SyntaxSpan` tokens.
    pub fn highlight_line_spans(&mut self, line: &str) -> Vec<SyntaxSpan> {
        let trimmed = strip_single_line_ending(line);
        if trimmed.len() > MAX_HIGHLIGHT_LINE_BYTES || line.len() > MAX_HIGHLIGHT_LINE_BYTES + 2 {
            return Vec::new();
        }
        let line_str: &str = if line.ends_with('\n') && line.len() <= trimmed.len() + 2 {
            line
        } else {
            self.prepare_line_buf(trimmed);
            &self.line_buf
        };

        let Ok(ops) = self.parse_state.parse_line(line_str, self.syntax_set) else {
            return Vec::new();
        };

        let mut spans = Vec::new();
        let mut char_offset: u32 = 0;
        for (style, piece) in HighlightIterator::new(
            &mut self.highlight_state,
            &ops[..],
            line_str,
            &self.highlighter,
        ) {
            let piece_trimmed = piece.trim_end_matches(['\r', '\n']);
            let char_len = piece_trimmed.chars().count() as u32;
            if char_len > 0 {
                let fg = Color::Rgb(style.foreground.r, style.foreground.g, style.foreground.b);
                let bold = style.font_style.contains(FontStyle::BOLD);
                let italic = style.font_style.contains(FontStyle::ITALIC);
                spans.push(SyntaxSpan {
                    start: char_offset,
                    end: char_offset + char_len,
                    fg,
                    bold,
                    italic,
                });
                char_offset += char_len;
            }
        }
        spans
    }

    /// Highlights the next line in the sequence, preserving parser state and returning ANSI escaped string.
    pub fn highlight_next(&mut self, line: &str) -> String {
        let trimmed = strip_single_line_ending(line);
        if trimmed.len() > MAX_HIGHLIGHT_LINE_BYTES || line.len() > MAX_HIGHLIGHT_LINE_BYTES + 2 {
            return trimmed.to_string();
        }
        let line_str: &str = if line.ends_with('\n') && line.len() <= trimmed.len() + 2 {
            line
        } else {
            self.prepare_line_buf(trimmed);
            &self.line_buf
        };

        let Ok(ops) = self.parse_state.parse_line(line_str, self.syntax_set) else {
            return line.to_string();
        };
        let ranges: Vec<_> = HighlightIterator::new(
            &mut self.highlight_state,
            &ops[..],
            line_str,
            &self.highlighter,
        )
        .collect();
        let mut escaped = as_24_bit_terminal_escaped(&ranges[..], false);
        if escaped.ends_with('\n') {
            escaped.pop();
            if escaped.ends_with('\r') {
                escaped.pop();
            }
        }
        escaped.push_str("\x1b[0m");
        escaped
    }
}

#[derive(Debug, Default)]
struct LazySyntaxCacheInner {
    highlighter: Option<IncrementalHighlighter>,
    spans: Vec<Vec<SyntaxSpan>>,
    pending_target: usize,
}

/// Shared lazy, frame-budgeted syntax-span cache used by `BlobView` and `BlameView`.
///
/// Stores structured [`SyntaxSpan`] runs (`Vec<Vec<SyntaxSpan>>`) rather than
/// pre-baked ANSI escape strings, allowing the [`crate::canvas::Canvas`] renderer
/// to paint syntax tokens directly with full grapheme, tab, and color-profile support.
#[derive(Debug, Default)]
pub struct LazySyntaxCache {
    inner: std::sync::Mutex<LazySyntaxCacheInner>,
}

impl LazySyntaxCache {
    /// Creates an empty, inactive syntax cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Re-initializes the highlighter for `path` and `theme_name`, eagerly
    /// highlighting up to `initial_target` lines (bounded by `total_lines`).
    #[allow(clippy::too_many_arguments)]
    pub fn refresh<'a>(
        &self,
        path: &str,
        theme_name: &str,
        enabled: bool,
        is_binary: bool,
        total_lines: usize,
        initial_target: usize,
        mut line_at: impl FnMut(usize) -> &'a str,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !enabled || is_binary || total_lines == 0 || total_lines > MAX_HIGHLIGHT_LINES {
            guard.highlighter = None;
            guard.spans.clear();
            guard.pending_target = 0;
            return;
        }

        let mut inc = IncrementalHighlighter::with_theme(path, theme_name);
        let target = initial_target.min(total_lines);
        let eager = target.min(DEFAULT_HIGHLIGHT_FRAME_BUDGET);
        let mut spans = Vec::with_capacity(total_lines);
        for idx in 0..eager {
            spans.push(inc.highlight_line_spans(line_at(idx)));
        }
        guard.highlighter = if eager < total_lines { Some(inc) } else { None };
        guard.spans = spans;
        guard.pending_target = if eager < target { target } else { 0 };
    }

    /// Advances syntax highlighting toward `target_line` (exclusive count, i.e.
    /// ensures indices `0..target_line` are populated), highlighting at most
    /// `max_lines_this_frame` new lines in this call.
    pub fn ensure_highlighted_budgeted<'a>(
        &self,
        target_line: usize,
        total_lines: usize,
        max_lines_this_frame: usize,
        mut line_at: impl FnMut(usize) -> &'a str,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target = target_line.min(total_lines);
        let current = guard.spans.len();
        if current >= target {
            guard.pending_target = 0;
            return;
        }
        let Some(mut highlighter) = guard.highlighter.take() else {
            guard.pending_target = 0;
            return;
        };

        let budget = max_lines_this_frame.max(1);
        let stop = target.min(current.saturating_add(budget));
        for idx in current..stop {
            guard
                .spans
                .push(highlighter.highlight_line_spans(line_at(idx)));
        }

        if guard.spans.len() >= total_lines {
            guard.highlighter = None;
            guard.pending_target = 0;
        } else {
            guard.highlighter = Some(highlighter);
            guard.pending_target = if guard.spans.len() < target {
                target
            } else {
                0
            };
        }
    }

    /// Advances syntax highlighting using [`DEFAULT_HIGHLIGHT_FRAME_BUDGET`].
    pub fn ensure_highlighted<'a>(
        &self,
        target_line: usize,
        total_lines: usize,
        line_at: impl FnMut(usize) -> &'a str,
    ) {
        self.ensure_highlighted_budgeted(
            target_line,
            total_lines,
            DEFAULT_HIGHLIGHT_FRAME_BUDGET,
            line_at,
        );
    }

    /// Clears any pending follow-up target (e.g., when highlighting is disabled
    /// or the viewport has zero visible body rows).
    pub fn clear_pending(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending_target = 0;
    }

    /// Returns `true` if a budgeted frame stopped short of the visible target
    /// and a follow-up render frame should continue advancing syntax spans.
    #[must_use]
    pub fn has_pending_work(&self) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.highlighter.is_some() && guard.pending_target > guard.spans.len()
    }

    /// Returns the number of lines currently highlighted in this cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .spans
            .len()
    }

    /// Returns `true` if no lines are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Runs `f` while holding a single lock guard over all cached line spans.
    pub fn with_spans<R>(&self, f: impl FnOnce(&[Vec<SyntaxSpan>]) -> R) -> R {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard.spans)
    }
}

/// Highlights lines of source code for the given file path using the default theme.
///
/// Returns ANSI `TrueColor` escaped strings per line.
/// If `lines.len() > MAX_HIGHLIGHT_LINES` or if syntax cannot be determined,
/// lines are returned unhighlighted.
pub fn highlight_code(path: &str, lines: &[String]) -> Vec<String> {
    highlight_code_with_theme(path, lines, DEFAULT_SYNTAX_THEME)
}

/// Highlights lines of source code for the given file path and theme name.
pub fn highlight_code_with_theme(path: &str, lines: &[String], theme_name: &str) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }

    if lines.len() > MAX_HIGHLIGHT_LINES {
        return lines.to_vec();
    }

    let mut inc = IncrementalHighlighter::with_theme(path, theme_name);
    let mut out_lines = Vec::with_capacity(lines.len());
    for line in lines {
        out_lines.push(inc.highlight_next(line));
    }
    out_lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_highlight_rust_code() {
        let code = vec![
            "fn main() {".to_string(),
            "    let x: u32 = 42;".to_string(),
            "}".to_string(),
        ];
        let highlighted = highlight_code("test.rs", &code);
        assert_eq!(highlighted.len(), 3);
        // Ensure ANSI escape sequences are present
        assert!(highlighted[0].contains("\x1b[38;2;"));
    }

    #[test]
    fn test_highlight_plain_text_fallback() {
        let code = vec!["just plain text".to_string()];
        let highlighted = highlight_code("test.unknown_extension_xyz", &code);
        assert_eq!(highlighted.len(), 1);
    }

    #[test]
    fn test_highlight_empty_and_special_languages() {
        // Empty lines
        let empty: Vec<String> = vec![];
        assert!(highlight_code("test.rs", &empty).is_empty());

        let blank_line = vec![String::new()];
        let res = highlight_code("test.rs", &blank_line);
        assert_eq!(res.len(), 1);

        // Python and C
        let py_code = vec!["def hello(): pass".to_string()];
        let py_hl = highlight_code("script.py", &py_code);
        assert_eq!(py_hl.len(), 1);

        let c_code = vec!["int main(void) { return 0; }".to_string()];
        let c_hl = highlight_code("main.c", &c_code);
        assert_eq!(c_hl.len(), 1);

        // Modern languages supported via two-face (TOML, TypeScript, Dockerfile)
        let toml_code = vec!["[package]\nname = \"tigrs\"".to_string()];
        let toml_hl = highlight_code("Cargo.toml", &toml_code);
        assert!(toml_hl[0].contains("\x1b[38;2;"));

        let ts_code = vec!["const greeting: string = 'hello';".to_string()];
        let ts_hl = highlight_code("app.ts", &ts_code);
        assert!(ts_hl[0].contains("\x1b[38;2;"));
    }

    #[test]
    fn test_theme_resolution_and_cycling() {
        let themes = available_theme_names();
        assert!(
            themes.len() >= 25,
            "Expected at least 25 themes from two-face + syntect, got {}",
            themes.len()
        );

        // Fuzzy, case-insensitive, and alias matching
        assert_eq!(resolve_theme("dracula").map(|(k, _)| k), Some("Dracula"));
        assert_eq!(resolve_theme("nord").map(|(k, _)| k), Some("Nord"));
        assert_eq!(
            resolve_theme("monokai").map(|(k, _)| k),
            Some("Monokai Extended")
        );
        assert_eq!(
            resolve_theme("SOLARIZED DARK").map(|(k, _)| k),
            Some("Solarized (dark)")
        );
        assert_eq!(resolve_theme("nonexistent_theme_xyz"), None);

        // Theme cycling wraps around cleanly
        let first = themes[0];
        let second = next_theme_name(first);
        assert_eq!(second, themes[1]);
        let last = themes[themes.len() - 1];
        assert_eq!(next_theme_name(last), first);
    }

    #[test]
    fn test_highlight_line_spans_tokenizer() {
        let mut inc = IncrementalHighlighter::with_theme("src/main.rs", "Dracula");
        assert!(format!("{inc:?}").contains("IncrementalHighlighter"));
        let spans = inc.highlight_line_spans("pub fn compute(x: usize) -> bool { true }");
        assert!(
            !spans.is_empty(),
            "SyntaxLineHighlighter must produce non-empty SyntaxSpan tokens"
        );
        assert_eq!(spans[0].start, 0);
        assert!(spans.last().unwrap().end > 0);

        // Empty line returns empty spans
        let mut plain_inc = IncrementalHighlighter::with_theme("notes.unknownext", "Dracula");
        assert!(plain_inc.highlight_line_spans("").is_empty());
        assert_eq!(plain_inc.highlight_line_spans("plain text line").len(), 1);
    }

    #[test]
    fn test_all_theme_aliases_and_fallbacks() {
        assert_eq!(resolve_theme(""), None);
        assert_eq!(resolve_theme("   "), None);
        assert_eq!(
            resolve_theme("gruvbox").map(|(k, _)| k),
            Some("gruvbox-dark")
        );
        assert_eq!(
            resolve_theme("solarized").map(|(k, _)| k),
            Some("Solarized (dark)")
        );
        assert_eq!(
            resolve_theme("onehalf").map(|(k, _)| k),
            Some("OneHalfDark")
        );
        assert_eq!(
            resolve_theme("onehalfdark").map(|(k, _)| k),
            Some("OneHalfDark")
        );
        assert_eq!(resolve_theme("vscode").map(|(k, _)| k), Some("DarkNeon"));
        assert_eq!(
            resolve_theme("vscodedark").map(|(k, _)| k),
            Some("DarkNeon")
        );
        assert_eq!(
            resolve_theme("Visual Studio Dark+").map(|(k, _)| k),
            Some("DarkNeon")
        );
        assert_eq!(resolve_theme("githubdark").map(|(k, _)| k), Some("TwoDark"));
        assert_eq!(
            resolve_theme("catppuccin").map(|(k, _)| k),
            Some("Catppuccin Mocha")
        );
        assert_eq!(
            resolve_theme("catppuccinmocha").map(|(k, _)| k),
            Some("Catppuccin Mocha")
        );

        // Fallback functions
        assert_eq!(
            canonical_theme_name("nonexistent_theme_xyz"),
            DEFAULT_SYNTAX_THEME
        );
        let def = default_theme();
        let fallback = get_theme("nonexistent_theme_xyz");
        assert_eq!(def.name, fallback.name);

        // Every configured alias must resolve to its declared target theme
        for &(alias, target) in THEME_ALIASES {
            assert_eq!(
                resolve_theme(alias).map(|(k, _)| k),
                Some(target),
                "Theme alias `{alias}` failed to resolve to `{target}`"
            );
        }

        // Every built-in UI theme's paired syntax theme must exist without falling back
        for &ui_theme in tigrs_core::UiThemeId::ALL {
            let paired = ui_theme.paired_syntax_theme();
            assert_eq!(
                resolve_theme(paired).map(|(k, _)| k),
                Some(paired),
                "UiThemeId::{ui_theme:?} paired syntax theme `{paired}` does not exist"
            );
        }
    }

    #[test]
    fn test_highlight_large_file_skips_highlighting() {
        // Files exceeding MAX_HIGHLIGHT_LINES return unhighlighted clone immediately
        let huge: Vec<String> = vec!["let a = 1;".to_string(); MAX_HIGHLIGHT_LINES + 1];
        let huge_out = highlight_code("main.rs", &huge);
        assert_eq!(huge_out.len(), MAX_HIGHLIGHT_LINES + 1);
        assert_eq!(huge_out[0], "let a = 1;");
    }

    #[test]
    fn test_cpp_macro_function_and_lambda_highlighting() {
        let mut hl =
            IncrementalHighlighter::with_theme_if_supported("src/main.cc", DEFAULT_SYNTAX_THEME)
                .expect("C++ syntax highlighter should be supported");
        let lines = [
            "DEFINE_TEST_GROUP(crypto_suite, nullptr, nullptr);",
            "",
            "DEFINE_TEST_CASE(crypto_suite, verify_signature_flow) {",
            "  VerifyHelper([&]() {",
            "    const std::span<const uint8_t> digest(kTestVector);",
            "    EXPECT_OK(RunVerify(digest), \"verification failed\");",
            "  });",
            "}",
            "",
            "DEFINE_TEST_CASE(crypto_suite, reject_corrupted_digest) {",
            "  uint8_t buf[32] = {0};",
            "  buf[0] ^= 0xff;",
            "  EXPECT_EQ(RunVerify(buf), -EINVAL);",
            "}",
        ];

        for line in lines {
            let spans = hl.highlight_line_spans(line);
            if !line.is_empty() {
                assert!(
                    !spans.is_empty(),
                    "Expected non-empty syntax spans for C++ line: {line}"
                );
            }
        }
    }

    #[test]
    fn test_lazy_syntax_cache_frame_budget_and_convergence() {
        let lines: Vec<String> = (0..3_000)
            .map(|i| format!("fn item_{i}() -> usize {{ {i} + 1 }}"))
            .collect();
        let cache = LazySyntaxCache::new();
        cache.refresh(
            "src/lib.rs",
            DEFAULT_SYNTAX_THEME,
            true,
            false,
            lines.len(),
            INITIAL_HIGHLIGHT_LINES,
            |i| lines[i].as_str(),
        );
        assert_eq!(cache.len(), INITIAL_HIGHLIGHT_LINES);
        assert!(!cache.has_pending_work());

        // Jump deep into the file with an explicit per-frame budget of 256 lines.
        cache.ensure_highlighted_budgeted(2_500, lines.len(), 256, |i| lines[i].as_str());
        assert_eq!(cache.len(), INITIAL_HIGHLIGHT_LINES + 256);
        assert!(cache.has_pending_work());

        // Subsequent budgeted passes advance until target is reached.
        let mut steps = 0;
        while cache.has_pending_work() {
            cache.ensure_highlighted_budgeted(2_500, lines.len(), 512, |i| lines[i].as_str());
            steps += 1;
            assert!(steps < 20);
        }
        assert_eq!(cache.len(), 2_500);
        assert!(!cache.has_pending_work());
        cache.with_spans(|spans| {
            assert!(!spans[0].is_empty());
            assert!(!spans[2_499].is_empty());
        });

        let fresh = LazySyntaxCache::new();
        assert!(fresh.is_empty());
        let mut inc = IncrementalHighlighter::new("src/lib.rs");
        assert!(!inc.highlight_line_spans("fn hi() {}").is_empty());
    }

    #[test]
    fn test_oversized_line_does_not_grow_line_buf() {
        let mut inc = IncrementalHighlighter::with_theme("bundle.min.js", DEFAULT_SYNTAX_THEME);
        let huge = "const a = 1;".repeat(4_000); // 48,000 bytes > MAX_HIGHLIGHT_LINE_BYTES
        assert!(inc.highlight_line_spans(&huge).is_empty());
        assert_eq!(inc.line_buf.capacity(), 0);
        assert_eq!(inc.highlight_next(&huge), huge);
        assert_eq!(inc.line_buf.capacity(), 0);

        let cr_flood = format!("const a = 1;{}\n", "\r".repeat(50_000));
        let lf_flood = format!("const a = 1;{}", "\n".repeat(50_000));
        assert!(inc.highlight_line_spans(&cr_flood).is_empty());
        assert!(!inc.highlight_next(&cr_flood).contains("\x1b["));
        assert!(inc.highlight_line_spans(&lf_flood).is_empty());
        assert!(!inc.highlight_next(&lf_flood).contains("\x1b["));
        assert_eq!(inc.line_buf.capacity(), 0);

        let exact = "x".repeat(MAX_HIGHLIGHT_LINE_BYTES);
        assert!(!inc.highlight_line_spans(&exact).is_empty());
        assert!(inc.line_buf.capacity() <= MAX_HIGHLIGHT_LINE_BYTES + 2);
        let cap_after_exact = inc.line_buf.capacity();

        // Subsequent oversized lines must never grow `line_buf`.
        assert!(inc.highlight_line_spans(&huge).is_empty());
        assert_eq!(inc.line_buf.capacity(), cap_after_exact);
    }
}
