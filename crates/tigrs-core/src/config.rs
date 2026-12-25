// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Structured TOML configuration loader and runtime settings for tigrs.
//!
//! Handles:
//! - Default location: `$XDG_CONFIG_HOME/tigrs/config.toml` or `~/.config/tigrs/config.toml`.
//! - Explicit `-c/--config` path override.
//! - Flat and nested `[keybindings]` maps (`generic.q = "quit"` or `[keybindings.generic] q = "quit"`).
//! - Color declarations (`[colors] "cursor" = "white blue bold"` or `[colors."cursor"] fg = "white"`).
//! - Deserialization into typed general, view, and performance options.

use crate::error::{Result, TigError};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub use crate::config_enums::{
    AuthorFormat, CommitOrder, DateFormat, DiffContextLines, DiffHintsMode, DiffIndicator,
    DiffLayout, DiffPresentation, GraphDisplay, HorizontalScrollStep, IgnoreCaseMode, IgnoreSpace,
    Language, LineGraphics, MainAuthorColor, MainSpotlight, MemoryProfile, SplitSize, UiThemeId,
    VerticalSplitMode, WordDiffPairing,
};

/// Custom regex subject-highlighting rule (`[[main.subject-rules]]`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MainSubjectRuleConfig {
    /// Regular expression pattern matched against commit subjects.
    pub pattern: String,
    /// Foreground color name or `#rrggbb` hex string.
    pub fg: String,
    /// Render matching subjects in bold.
    pub bold: bool,
    /// Render matching subjects dimmed.
    pub dim: bool,
    /// Render matching subjects in italic.
    pub italic: bool,
    /// Render matching subjects underlined.
    pub underline: bool,
}

/// Default number of lines scrolled per mouse wheel notch.
pub const DEFAULT_MOUSE_SCROLL: u16 = 3;
/// Minimum allowed value for `general.mouse_scroll`.
pub const MIN_MOUSE_SCROLL: u16 = 1;
/// Maximum allowed value for `general.mouse_scroll`.
pub const MAX_MOUSE_SCROLL: u16 = 20;

/// Primary configuration structure deserialized from `config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// General UI, scrolling, and history settings.
    pub general: GeneralConfig,
    /// View layout and commit order settings.
    pub view: ViewConfig,
    /// Performance and memory-for-speed caching settings.
    pub performance: PerformanceConfig,
    /// Keybindings mapping `scope.key` to an action string.
    pub keybindings: IndexMap<String, String>,
    /// Color customizations mapping area names to color definitions.
    pub colors: IndexMap<String, ColorSpec>,
    /// Per-author color overrides (`[colors.authors]` mapping author name/email/`"*"` to color string).
    pub author_colors: IndexMap<String, String>,
    /// Custom main-view subject highlighting rules (`[[main.subject-rules]]`).
    pub main_subject_rules: Vec<MainSubjectRuleConfig>,
    /// File path from which this configuration was loaded (e.g. via `--config`), if any.
    #[serde(skip)]
    pub loaded_path: Option<PathBuf>,
    /// Explicit CLI read-only override (`--read-only` = `Some(true)`, `--update-mode` = `Some(false)`).
    #[serde(skip)]
    pub cli_read_only_override: Option<bool>,
    /// On-disk `general.read_only` value captured before applying a CLI `--read-only` /
    /// `--update-mode` override, so saving unrelated options does not leak the CLI flag.
    #[serde(skip)]
    pub persisted_read_only: Option<bool>,
    /// Explicit CLI mouse override (`--mouse` = `Some(true)`, `--no-mouse` = `Some(false)`).
    #[serde(skip)]
    pub cli_mouse_override: Option<bool>,
    /// On-disk `general.mouse` value captured before applying a CLI `--mouse` / `--no-mouse`
    /// override, so saving unrelated options does not leak the CLI flag.
    #[serde(skip)]
    pub persisted_mouse: Option<bool>,
    /// Non-fatal warnings recorded during lenient config parsing (e.g., unknown `general.language`).
    #[serde(skip)]
    pub startup_warnings: Vec<String>,
    /// Default config file path whose startup read/parse failed, blocking accidental destructive
    /// overwrites on save until the user fixes and `:source`s it (or saves to another path).
    #[serde(skip)]
    pub load_failed_path: Option<PathBuf>,
}

/// Performance tuning and memory-for-speed cache profile (`[performance]` table).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PerformanceConfig {
    /// Memory profile controlling cache budgets, revwalk chunking, and prefetch window (`"greedy"` by default).
    pub memory_profile: MemoryProfile,
}

/// General editor and terminal configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    /// Spaces per tab indentation.
    pub tab_size: usize,
    /// Search case sensitivity: `no`/`false`, `yes`/`true`, or `smart-case`/`auto`.
    pub ignore_case: IgnoreCaseMode,
    /// Mouse click and scroll support (`true` by default).
    pub mouse: bool,
    /// Lines scrolled per vertical mouse wheel notch (`1..=20`, default `3`).
    pub mouse_scroll: u16,
    /// Wrap-around search when reaching buffer boundaries.
    pub wrap_search: bool,
    /// Line graphics drawing mode.
    pub line_graphics: LineGraphics,
    /// Horizontal scroll step (columns or percentage).
    pub horizontal_scroll: HorizontalScrollStep,
    /// Split view orientation: `"auto"`, `"horizontal"`, or `"vertical"` (or boolean `true`/`false`).
    pub vertical_split: VerticalSplitMode,
    /// Percentage or line height allocated to split child views.
    pub split_view_height: SplitSize,
    /// Percentage or column width allocated to vertical split child views.
    pub split_view_width: SplitSize,
    /// Pass line numbers to `$EDITOR`.
    pub editor_line_number: bool,
    /// Maximum history entries retained across sessions.
    pub history_size: usize,
    /// Prevent any repository state mutations (`false` by default; enable with `--read-only`).
    pub read_only: bool,
    /// UI display language (`"auto"` by default; changes take effect after restart).
    pub language: Language,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            tab_size: 8,
            ignore_case: IgnoreCaseMode::default(),
            mouse: true,
            mouse_scroll: DEFAULT_MOUSE_SCROLL,
            wrap_search: true,
            line_graphics: LineGraphics::default(),
            horizontal_scroll: HorizontalScrollStep::Percent(50),
            vertical_split: VerticalSplitMode::default(),
            split_view_height: SplitSize::Percent(67),
            split_view_width: SplitSize::Percent(50),
            editor_line_number: true,
            history_size: crate::history::DEFAULT_HISTORY_SIZE,
            read_only: false,
            language: Language::default(),
        }
    }
}

fn deserialize_string_or_scalar<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;
    struct StringOrScalarVisitor;
    impl de::Visitor<'_> for StringOrScalarVisitor {
        type Value = String;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a string, integer, float, or boolean")
        }
        fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_string())
        }
    }
    deserializer.deserialize_any(StringOrScalarVisitor)
}

/// View-specific display preferences.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewConfig {
    /// Display source file line numbers on hunk lines and header row numbers (`line_number` / `number` / `nu`).
    #[serde(alias = "number", alias = "nu", alias = "lineno")]
    pub line_number: bool,
    /// Commit order in the main log view.
    pub commit_order: CommitOrder,
    /// Diff indicator sign mode. Accepts a TOML boolean as well as a string.
    pub diff_indicator: DiffIndicator,
    /// Ignore whitespace differences in diff view.
    pub ignore_space: IgnoreSpace,
    /// Automatically show uncommitted working tree changes in main view.
    pub show_changes: bool,
    /// Show untracked files in status view.
    pub show_untracked: bool,
    /// Show untracked directory entries in the status view.
    pub status_show_untracked_dirs: bool,
    /// Diff presentation style.
    pub diff_presentation: DiffPresentation,
    /// Diff layout mode.
    pub diff_layout: DiffLayout,
    /// Number of diff context lines (`3`, `0..N`, or `"full"`).
    pub diff_context: DiffContextLines,
    /// Word diff intra-line highlighting enabled.
    pub word_diff: bool,
    /// Word diff line pairing algorithm.
    pub word_diff_pairing: WordDiffPairing,
    /// Minimum terminal width required for side-by-side view.
    pub side_by_side_min_width: u16,
    /// External diff formatter command string (optional).
    pub diff_formatter: String,
    /// Maximum line count for full-file diff context expansion.
    pub diff_context_full_max_lines: usize,
    /// Code syntax highlighting enabled in diff, blob, and blame views.
    pub syntax_highlighting: bool,
    /// Syntax highlighting color theme name (e.g. "Dracula", "Nord", "Monokai Extended").
    #[serde(alias = "syntax-theme")]
    pub syntax_theme: String,
    /// Tracks whether `view.syntax_theme` was explicitly set in config/UI rather than implied by `Default`.
    #[serde(skip)]
    pub syntax_theme_explicit: bool,
    /// UI view color theme across Adaptive, Dark, Light, and High-Contrast families.
    pub ui_theme: UiThemeId,
    /// Date column format (`relative`, `short`, `iso`, `no`).
    pub date: DateFormat,
    /// Author column format (`full`, `abbreviated`, `email`, `no`).
    pub author: AuthorFormat,
    /// Show committer column in main view.
    pub committer: bool,
    /// Commit graph rendering mode (`auto`, `v2`, `no`).
    pub commit_title_graph: GraphDisplay,
    /// File name display mode ("always", "auto", "no").
    #[serde(
        deserialize_with = "deserialize_string_or_scalar",
        default = "default_file_name_mode"
    )]
    pub file_name: String,
    /// File size display mode ("default", "units", "no").
    #[serde(
        deserialize_with = "deserialize_string_or_scalar",
        default = "default_file_size_mode"
    )]
    pub file_size: String,
    /// Show branch/tag reference decorations on commit titles.
    pub commit_title_refs: bool,
    /// Show abbreviated commit ID column in main/blame views.
    pub id: bool,
    /// Enable active path filtering in main/diff views.
    pub file_filter: bool,
    /// Enable active revision filtering in main view.
    pub rev_filter: bool,
    /// Column width threshold for commit subject overflow warning (0 = disabled).
    pub commit_title_overflow: usize,
    /// Soft-wrap long lines in diff view instead of horizontal truncation (`wrap_lines` / `wrap`).
    #[serde(alias = "wrap", alias = "line_wrap")]
    pub wrap_lines: bool,
    /// Detect and highlight relocated code blocks across diff hunks and files (`color_moved`).
    #[serde(alias = "moved")]
    pub color_moved: bool,
    /// Pin an adaptive sticky file and function header when a file's banner scrolls out of view (`diff_sticky_header`).
    pub diff_sticky_header: bool,
    /// Contextual action hint chips in diff file banners (`auto`, `always`, `never`).
    pub diff_hints: DiffHintsMode,
    /// Automatically collapse files marked `linguist-generated` in `.gitattributes` (`diff_collapse_generated`).
    pub diff_collapse_generated: bool,
    /// Author identity coloring mode in main/log views (`hash`, `me`, `off`).
    pub main_author_color: MainAuthorColor,
    /// Interactive spotlight mode in main view (`off`, `author`, `ancestry`).
    pub main_spotlight: MainSpotlight,
    /// Dim non-matching rows when `main_spotlight` is active.
    pub main_spotlight_dim_others: bool,
    /// Dim commits not reachable from `HEAD` (`main_dim_unreachable`).
    pub main_dim_unreachable: bool,
    /// Color commit SHAs by upstream push/merge status (`main_push_status`).
    pub main_push_status: bool,
    /// Color the date column using a 6-bucket age heatmap (`main_date_heat`).
    pub main_date_heat: bool,
    /// Highlight semantic commit subject patterns (`fixup!`, `Revert`, `WIP`, conventional commits, `#123`).
    pub main_subject_rules: bool,
    /// Highlight the shortest unique SHA prefix in bold (`main_unique_prefix`).
    pub main_unique_prefix: bool,
    /// Dim merge commit subjects in main view (`main_dim_merges`).
    pub main_dim_merges: bool,
}

fn default_file_name_mode() -> String {
    "always".to_string()
}

fn default_file_size_mode() -> String {
    "default".to_string()
}

impl Default for ViewConfig {
    fn default() -> Self {
        Self {
            line_number: false,
            commit_order: CommitOrder::default(),
            diff_indicator: DiffIndicator::default(),
            ignore_space: IgnoreSpace::default(),
            show_changes: true,
            show_untracked: true,
            status_show_untracked_dirs: true,
            diff_presentation: DiffPresentation::default(),
            diff_layout: DiffLayout::default(),
            diff_context: DiffContextLines::default(),
            word_diff: true,
            word_diff_pairing: WordDiffPairing::default(),
            side_by_side_min_width: 80,
            diff_formatter: String::new(),
            diff_context_full_max_lines: 50_000,
            syntax_highlighting: true,
            syntax_theme: "Dracula".to_string(),
            syntax_theme_explicit: false,
            ui_theme: UiThemeId::default(),
            date: DateFormat::default(),
            author: AuthorFormat::default(),
            committer: false,
            commit_title_graph: GraphDisplay::default(),
            file_name: default_file_name_mode(),
            file_size: default_file_size_mode(),
            commit_title_refs: true,
            id: false,
            file_filter: false,
            rev_filter: false,
            commit_title_overflow: 0,
            wrap_lines: false,
            color_moved: true,
            diff_sticky_header: true,
            diff_hints: DiffHintsMode::default(),
            diff_collapse_generated: true,
            main_author_color: MainAuthorColor::default(),
            main_spotlight: MainSpotlight::default(),
            main_spotlight_dim_others: false,
            main_dim_unreachable: false,
            main_push_status: true,
            main_date_heat: true,
            main_subject_rules: true,
            main_unique_prefix: true,
            main_dim_merges: false,
        }
    }
}

/// Expands a leading `~` to `$HOME` when `$HOME` is a non-empty absolute path.
#[must_use]
pub fn expand_tilde(path_str: &str) -> PathBuf {
    if (path_str == "~" || path_str.starts_with("~/"))
        && let Ok(home) = std::env::var("HOME")
    {
        let trimmed = home.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
            if path_str == "~" {
                return PathBuf::from(trimmed);
            }
            let rest = path_str[2..].trim_start_matches('/');
            if rest.is_empty() {
                return PathBuf::from(trimmed);
            }
            return PathBuf::from(trimmed).join(rest);
        }
    }
    PathBuf::from(path_str)
}

/// Color specification supporting either string format or structured table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ColorSpec {
    /// Shorthand string: `"fg bg [attr1, attr2]"`.
    String(String),
    /// Structured table with explicit fields.
    Table {
        /// Foreground color specifier.
        fg: String,
        /// Background color specifier.
        bg: String,
        /// Text style attributes (such as `"bold"`, `"underline"`, or `"reverse"`).
        #[serde(default)]
        attributes: Vec<String>,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct MainSectionRaw {
    #[serde(alias = "subject-rules")]
    subject_rules: Vec<toml::Value>,
}

#[derive(Debug, Deserialize)]
struct ConfigRaw {
    #[serde(default)]
    general: toml::Table,
    #[serde(default)]
    view: ViewConfig,
    #[serde(default)]
    performance: PerformanceConfig,
    #[serde(default)]
    keybindings: IndexMap<String, toml::Value>,
    #[serde(default)]
    colors: IndexMap<String, toml::Value>,
    #[serde(default)]
    main: MainSectionRaw,
}

impl Config {
    /// Returns the resolved canonical config file path, if available.
    #[must_use]
    pub fn default_config_path() -> Option<PathBuf> {
        if let Ok(env_path) = std::env::var("TIGRS_CONFIG") {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                let path = PathBuf::from(trimmed);
                if path.is_absolute() {
                    return Some(path);
                }
            }
        }

        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                let base = PathBuf::from(trimmed);
                if base.is_absolute() {
                    return Some(base.join("tigrs/config.toml"));
                }
            }
        }

        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                let home_path = PathBuf::from(trimmed);
                if home_path.is_absolute() {
                    return Some(home_path.join(".config/tigrs/config.toml"));
                }
            }
        }

        None
    }

    /// Loads configuration from default paths (`config.toml`), returning default settings if absent.
    #[must_use]
    pub fn load_default() -> Self {
        match Self::default_config_path() {
            Some(path) => Self::load_default_from_path(path),
            None => Self::default(),
        }
    }

    fn load_default_from_path(path: PathBuf) -> Self {
        match Self::read_bounded_config_optional(&path) {
            Ok(Some(content)) => match Self::parse_toml(&content) {
                Ok(mut config) => {
                    config.loaded_path = Some(path);
                    return config;
                }
                Err(err) => {
                    let msg = format!("{err}; falling back to default configuration");
                    eprintln!("tigrs warning: {msg}");
                    return Self {
                        load_failed_path: Some(path),
                        startup_warnings: vec![msg],
                        ..Self::default()
                    };
                }
            },
            Ok(None) => {}
            Err(err) => {
                let msg = format!("{err}; falling back to default configuration");
                eprintln!("tigrs warning: {msg}");
                return Self {
                    load_failed_path: Some(path),
                    startup_warnings: vec![msg],
                    ..Self::default()
                };
            }
        }
        Self::default()
    }

    /// Maximum allowed configuration file size (4 MiB) to prevent OOM or special-file hangs.
    const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

    /// Reads a regular file up to [`Self::MAX_CONFIG_FILE_BYTES`] into a UTF-8 string.
    fn read_bounded_config_string(path: &Path) -> Result<String> {
        let bytes = crate::fs::read_bounded_file(path, Self::MAX_CONFIG_FILE_BYTES, "config")
            .map_err(|e| TigError::Config(e.to_string()))?;
        String::from_utf8(bytes).map_err(|e| {
            TigError::Config(format!(
                "Failed to read config file '{}': invalid UTF-8 ({e})",
                path.display()
            ))
        })
    }

    /// Reads an optional regular config file, returning `Ok(None)` only on `NotFound`.
    fn read_bounded_config_optional(path: &Path) -> Result<Option<String>> {
        match crate::fs::read_bounded_file(path, Self::MAX_CONFIG_FILE_BYTES, "config") {
            Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|e| {
                TigError::Config(format!(
                    "Failed to read config file '{}': invalid UTF-8 ({e})",
                    path.display()
                ))
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(TigError::Config(err.to_string())),
        }
    }

    /// Loads and parses configuration from a specific TOML file path.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = Self::read_bounded_config_string(path)?;
        let mut cfg = Self::parse_toml(&content)?;
        cfg.loaded_path = Some(path.to_path_buf());
        Ok(cfg)
    }

    /// Parses the `[general]` table with lenient handling for `[general].language`.
    ///
    /// Invalid `general.language` values record a sanitized non-fatal warning and
    /// fall back to [`Language::Auto`] so the TUI can still start cleanly.
    fn parse_general_section(
        mut raw_general: toml::Table,
        startup_warnings: &mut Vec<String>,
    ) -> Result<GeneralConfig> {
        let parsed_language = if let Some(lang_val) = raw_general.remove("language") {
            if let Some(s) = lang_val.as_str() {
                if let Ok(lang) = s.parse::<Language>() {
                    Some(lang)
                } else {
                    let clean = crate::ansi::strip_control_chars(s);
                    startup_warnings.push(format!(
                        "unknown general.language '{clean}' (expected one of: {}); falling back to 'auto'",
                        Language::EXPECTED.join(", ")
                    ));
                    Some(Language::Auto)
                }
            } else {
                startup_warnings.push(
                    "invalid general.language (expected string); falling back to 'auto'"
                        .to_string(),
                );
                Some(Language::Auto)
            }
        } else {
            None
        };

        // Inspect signed TOML integers for `mouse_scroll` BEFORE narrow `u16` deserialization
        // so out-of-range integers (`-1`, `0`, `21`, `256`) fall back cleanly to `3` with a
        // startup warning while preserving unrelated settings and keeping non-integer type errors.
        if let Some(toml::Value::Integer(n)) = raw_general.get("mouse_scroll").cloned()
            && !(i64::from(MIN_MOUSE_SCROLL)..=i64::from(MAX_MOUSE_SCROLL)).contains(&n)
        {
            raw_general.remove("mouse_scroll");
            startup_warnings.push(format!(
                "out-of-range general.mouse_scroll '{n}' (expected {MIN_MOUSE_SCROLL}..={MAX_MOUSE_SCROLL}); falling back to {DEFAULT_MOUSE_SCROLL}"
            ));
        }

        let mut general: GeneralConfig = toml::Value::Table(raw_general)
            .try_into()
            .map_err(|e| TigError::Config(format!("Failed to deserialize configuration: {e}")))?;
        if let Some(lang) = parsed_language {
            general.language = lang;
        }
        Ok(general)
    }

    /// Parses TOML string content, normalizing both flat and nested keybindings.
    pub fn parse_toml(content: &str) -> Result<Self> {
        let raw: ConfigRaw = toml::from_str(content)
            .map_err(|e| TigError::Config(format!("Failed to deserialize configuration: {e}")))?;

        let mut startup_warnings = Vec::new();
        let general = Self::parse_general_section(raw.general, &mut startup_warnings)?;

        let mut keybindings = IndexMap::new();
        for (k, v) in raw.keybindings {
            if let Some(table) = v.as_table() {
                // [keybindings.scope]
                for (inner_key, inner_val) in table {
                    if let Some(s) = inner_val.as_str() {
                        keybindings.insert(format!("{k}.{inner_key}"), s.to_string());
                    }
                }
            } else if let Some(s) = v.as_str() {
                keybindings.insert(k, s.to_string());
            }
        }

        let mut colors = IndexMap::new();
        let mut author_colors = IndexMap::new();
        for (area, val) in raw.colors {
            if area.eq_ignore_ascii_case("authors")
                && let Some(table) = val.as_table()
            {
                for (author_key, color_val) in table {
                    if let Some(s) = color_val.as_str() {
                        author_colors.insert(author_key.clone(), s.to_string());
                    }
                }
                continue;
            }
            if let Some(s) = val.as_str() {
                colors.insert(area, ColorSpec::String(s.to_string()));
            } else if let Some(table) = val.as_table() {
                let fg = table
                    .get("fg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let bg = table
                    .get("bg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let attributes = table
                    .get("attributes")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                colors.insert(area, ColorSpec::Table { fg, bg, attributes });
            }
        }

        let mut main_subject_rules = Vec::new();
        for entry in raw.main.subject_rules {
            if let Some(t) = entry.as_table() {
                let pattern = t
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if pattern.is_empty() {
                    continue;
                }
                let style_table = t.get("style").and_then(|v| v.as_table());
                let fg = style_table
                    .and_then(|st| st.get("fg"))
                    .or_else(|| t.get("fg"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("yellow")
                    .to_string();
                let bold = style_table
                    .and_then(|st| st.get("bold"))
                    .or_else(|| t.get("bold"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                let dim = style_table
                    .and_then(|st| st.get("dim"))
                    .or_else(|| t.get("dim"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                let italic = style_table
                    .and_then(|st| st.get("italic"))
                    .or_else(|| t.get("italic"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                let underline = style_table
                    .and_then(|st| st.get("underline"))
                    .or_else(|| t.get("underline"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                main_subject_rules.push(MainSubjectRuleConfig {
                    pattern,
                    fg,
                    bold,
                    dim,
                    italic,
                    underline,
                });
            }
        }

        let syntax_theme_explicit = toml::from_str::<toml::Value>(content)
            .ok()
            .and_then(|val| {
                val.get("view")
                    .and_then(toml::Value::as_table)
                    .map(|tbl| tbl.contains_key("syntax_theme") || tbl.contains_key("syntax-theme"))
            })
            .unwrap_or(false);
        let mut view = raw.view;
        view.syntax_theme_explicit = syntax_theme_explicit;

        Ok(Config {
            general,
            view,
            performance: raw.performance,
            keybindings,
            colors,
            author_colors,
            main_subject_rules,
            loaded_path: None,
            cli_read_only_override: None,
            persisted_read_only: None,
            cli_mouse_override: None,
            persisted_mouse: None,
            startup_warnings,
            load_failed_path: None,
        })
    }

    /// Merges the current `[general]`, `[view]`, and `[performance]` configuration into `existing_toml` (if any),
    /// preserving comments, key ordering, `[keybindings]`, `[colors]`, and any custom or unknown user tables.
    ///
    /// When `minimal` is `true`, only keys whose values differ from `default_baseline` are
    /// persisted (and keys reverted to `default_baseline` are removed from `[general]` / `[view]` / `[performance]`).
    /// When `minimal` is `false`, all `[general]`, `[view]`, and `[performance]` keys are written.
    fn render_merged_toml(
        &self,
        default_baseline: &Self,
        existing_toml: Option<&str>,
        minimal: bool,
    ) -> Result<(String, usize)> {
        let had_existing = existing_toml.is_some_and(|s| !s.trim().is_empty());
        let mut doc: toml_edit::DocumentMut = if let Some(raw_str) = existing_toml {
            if raw_str.trim().is_empty() {
                toml_edit::DocumentMut::new()
            } else {
                raw_str.parse::<toml_edit::DocumentMut>().map_err(|e| {
                    TigError::Config(format!("Failed to parse existing TOML for merging: {e}"))
                })?
            }
        } else {
            toml_edit::DocumentMut::new()
        };

        let current_general = toml::Value::try_from(&self.general)
            .map_err(|e| TigError::Config(format!("Failed to serialize [general]: {e}")))?;
        let default_general = toml::Value::try_from(&default_baseline.general)
            .map_err(|e| TigError::Config(format!("Failed to serialize default [general]: {e}")))?;

        let current_view = toml::Value::try_from(&self.view)
            .map_err(|e| TigError::Config(format!("Failed to serialize [view]: {e}")))?;
        let default_view = toml::Value::try_from(&default_baseline.view)
            .map_err(|e| TigError::Config(format!("Failed to serialize default [view]: {e}")))?;

        let current_perf = toml::Value::try_from(&self.performance)
            .map_err(|e| TigError::Config(format!("Failed to serialize [performance]: {e}")))?;
        let default_perf = toml::Value::try_from(&default_baseline.performance).map_err(|e| {
            TigError::Config(format!("Failed to serialize default [performance]: {e}"))
        })?;

        let mut persisted_count = 0usize;

        for (section_name, current_val, default_val) in [
            ("general", current_general, default_general),
            ("view", current_view, default_view),
            ("performance", current_perf, default_perf),
        ] {
            let Some(current_map) = current_val.as_table() else {
                continue;
            };
            let default_map = default_val.as_table();

            if let Some(existing) = doc.get(section_name)
                && !existing.is_table_like()
            {
                return Err(TigError::Config(format!(
                    "Cannot merge into existing TOML: '{section_name}' is not a table"
                )));
            }

            if section_name == "view"
                && let Some(tbl) = doc
                    .get_mut(section_name)
                    .and_then(toml_edit::Item::as_table_like_mut)
            {
                for alias in [
                    "number",
                    "nu",
                    "lineno",
                    "wrap",
                    "line_wrap",
                    "moved",
                    "syntax-theme",
                ] {
                    tbl.remove(alias);
                }
            }

            for (k, v) in current_map {
                let is_default = if section_name == "view" && k == "syntax_theme" {
                    !self.view.syntax_theme_explicit
                        || v.as_str().is_some_and(|s| {
                            s.eq_ignore_ascii_case(self.view.ui_theme.paired_syntax_theme())
                        })
                } else {
                    default_map.and_then(|d| d.get(k)) == Some(v)
                };
                if minimal && is_default {
                    if let Some(tbl) = doc
                        .get_mut(section_name)
                        .and_then(toml_edit::Item::as_table_like_mut)
                    {
                        tbl.remove(k);
                    }
                    continue;
                }

                let edit_val = if section_name == "view"
                    && k == "syntax_theme"
                    && !self.view.syntax_theme_explicit
                {
                    toml_edit::Value::from(self.view.ui_theme.paired_syntax_theme())
                } else if let Some(val) = toml_value_to_edit_value(v) {
                    val
                } else {
                    continue;
                };

                if !doc.contains_key(section_name) {
                    doc.insert(
                        section_name,
                        toml_edit::Item::Table(toml_edit::Table::new()),
                    );
                }
                if let Some(tbl) = doc
                    .get_mut(section_name)
                    .and_then(toml_edit::Item::as_table_like_mut)
                {
                    if let Some(existing_item) = tbl.get_mut(k)
                        && let Some(existing_val) = existing_item.as_value_mut()
                    {
                        let old_decor = existing_val.decor().clone();
                        *existing_val = edit_val;
                        *existing_val.decor_mut() = old_decor;
                    } else {
                        tbl.insert(k, toml_edit::Item::Value(edit_val));
                    }
                    persisted_count += 1;
                }
            }
        }

        let serialized = doc.to_string();
        if had_existing {
            Ok((serialized, persisted_count))
        } else {
            let header =
                "# tigrs configuration — managed by tigrs Options & Config drawer (press `o`)\n\n";
            let final_output = if serialized.trim().is_empty() {
                format!("{header}# All options are currently set to built-in defaults.\n")
            } else {
                format!("{header}{serialized}")
            };
            Ok((final_output, persisted_count))
        }
    }

    /// Atomically writes the merged TOML configuration to `path`, creating parent directories
    /// if necessary. Follows symbolic links so dotfile-managed symlinks are preserved,
    /// preserves existing file permissions (or defaults to `0600`), and preserves
    /// comments, `[keybindings]`, `[colors]`, and any custom user tables when `path` already exists.
    /// Returns the number of persisted `[general]` + `[view]` + `[performance]` keys.
    pub fn save_to_path(
        &self,
        default_baseline: &Self,
        path: &Path,
        minimal: bool,
    ) -> Result<usize> {
        if let Some(ref failed_path) = self.load_failed_path
            && same_config_target(failed_path, path)
        {
            return Err(TigError::Config(format!(
                "Refusing to overwrite '{}' because loading it failed at startup; fix the file and run :source first or save to a different path",
                path.display()
            )));
        }
        let target_path =
            crate::fs::resolve_symlink_target(path).map_err(|e| TigError::Config(e.to_string()))?;
        let existing_content = Self::read_bounded_config_optional(&target_path)?;

        let (rendered, count) =
            self.render_merged_toml(default_baseline, existing_content.as_deref(), minimal)?;

        crate::fs::atomic_write_private_resolved(
            &target_path,
            rendered.as_bytes(),
            "config.toml",
            "config",
        )
        .map_err(|e| TigError::Config(e.to_string()))?;

        Ok(count)
    }
}

/// Returns `true` when `a` and `b` refer to the same config file target (including via relative
/// paths, `.`/`..` segments, parent directory symlinks, leaf symlinks, or Unix hardlinks).
fn same_config_target(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(ma), Ok(mb)) = (std::fs::metadata(&ca), std::fs::metadata(&cb))
                && ma.dev() == mb.dev()
                && ma.ino() == mb.ino()
            {
                return true;
            }
        }
        return false;
    }
    match (
        crate::fs::resolve_symlink_target(a),
        crate::fs::resolve_symlink_target(b),
    ) {
        (Ok(ra), Ok(rb)) => {
            if ra == rb {
                return true;
            }
            let canon_parent = |p: &Path| -> PathBuf {
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    std::env::current_dir().map_or_else(|_| p.to_path_buf(), |cwd| cwd.join(p))
                };
                match (
                    abs.parent().and_then(|par| std::fs::canonicalize(par).ok()),
                    abs.file_name(),
                ) {
                    (Some(cpar), Some(name)) => cpar.join(name),
                    _ => abs,
                }
            };
            canon_parent(&ra) == canon_parent(&rb)
        }
        _ => false,
    }
}

/// Converts a scalar `toml::Value` into a `toml_edit::Value`.
fn toml_value_to_edit_value(v: &toml::Value) -> Option<toml_edit::Value> {
    match v {
        toml::Value::String(s) => Some(toml_edit::Value::from(s.as_str())),
        toml::Value::Integer(i) => Some(toml_edit::Value::from(*i)),
        toml::Value::Float(f) => Some(toml_edit::Value::from(*f)),
        toml::Value::Boolean(b) => Some(toml_edit::Value::from(*b)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_template_config() {
        let template = include_str!("../../../config.toml.example");
        let config = Config::parse_toml(template).expect("failed to parse template config");

        assert_eq!(config.general.tab_size, 8);
        assert!(config.general.mouse);
        assert_eq!(config.general.mouse_scroll, DEFAULT_MOUSE_SCROLL);
        assert!(config.general.wrap_search);
        assert_eq!(config.general.language, Language::Auto);
        assert!(config.startup_warnings.is_empty());
        assert_eq!(config.general.split_view_height, SplitSize::Percent(67));
        assert_eq!(config.view.commit_order, CommitOrder::Default);
        assert!(config.view.show_changes);

        // Verify keybindings are parsed
        assert_eq!(
            config.keybindings.get("generic.q").map(String::as_str),
            Some("view-close")
        );
        assert_eq!(
            config.keybindings.get("generic.Q").map(String::as_str),
            Some("quit")
        );
        assert_eq!(
            config.keybindings.get("main.<Enter>").map(String::as_str),
            Some("enter")
        );
        assert_eq!(
            config.keybindings.get("diff.@").map(String::as_str),
            Some("next-hunk")
        );
        assert_eq!(
            config.keybindings.get("diff.u").map(String::as_str),
            Some("status-update")
        );

        // Verify colors are parsed
        assert!(config.colors.contains_key("cursor"));
        assert!(config.colors.contains_key("diff-stat"));
    }

    #[test]
    fn test_parse_nested_keybindings_and_colors() {
        let toml_str = r#"
[general]
tab_size = 4
mouse = true

[keybindings.generic]
"q" = "quit"
"j" = "move-down"

[keybindings.main]
"Enter" = "view-diff"

[colors."cursor"]
fg = "white"
bg = "blue"
attributes = ["bold"]

[colors."diff-add"]
fg = "green"
bg = "default"
"#;

        let config = Config::parse_toml(toml_str).expect("failed to parse nested config");
        assert_eq!(config.general.tab_size, 4);
        assert!(config.general.mouse);

        assert_eq!(
            config.keybindings.get("generic.q").map(String::as_str),
            Some("quit")
        );
        assert_eq!(
            config.keybindings.get("generic.j").map(String::as_str),
            Some("move-down")
        );
        assert_eq!(
            config.keybindings.get("main.Enter").map(String::as_str),
            Some("view-diff")
        );

        match config.colors.get("cursor") {
            Some(ColorSpec::Table { fg, bg, attributes }) => {
                assert_eq!(fg, "white");
                assert_eq!(bg, "blue");
                assert_eq!(attributes, &["bold"]);
            }
            _ => panic!("cursor color not parsed as table"),
        }
    }

    #[test]
    fn test_default_config_fallback() {
        let config = Config::parse_toml("").expect("parse empty toml");
        assert_eq!(config.general.tab_size, 8);
        assert_eq!(config.general.vertical_split, VerticalSplitMode::Auto);
        assert_eq!(config.general.split_view_height, SplitSize::Percent(67));
        assert_eq!(config.general.split_view_width, SplitSize::Percent(50));
        assert_eq!(
            config.general.horizontal_scroll,
            HorizontalScrollStep::Percent(50)
        );
        assert_eq!(config.general.ignore_case, IgnoreCaseMode::No);
        assert_eq!(config.view.commit_order, CommitOrder::Default);
        assert_eq!(config.view.date, DateFormat::Relative);
        assert_eq!(config.view.author, AuthorFormat::Full);
        assert_eq!(config.view.commit_title_graph, GraphDisplay::V2);
        assert_eq!(config.view.diff_context, DiffContextLines::Lines(3));
        assert!(config.view.show_changes);
        assert!(config.keybindings.is_empty());
        assert!(config.colors.is_empty());
    }

    #[test]
    fn test_invalid_toml_error() {
        let res = Config::parse_toml("not a valid [toml = syntax");
        assert!(res.is_err());
    }

    #[test]
    fn test_color_string_format() {
        let toml_str = r#"
[colors]
"diff-add" = "green"
"diff-del" = "red"
"#;
        let config = Config::parse_toml(toml_str).expect("parse simple colors");
        match config.colors.get("diff-add") {
            Some(ColorSpec::String(val)) => assert_eq!(val, "green"),
            other => panic!("expected string color, got {other:?}"),
        }
        match config.colors.get("diff-del") {
            Some(ColorSpec::String(val)) => assert_eq!(val, "red"),
            other => panic!("expected string color, got {other:?}"),
        }
    }

    #[test]
    fn test_legacy_unknown_keys_and_security_table_ignored_safely() {
        let toml_str = r#"
[general]
wrap_lines = true
focus_child = false
refresh_mode = "periodic"
refresh_interval = 5

[view]
status_show_untracked_files = false

[security]
trust_external_hooks = true
fsmonitor_allowed = true
"#;
        let config = Config::parse_toml(toml_str).expect("legacy keys must be ignored safely");
        assert_eq!(config.general.tab_size, 8);
        assert!(!config.view.wrap_lines);
    }

    #[test]
    fn test_config_load_nonexistent_file() {
        let path = std::path::Path::new("/nonexistent/path/to/config.toml");
        let res = Config::load_from_file(path);
        assert!(res.is_err());
    }

    #[test]
    fn test_config_type_mismatch_error_reporting() {
        // String instead of integer for tab_size
        let toml_str = r#"
[general]
tab_size = "eight"
"#;
        let res = Config::parse_toml(toml_str);
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("Configuration error:"));

        // Invalid value for typed enum field
        let toml_str2 = r#"
[general]
vertical_split = "diagonal"
"#;
        let res2 = Config::parse_toml(toml_str2);
        assert!(res2.is_err());

        // String instead of table for general section
        let toml_str3 = r#"
general = "flat string"
"#;
        let res3 = Config::parse_toml(toml_str3);
        assert!(res3.is_err());
    }

    #[test]
    fn test_config_empty_sections_handled_safely() {
        let toml_str = r"
[general]
[view]
[colors]
[keybindings]
[security]
";
        let config = Config::parse_toml(toml_str).expect("empty sections must parse cleanly");
        assert_eq!(config.general.tab_size, 8);
        assert_eq!(config.view.commit_order, CommitOrder::Default);
        assert!(config.colors.is_empty());
        assert!(config.keybindings.is_empty());
    }

    #[test]
    fn test_config_ignore_case_mode_defaults_and_variants() {
        assert_eq!(IgnoreCaseMode::default(), IgnoreCaseMode::No);

        let cfg_bool = Config::parse_toml("[general]\nignore_case = true\n").unwrap();
        assert_eq!(cfg_bool.general.ignore_case, IgnoreCaseMode::Yes);

        let cfg_smart = Config::parse_toml("[general]\nignore_case = \"auto\"\n").unwrap();
        assert_eq!(cfg_smart.general.ignore_case, IgnoreCaseMode::SmartCase);
    }

    #[test]
    fn test_config_load_and_default_path() {
        let _ = Config::default_config_path();
        let _ = Config::load_default();

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nonexistent_config.toml");
        assert!(Config::load_from_file(&missing).is_err());
        assert_eq!(Config::default().general.tab_size, 8);

        let temp_file = dir.path().join("tigrs_cfg.toml");
        std::fs::write(&temp_file, "[general]\ntab_size = 4\n").unwrap();
        let from_file = Config::load_from_file(&temp_file).unwrap();
        assert_eq!(from_file.general.tab_size, 4);
    }

    #[test]
    fn test_config_ignore_space_enum_and_indexmap_ordering() {
        let toml_some = "[view]\nignore_space = \"some\"\n";
        let cfg = Config::parse_toml(toml_some).expect("parse some");
        assert_eq!(cfg.view.ignore_space, IgnoreSpace::Some);

        let toml_eol = "[view]\nignore_space = \"at-eol\"\n";
        let cfg = Config::parse_toml(toml_eol).expect("parse at-eol");
        assert_eq!(cfg.view.ignore_space, IgnoreSpace::AtEol);

        let toml_bool_true = "[view]\nignore_space = true\n";
        let cfg = Config::parse_toml(toml_bool_true).expect("parse true");
        assert_eq!(cfg.view.ignore_space, IgnoreSpace::All);

        let toml_order = r#"
[keybindings]
"main.z" = "quit"
"main.a" = "view-diff"
"main.m" = "view-main"
"#;
        let cfg = Config::parse_toml(toml_order).expect("parse order");
        let keys: Vec<&str> = cfg.keybindings.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["main.z", "main.a", "main.m"]);
    }

    #[test]
    fn test_toml_flexible_scalar_setting_types() {
        let toml_input = r#"
[general]
vertical_split = true
horizontal_scroll = 4
split_view_height = 12
split_view_width = 60

[view]
diff_context = 5
ignore_space = true
commit_order = "topo"
date = "short"
author = "email-user"
commit_title_graph = "auto"

[keybindings.main]
G = "move-last-line"
"#;
        let cfg = Config::parse_toml(toml_input).expect("parse flexible scalar TOML into Config");
        assert_eq!(cfg.general.vertical_split, VerticalSplitMode::Vertical);
        assert_eq!(
            cfg.general.horizontal_scroll,
            HorizontalScrollStep::Columns(4)
        );
        assert_eq!(cfg.general.split_view_height, SplitSize::Cells(12));
        assert_eq!(cfg.general.split_view_width, SplitSize::Cells(60));
        assert_eq!(cfg.view.diff_context, DiffContextLines::Lines(5));
        assert_eq!(cfg.view.ignore_space, IgnoreSpace::All);
        assert_eq!(cfg.view.commit_order, CommitOrder::Topo);
        assert_eq!(cfg.view.date, DateFormat::Short);
        assert_eq!(cfg.view.author, AuthorFormat::Email);
        assert_eq!(cfg.view.commit_title_graph, GraphDisplay::Auto);
        assert_eq!(
            cfg.keybindings.get("main.G").map(String::as_str),
            Some("move-last-line")
        );
    }

    #[test]
    fn test_read_only_default() {
        let cfg = Config::default();
        assert!(!cfg.general.read_only);
    }

    #[test]
    fn test_render_merged_toml_strips_all_view_aliases_roundtrip() {
        let initial_toml = r#"# User comment at top
[general]
tab_size = 4

[view]
nu = true
wrap = true
moved = false

[keybindings.main]
"G" = "move-last-line"

[colors]
cursor = "black green bold"
"#;
        let mut cfg = Config::parse_toml(initial_toml).expect("initial parse should succeed");
        assert!(cfg.view.line_number);
        assert!(cfg.view.wrap_lines);
        assert!(!cfg.view.color_moved);

        let default_baseline = Config::default();
        let (merged_min, count_min) = cfg
            .render_merged_toml(&default_baseline, Some(initial_toml), true)
            .expect("minimal merge should succeed");
        assert!(count_min >= 4);
        assert!(merged_min.contains("# User comment at top"));
        assert!(merged_min.contains("line_number = true"));
        assert!(merged_min.contains("wrap_lines = true"));
        assert!(merged_min.contains("color_moved = false"));
        assert!(!merged_min.contains("\nnu ="));
        assert!(!merged_min.contains("\nwrap ="));
        assert!(!merged_min.contains("\nmoved ="));

        let reparsed =
            Config::parse_toml(&merged_min).expect("merged TOML must parse without duplicate keys");
        assert!(reparsed.view.line_number);
        assert!(reparsed.view.wrap_lines);
        assert!(!reparsed.view.color_moved);
        assert_eq!(reparsed.general.tab_size, 4);

        // Also test line_wrap and number/lineno aliases in non-minimal mode
        let alias_toml = "[view]\nlineno = true\nline_wrap = true\n";
        let (merged_full, count_full) = cfg
            .render_merged_toml(&default_baseline, Some(alias_toml), false)
            .expect("full merge should succeed");
        assert!(count_full > 10);
        let reparsed_full =
            Config::parse_toml(&merged_full).expect("full merged TOML must parse cleanly");
        assert!(reparsed_full.view.line_number);
        assert!(reparsed_full.view.wrap_lines);

        // Reverting options to default in minimal mode removes them; empty fresh render emits header
        cfg = Config::default();
        let (fresh_empty, fresh_count) = cfg
            .render_merged_toml(&default_baseline, None, true)
            .expect("empty minimal render should succeed");
        assert_eq!(fresh_count, 0);
        assert!(fresh_empty.contains("All options are currently set to built-in defaults"));

        // Invalid existing TOML returns TigError::Config
        assert!(
            cfg.render_merged_toml(&default_baseline, Some("[broken = "), true)
                .is_err()
        );
    }

    #[test]
    fn test_save_to_path_atomic_symlink_chain_and_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested_target = dir.path().join("real_cfg_dir").join("config.toml");
        let default_baseline = Config::default();
        let mut cfg = Config::default();
        cfg.general.tab_size = 2;
        cfg.view.wrap_lines = true;

        // 1. Saving to a non-existent nested directory creates parents and sets 0600 permissions
        let written = cfg
            .save_to_path(&default_baseline, &nested_target, true)
            .expect("save_to_path should create parent dirs");
        assert_eq!(written, 2);
        assert!(nested_target.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&nested_target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            // Set custom 0o640 permissions and create a 2-hop relative symlink chain
            std::fs::set_permissions(&nested_target, std::fs::Permissions::from_mode(0o640))
                .expect("set_permissions");
            let hop1 = dir.path().join("hop1.toml");
            let hop2 = dir.path().join("hop2.toml");
            std::os::unix::fs::symlink("real_cfg_dir/config.toml", &hop1).expect("symlink hop1");
            std::os::unix::fs::symlink("hop1.toml", &hop2).expect("symlink hop2");

            cfg.view.line_number = true;
            cfg.save_to_path(&default_baseline, &hop2, true)
                .expect("save through symlink chain");

            // Symlinks must remain intact and target file must be updated with preserved 0o640 mode
            assert!(
                std::fs::symlink_metadata(&hop2)
                    .expect("hop2 meta")
                    .file_type()
                    .is_symlink()
            );
            assert!(
                std::fs::symlink_metadata(&hop1)
                    .expect("hop1 meta")
                    .file_type()
                    .is_symlink()
            );
            let updated_mode = std::fs::metadata(&nested_target)
                .expect("target meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(updated_mode, 0o640);

            let loaded = Config::load_from_file(&hop2).expect("load through symlink");
            assert_eq!(loaded.general.tab_size, 2);
            assert!(loaded.view.wrap_lines);
            assert!(loaded.view.line_number);

            // Circular symlink loop must return an error without clobbering either symlink
            let loop_a = dir.path().join("loop_a.toml");
            let loop_b = dir.path().join("loop_b.toml");
            std::os::unix::fs::symlink("loop_b.toml", &loop_a).expect("loop_a");
            std::os::unix::fs::symlink("loop_a.toml", &loop_b).expect("loop_b");
            let resolved_err = crate::fs::resolve_symlink_target(&loop_a).unwrap_err();
            assert_eq!(resolved_err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(cfg.save_to_path(&Config::default(), &loop_a, true).is_err());
            assert!(
                std::fs::symlink_metadata(&loop_a)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[test]
    fn test_parse_toml_author_colors_and_main_subject_rules() {
        let toml_str = r##"
[colors]
status = { fg = "cyan", bg = "black", attributes = ["bold", "underline"] }

[colors.authors]
"Alice Developer" = "#ff79c6"
"alice@example.com" = "cyan"

[[main.subject-rules]]
pattern = "^security:"
fg = "red"
bold = true
underline = true

[[main.subject-rules]]
pattern = "^perf:"
style = { fg = "green", dim = true, italic = true }

[[main.subject-rules]]
pattern = ""
fg = "yellow"
"##;
        let cfg = Config::parse_toml(toml_str).expect("parse_toml should succeed");
        assert_eq!(
            cfg.author_colors.get("Alice Developer").map(String::as_str),
            Some("#ff79c6")
        );
        assert_eq!(
            cfg.author_colors
                .get("alice@example.com")
                .map(String::as_str),
            Some("cyan")
        );
        match cfg.colors.get("status") {
            Some(ColorSpec::Table { fg, bg, attributes }) => {
                assert_eq!(fg, "cyan");
                assert_eq!(bg, "black");
                assert_eq!(
                    attributes,
                    &vec!["bold".to_string(), "underline".to_string()]
                );
            }
            other => panic!("expected ColorSpec::Table, got {other:?}"),
        }
        assert_eq!(cfg.main_subject_rules.len(), 2);
        assert_eq!(cfg.main_subject_rules[0].pattern, "^security:");
        assert_eq!(cfg.main_subject_rules[0].fg, "red");
        assert!(cfg.main_subject_rules[0].bold);
        assert!(cfg.main_subject_rules[0].underline);
        assert!(!cfg.main_subject_rules[0].dim);

        assert_eq!(cfg.main_subject_rules[1].pattern, "^perf:");
        assert_eq!(cfg.main_subject_rules[1].fg, "green");
        assert!(cfg.main_subject_rules[1].dim);
        assert!(cfg.main_subject_rules[1].italic);
    }

    #[test]
    fn test_general_language_roundtrip_and_lenient_fallback() {
        let valid = Config::parse_toml("[general]\nlanguage = \"zh-CN\"\ntab_size = 4\n")
            .expect("valid language");
        assert_eq!(valid.general.language, Language::ZhCn);
        assert_eq!(valid.general.tab_size, 4);
        assert!(valid.startup_warnings.is_empty());

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lang.toml");
        let saved = valid
            .save_to_path(&Config::default(), &path, true)
            .expect("save minimal");
        assert_eq!(saved, 2);
        let raw = std::fs::read_to_string(&path).expect("read saved");
        assert!(raw.contains("language = \"zh-CN\""));

        // Default `auto` emits 0 overrides in minimal mode.
        let path_def = dir.path().join("def.toml");
        let saved_def = Config::default()
            .save_to_path(&Config::default(), &path_def, true)
            .expect("save default");
        assert_eq!(saved_def, 0);

        // Unknown language falls back to Auto with sanitized warning instead of failing load.
        let unknown = Config::parse_toml("[general]\nlanguage = \"klingon\"\ntab_size = 4\n")
            .expect("lenient unknown language");
        assert_eq!(unknown.general.language, Language::Auto);
        assert_eq!(unknown.general.tab_size, 4);
        assert_eq!(unknown.startup_warnings.len(), 1);
        assert!(unknown.startup_warnings[0].contains("klingon"));

        // Control characters / ANSI escape sequences in invalid language must be stripped.
        let ansi = Config::parse_toml("[general]\nlanguage = \"bad\\u001b[31m\\u0007\"\n")
            .expect("lenient ansi language");
        assert_eq!(ansi.general.language, Language::Auto);
        assert_eq!(ansi.startup_warnings.len(), 1);
        assert!(
            !ansi.startup_warnings[0].contains('\x1b')
                && !ansi.startup_warnings[0].contains('\x07'),
            "startup warning leaked raw control chars: {:?}",
            ansi.startup_warnings[0]
        );

        // Empty string language also falls back leniently with warning.
        let empty = Config::parse_toml("[general]\nlanguage = \"\"\n").expect("empty language");
        assert_eq!(empty.general.language, Language::Auto);
        assert_eq!(empty.startup_warnings.len(), 1);

        // Non-canonical alias (`pt_PT`) normalizes to `"pt-BR"` on save, and reverting to `auto`
        // removes the key in minimal mode while writing `"auto"` in full mode.
        let mut alias_cfg =
            Config::parse_toml("[general]\nlanguage = \"pt_PT\"\n").expect("alias language");
        assert_eq!(alias_cfg.general.language, Language::PtBr);
        let alias_path = dir.path().join("alias.toml");
        alias_cfg
            .save_to_path(&Config::default(), &alias_path, true)
            .expect("save alias");
        let alias_raw = std::fs::read_to_string(&alias_path).expect("read alias");
        assert!(alias_raw.contains("language = \"pt-BR\""));

        alias_cfg.general.language = Language::Auto;
        alias_cfg
            .save_to_path(&Config::default(), &alias_path, true)
            .expect("save reverted minimal");
        let reverted_raw = std::fs::read_to_string(&alias_path).expect("read reverted");
        assert!(!reverted_raw.contains("language ="));

        alias_cfg
            .save_to_path(&Config::default(), &alias_path, false)
            .expect("save full");
        let full_raw = std::fs::read_to_string(&alias_path).expect("read full");
        assert!(full_raw.contains("language = \"auto\""));

        // Non-string language also falls back leniently.
        let non_str = Config::parse_toml("[general]\nlanguage = 42\ntab_size = 2\n")
            .expect("lenient non-string language");
        assert_eq!(non_str.general.language, Language::Auto);
        assert_eq!(non_str.general.tab_size, 2);
        assert_eq!(non_str.startup_warnings.len(), 1);

        // Inline TOML section tables (`general = { ... }`, `view = { ... }`) persist edits
        // and minimal removals without silently dropping changes.
        let inline_path = dir.path().join("inline.toml");
        std::fs::write(
            &inline_path,
            "general = { language = \"de\" }\nview = { id = true, number = true }\n",
        )
        .expect("write inline");
        let mut inline_cfg = Config::load_from_file(&inline_path).expect("load inline");
        assert_eq!(inline_cfg.general.language, Language::De);
        assert!(inline_cfg.view.id);
        inline_cfg.general.language = Language::Fr;
        let saved_n = inline_cfg
            .save_to_path(&Config::default(), &inline_path, true)
            .expect("save inline edit");
        assert!(saved_n >= 2);
        let reloaded = Config::load_from_file(&inline_path).expect("reload inline");
        assert_eq!(reloaded.general.language, Language::Fr);
        assert!(reloaded.view.id);
        let inline_raw = std::fs::read_to_string(&inline_path).expect("read inline");
        assert!(
            inline_raw.contains("line_number = true") && !inline_raw.contains(" number ="),
            "legacy alias `number` should be replaced by canonical `line_number` in inline table:\n{inline_raw}"
        );

        // Reverting inline `language` back to Auto removes it in minimal mode.
        inline_cfg.general.language = Language::Auto;
        inline_cfg
            .save_to_path(&Config::default(), &inline_path, true)
            .expect("save inline revert");
        let reverted = Config::load_from_file(&inline_path).expect("reload reverted inline");
        assert_eq!(reverted.general.language, Language::Auto);

        // Non-table managed sections (`general = 123`, `[[general]]`, `view = "bad"`) must
        // return `Err(TigError::Config(_))` rather than silently dropping edits and reporting Ok.
        for bad_toml in [
            "general = 123\n",
            "[[general]]\ntab_size = 4\n",
            "view = \"bad\"\n[general]\ntab_size = 4\n",
        ] {
            let bad_path = dir.path().join("bad_section.toml");
            std::fs::write(&bad_path, bad_toml).expect("write bad section");
            let mut cfg_edit = Config::default();
            cfg_edit.general.language = Language::Fr;
            cfg_edit.view.id = true;
            let err = cfg_edit
                .save_to_path(&Config::default(), &bad_path, true)
                .expect_err("non-table managed section must fail save instead of dropping edits");
            assert!(
                err.to_string().contains("is not a table"),
                "unexpected error for {bad_toml:?}: {err}"
            );
            // Existing file remains untouched on error.
            assert_eq!(
                std::fs::read_to_string(&bad_path).expect("read untouched bad file"),
                bad_toml
            );
        }
    }

    #[test]
    fn test_round14_load_default_invalid_field_warns_and_refuses_destructive_overwrite() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        let original = "\
[general]
tab_size = 4
mouse = true

[view]
line_number = true
syntax_theme = \"Nord\"
commit_order = \"typo-order\"
";
        std::fs::write(&cfg_path, original).expect("write broken config");

        let fallback = Config::load_default_from_path(cfg_path.clone());
        assert_eq!(
            fallback.load_failed_path.as_deref(),
            Some(cfg_path.as_path())
        );
        assert!(
            !fallback.startup_warnings.is_empty(),
            "failed default config load must populate startup_warnings for the TUI status bar"
        );

        let err = fallback
            .save_to_path(&Config::default(), &cfg_path, true)
            .expect_err("saving back to failed default config path must be refused");
        assert!(
            err.to_string().contains("Refusing to overwrite"),
            "unexpected refusal error: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&cfg_path).expect("read preserved config"),
            original,
            "user's existing settings must remain completely intact on disk"
        );

        // Saving to a different path still succeeds.
        let other_path = dir.path().join("backup.toml");
        fallback
            .save_to_path(&Config::default(), &other_path, true)
            .expect("saving to a different path must still succeed");
        assert!(other_path.exists());
    }

    #[test]
    fn test_round15_same_config_target_blocks_aliases_symlinks_and_hardlinks() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let real_dir = dir.path().join("real");
        let sub_dir = real_dir.join("sub");
        std::fs::create_dir_all(&sub_dir).expect("create dirs");
        let cfg_path = real_dir.join("config.toml");
        let original = "[view]\ncommit_order = \"invalid-order\"\n";
        std::fs::write(&cfg_path, original).expect("write broken config");

        let fallback = Config::load_default_from_path(cfg_path.clone());
        assert_eq!(
            fallback.load_failed_path.as_deref(),
            Some(cfg_path.as_path())
        );

        // 1. `.` / `..` path alias must still be refused.
        let dotdot_alias = sub_dir.join("..").join("config.toml");
        assert!(
            fallback
                .save_to_path(&Config::default(), &dotdot_alias, true)
                .is_err(),
            "sub/../config.toml must be recognized as the same target"
        );
        let dot_alias = real_dir.join(".").join("config.toml");
        assert!(
            fallback
                .save_to_path(&Config::default(), &dot_alias, true)
                .is_err(),
            "./config.toml must be recognized as the same target"
        );

        // 2. Parent-directory symlink and leaf symlink + hardlink must all be refused.
        #[cfg(unix)]
        {
            let link_dir = dir.path().join("link_dir");
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");
            assert!(
                fallback
                    .save_to_path(&Config::default(), &link_dir.join("config.toml"), true)
                    .is_err(),
                "symlinked parent directory must be recognized as the same target"
            );

            let leaf_symlink = dir.path().join("leaf_link.toml");
            std::os::unix::fs::symlink(&cfg_path, &leaf_symlink).expect("symlink file");
            assert!(
                fallback
                    .save_to_path(&Config::default(), &leaf_symlink, true)
                    .is_err(),
                "leaf symlink must be recognized as the same target"
            );

            let hardlink = dir.path().join("hardlink.toml");
            std::fs::hard_link(&cfg_path, &hardlink).expect("hardlink file");
            assert!(
                fallback
                    .save_to_path(&Config::default(), &hardlink, true)
                    .is_err(),
                "Unix hardlink must be recognized as the same target"
            );
        }

        // Broken original file must remain completely untouched.
        assert_eq!(
            std::fs::read_to_string(&cfg_path).expect("read original"),
            original
        );

        // Non-tilde paths remain untouched by expand_tilde.
        assert_eq!(
            expand_tilde("relative/path.toml"),
            PathBuf::from("relative/path.toml")
        );

        // Round 16 P1-3: `~//foo.toml` and `~///` must stay inside `$HOME`, never resolving to `/foo.toml`.
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
            && Path::new(home.trim()).is_absolute()
        {
            let h = PathBuf::from(home.trim());
            assert_eq!(expand_tilde("~//tigrs.toml"), h.join("tigrs.toml"));
            assert_eq!(expand_tilde("~///sub/cfg.toml"), h.join("sub/cfg.toml"));
            assert_eq!(expand_tilde("~///"), h);
        }
    }

    #[test]
    fn test_round23_ui_p0_4_syntax_theme_explicit_vs_auto_and_minimal_save() {
        // 1. Omitted syntax_theme stays auto-paired (`syntax_theme_explicit == false`).
        let cfg_default_only = Config::parse_toml("[view]\nui_theme = \"nord\"\n").unwrap();
        assert!(!cfg_default_only.view.syntax_theme_explicit);

        // 2. Explicit `syntax_theme = "auto"` records `"auto"` so UI pairs with `ui_theme`.
        let cfg_auto =
            Config::parse_toml("[view]\nui_theme = \"nord\"\nsyntax_theme = \"auto\"\n").unwrap();
        assert_eq!(cfg_auto.view.syntax_theme, "auto");
        assert!(cfg_auto.view.syntax_theme_explicit);

        // 3. Explicit `syntax_theme = "Dracula"` (even matching global default) is marked explicit.
        let cfg_explicit =
            Config::parse_toml("[view]\nui_theme = \"nord\"\nsyntax_theme = \"Dracula\"\n")
                .unwrap();
        assert_eq!(cfg_explicit.view.syntax_theme, "Dracula");
        assert!(cfg_explicit.view.syntax_theme_explicit);

        // 4. Minimal TOML diff omits `syntax_theme` when it matches `ui_theme.paired_syntax_theme()`,
        //    and emits it when overriding to another theme.
        let mut paired_cfg = Config::default();
        paired_cfg.view.ui_theme = UiThemeId::Nord;
        paired_cfg.view.syntax_theme = UiThemeId::Nord.paired_syntax_theme().to_string();
        paired_cfg.view.syntax_theme_explicit = true;
        let (minimal_paired, _) = paired_cfg
            .render_merged_toml(&Config::default(), None, true)
            .unwrap();
        assert!(
            !minimal_paired.contains("syntax_theme"),
            "minimal TOML must omit paired default syntax_theme: {minimal_paired}"
        );

        let (minimal_explicit, _) = cfg_explicit
            .render_merged_toml(&Config::default(), None, true)
            .unwrap();
        assert!(
            minimal_explicit.contains("syntax_theme = \"Dracula\""),
            "minimal TOML must persist explicit non-paired syntax_theme: {minimal_explicit}"
        );
    }

    #[test]
    fn test_config_file_bounds_utf8_and_load_default_optional_behaviors() {
        let dir = tempfile::tempdir().unwrap();

        // Missing file in load_default_from_path returns clean default (no warnings, no load_failed_path)
        let missing = dir.path().join("does_not_exist.toml");
        let missing_cfg = Config::load_default_from_path(missing);
        assert!(missing_cfg.load_failed_path.is_none());
        assert!(missing_cfg.loaded_path.is_none());
        assert!(missing_cfg.startup_warnings.is_empty());

        // Invalid UTF-8 bytes fail load_from_file and trigger fallback+warning in load_default_from_path
        let bad_utf8 = dir.path().join("bad_utf8.toml");
        std::fs::write(&bad_utf8, [0xFF, 0xFE, 0xFD]).unwrap();
        let err = Config::load_from_file(&bad_utf8).unwrap_err();
        assert!(err.to_string().contains("invalid UTF-8"), "{err}");

        let fallback_utf8 = Config::load_default_from_path(bad_utf8.clone());
        assert_eq!(
            fallback_utf8.load_failed_path.as_deref(),
            Some(bad_utf8.as_path())
        );
        assert!(!fallback_utf8.startup_warnings.is_empty());

        // Oversized config (> 4 MiB) is rejected before reading into memory
        let huge = dir.path().join("huge.toml");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(Config::MAX_CONFIG_FILE_BYTES + 1).unwrap();
        drop(f);
        let huge_err = Config::load_from_file(&huge).unwrap_err();
        assert!(
            huge_err.to_string().contains("exceeds 4 MiB limit"),
            "{huge_err}"
        );

        // Directory path triggers read error fallback in load_default_from_path
        let dir_fallback = Config::load_default_from_path(dir.path().to_path_buf());
        assert_eq!(dir_fallback.load_failed_path.as_deref(), Some(dir.path()));
        assert!(!dir_fallback.startup_warnings.is_empty());
    }

    #[test]
    fn test_config_scalar_deserializers_table_defaults_and_merge_preservation() {
        // file_name and file_size accept bool, int, float, or string via deserialize_string_or_scalar
        let cfg_bool = Config::parse_toml("[view]\nfile_name = false\nfile_size = 0\n").unwrap();
        assert_eq!(cfg_bool.view.file_name, "false");
        assert_eq!(cfg_bool.view.file_size, "0");

        let cfg_float =
            Config::parse_toml("[view]\nfile_name = 1.5\nfile_size = \"units\"\n").unwrap();
        assert_eq!(cfg_float.view.file_name, "1.5");
        assert_eq!(cfg_float.view.file_size, "units");

        // Table defaults for colors, case-insensitive [colors.AUTHORS], non-string filtering,
        // and [[main.subject-rules]] style precedence + default fg
        let raw_toml = r#"
[keybindings]
"generic.q" = "quit"
"generic.bad" = 123

[keybindings.main]
"x" = "refresh"
"bad_inner" = true

[colors.AUTHORS]
"Bob" = "cyan"
"ignored_int" = 42

[colors.partial]
attributes = ["bold", 99, "italic"]

[[main.subject-rules]]
pattern = "^fix:"
fg = "red"
style = { fg = "blue", bold = true }

[[main.subject-rules]]
pattern = "^chore:"
"#;
        let cfg = Config::parse_toml(raw_toml).unwrap();
        assert_eq!(
            cfg.keybindings.get("generic.q").map(String::as_str),
            Some("quit")
        );
        assert!(!cfg.keybindings.contains_key("generic.bad"));
        assert_eq!(
            cfg.keybindings.get("main.x").map(String::as_str),
            Some("refresh")
        );
        assert!(!cfg.keybindings.contains_key("main.bad_inner"));
        assert_eq!(
            cfg.author_colors.get("Bob").map(String::as_str),
            Some("cyan")
        );
        assert!(!cfg.author_colors.contains_key("ignored_int"));
        assert_eq!(
            cfg.colors.get("partial"),
            Some(&ColorSpec::Table {
                fg: "default".to_string(),
                bg: "default".to_string(),
                attributes: vec!["bold".to_string(), "italic".to_string()],
            })
        );
        assert_eq!(cfg.main_subject_rules.len(), 2);
        assert_eq!(cfg.main_subject_rules[0].fg, "blue");
        assert!(cfg.main_subject_rules[0].bold);
        assert_eq!(cfg.main_subject_rules[1].fg, "yellow");

        // render_merged_toml preserves inline comments, custom tables, and handles performance reverts
        let existing = "\
# top comment
[general]
tab_size = 4 # keep inline comment

[performance]
memory_profile = \"lean\"

[custom_user_section]
flag = \"preserved\"
";
        let mut edited = Config::parse_toml(existing).unwrap();
        edited.general.tab_size = 2;
        edited.performance.memory_profile = MemoryProfile::Greedy; // revert to default
        let (merged, count) = edited
            .render_merged_toml(&Config::default(), Some(existing), true)
            .unwrap();
        assert_eq!(count, 1);
        assert!(
            merged.contains("tab_size = 2 # keep inline comment"),
            "{merged}"
        );
        assert!(!merged.contains("memory_profile ="), "{merged}");
        assert!(
            merged.contains("[custom_user_section]\nflag = \"preserved\""),
            "{merged}"
        );

        // Whitespace-only existing TOML emits the managed header
        let (fresh, _) = edited
            .render_merged_toml(&Config::default(), Some("   \n\t\n"), true)
            .unwrap();
        assert!(fresh.contains("# tigrs configuration"), "{fresh}");

        // Non-table [performance] section fails cleanly instead of dropping edits
        let perf_err = edited
            .render_merged_toml(&Config::default(), Some("performance = 123\n"), true)
            .unwrap_err();
        assert!(
            perf_err.to_string().contains("is not a table"),
            "{perf_err}"
        );
    }

    #[test]
    fn test_same_config_target_nonexistent_paths_with_parent_symlink_and_dotdot() {
        let dir = tempfile::tempdir().unwrap();
        let real_sub = dir.path().join("real_dir");
        std::fs::create_dir_all(&real_sub).unwrap();

        let non_exist_a = real_sub.join("future.toml");
        let non_exist_dotdot = real_sub.join("..").join("real_dir").join("future.toml");
        assert!(same_config_target(&non_exist_a, &non_exist_dotdot));
        assert!(!same_config_target(
            &non_exist_a,
            &real_sub.join("other.toml")
        ));

        #[cfg(unix)]
        {
            let link_dir = dir.path().join("link_dir");
            std::os::unix::fs::symlink(&real_sub, &link_dir).unwrap();
            assert!(same_config_target(
                &non_exist_a,
                &link_dir.join("future.toml")
            ));

            // Symlink loop in same_config_target returns false cleanly
            let loop_a = dir.path().join("loop_a");
            let loop_b = dir.path().join("loop_b");
            std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
            std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
            assert!(!same_config_target(&loop_a, &non_exist_a));
        }

        // Exact equal path returns true; two distinct existing files return false
        let existing_a = real_sub.join("a.toml");
        let existing_b = real_sub.join("b.toml");
        std::fs::write(&existing_a, "[general]\ntab_size = 2\n").unwrap();
        std::fs::write(&existing_b, "[general]\ntab_size = 4\n").unwrap();
        assert!(same_config_target(&existing_a, &existing_a));
        assert!(!same_config_target(&existing_a, &existing_b));

        // Valid config loaded via load_default_from_path sets loaded_path and parses cleanly
        let ok_default = Config::load_default_from_path(existing_a.clone());
        assert_eq!(
            ok_default.loaded_path.as_deref(),
            Some(existing_a.as_path())
        );
        assert!(ok_default.load_failed_path.is_none());
        assert_eq!(ok_default.general.tab_size, 2);

        // Fresh minimal render with modified option emits header + body
        let (fresh_mod, fresh_cnt) = ok_default
            .render_merged_toml(&Config::default(), None, true)
            .unwrap();
        assert_eq!(fresh_cnt, 1);
        assert!(fresh_mod.starts_with("# tigrs configuration"));
        assert!(fresh_mod.contains("tab_size = 2"));

        // deserialize_string_or_scalar handles u64 and rejects arrays/tables with expecting()
        {
            use serde::de::value::{Error as DeValError, U64Deserializer};
            assert_eq!(
                deserialize_string_or_scalar(U64Deserializer::<DeValError>::new(99)).unwrap(),
                "99"
            );
            assert!(Config::parse_toml("[view]\nfile_name = [1, 2]\n").is_err());
        }

        // toml_value_to_edit_value handles float and ignores non-scalar arrays
        assert!(toml_value_to_edit_value(&toml::Value::Float(1.5)).is_some());
        assert!(toml_value_to_edit_value(&toml::Value::Array(vec![])).is_none());
    }

    #[test]
    fn test_mouse_default_on_explicit_false_and_mouse_scroll_validation() {
        // Missing keys default to mouse = true, mouse_scroll = 3 with zero warnings.
        let empty = Config::parse_toml("").expect("parse empty config");
        assert!(empty.general.mouse);
        assert_eq!(empty.general.mouse_scroll, DEFAULT_MOUSE_SCROLL);
        assert!(empty.startup_warnings.is_empty());

        // Explicit mouse = false overrides default-on and persists cleanly in minimal saves.
        let disabled = Config::parse_toml("[general]\nmouse = false\n").expect("parse mouse=false");
        assert!(!disabled.general.mouse);
        assert_eq!(disabled.general.mouse_scroll, DEFAULT_MOUSE_SCROLL);
        assert!(disabled.startup_warnings.is_empty());
        let (saved_minimal, saved_count) = disabled
            .render_merged_toml(&Config::default(), None, true)
            .expect("render minimal");
        assert_eq!(saved_count, 1);
        assert!(saved_minimal.contains("mouse = false"), "{saved_minimal}");
        assert!(!saved_minimal.contains("mouse_scroll"), "{saved_minimal}");

        // Valid boundaries (1, 10, 20) parse cleanly without warnings.
        for valid in [MIN_MOUSE_SCROLL, 10, MAX_MOUSE_SCROLL] {
            let cfg = Config::parse_toml(&format!("[general]\nmouse_scroll = {valid}\n"))
                .expect("valid mouse_scroll");
            assert_eq!(cfg.general.mouse_scroll, valid);
            assert!(cfg.startup_warnings.is_empty());
        }

        // Out-of-range signed integers (-1, 0, 21, 256) fall back to 3 with a startup warning
        // while preserving unrelated [general] and [view] settings.
        for invalid in [-1_i64, 0, 21, 256] {
            let src = format!(
                "[general]\ntab_size = 4\nmouse = false\nmouse_scroll = {invalid}\n[view]\nline_number = true\n"
            );
            let cfg = Config::parse_toml(&src).expect("lenient out-of-range mouse_scroll");
            assert_eq!(cfg.general.mouse_scroll, DEFAULT_MOUSE_SCROLL);
            assert_eq!(cfg.general.tab_size, 4);
            assert!(!cfg.general.mouse);
            assert!(cfg.view.line_number);
            assert_eq!(cfg.startup_warnings.len(), 1);
            assert!(
                cfg.startup_warnings[0].contains("mouse_scroll"),
                "{:?}",
                cfg.startup_warnings
            );
        }

        // Non-integer types remain hard deserialization errors.
        assert!(Config::parse_toml("[general]\nmouse_scroll = \"fast\"\n").is_err());
        assert!(Config::parse_toml("[general]\nmouse_scroll = true\n").is_err());
    }

    #[test]
    fn test_syntax_theme_hyphen_alias_and_implicit_minimal_save_preservation() {
        // 1. Hyphenated `syntax-theme` alias deserializes properly and cleans up on save.
        let alias_src = "[view]\nui_theme = \"nord\"\nsyntax-theme = \"Monokai Extended\"\n";
        let alias_cfg = Config::parse_toml(alias_src).expect("parse syntax-theme alias");
        assert_eq!(alias_cfg.view.syntax_theme, "Monokai Extended");
        assert!(alias_cfg.view.syntax_theme_explicit);
        let (merged, _) = alias_cfg
            .render_merged_toml(&Config::default(), Some(alias_src), true)
            .expect("render alias merged");
        assert!(
            merged.contains("syntax_theme = \"Monokai Extended\""),
            "{merged}"
        );
        assert!(!merged.contains("syntax-theme"), "{merged}");

        // 2. Implicit syntax_theme (not explicitly set) must NOT write stale "Dracula" on minimal save,
        //    and non-minimal save writes the ui_theme's paired syntax theme.
        let implicit_src = "[view]\nui_theme = \"nord\"\n";
        let implicit_cfg = Config::parse_toml(implicit_src).expect("parse implicit syntax_theme");
        assert!(!implicit_cfg.view.syntax_theme_explicit);
        let (minimal_out, _) = implicit_cfg
            .render_merged_toml(&Config::default(), Some(implicit_src), true)
            .expect("minimal save");
        assert!(
            !minimal_out.contains("syntax_theme"),
            "minimal save must not persist implicit Dracula syntax_theme: {minimal_out}"
        );
        let (full_out, _) = implicit_cfg
            .render_merged_toml(&Config::default(), Some(implicit_src), false)
            .expect("full save");
        assert!(
            full_out.contains("syntax_theme = \"Nord\""),
            "full save must emit paired syntax theme for implicit config: {full_out}"
        );
    }
}
