// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! View options, display settings toggles, and interactive Options & Config drawer for tigrs.
//!
//! Provides Tig-compatible display options, in-view toggle shortcuts, command-line
//! configuration (`:set` / `:toggle`), and the interactive Options & Config drawer (`o`).

// These option enums are shared with the config-file layer, which parses,
// validates, and serializes them via `config_enum!`; see `tigrs_core::config_enums`.
pub use tigrs_core::MainSubjectRuleConfig;
pub use tigrs_core::config_enums::{
    AuthorFormat, CommitOrder, DateFormat, DiffHintsMode, DiffIndicator, DiffLayout,
    DiffPresentation, GraphDisplay, HorizontalScrollStep, IgnoreCaseMode, IgnoreSpace, Language,
    LineGraphics, MainAuthorColor, MainSpotlight, MemoryProfile, SplitSize, UiThemeId,
    VerticalSplitMode, WordDiffPairing,
};
pub use tigrs_core::{Locale, LocaleContext, LocaleSource};

pub mod menu;
pub mod registry;

pub use menu::*;
pub use registry::*;

use std::sync::{Arc, Mutex};

/// Pre-compiled `[[main.subject-rules]]` entry cached on [`ViewOptions`].
#[derive(Debug)]
pub(crate) struct CompiledSubjectRule {
    pub regex: regex::Regex,
    pub fg: Option<crate::canvas::Color>,
    pub attrs: crate::canvas::CellAttrs,
}

#[derive(Debug, Default)]
struct ThemeCacheInner {
    palette_id: Option<UiThemeId>,
    palette_colors: Option<indexmap::IndexMap<String, tigrs_core::ColorSpec>>,
    palette: Option<Arc<crate::ui_theme::UiPalette>>,
    diff_key: Option<(
        UiThemeId,
        DiffPresentation,
        DiffIndicator,
        crate::term_cap::ColorProfile,
    )>,
    diff_colors: Option<indexmap::IndexMap<String, tigrs_core::ColorSpec>>,
    diff_theme: Option<Arc<crate::diff::DiffTheme>>,
    subject_rules_src: Option<Vec<MainSubjectRuleConfig>>,
    subject_rules: Option<Arc<Vec<CompiledSubjectRule>>>,
}

/// Opaque memoization cache for resolved [`crate::ui_theme::UiPalette`] and
/// [`crate::diff::DiffTheme`] instances on [`ViewOptions`].
///
/// Cache hits are validated against the active fields on each lookup so direct
/// field mutations (e.g. `options.ui_theme = ...`) never observe stale themes.
#[derive(Debug, Default)]
pub struct ThemeCache {
    inner: Mutex<ThemeCacheInner>,
}

impl Clone for ThemeCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for ThemeCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ThemeCache {}

/// Transparent 1-byte wrapper for a session-frozen [`Locale`] on [`ViewOptions`].
///
/// Its `PartialEq` always returns `true` (mirroring [`ThemeCache`]) so runtime locale
/// metadata never causes `ViewOptions::default()` and `apply_config(&Config::default())`
/// to disagree across machines with different `$LANG` settings.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrozenLocale(pub Locale);

impl PartialEq for FrozenLocale {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for FrozenLocale {}

/// Transparent 1-byte wrapper for [`LocaleSource`] on [`ViewOptions`] whose `PartialEq`
/// always returns `true` (mirroring [`FrozenLocale`]).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrozenLocaleSource(pub LocaleSource);

impl PartialEq for FrozenLocaleSource {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for FrozenLocaleSource {}

/// Complete configuration options controlling display behavior across views.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewOptions {
    /// Display line numbers in views.
    pub line_number: bool,
    /// Commit date display formatting mode.
    pub date_format: DateFormat,
    /// Commit author display formatting mode.
    pub author_format: AuthorFormat,
    /// Display committer instead of or alongside author.
    pub committer: bool,
    /// Box-drawing graphics style (Unicode or ASCII).
    pub line_graphics: LineGraphics,
    /// Commit DAG graph display mode.
    pub commit_title_graph: GraphDisplay,
    /// Display file names in diff / tree / status.
    pub file_name: bool,
    /// Display file sizes in tree view.
    pub file_size: bool,
    /// Ignore whitespace differences in diffs.
    pub ignore_space: IgnoreSpace,
    /// Emphasise the changed words within a modified line, rather than
    /// colouring the whole line uniformly.
    pub word_diff: bool,
    /// Ordering of commits in log / main view.
    pub commit_order: CommitOrder,
    /// Display branch heads and tag ref labels `[main]`, `[v1.0]`.
    pub commit_title_refs: bool,
    /// Display local uncommitted changes in main view.
    pub show_changes: bool,
    /// Include untracked files among the local changes shown in main view.
    pub show_untracked: bool,
    /// Display commit SHA IDs in main view.
    pub commit_id: bool,
    /// Filter diff view to single file.
    pub file_filter: bool,
    /// Filter revisions in main view.
    pub rev_filter: bool,
    /// Highlight commit title overflow past column threshold (e.g. 50).
    pub commit_title_overflow: Option<usize>,
    /// Show untracked directories as single entries in status view.
    pub status_show_untracked_dirs: bool,
    /// Dual-pane split orientation (`auto`, `horizontal`, or `vertical`).
    pub vertical_split: VerticalSplitMode,
    /// Height allocated to the secondary split pane in horizontal splits.
    pub split_view_height: SplitSize,
    /// Width allocated to the secondary split pane in vertical splits.
    pub split_view_width: SplitSize,
    /// Search case sensitivity (`no`, `yes`, or `smart-case`).
    pub ignore_case: IgnoreCaseMode,
    /// Wrap search around when reaching the beginning or end of a view.
    pub wrap_search: bool,
    /// Horizontal scroll step per keypress (columns or viewport percentage).
    pub horizontal_scroll: HorizontalScrollStep,
    /// Maximum prompt and search history entries retained across sessions (`0` disables history).
    pub history_size: usize,
    /// Number of diff context lines.
    pub diff_context: usize,
    /// Tab expansion visual width.
    pub tab_size: usize,
    /// Whether to pass line number (+LINE) to editor command.
    pub editor_line_number: bool,
    /// Diff presentation style: banner, fancy, or classic.
    pub diff_presentation: DiffPresentation,
    /// Diff layout mode: unified or side-by-side.
    pub diff_layout: DiffLayout,
    /// Diff indicator sign mode: auto, yes, or no.
    pub diff_indicator: DiffIndicator,
    /// Word diff line pairing mode: similarity or positional.
    pub word_diff_pairing: WordDiffPairing,
    /// Minimum terminal width required for side-by-side view.
    pub side_by_side_min_width: u16,
    /// External diff formatter command string.
    pub diff_formatter: String,
    /// Maximum line count for full-file diff context expansion.
    pub diff_context_full_max_lines: usize,
    /// Whether mouse tracking is enabled (`true` by default).
    pub mouse: bool,
    /// Lines scrolled per vertical mouse wheel notch (`1..=20`, default `3`).
    pub mouse_scroll: u16,
    /// Code syntax highlighting enabled in diff, blob, and blame views.
    pub syntax_highlighting: bool,
    /// Syntax highlighting color theme name.
    pub syntax_theme: String,
    /// UI view color theme across Adaptive, Dark, Light, and High-Contrast families.
    pub ui_theme: UiThemeId,
    /// Custom color customizations mapping area or prefix names to color specs.
    pub colors: indexmap::IndexMap<String, tigrs_core::ColorSpec>,
    /// Prevent any repository state mutations (`false` by default unless `--read-only`, `general.read_only = true`, or `:set read-only = true`).
    pub read_only: bool,
    /// Configured UI language saved to `config.toml` (`"auto"` by default; takes effect after restart).
    pub language: Language,
    /// System locale detected once at startup from the environment (frozen for the session).
    pub system_locale: FrozenLocale,
    /// Active UI locale frozen once at startup (never mutated by in-app option edits).
    pub active_locale: FrozenLocale,
    /// Whether `active_locale` came from `config.toml`, CLI `--lang`, or `TIGRS_LANG`.
    pub active_locale_source: FrozenLocaleSource,
    /// Locale that `config.toml`'s `[general].language` resolved to at startup (used to detect pending restart changes).
    pub startup_config_locale: FrozenLocale,
    /// Memory-for-speed caching and prefetch profile (`Greedy` by default).
    pub memory_profile: MemoryProfile,
    /// Soft-wrap long lines in diff view instead of truncating horizontally (`wrap-lines`).
    pub wrap_lines: bool,
    /// Detect and highlight moved code blocks across diff hunks and files (`color-moved`).
    pub color_moved: bool,
    /// Pin an adaptive sticky file and function header when a file's banner scrolls out of view (`diff-sticky-header`).
    pub diff_sticky_header: bool,
    /// Contextual action hint chips in diff file banners (`diff-hints`).
    pub diff_hints: DiffHintsMode,
    /// Automatically collapse files marked `linguist-generated` in `.gitattributes` (`diff-collapse-generated`).
    pub diff_collapse_generated: bool,
    /// Author column coloring mode in main view (`hash`, `me`, `off`).
    pub main_author_color: MainAuthorColor,
    /// Interactive spotlight mode in main view (`off`, `author`, `ancestry`).
    pub main_spotlight: MainSpotlight,
    /// Whether non-matching rows are dimmed (`Attrs::DIM`) while a spotlight is active.
    pub main_spotlight_dim_others: bool,
    /// Dim commits not reachable from `HEAD` when browsing `--all` (`main-dim-unreachable`).
    pub main_dim_unreachable: bool,
    /// Color commit SHAs by push/upstream status (`↑` ahead / unmerged).
    pub main_push_status: bool,
    /// Apply a 6-bucket age heatmap gradient to the Date column (`main-date-heat`).
    pub main_date_heat: bool,
    /// Apply semantic pattern rules (`fixup!`, `Revert`, `WIP`, conventional prefixes, `#123`) to commit subjects.
    pub main_subject_rules: bool,
    /// Highlight the shortest unique SHA prefix when the `id` column is visible (`main-unique-prefix`).
    pub main_unique_prefix: bool,
    /// Dim merge commit subject boilerplate (`Merge branch ...`, `Merge pull request ...`) (`main-dim-merges`).
    pub main_dim_merges: bool,
    /// User-defined `[colors.authors]` mapping author name or email to color spec string.
    pub author_colors: indexmap::IndexMap<String, String>,
    /// User-defined `[[main.subject-rules]]` entries from `config.toml`.
    pub custom_subject_rules: Vec<MainSubjectRuleConfig>,
    /// Whether ANSI color output is disabled (`NO_COLOR` / `ColorLevel::Monochrome`).
    pub no_color: bool,
    /// Opaque memoization cache for resolved [`crate::ui_theme::UiPalette`] and [`crate::diff::DiffTheme`].
    #[doc(hidden)]
    pub theme_cache: ThemeCache,
}

impl Default for ViewOptions {
    fn default() -> Self {
        Self {
            line_number: false,
            date_format: DateFormat::Relative,
            author_format: AuthorFormat::Full,
            committer: false,
            line_graphics: LineGraphics::Utf8,
            commit_title_graph: GraphDisplay::V2,
            file_name: true,
            file_size: true,
            ignore_space: IgnoreSpace::No,
            word_diff: true,
            commit_order: CommitOrder::Default,
            commit_title_refs: true,
            show_changes: true,
            show_untracked: true,
            commit_id: false,
            file_filter: false,
            rev_filter: false,
            commit_title_overflow: None,
            status_show_untracked_dirs: true,
            vertical_split: VerticalSplitMode::Auto,
            split_view_height: SplitSize::Percent(67),
            split_view_width: SplitSize::Percent(50),
            ignore_case: IgnoreCaseMode::No,
            wrap_search: true,
            horizontal_scroll: HorizontalScrollStep::Percent(50),
            history_size: 500,
            diff_context: 3,
            tab_size: 8,
            editor_line_number: true,
            diff_presentation: DiffPresentation::Banner,
            diff_layout: DiffLayout::Unified,
            diff_indicator: DiffIndicator::Auto,
            word_diff_pairing: WordDiffPairing::Similarity,
            side_by_side_min_width: 80,
            diff_formatter: String::new(),
            diff_context_full_max_lines: 50_000,
            mouse: true,
            mouse_scroll: tigrs_core::config::DEFAULT_MOUSE_SCROLL,
            syntax_highlighting: true,
            syntax_theme: crate::highlight::DEFAULT_SYNTAX_THEME.to_string(),
            ui_theme: UiThemeId::Default,
            colors: indexmap::IndexMap::new(),
            read_only: false,
            language: Language::Auto,
            system_locale: FrozenLocale(Locale::En),
            active_locale: FrozenLocale(Locale::En),
            active_locale_source: FrozenLocaleSource(LocaleSource::Config),
            startup_config_locale: FrozenLocale(Locale::En),
            memory_profile: MemoryProfile::Greedy,
            wrap_lines: false,
            color_moved: true,
            diff_sticky_header: true,
            diff_hints: DiffHintsMode::Auto,
            diff_collapse_generated: true,
            main_author_color: MainAuthorColor::Hash,
            main_spotlight: MainSpotlight::Author,
            main_spotlight_dim_others: false,
            main_dim_unreachable: false,
            main_push_status: true,
            main_date_heat: true,
            main_subject_rules: true,
            main_unique_prefix: true,
            main_dim_merges: false,
            author_colors: indexmap::IndexMap::new(),
            custom_subject_rules: Vec::new(),
            no_color: false,
            theme_cache: ThemeCache::default(),
        }
    }
}

/// UI-layer cache, syntax highlighting, revwalk absorption, and prefetch budgets
/// derived from [`MemoryProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UiMemoryBudget {
    /// Entry capacity for `DiffDocumentCache`.
    pub diff_document_cache_capacity: usize,
    /// Byte budget for `DiffDocumentCache`.
    pub diff_document_cache_byte_budget: usize,
    /// Maximum cumulative syntax-highlighted lines across a single `CommitDiff`.
    pub max_diff_highlight_total_lines: usize,
    /// Maximum extra revwalk batches absorbed per UI tick when no input is pending.
    pub revwalk_absorb_batches: usize,
    /// Speculative diff prefetch radius (`±N` commits around the cursor).
    pub prefetch_window_radius: usize,
}

impl UiMemoryBudget {
    /// Resolves UI-layer budgets for `profile`.
    #[must_use]
    pub(crate) const fn for_profile(profile: MemoryProfile) -> Self {
        match profile {
            MemoryProfile::Lean => Self {
                diff_document_cache_capacity: 32,
                diff_document_cache_byte_budget: 64 * 1024 * 1024,
                max_diff_highlight_total_lines: 2_500,
                revwalk_absorb_batches: 2,
                prefetch_window_radius: 1,
            },
            MemoryProfile::Balanced => Self {
                diff_document_cache_capacity: 256,
                diff_document_cache_byte_budget: 128 * 1024 * 1024,
                max_diff_highlight_total_lines: 2_500,
                revwalk_absorb_batches: 16,
                prefetch_window_radius: 8,
            },
            MemoryProfile::Greedy => Self {
                diff_document_cache_capacity: 1024,
                diff_document_cache_byte_budget: 512 * 1024 * 1024,
                max_diff_highlight_total_lines: 2_500,
                revwalk_absorb_batches: 32,
                prefetch_window_radius: 16,
            },
        }
    }
}

/// Sentinel value indicating full-file context expansion.
pub const DIFF_CONTEXT_FULL: usize = usize::MAX;

impl ViewOptions {
    /// Sentinel value indicating full-file context expansion.
    pub const DIFF_CONTEXT_FULL: usize = DIFF_CONTEXT_FULL;

    /// Resolves the semantic [`crate::ui_theme::UiPalette`] for `self.ui_theme`
    /// with any explicit `[colors]` user overrides layered on top.
    ///
    /// Built-in themes without custom `[colors]` overrides return a static cached
    /// [`Arc`] in $O(1)$ without locking or allocating; custom `[colors]` maps are
    /// memoized on [`Self::theme_cache`] and automatically invalidated on mutation.
    #[must_use]
    pub fn ui_palette(&self) -> Arc<crate::ui_theme::UiPalette> {
        if self.colors.is_empty() {
            return crate::ui_theme::UiPalette::cached_builtin(self.ui_theme);
        }
        {
            let guard = self
                .theme_cache
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.palette_id == Some(self.ui_theme)
                && guard.palette_colors.as_ref() == Some(&self.colors)
                && let Some(ref cached) = guard.palette
            {
                return Arc::clone(cached);
            }
        }
        let mut palette = crate::ui_theme::UiPalette::for_theme(self.ui_theme);
        palette.apply_custom_colors(&self.colors);
        let arc = Arc::new(palette);
        let mut guard = self
            .theme_cache
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.palette_id = Some(self.ui_theme);
        guard.palette_colors = Some(self.colors.clone());
        guard.palette = Some(Arc::clone(&arc));
        arc
    }

    /// Resolves the cached [`crate::diff::DiffTheme`] for `self` and `caps`.
    #[must_use]
    pub fn diff_theme(
        &self,
        caps: &crate::term_cap::TerminalCapabilities,
    ) -> Arc<crate::diff::DiffTheme> {
        let effective_profile = if self.no_color {
            crate::term_cap::ColorProfile::Monochrome
        } else {
            caps.color_profile
        };
        let key = (
            self.ui_theme,
            self.diff_presentation,
            self.diff_indicator,
            effective_profile,
        );
        {
            let guard = self
                .theme_cache
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let colors_match = if self.colors.is_empty() {
                guard.diff_colors.is_none()
            } else {
                guard.diff_colors.as_ref() == Some(&self.colors)
            };
            if guard.diff_key == Some(key)
                && colors_match
                && let Some(ref cached) = guard.diff_theme
            {
                return Arc::clone(cached);
            }
        }
        // Build outside the mutex so `DiffTheme::from_options` -> `self.ui_palette()`
        // can never re-enter `theme_cache.inner`.
        let effective_caps = crate::term_cap::TerminalCapabilities {
            color_profile: effective_profile,
            ..*caps
        };
        let arc = Arc::new(crate::diff::DiffTheme::from_options(self, &effective_caps));
        let mut guard = self
            .theme_cache
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.diff_key = Some(key);
        guard.diff_colors = if self.colors.is_empty() {
            None
        } else {
            Some(self.colors.clone())
        };
        guard.diff_theme = Some(Arc::clone(&arc));
        arc
    }

    /// Resolves and caches compiled `[[main.subject-rules]]` regular expressions and styles.
    ///
    /// Empty or invalid regex patterns are skipped gracefully without panicking, and each
    /// regex is compiled with a 1 MiB size limit.
    #[must_use]
    pub(crate) fn compiled_subject_rules(&self) -> Arc<Vec<CompiledSubjectRule>> {
        if self.custom_subject_rules.is_empty() {
            return Arc::new(Vec::new());
        }
        {
            let guard = self
                .theme_cache
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.subject_rules_src.as_ref() == Some(&self.custom_subject_rules)
                && let Some(ref cached) = guard.subject_rules
            {
                return Arc::clone(cached);
            }
        }
        let compiled: Vec<CompiledSubjectRule> = self
            .custom_subject_rules
            .iter()
            .filter(|rule| !rule.pattern.is_empty())
            .filter_map(|rule| {
                let regex = regex::RegexBuilder::new(&rule.pattern)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .build()
                    .ok()?;
                let fg = if rule.fg.trim().is_empty() {
                    None
                } else {
                    crate::diff::style_from_spec(&tigrs_core::ColorSpec::String(rule.fg.clone())).fg
                };
                let mut attrs = crate::canvas::CellAttrs::empty();
                if rule.bold {
                    attrs |= crate::canvas::CellAttrs::BOLD;
                }
                if rule.dim {
                    attrs |= crate::canvas::CellAttrs::DIM;
                }
                if rule.italic {
                    attrs |= crate::canvas::CellAttrs::ITALIC;
                }
                if rule.underline {
                    attrs |= crate::canvas::CellAttrs::UNDERLINE;
                }
                Some(CompiledSubjectRule { regex, fg, attrs })
            })
            .collect();
        let arc = Arc::new(compiled);
        let mut guard = self
            .theme_cache
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.subject_rules_src = Some(self.custom_subject_rules.clone());
        guard.subject_rules = Some(Arc::clone(&arc));
        arc
    }

    /// Returns true if full file diff context expansion is enabled.
    #[must_use]
    pub fn is_full_context(&self) -> bool {
        self.diff_context == Self::DIFF_CONTEXT_FULL
    }

    /// Returns the session-frozen active UI [`Locale`].
    #[inline]
    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.active_locale.0
    }

    /// Returns the system [`Locale`] detected once at startup.
    #[inline]
    #[must_use]
    pub const fn system_locale(&self) -> Locale {
        self.system_locale.0
    }

    /// Returns the source that determined [`Self::locale`] (`Config`, `Cli`, or `Env`).
    #[inline]
    #[must_use]
    pub const fn active_locale_source(&self) -> LocaleSource {
        self.active_locale_source.0
    }

    /// Returns the [`Locale`] that `config.toml` resolved to at startup.
    #[inline]
    #[must_use]
    pub const fn startup_config_locale(&self) -> Locale {
        self.startup_config_locale.0
    }

    /// Returns the [`Locale`] that `self.language` will resolve to on the next restart.
    #[inline]
    #[must_use]
    pub const fn pending_locale(&self) -> Locale {
        self.language.resolve(self.system_locale.0)
    }

    /// Returns `true` when the configured `language` setting resolves to a different
    /// locale than the config-derived locale at startup (meaning a restart will change it).
    #[inline]
    #[must_use]
    pub const fn has_pending_language_change(&self) -> bool {
        self.pending_locale() as u8 != self.startup_config_locale.0 as u8
    }

    /// Returns the full startup-frozen [`LocaleContext`] stored on `self`.
    #[inline]
    #[must_use]
    pub const fn locale_context(&self) -> LocaleContext {
        LocaleContext {
            system: self.system_locale.0,
            active: self.active_locale.0,
            source: self.active_locale_source.0,
            startup_config: self.startup_config_locale.0,
        }
    }

    /// Sets the frozen session locale metadata on `self` (primarily for startup and tests).
    #[must_use]
    pub const fn with_active_locale(self, locale: Locale) -> Self {
        self.with_locale_context(LocaleContext::uniform(locale))
    }

    /// Sets full startup [`LocaleContext`] metadata on `self`.
    #[must_use]
    pub const fn with_locale_context(mut self, ctx: LocaleContext) -> Self {
        self.system_locale = FrozenLocale(ctx.system);
        self.active_locale = FrozenLocale(ctx.active);
        self.active_locale_source = FrozenLocaleSource(ctx.source);
        self.startup_config_locale = FrozenLocale(ctx.startup_config);
        self
    }

    /// Applies settings from deserialized TOML `Config`.
    pub fn apply_config(&mut self, config: &tigrs_core::Config) {
        self.apply_declarative_config(config);
        self.language = config.general.language;
        self.mouse_scroll = if (tigrs_core::config::MIN_MOUSE_SCROLL
            ..=tigrs_core::config::MAX_MOUSE_SCROLL)
            .contains(&config.general.mouse_scroll)
        {
            config.general.mouse_scroll
        } else {
            tigrs_core::config::DEFAULT_MOUSE_SCROLL
        };

        self.tab_size = if (1..=32).contains(&config.general.tab_size) {
            config.general.tab_size
        } else {
            8
        };
        self.editor_line_number = config.general.editor_line_number;
        self.split_view_height = config.general.split_view_height;
        self.split_view_width = config.general.split_view_width;
        self.ignore_case = config.general.ignore_case;
        self.wrap_search = config.general.wrap_search;
        self.horizontal_scroll = config.general.horizontal_scroll;
        self.history_size = config.general.history_size;

        self.commit_title_overflow = if config.view.commit_title_overflow > 0 {
            Some(config.view.commit_title_overflow)
        } else {
            None
        };
        self.side_by_side_min_width = config.view.side_by_side_min_width;
        self.diff_formatter.clone_from(&config.view.diff_formatter);
        self.diff_context_full_max_lines = config.view.diff_context_full_max_lines;
        self.ui_theme = config.view.ui_theme;
        let theme_val = config.view.syntax_theme.trim();
        let wants_auto = theme_val.is_empty()
            || theme_val.eq_ignore_ascii_case("auto")
            || (!config.view.syntax_theme_explicit
                && theme_val.eq_ignore_ascii_case(crate::highlight::DEFAULT_SYNTAX_THEME));
        if wants_auto {
            self.syntax_theme =
                crate::highlight::canonical_theme_name(self.ui_theme.paired_syntax_theme())
                    .to_string();
        } else {
            self.syntax_theme = crate::highlight::canonical_theme_name(theme_val).to_string();
        }
        self.diff_context = match config.view.diff_context {
            tigrs_core::DiffContextLines::Full => Self::DIFF_CONTEXT_FULL,
            tigrs_core::DiffContextLines::Lines(n) => (n as usize).min(Self::DIFF_CONTEXT_FULL - 1),
        };
        self.colors.clone_from(&config.colors);
        self.memory_profile = config.performance.memory_profile;
        self.author_colors.clone_from(&config.author_colors);
        self.custom_subject_rules
            .clone_from(&config.main_subject_rules);
    }

    /// Synchronizes all runtime `ViewOptions` values back into a serializable [`tigrs_core::Config`].
    pub fn write_into_config(&self, config: &mut tigrs_core::Config) {
        self.write_declarative_config(config);
        config.general.language = self.language;
        config.general.mouse_scroll = self.mouse_scroll;

        config.general.tab_size = self.tab_size;
        config.general.editor_line_number = self.editor_line_number;
        config.general.split_view_height = self.split_view_height;
        config.general.split_view_width = self.split_view_width;
        config.general.ignore_case = self.ignore_case;
        config.general.wrap_search = self.wrap_search;
        config.general.horizontal_scroll = self.horizontal_scroll;
        config.general.history_size = self.history_size;

        config.view.commit_title_overflow = self.commit_title_overflow.unwrap_or(0);
        config.view.side_by_side_min_width = self.side_by_side_min_width;
        config.view.diff_formatter.clone_from(&self.diff_formatter);
        config.view.diff_context_full_max_lines = self.diff_context_full_max_lines;
        config.view.syntax_theme.clone_from(&self.syntax_theme);
        config.view.syntax_theme_explicit = true;
        config.view.ui_theme = self.ui_theme;
        config.view.diff_context = if self.diff_context == Self::DIFF_CONTEXT_FULL {
            tigrs_core::DiffContextLines::Full
        } else {
            tigrs_core::DiffContextLines::Lines(
                u32::try_from(self.diff_context).unwrap_or(u32::MAX),
            )
        };
        config.author_colors.clone_from(&self.author_colors);
        config
            .main_subject_rules
            .clone_from(&self.custom_subject_rules);
        config.performance.memory_profile = self.memory_profile;
    }

    /// Adapts options according to negotiated terminal capabilities.
    #[must_use]
    pub fn with_capabilities(mut self, caps: &crate::term_cap::TerminalCapabilities) -> Self {
        if !caps.supports_unicode_box {
            self.line_graphics = LineGraphics::Ascii;
        }
        if caps.color_profile == crate::term_cap::ColorProfile::Monochrome {
            self.no_color = true;
        }
        self
    }

    /// Creates a new `ViewOptions` with default values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Toggles commit title overflow threshold between 50 and off.
    pub fn toggle_commit_title_overflow(&mut self) -> String {
        self.commit_title_overflow = match self.commit_title_overflow {
            None => Some(50),
            Some(_) => None,
        };
        format!(
            ":set commit-title-overflow = {}",
            match self.commit_title_overflow {
                Some(limit) => limit.to_string(),
                None => "no".to_string(),
            }
        )
    }

    /// Modifies diff context lines by `delta` (bounded at >= 0, up to full).
    pub fn toggle_diff_context(&mut self, delta: i8) -> String {
        if delta > 0 {
            if self.diff_context == Self::DIFF_CONTEXT_FULL {
                // already at full
            } else if self.diff_context >= 20 {
                self.diff_context = Self::DIFF_CONTEXT_FULL;
            } else {
                let current = self.diff_context as i64;
                self.diff_context = (current + i64::from(delta)).max(0) as usize;
            }
        } else if delta < 0 {
            if self.diff_context == Self::DIFF_CONTEXT_FULL {
                self.diff_context = 20;
            } else {
                let step = usize::from(delta.unsigned_abs());
                self.diff_context = self.diff_context.saturating_sub(step);
            }
        }
        let ctx_str = if self.diff_context == Self::DIFF_CONTEXT_FULL {
            "full".to_string()
        } else {
            self.diff_context.to_string()
        };
        format!(":set diff-context = {ctx_str}")
    }

    /// Cycles to the next available syntax highlighting theme.
    pub fn cycle_syntax_theme(&mut self) -> String {
        let next = crate::highlight::next_theme_name(&self.syntax_theme);
        self.syntax_theme = next.to_string();
        let themes = crate::highlight::available_theme_names();
        let pos = themes.iter().position(|&t| t == next).map_or(1, |i| i + 1);
        format!(
            ":set syntax-theme = {} ({}/{})",
            self.syntax_theme,
            pos,
            themes.len()
        )
    }

    /// Cycles to the previous available syntax highlighting theme.
    pub fn prev_syntax_theme(&mut self) -> String {
        let themes = crate::highlight::available_theme_names();
        let cur_pos = themes
            .iter()
            .position(|&t| t.eq_ignore_ascii_case(&self.syntax_theme))
            .unwrap_or(0);
        let prev_pos = if cur_pos == 0 {
            themes.len().saturating_sub(1)
        } else {
            cur_pos - 1
        };
        if let Some(&prev_name) = themes.get(prev_pos) {
            self.syntax_theme = prev_name.to_string();
        }
        format!(
            ":set syntax-theme = {} ({}/{})",
            self.syntax_theme,
            prev_pos + 1,
            themes.len()
        )
    }

    /// Cycles to the next built-in UI color theme across Adaptive, Dark, Light, and High-Contrast families,
    /// synchronizing `syntax_theme` to the theme's paired default.
    pub fn cycle_ui_theme(&mut self) -> String {
        self.ui_theme = self.ui_theme.next();
        self.syntax_theme =
            crate::highlight::canonical_theme_name(self.ui_theme.paired_syntax_theme()).to_string();
        let cat = crate::i18n::catalog(self.locale());
        crate::i18n::fmt::fmt5(
            cat.options.ui_theme_cycle_toast,
            self.ui_theme.as_str(),
            cat.options.theme_family_label(self.ui_theme),
            &self.ui_theme.position().to_string(),
            &UiThemeId::ALL.len().to_string(),
            &self.syntax_theme,
        )
    }

    /// Cycles to the previous built-in UI color theme across Adaptive, Dark, Light, and High-Contrast families,
    /// synchronizing `syntax_theme` to the theme's paired default.
    pub fn prev_ui_theme(&mut self) -> String {
        self.ui_theme = self.ui_theme.prev();
        self.syntax_theme =
            crate::highlight::canonical_theme_name(self.ui_theme.paired_syntax_theme()).to_string();
        let cat = crate::i18n::catalog(self.locale());
        crate::i18n::fmt::fmt5(
            cat.options.ui_theme_cycle_toast,
            self.ui_theme.as_str(),
            cat.options.theme_family_label(self.ui_theme),
            &self.ui_theme.position().to_string(),
            &UiThemeId::ALL.len().to_string(),
            &self.syntax_theme,
        )
    }

    /// Toggles read-only protection mode on/off.
    pub fn toggle_read_only(&mut self) -> String {
        self.read_only = !self.read_only;
        let cat = crate::i18n::catalog(self.locale());
        if self.read_only {
            cat.options.read_only_enabled_toggle.to_string()
        } else {
            cat.options.read_only_disabled_toggle.to_string()
        }
    }
}

/// Converts timestamp in seconds to formatted date string (`YYYY-MM-DD` or `YYYY-MM-DD HH:MM`).
///
/// Delegates to [`tigrs_git::format_timestamp`], which utilizes `gix::date::Time`.
#[must_use]
pub fn format_timestamp(secs: i64, iso: bool) -> String {
    tigrs_git::format_timestamp(secs, iso)
}

/// Formats an author's name into an abbreviated form (e.g. `"L. Torvalds"`).
#[must_use]
pub fn abbreviate_author(name: &str) -> String {
    let trimmed = name.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() <= 1 {
        return trimmed.to_string();
    }
    let Some(&last) = parts.last() else {
        return trimmed.to_string();
    };
    let initials: Vec<String> = parts[..parts.len() - 1]
        .iter()
        .filter_map(|p| p.chars().next().map(|c| format!("{c}.")))
        .collect();

    format!("{} {last}", initials.join(" "))
}

/// Extracts email username before `@` if present.
#[must_use]
pub fn author_email_prefix(name_or_email: &str) -> String {
    let trimmed = name_or_email.trim();
    if let Some(pos) = trimmed.find('@') {
        trimmed[..pos].to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_toggle_menu_items_present() {
        assert_eq!(TOGGLE_MENU_ITEMS.len(), 46);

        // Every OptionId in OPTIONS_REGISTRY must appear in TOGGLE_MENU_ITEMS.
        for desc in OPTIONS_REGISTRY {
            assert!(
                TOGGLE_MENU_ITEMS
                    .iter()
                    .any(|it| it.action == MenuAction::Toggle(desc.id)),
                "OptionId {:?} missing from TOGGLE_MENU_ITEMS",
                desc.id
            );
        }
    }

    #[test]
    fn test_option_menu_navigation_and_compact_line() {
        let mut menu = OptionMenuState::new();
        assert_eq!(menu.selected, 0);
        assert_eq!(
            menu.current_item().action,
            MenuAction::Toggle(OptionId::UiTheme)
        );

        menu.next();
        assert_eq!(menu.selected, 1);
        assert_eq!(
            menu.current_item().action,
            MenuAction::Toggle(OptionId::SyntaxTheme)
        );

        menu.prev();
        assert_eq!(menu.selected, 0);

        // Wrap around backward
        menu.prev();
        assert_eq!(menu.selected, TOGGLE_MENU_ITEMS.len() - 1);
        assert_eq!(
            menu.current_item().action,
            MenuAction::Toggle(OptionId::FileSize)
        );

        // Wrap around forward
        menu.next();
        assert_eq!(menu.selected, 0);

        // Render compact 1-line fallback with live option value
        let opts = ViewOptions::default();
        let line = menu.render_line_with_options(50, &opts);
        assert!(line.contains("UI Color Theme: default"));
        assert!(line.ends_with(&format!("(1 of {})", TOGGLE_MENU_ITEMS.len())));
    }

    #[test]
    fn test_toggle_all_options() {
        let mut opts = ViewOptions::new();

        // 1. line-number
        assert!(!opts.line_number);
        assert_eq!(opts.toggle_line_number(), ":set line-number = yes");
        assert!(opts.line_number);
        assert_eq!(opts.toggle_line_number(), ":set line-number = no");
        assert!(!opts.line_number);

        // 2. date
        assert_eq!(opts.date_format, DateFormat::Relative);
        assert_eq!(opts.toggle_date(), ":set date = short");
        assert_eq!(opts.date_format, DateFormat::Short);
        assert_eq!(opts.toggle_date(), ":set date = iso");
        assert_eq!(opts.toggle_date(), ":set date = no");
        assert_eq!(opts.toggle_date(), ":set date = relative");

        // 3. author
        assert_eq!(opts.author_format, AuthorFormat::Full);
        assert_eq!(opts.toggle_author(), ":set author = abbreviated");
        assert_eq!(opts.toggle_author(), ":set author = email");
        assert_eq!(opts.toggle_author(), ":set author = no");
        assert_eq!(opts.toggle_author(), ":set author = full");

        // 4. committer
        assert_eq!(opts.toggle_committer(), ":set committer = yes");
        assert!(opts.committer);

        // 5. line-graphics
        assert_eq!(opts.line_graphics, LineGraphics::Utf8);
        assert_eq!(opts.toggle_line_graphics(), ":set line-graphics = ascii");
        assert_eq!(opts.toggle_line_graphics(), ":set line-graphics = utf-8");

        // 6. commit-title-graph
        assert_eq!(opts.commit_title_graph, GraphDisplay::V2);
        assert_eq!(
            opts.toggle_commit_title_graph(),
            ":set commit-title-graph = no"
        );
        assert_eq!(
            opts.toggle_commit_title_graph(),
            ":set commit-title-graph = auto"
        );
        assert_eq!(
            opts.toggle_commit_title_graph(),
            ":set commit-title-graph = v2"
        );

        // 7. file-name
        assert_eq!(opts.toggle_file_name(), ":set file-name = no");

        // 8. file-size
        assert_eq!(opts.toggle_file_size(), ":set file-size = no");

        // 9. ignore-space
        assert_eq!(opts.ignore_space, IgnoreSpace::No);
        assert_eq!(opts.toggle_ignore_space(), ":set ignore-space = all");
        assert_eq!(opts.toggle_ignore_space(), ":set ignore-space = some");
        assert_eq!(opts.toggle_ignore_space(), ":set ignore-space = at-eol");
        assert_eq!(opts.toggle_ignore_space(), ":set ignore-space = no");

        // 10. commit-order
        assert_eq!(opts.commit_order, CommitOrder::Default);
        assert_eq!(opts.toggle_commit_order(), ":set commit-order = topo");
        assert_eq!(opts.toggle_commit_order(), ":set commit-order = date");
        assert_eq!(
            opts.toggle_commit_order(),
            ":set commit-order = author-date"
        );
        assert_eq!(opts.toggle_commit_order(), ":set commit-order = reverse");
        assert_eq!(opts.toggle_commit_order(), ":set commit-order = default");

        // 11. commit-title-refs
        assert_eq!(
            opts.toggle_commit_title_refs(),
            ":set commit-title-refs = no"
        );

        // 12. show-changes
        assert_eq!(opts.toggle_show_changes(), ":set show-changes = no");

        // 13. id
        assert_eq!(opts.toggle_id(), ":set id = yes");

        // 14. file-filter
        assert_eq!(opts.toggle_file_filter(), ":set file-filter = yes");

        // 15. rev-filter
        assert_eq!(opts.toggle_rev_filter(), ":set rev-filter = yes");

        // 16. commit-title-overflow
        assert_eq!(opts.commit_title_overflow, None);
        assert_eq!(
            opts.toggle_commit_title_overflow(),
            ":set commit-title-overflow = 50"
        );
        assert_eq!(opts.commit_title_overflow, Some(50));
        assert_eq!(
            opts.toggle_commit_title_overflow(),
            ":set commit-title-overflow = no"
        );

        // 17. status-show-untracked-dirs
        assert_eq!(
            opts.toggle_status_show_untracked_dirs(),
            ":set status-show-untracked-dirs = no"
        );

        // 18. vertical-split
        assert_eq!(opts.vertical_split, VerticalSplitMode::Auto);
        assert_eq!(
            opts.toggle_vertical_split(),
            ":set vertical-split = horizontal"
        );
        assert_eq!(
            opts.toggle_vertical_split(),
            ":set vertical-split = vertical"
        );
        assert_eq!(opts.toggle_vertical_split(), ":set vertical-split = auto");

        // 19. diff-context
        assert_eq!(opts.diff_context, 3);
        assert_eq!(opts.toggle_diff_context(1), ":set diff-context = 4");
        assert_eq!(opts.toggle_diff_context(-2), ":set diff-context = 2");
        opts.diff_context = 20;
        assert_eq!(opts.toggle_diff_context(1), ":set diff-context = full");
        assert!(opts.is_full_context());
        assert_eq!(opts.toggle_diff_context(-1), ":set diff-context = 20");
        assert!(!opts.is_full_context());

        // 20. diff-presentation
        assert_eq!(opts.diff_presentation, DiffPresentation::Banner);
        assert_eq!(
            opts.toggle_diff_presentation(),
            ":set diff-presentation = fancy"
        );
        assert_eq!(opts.diff_presentation, DiffPresentation::Fancy);
        assert_eq!(
            opts.toggle_diff_presentation(),
            ":set diff-presentation = classic"
        );
        assert_eq!(opts.diff_presentation, DiffPresentation::Classic);
        assert_eq!(
            opts.toggle_diff_presentation(),
            ":set diff-presentation = banner"
        );
        assert_eq!(opts.diff_presentation, DiffPresentation::Banner);

        // 21. diff-layout
        assert_eq!(opts.diff_layout, DiffLayout::Unified);
        assert_eq!(opts.toggle_diff_layout(), ":set diff-layout = side-by-side");
        assert_eq!(opts.diff_layout, DiffLayout::SideBySide);
        assert_eq!(opts.toggle_diff_layout(), ":set diff-layout = unified");

        // 22. diff-indicator
        assert_eq!(opts.diff_indicator, DiffIndicator::Auto);
        assert_eq!(opts.toggle_diff_indicator(), ":set diff-indicator = yes");
        assert_eq!(opts.diff_indicator, DiffIndicator::Yes);
        assert_eq!(opts.toggle_diff_indicator(), ":set diff-indicator = no");
        assert_eq!(opts.diff_indicator, DiffIndicator::No);
        assert_eq!(opts.toggle_diff_indicator(), ":set diff-indicator = auto");

        // 23. word-diff-pairing
        assert_eq!(opts.word_diff_pairing, WordDiffPairing::Similarity);
        assert_eq!(
            opts.toggle_word_diff_pairing(),
            ":set word-diff-pairing = positional"
        );
        assert_eq!(opts.word_diff_pairing, WordDiffPairing::Positional);
        assert_eq!(
            opts.toggle_word_diff_pairing(),
            ":set word-diff-pairing = similarity"
        );

        // 24. mouse (enabled by default)
        assert!(opts.mouse);
        assert_eq!(opts.toggle_mouse(), ":set mouse = no");
        assert!(!opts.mouse);
        assert_eq!(opts.toggle_mouse(), ":set mouse = yes");
        assert!(opts.mouse);
    }

    #[test]
    fn test_toggle_by_name() {
        let mut opts = ViewOptions::new();
        assert_eq!(
            opts.toggle_by_name("line-number").unwrap(),
            ":set line-number = yes"
        );
        assert_eq!(
            opts.toggle_by_name("ignore-space").unwrap(),
            ":set ignore-space = all"
        );
        assert_eq!(
            opts.toggle_by_name("vertical-split").unwrap(),
            ":set vertical-split = horizontal"
        );
        assert_eq!(
            opts.toggle_by_name("diff-presentation").unwrap(),
            ":set diff-presentation = fancy"
        );
        assert_eq!(
            opts.toggle_by_name("diff-layout").unwrap(),
            ":set diff-layout = side-by-side"
        );
        assert_eq!(
            opts.toggle_by_name("diff-context").unwrap(),
            ":set diff-context = 4"
        );
        assert_eq!(
            opts.toggle_by_name("diff-indicator").unwrap(),
            ":set diff-indicator = yes"
        );
        assert_eq!(
            opts.toggle_by_name("word-diff-pairing").unwrap(),
            ":set word-diff-pairing = positional"
        );
        assert_eq!(opts.toggle_by_name("mouse").unwrap(), ":set mouse = no");
        assert!(opts.toggle_by_name("invalid-opt").is_err());
    }

    #[test]
    fn test_set_by_name_vertical_split_and_common_options() {
        let mut opts = ViewOptions::default();
        assert_eq!(opts.vertical_split, VerticalSplitMode::Auto);

        // vertical-split yes/true/vertical/horizontal/auto
        let (msg, eff) = opts.set_by_name("vertical-split", "yes").unwrap();
        assert_eq!(msg, ":set vertical-split = vertical");
        assert_eq!(eff, OptionEffect::None);
        assert_eq!(opts.vertical_split, VerticalSplitMode::Vertical);

        let (msg, eff) = opts.set_by_name("vertical-split", "horizontal").unwrap();
        assert_eq!(msg, ":set vertical-split = horizontal");
        assert_eq!(eff, OptionEffect::None);
        assert_eq!(opts.vertical_split, VerticalSplitMode::Horizontal);

        let (msg, eff) = opts.set_by_name("vertical-split", "auto").unwrap();
        assert_eq!(msg, ":set vertical-split = auto");
        assert_eq!(eff, OptionEffect::None);
        assert_eq!(opts.vertical_split, VerticalSplitMode::Auto);

        // line-number
        let (msg, _) = opts.set_by_name("line-number", "yes").unwrap();
        assert_eq!(msg, ":set line-number = yes");
        assert!(opts.line_number);

        // line-graphics
        let (msg, _) = opts.set_by_name("line-graphics", "ascii").unwrap();
        assert_eq!(msg, ":set line-graphics = ascii");
        assert_eq!(opts.line_graphics, LineGraphics::Ascii);

        // commit-order
        let (msg, _) = opts.set_by_name("commit-order", "topo").unwrap();
        assert_eq!(msg, ":set commit-order = topo");
        assert_eq!(opts.commit_order, CommitOrder::Topo);

        // ignore-space
        let (msg, eff) = opts.set_by_name("ignore-space", "all").unwrap();
        assert_eq!(msg, ":set ignore-space = all");
        assert_eq!(eff, OptionEffect::RefreshDiff);
        assert_eq!(opts.ignore_space, IgnoreSpace::All);

        // tab-size
        let (msg, _) = opts.set_by_name("tab-size", "4").unwrap();
        assert_eq!(msg, ":set tab-size = 4");
        assert_eq!(opts.tab_size, 4);
    }

    #[test]
    fn test_date_formatting() {
        // Unix epoch timestamp: 1726214745 (2024-09-13 08:05:45)
        let short = format_timestamp(1_726_214_745, false);
        assert_eq!(short, "2024-09-13");
        let iso = format_timestamp(1_726_214_745, true);
        assert_eq!(iso, "2024-09-13 08:05");
    }

    #[test]
    fn test_author_helpers() {
        assert_eq!(abbreviate_author("Linus Torvalds"), "L. Torvalds");
        assert_eq!(abbreviate_author("John Michael Smith"), "J. M. Smith");
        assert_eq!(abbreviate_author("Alice"), "Alice");

        assert_eq!(author_email_prefix("torvalds@linux.org"), "torvalds");
        assert_eq!(author_email_prefix("Linus Torvalds"), "Linus Torvalds");
    }

    #[test]
    fn test_options_panel_bidirectional_cycling_and_toml_persistence() {
        let mut opts = ViewOptions::default();
        let default_baseline = ViewOptions::default();

        // 1. Bidirectional enum cycling (next + prev) restores initial state for every OptionId
        for desc in OPTIONS_REGISTRY {
            let initial_val = opts.option_value_string(desc.id);
            let _ = opts.toggle_by_id(desc.id);
            assert_ne!(
                opts.option_value_string(desc.id),
                initial_val,
                "toggle should change {}",
                desc.canonical_name
            );
            let _ = opts.prev_by_id(desc.id);
            assert_eq!(
                opts.option_value_string(desc.id),
                initial_val,
                "prev should restore {}",
                desc.canonical_name
            );
        }

        // 2. Modify several options, write into Config, save to a temporary local .toml file
        opts.toggle_line_number();
        opts.toggle_diff_layout();
        opts.toggle_date();
        opts.toggle_mouse();
        assert_eq!(opts.count_modified_from(&default_baseline), 4);

        let dir = tempfile::tempdir().unwrap();
        let custom_toml_path = dir.path().join("custom_user_config.toml");

        // Pre-populate existing [security] and [keybindings] to verify surgical preservation
        std::fs::write(
            &custom_toml_path,
            "[security]\ntrust_external_hooks = true\n\n[keybindings.generic]\n\"Q\" = \"quit\"\n",
        )
        .unwrap();

        let mut cfg = tigrs_core::Config::load_from_file(&custom_toml_path).unwrap();
        opts.write_into_config(&mut cfg);
        let saved_count = cfg
            .save_to_path(&tigrs_core::Config::default(), &custom_toml_path, true)
            .unwrap();
        assert!(saved_count >= 4);

        // 3. Reload the saved TOML file and verify both modified options AND preserved sections
        let saved_raw = std::fs::read_to_string(&custom_toml_path).unwrap();
        assert!(saved_raw.contains("[security]"));
        assert!(saved_raw.contains("trust_external_hooks = true"));
        let reloaded_cfg = tigrs_core::Config::load_from_file(&custom_toml_path).unwrap();
        assert_eq!(
            reloaded_cfg
                .keybindings
                .get("generic.Q")
                .map(String::as_str),
            Some("quit")
        );

        let mut reloaded_opts = ViewOptions::default();
        reloaded_opts.apply_config(&reloaded_cfg);
        assert!(reloaded_opts.line_number);
        assert_eq!(reloaded_opts.diff_layout, DiffLayout::SideBySide);
        assert_eq!(reloaded_opts.date_format, DateFormat::Short);
        assert!(!reloaded_opts.mouse);

        // 4. Verify OptionMenuState category tabs and panel rendering
        let mut menu = OptionMenuState::new();
        menu.set_category_tab(2); // Diff & Code
        assert_eq!(menu.category, Some(OptionCategory::Diff));
        assert_eq!(menu.visible_indices().len(), 13);

        let lines = menu.render_panel_lines(&reloaded_opts, &default_baseline, 120, 14);
        assert_eq!(lines.len(), 14);
        let joined = lines.join("\n");
        assert!(joined.contains("Options & Config"));
        assert!(joined.contains(" 2 Diff & Code "));
        assert!(joined.contains("Diff Layout"));
        assert!(joined.contains("side-by-side"));
        assert!(joined.contains("Ignore Whitespace"));
        assert!(!joined.contains("(ignore-space)"));
        assert!(!joined.contains(":set diff-layout"));
        assert!(!joined.contains("TOML:"));
    }

    #[test]
    fn test_ui_theme_cycling_set_and_toml_persistence() {
        let mut opts = ViewOptions::default();
        assert_eq!(opts.ui_theme, UiThemeId::Default);

        // 1. Cycle through all 14 built-in themes and verify paired syntax theme + palette
        for &expected in &UiThemeId::ALL[1..] {
            let msg = opts.cycle_ui_theme();
            assert_eq!(opts.ui_theme, expected);
            assert!(msg.contains(expected.as_str()));
            assert!(msg.contains(expected.family_label()));
            let palette = opts.ui_palette();
            assert!(palette.canvas_bg.is_some());
            assert!(palette.text_fg.is_some());
            assert!(palette.title_bar_active.bg.is_some());
            assert!(palette.status_bar.bg.is_some());
        }
        // One more cycle wraps back to Default
        opts.cycle_ui_theme();
        assert_eq!(opts.ui_theme, UiThemeId::Default);

        // 2. `:set ui-theme ?` lists available themes
        let (list_msg, eff) = opts.set_by_name("ui-theme", "?").unwrap();
        assert_eq!(eff, OptionEffect::None);
        assert!(list_msg.contains("catppuccin-mocha"));
        assert!(list_msg.contains("catppuccin-latte"));
        assert!(list_msg.contains("high-contrast-dark"));
        assert!(list_msg.contains("high-contrast-light"));

        // 3. `:set ui-theme = catppuccin-latte` sets Light theme and pairs syntax theme
        let (set_msg, eff) = opts.set_by_name("ui-theme", "catppuccin-latte").unwrap();
        assert_eq!(eff, OptionEffect::RefreshSyntax);
        assert_eq!(opts.ui_theme, UiThemeId::CatppuccinLatte);
        assert!(opts.ui_theme.is_light());
        assert_eq!(opts.syntax_theme, "Solarized (light)");
        assert!(set_msg.contains("catppuccin-latte (Light)"));

        // 4. Persist to config.toml and reload
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("theme_config.toml");
        let mut cfg = tigrs_core::Config::default();
        opts.write_into_config(&mut cfg);
        cfg.save_to_path(&tigrs_core::Config::default(), &toml_path, true)
            .unwrap();
        let raw_toml = std::fs::read_to_string(&toml_path).unwrap();
        assert!(raw_toml.contains("ui_theme = \"catppuccin-latte\""));

        let reloaded_cfg = tigrs_core::Config::load_from_file(&toml_path).unwrap();
        assert_eq!(reloaded_cfg.view.ui_theme, UiThemeId::CatppuccinLatte);
        let mut reloaded_opts = ViewOptions::default();
        reloaded_opts.apply_config(&reloaded_cfg);
        assert_eq!(reloaded_opts.ui_theme, UiThemeId::CatppuccinLatte);
        assert_eq!(reloaded_opts.syntax_theme, "Solarized (light)");
    }

    #[test]
    fn test_view_options_default_matches_apply_config_default() {
        let default_opts = ViewOptions::default();
        let default_cfg = tigrs_core::Config::default();
        let mut from_config = ViewOptions::default();
        from_config.apply_config(&default_cfg);
        assert_eq!(
            default_opts, from_config,
            "ViewOptions::default() must match ViewOptions::apply_config(&Config::default())"
        );

        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("default_check.toml");
        let mut roundtrip_cfg = tigrs_core::Config::default();
        default_opts.write_into_config(&mut roundtrip_cfg);
        let written = roundtrip_cfg
            .save_to_path(&default_cfg, &out_path, true)
            .unwrap();
        assert_eq!(
            written, 0,
            "writing ViewOptions::default() against Config::default() in minimal mode must emit 0 overrides"
        );
    }

    #[test]
    fn test_reset_all_preserves_author_colors_custom_subject_rules_and_no_color() {
        let mut opts = ViewOptions::default();
        opts.colors.insert(
            "main.cursor".to_string(),
            tigrs_core::ColorSpec::String("#ffffff".to_string()),
        );
        opts.author_colors
            .insert("alice@example.com".to_string(), "cyan".to_string());
        opts.custom_subject_rules.push(MainSubjectRuleConfig {
            pattern: "^WIP".to_string(),
            fg: "yellow".to_string(),
            bold: true,
            dim: false,
            italic: false,
            underline: false,
        });
        opts.no_color = true;
        opts.line_number = true;

        let (_msg, _eff) = opts.apply_menu_action(MenuAction::ResetAll);
        assert!(!opts.line_number, "normal view option must reset");
        assert!(opts.colors.contains_key("main.cursor"));
        assert_eq!(
            opts.author_colors
                .get("alice@example.com")
                .map(String::as_str),
            Some("cyan"),
            "ResetAll must preserve author_colors"
        );
        assert_eq!(
            opts.custom_subject_rules.len(),
            1,
            "ResetAll must preserve custom_subject_rules"
        );
        assert!(opts.no_color, "ResetAll must preserve no_color");
    }

    #[test]
    fn test_vertical_split_horizontal_preserved_across_unrelated_save() {
        let mut cfg =
            tigrs_core::Config::parse_toml("[general]\nvertical_split = \"horizontal\"\n")
                .expect("parse horizontal vertical_split");
        assert_eq!(
            cfg.general.vertical_split,
            tigrs_core::VerticalSplitMode::Horizontal
        );
        let mut opts = ViewOptions::default();
        opts.apply_config(&cfg);
        assert_eq!(opts.vertical_split, VerticalSplitMode::Horizontal);
        opts.line_number = true;
        opts.write_into_config(&mut cfg);
        assert_eq!(
            cfg.general.vertical_split,
            tigrs_core::VerticalSplitMode::Horizontal,
            "saving an unrelated option must preserve vertical_split = \"horizontal\""
        );
    }

    #[test]
    fn test_ui_memory_budget_monotonicity() {
        let lean = UiMemoryBudget::for_profile(MemoryProfile::Lean);
        let bal = UiMemoryBudget::for_profile(MemoryProfile::Balanced);
        let greedy = UiMemoryBudget::for_profile(MemoryProfile::Greedy);

        assert!(lean.diff_document_cache_capacity > 0);
        assert!(lean.diff_document_cache_capacity <= bal.diff_document_cache_capacity);
        assert!(bal.diff_document_cache_capacity <= greedy.diff_document_cache_capacity);
        assert!(lean.diff_document_cache_byte_budget <= bal.diff_document_cache_byte_budget);
        assert!(bal.diff_document_cache_byte_budget <= greedy.diff_document_cache_byte_budget);
        assert!(lean.max_diff_highlight_total_lines <= bal.max_diff_highlight_total_lines);
        assert!(bal.max_diff_highlight_total_lines <= greedy.max_diff_highlight_total_lines);
        assert!(lean.revwalk_absorb_batches <= bal.revwalk_absorb_batches);
        assert!(bal.revwalk_absorb_batches <= greedy.revwalk_absorb_batches);
        assert!(lean.prefetch_window_radius <= bal.prefetch_window_radius);
        assert!(bal.prefetch_window_radius <= greedy.prefetch_window_radius);
    }

    #[test]
    fn test_theme_cache_coherence_and_custom_colors_no_deadlock() {
        let mut opts = ViewOptions::default();
        let caps = crate::term_cap::TerminalCapabilities::default();

        // Built-in cache hits return identical Arc pointers without locking.
        let p1 = opts.ui_palette();
        let p2 = opts.ui_palette();
        assert!(std::sync::Arc::ptr_eq(&p1, &p2));

        // Direct field mutation must immediately invalidate and return the new palette.
        opts.ui_theme = UiThemeId::Dracula;
        let p_dracula = opts.ui_palette();
        assert_eq!(p_dracula.id, UiThemeId::Dracula);
        assert!(!std::sync::Arc::ptr_eq(&p1, &p_dracula));

        // Custom `[colors]` must resolve both `ui_palette` and `diff_theme` without deadlocking
        // and reflect subsequent edits immediately.
        opts.colors.insert(
            "diff-add".to_string(),
            tigrs_core::ColorSpec::String("cyan".to_string()),
        );
        let dt1 = opts.diff_theme(&caps);
        assert_eq!(dt1.add.fg, Some(crate::canvas::Color::Cyan));
        let dt2 = opts.diff_theme(&caps);
        assert!(std::sync::Arc::ptr_eq(&dt1, &dt2));

        opts.colors.insert(
            "diff-add".to_string(),
            tigrs_core::ColorSpec::String("magenta".to_string()),
        );
        let dt3 = opts.diff_theme(&caps);
        assert_eq!(dt3.add.fg, Some(crate::canvas::Color::Magenta));
        assert!(!std::sync::Arc::ptr_eq(&dt1, &dt3));
    }

    #[test]
    fn test_round22_set_diff_layout_validation_and_tab_size_underscore_alias() {
        let mut opts = ViewOptions::default();
        assert_eq!(opts.diff_layout, DiffLayout::Unified);
        assert!(
            opts.set_by_name("side-by-side", "bogus").is_err(),
            ":set side-by-side = bogus must return Err instead of enabling side-by-side"
        );
        assert_eq!(opts.diff_layout, DiffLayout::Unified);
        assert!(
            opts.set_by_name("unified", "bogus").is_err(),
            ":set unified = bogus must return Err"
        );
        opts.set_by_name("side-by-side", "yes").unwrap();
        assert_eq!(opts.diff_layout, DiffLayout::SideBySide);
        opts.set_by_name("unified", "yes").unwrap();
        assert_eq!(opts.diff_layout, DiffLayout::Unified);

        let (msg, eff) = opts.set_by_name("tab_size", "4").unwrap();
        assert_eq!(msg, ":set tab-size = 4");
        assert_eq!(eff, OptionEffect::RefreshDiff);
        assert_eq!(opts.tab_size, 4);
    }

    #[test]
    fn test_round23_ui_p0_4_apply_config_respects_explicit_dracula_with_nord() {
        let cfg_paired = tigrs_core::Config::parse_toml("[view]\nui_theme = \"nord\"\n").unwrap();
        let mut opts_paired = ViewOptions::default();
        opts_paired.apply_config(&cfg_paired);
        assert_eq!(opts_paired.ui_theme, UiThemeId::Nord);
        assert_eq!(
            opts_paired.syntax_theme,
            UiThemeId::Nord.paired_syntax_theme()
        );

        let cfg_auto = tigrs_core::Config::parse_toml(
            "[view]\nui_theme = \"nord\"\nsyntax_theme = \"auto\"\n",
        )
        .unwrap();
        let mut opts_auto = ViewOptions::default();
        opts_auto.apply_config(&cfg_auto);
        assert_eq!(
            opts_auto.syntax_theme,
            UiThemeId::Nord.paired_syntax_theme()
        );

        let mut cfg_explicit = tigrs_core::Config::parse_toml(
            "[view]\nui_theme = \"nord\"\nsyntax_theme = \"Dracula\"\n",
        )
        .unwrap();
        let mut opts_explicit = ViewOptions::default();
        opts_explicit.apply_config(&cfg_explicit);
        assert_eq!(opts_explicit.ui_theme, UiThemeId::Nord);
        assert_eq!(opts_explicit.syntax_theme, "Dracula");

        opts_explicit.syntax_theme = "Nord".to_string();
        opts_explicit.write_into_config(&mut cfg_explicit);
        assert!(cfg_explicit.view.syntax_theme_explicit);
        assert_eq!(cfg_explicit.view.syntax_theme, "Nord");
    }

    #[test]
    fn test_option_display_value_roundtrips_through_set_by_name() {
        let mut opts = ViewOptions::default();
        for desc in OPTIONS_REGISTRY {
            let initial = opts.option_value_string(desc.id);
            let mut steps = 0usize;
            loop {
                let raw = opts.option_value_string(desc.id);
                let disp = opts.option_display_value(MenuAction::Toggle(desc.id), Locale::En);
                let mut probe = ViewOptions::default();
                // Every raw `option_value_string` must parse cleanly through `:set`.
                probe
                    .set_by_name(desc.canonical_name, &raw)
                    .unwrap_or_else(|e| {
                        panic!(
                            "option_value_string({:?}) = {raw:?} rejected by set_by_name: {e}",
                            desc.id
                        )
                    });
                assert_eq!(
                    probe.option_value_string(desc.id),
                    raw,
                    "set_by_name round-trip drifted for {:?} value {raw:?}",
                    desc.id
                );
                // Non-boolean, non-Language, non-MouseScroll display values must equal canonical `:set` values.
                // (`MouseScroll` displays localized units like `"3 lines"` while its canonical `:set` value is `"3"`.)
                if desc.id == OptionId::MouseScroll {
                    let expected = if raw == "1" {
                        "1 line".to_string()
                    } else {
                        format!("{raw} lines")
                    };
                    assert_eq!(disp, expected);
                } else if desc.id != OptionId::Language && !matches!(disp.as_str(), "On" | "Off") {
                    let mut disp_probe = ViewOptions::default();
                    disp_probe
                        .set_by_name(desc.canonical_name, &disp)
                        .unwrap_or_else(|e| {
                            panic!(
                                "option_display_value({:?}) = {disp:?} rejected by set_by_name: {e}",
                                desc.id
                            )
                        });
                    assert_eq!(
                        disp_probe.option_value_string(desc.id),
                        raw,
                        "option_display_value({:?}) = {disp:?} did not round-trip to {raw:?}",
                        desc.id
                    );
                }
                let _ = opts.toggle_by_id(desc.id);
                steps += 1;
                if opts.option_value_string(desc.id) == initial || steps > 64 {
                    break;
                }
            }
            assert_eq!(
                opts.option_value_string(desc.id),
                initial,
                "Cycling {:?} failed to return to initial state within 64 steps",
                desc.id
            );
        }

        // AuthorFormat displays canonical "abbreviated" and accepts legacy "abbrev" alias.
        opts.author_format = AuthorFormat::Abbreviated;
        assert_eq!(
            opts.option_display_value(MenuAction::Toggle(OptionId::Author), Locale::En),
            "abbreviated"
        );
        assert_eq!(opts.option_value_string(OptionId::Author), "abbreviated");
        let mut alias_probe = ViewOptions::default();
        alias_probe.set_by_name("author", "abbrev").unwrap();
        assert_eq!(alias_probe.author_format, AuthorFormat::Abbreviated);
    }

    #[test]
    fn test_round2_diff_context_bounds_and_reset_ui_theme_noop_preserves_syntax_theme() {
        let mut opts = ViewOptions::default();

        // `:set diff-context` rejects values exceeding `u32::MAX` (including `usize::MAX`
        // sentinel collision) while accepting `diff_context`, valid u32 counts, and `full`.
        assert!(
            opts.set_by_name("diff-context", &usize::MAX.to_string())
                .is_err()
        );
        assert!(!opts.is_full_context());
        assert_eq!(opts.diff_context, 3);

        assert!(opts.set_by_name("diff-context", "5000000000").is_err());
        assert_eq!(opts.diff_context, 3);

        opts.set_by_name("diff_context", "7").unwrap();
        assert_eq!(opts.diff_context, 7);
        opts.set_by_name("diff-context", "full").unwrap();
        assert!(opts.is_full_context());

        // Resetting `UiTheme` when already at `Default` must be a no-op and must NOT
        // clobber a user's customized `syntax_theme`.
        let mut theme_opts = ViewOptions {
            syntax_theme: "Solarized (light)".to_string(),
            ..ViewOptions::default()
        };
        let (_msg, eff) = theme_opts.reset_by_id(OptionId::UiTheme);
        assert_eq!(eff, OptionEffect::None);
        assert_eq!(theme_opts.ui_theme, UiThemeId::Default);
        assert_eq!(
            theme_opts.syntax_theme, "Solarized (light)",
            "resetting already-default ui_theme must not clobber custom syntax_theme"
        );

        // compiled_subject_rules caching, DIM attr, empty rules, and startup_config_locale
        let mut rule_opts = ViewOptions::default();
        rule_opts.custom_subject_rules.clear();
        assert!(rule_opts.compiled_subject_rules().is_empty());
        rule_opts.custom_subject_rules.push(MainSubjectRuleConfig {
            pattern: "^WIP:".to_string(),
            fg: "gray".to_string(),
            bold: false,
            dim: true,
            italic: false,
            underline: false,
        });
        let first = rule_opts.compiled_subject_rules();
        assert_eq!(first.len(), 1);
        assert!(first[0].attrs.contains(crate::canvas::CellAttrs::DIM));
        let cached = rule_opts.compiled_subject_rules();
        assert!(Arc::ptr_eq(&first, &cached));
        assert_eq!(rule_opts.startup_config_locale(), tigrs_core::Locale::En);
    }
}
