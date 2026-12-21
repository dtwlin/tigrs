// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Declarative option registry (`define_options!`, `OptionId`, `OptionDescriptor`, `OPTIONS_REGISTRY`)
//! and `:set` / `:toggle` dispatch.

use super::{
    AuthorFormat, CommitOrder, DateFormat, DiffHintsMode, DiffIndicator, DiffLayout,
    DiffPresentation, GraphDisplay, HorizontalScrollStep, IgnoreCaseMode, IgnoreSpace,
    LineGraphics, MainAuthorColor, MainSpotlight, MemoryProfile, MenuAction, OptionCategory,
    SplitSize, TOGGLE_MENU_ITEMS, UiThemeId, VerticalSplitMode, ViewOptions, WordDiffPairing,
};
use crate::i18n::{
    catalog,
    fmt::{fmt_plural1, fmt1, fmt2},
};
use tigrs_core::{Language, Locale, LocaleSource};

/// Side effect required by the application state after an option is modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionEffect {
    /// No view rebuild required; change takes effect immediately on the next render.
    None,
    /// Rebuild uncommitted changes rows in the main view (`show-changes`, `show-untracked`).
    RefreshChanges,
    /// Rebuild structured diff document (`diff-layout`, `diff-presentation`, `diff-context`, etc.).
    RefreshDiff,
    /// Refresh syntax highlighting across code views (`DiffView`, `BlobView`, `BlameView`).
    RefreshSyntax,
    /// Reload commit history revwalk (`MainView`, `LogView`) when ordering changes (`commit-order`).
    ReloadHistory,
}

/// Function signature for setting an option by variable name and value string.
pub type OptionSetterFn =
    fn(&mut ViewOptions, &str, &str) -> Result<(String, OptionEffect), String>;

/// Declarative descriptor for a single toggleable/settable option in `OPTIONS_REGISTRY`.
pub struct OptionDescriptor {
    /// Unique identifier for the option.
    pub id: OptionId,
    /// Primary kebab-case option name (e.g. `"line-number"`).
    pub canonical_name: &'static str,
    /// Accepted alias names in `config.toml` and `:set` / `:toggle` commands.
    pub aliases: &'static [&'static str],
    /// Short lowercase label used for search matching in the Options drawer.
    pub menu_label: Option<&'static str>,
    /// Title-Case label displayed in the interactive Options & Config Panel.
    pub human_title: &'static str,
    /// Logical category tab in the Options & Config Panel.
    pub category: OptionCategory,
    /// Target section in `config.toml` (`"general"` or `"view"`).
    pub toml_section: &'static str,
    /// Target `snake_case` key name in `config.toml`.
    pub toml_key: &'static str,
    /// Concise human-readable description shown in the Options & Config Panel.
    pub description: &'static str,
    /// View refresh side effect triggered when this option changes.
    pub effect: OptionEffect,
    /// Whether toggling this option requires invalidating the damage-tracking screen cache.
    pub invalidates_screen: bool,
    /// Mutator function that cycles or toggles the option forward and returns a status message.
    pub toggle: fn(&mut ViewOptions) -> String,
    /// Mutator function that cycles the option backward (`prev`) and returns a status message.
    pub prev: fn(&mut ViewOptions) -> String,
    /// Mutator function that parses and assigns an explicit string value to the option.
    pub set: OptionSetterFn,
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

fn parse_config_bool_str(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "no" | "false" | "off" | "0"
    )
}

/// Declares all registered interactive options from a single source of truth.
///
/// Generates [`OptionId`], [`OptionId::action_name`], [`OptionId::descriptor`],
/// [`OPTIONS_REGISTRY`], `ViewOptions` toggle/prev/set mutators, value formatting,
/// options-drawer display values, and `apply_config` / `write_into_config` syncing.
macro_rules! define_options {
    (
        $(
            $(#[$doc:meta])+
            $variant:ident {
                field: $field:ident,
                kind: $kind_tag:ident ( $($kind_args:tt)* ),
                action: $action_name:literal,
                canonical: $canonical:literal,
                aliases: $aliases:expr,
                menu_label: $menu_label:literal,
                human_title: $human_title:literal,
                category: $category:expr,
                toml: ($toml_section:literal, $toml_key:literal),
                description: $description:literal,
                effect: $effect:expr,
                invalidates_screen: $invalidates_screen:expr,
                toggle_fn: $toggle_fn:ident,
                prev_fn: $prev_fn:ident,
                set_fn: $set_fn:ident $(,)?
            }
        ),* $(,)?
    ) => {
        /// Strongly-typed identifier for toggleable options in [`ViewOptions`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(usize)]
        pub enum OptionId {
            $(
                $(#[$doc])+
                $variant,
            )*
        }

        impl OptionId {
            /// Returns the canonical action name for toggling this option.
            #[must_use]
            pub const fn action_name(self) -> &'static str {
                match self {
                    $(Self::$variant => $action_name,)*
                }
            }

            /// Returns the static [`OptionDescriptor`] for this option ID.
            #[must_use]
            pub const fn descriptor(self) -> &'static OptionDescriptor {
                &OPTIONS_REGISTRY[self as usize]
            }
        }

        /// Registry table mapping all toggleable/settable options to their names, aliases, side effects, and mutators.
        pub const OPTIONS_REGISTRY: &[OptionDescriptor] = &[
            $(
                OptionDescriptor {
                    id: OptionId::$variant,
                    canonical_name: $canonical,
                    aliases: $aliases,
                    menu_label: Some($menu_label),
                    human_title: $human_title,
                    category: $category,
                    toml_section: $toml_section,
                    toml_key: $toml_key,
                    description: $description,
                    effect: $effect,
                    invalidates_screen: $invalidates_screen,
                    toggle: ViewOptions::$toggle_fn,
                    prev: ViewOptions::$prev_fn,
                    set: ViewOptions::$set_fn,
                },
            )*
        ];

        impl ViewOptions {
            $(
                define_options!(@methods
                    $variant, $field, $canonical, $toggle_fn, $prev_fn, $set_fn,
                    $kind_tag ( $($kind_args)* )
                );
            )*

            /// Returns the canonical string value of `id` in `self`.
            #[must_use]
            pub fn option_value_string(&self, id: OptionId) -> String {
                match id {
                    $(
                        OptionId::$variant => define_options!(@value_string self, $field, $kind_tag ( $($kind_args)* )),
                    )*
                }
            }

            fn option_id_display_value(&self, id: OptionId, locale: Locale) -> String {
                match id {
                    $(
                        OptionId::$variant => define_options!(@display_value self, locale, $field, $kind_tag ( $($kind_args)* )),
                    )*
                }
            }

            pub(super) fn apply_declarative_config(&mut self, config: &tigrs_core::Config) {
                $(
                    define_options!(@apply_config self, config, $field, $kind_tag ( $($kind_args)* ));
                )*
            }

            pub(super) fn write_declarative_config(&self, config: &mut tigrs_core::Config) {
                $(
                    define_options!(@write_config self, config, $field, $kind_tag ( $($kind_args)* ));
                )*
            }
        }
    };

    // ---- Method generators per option kind ----------------------------------

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, bool($sec:ident . $ckey:ident)) => {
        /// Toggles this boolean option on/off and returns the `:set` status message.
        pub fn $toggle_fn(&mut self) -> String {
            self.$field = !self.$field;
            format!(
                concat!(":set ", $canonical, " = {}"),
                if self.$field { "yes" } else { "no" }
            )
        }

        fn $set_fn(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
            if let Some(b) = parse_bool(value) {
                self.$field = b;
                Ok((
                    format!(
                        concat!(":set ", $canonical, " = {}"),
                        if b { "yes" } else { "no" }
                    ),
                    OptionId::$variant.descriptor().effect,
                ))
            } else {
                Err(format!(
                    concat!("Invalid value for '", $canonical, "': '{}' (expected yes/no/on/off)"),
                    value
                ))
            }
        }
    };

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, bool_str($sec:ident . $ckey:ident, $on:literal, $off:literal)) => {
        define_options!(@methods $variant, $field, $canonical, $toggle_fn, $prev_fn, $set_fn, bool($sec . $ckey));
    };

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, bool_custom($sec:ident . $ckey:ident)) => {};

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, config_enum($ty:ty, $sec:ident . $ckey:ident)) => {
        /// Cycles this option forward to its next variant and returns the `:set` status message.
        pub fn $toggle_fn(&mut self) -> String {
            self.$field = self.$field.next();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }

        /// Cycles this option backward to its previous variant and returns the `:set` status message.
        pub fn $prev_fn(&mut self) -> String {
            self.$field = self.$field.prev();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }

        fn $set_fn(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
            match value.parse::<$ty>() {
                Ok(parsed) => {
                    self.$field = parsed;
                    Ok((
                        format!(concat!(":set ", $canonical, " = {}"), parsed.as_str()),
                        OptionId::$variant.descriptor().effect,
                    ))
                }
                Err(_) => Err(format!(
                    concat!("Invalid value for '", $canonical, "': '{}' (expected {})"),
                    value,
                    <$ty>::EXPECTED.join("/")
                )),
            }
        }
    };

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, config_enum_if_changed($ty:ty, $sec:ident . $ckey:ident)) => {
        /// Cycles this option forward to its next variant and returns the `:set` status message.
        pub fn $toggle_fn(&mut self) -> String {
            self.$field = self.$field.next();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }

        /// Cycles this option backward to its previous variant and returns the `:set` status message.
        pub fn $prev_fn(&mut self) -> String {
            self.$field = self.$field.prev();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }

        fn $set_fn(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
            match value.parse::<$ty>() {
                Ok(parsed) => {
                    let changed = self.$field != parsed;
                    self.$field = parsed;
                    Ok((
                        format!(concat!(":set ", $canonical, " = {}"), parsed.as_str()),
                        if changed {
                            OptionId::$variant.descriptor().effect
                        } else {
                            OptionEffect::None
                        },
                    ))
                }
                Err(_) => Err(format!(
                    concat!("Invalid value for '", $canonical, "': '{}' (expected {})"),
                    value,
                    <$ty>::EXPECTED.join("/")
                )),
            }
        }
    };

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, config_enum_custom_set($ty:ty, $sec:ident . $ckey:ident)) => {
        /// Cycles this option forward to its next variant and returns the `:set` status message.
        pub fn $toggle_fn(&mut self) -> String {
            self.$field = self.$field.next();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }

        /// Cycles this option backward to its previous variant and returns the `:set` status message.
        pub fn $prev_fn(&mut self) -> String {
            self.$field = self.$field.prev();
            format!(concat!(":set ", $canonical, " = {}"), self.$field.as_str())
        }
    };

    (@methods $variant:ident, $field:ident, $canonical:literal, $toggle_fn:ident, $prev_fn:ident, $set_fn:ident, custom($vfn:ident, $wfn:ident)) => {};

    // ---- Value string formatters --------------------------------------------

    (@value_string $self:ident, $field:ident, bool($sec:ident . $ckey:ident)) => {
        if $self.$field { "yes" } else { "no" }.to_string()
    };
    (@value_string $self:ident, $field:ident, bool_str($sec:ident . $ckey:ident, $on:literal, $off:literal)) => {
        if $self.$field { "yes" } else { "no" }.to_string()
    };
    (@value_string $self:ident, $field:ident, bool_custom($sec:ident . $ckey:ident)) => {
        if $self.$field { "yes" } else { "no" }.to_string()
    };
    (@value_string $self:ident, $field:ident, config_enum($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@value_string $self:ident, $field:ident, config_enum_if_changed($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@value_string $self:ident, $field:ident, config_enum_custom_set($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@value_string $self:ident, $field:ident, custom($vfn:ident, $wfn:ident)) => {
        $self.$vfn()
    };

    // ---- Option display values ----------------------------------------------

    (@display_value $self:ident, $locale:ident, $field:ident, bool($sec:ident . $ckey:ident)) => {
        if $self.$field {
            catalog($locale).options.val_on
        } else {
            catalog($locale).options.val_off
        }
        .to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, bool_str($sec:ident . $ckey:ident, $on:literal, $off:literal)) => {
        if $self.$field {
            catalog($locale).options.val_on
        } else {
            catalog($locale).options.val_off
        }
        .to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, bool_custom($sec:ident . $ckey:ident)) => {
        if $self.$field {
            catalog($locale).options.val_on
        } else {
            catalog($locale).options.val_off
        }
        .to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, config_enum($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, config_enum_if_changed($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, config_enum_custom_set($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field.as_str().to_string()
    };
    (@display_value $self:ident, $locale:ident, $field:ident, custom($vfn:ident, $dfn:ident)) => {
        $self.$dfn($locale)
    };

    // ---- Config synchronization ---------------------------------------------

    (@apply_config $self:ident, $cfg:ident, $field:ident, bool($sec:ident . $ckey:ident)) => {
        $self.$field = $cfg.$sec.$ckey;
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, bool_custom($sec:ident . $ckey:ident)) => {
        $self.$field = $cfg.$sec.$ckey;
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, bool_str($sec:ident . $ckey:ident, $on:literal, $off:literal)) => {
        $self.$field = parse_config_bool_str(&$cfg.$sec.$ckey);
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, config_enum($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field = $cfg.$sec.$ckey;
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, config_enum_if_changed($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field = $cfg.$sec.$ckey;
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, config_enum_custom_set($ty:ty, $sec:ident . $ckey:ident)) => {
        $self.$field = $cfg.$sec.$ckey;
    };
    (@apply_config $self:ident, $cfg:ident, $field:ident, custom($vfn:ident, $wfn:ident)) => {};

    (@write_config $self:ident, $cfg:ident, $field:ident, bool($sec:ident . $ckey:ident)) => {
        $cfg.$sec.$ckey = $self.$field;
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, bool_custom($sec:ident . $ckey:ident)) => {
        $cfg.$sec.$ckey = $self.$field;
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, bool_str($sec:ident . $ckey:ident, $on:literal, $off:literal)) => {
        $cfg.$sec.$ckey = if $self.$field { $on } else { $off }.to_string();
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, config_enum($ty:ty, $sec:ident . $ckey:ident)) => {
        $cfg.$sec.$ckey = $self.$field;
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, config_enum_if_changed($ty:ty, $sec:ident . $ckey:ident)) => {
        $cfg.$sec.$ckey = $self.$field;
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, config_enum_custom_set($ty:ty, $sec:ident . $ckey:ident)) => {
        $cfg.$sec.$ckey = $self.$field;
    };
    (@write_config $self:ident, $cfg:ident, $field:ident, custom($vfn:ident, $wfn:ident)) => {};
}

define_options! {
    /// Display line numbers (`line-number`).
    LineNumber {
        field: line_number,
        kind: bool(view.line_number),
        action: "toggle-lineno",
        canonical: "line-number",
        aliases: &["lineno", "line_number", "number", "nu"],
        menu_label: "line numbers",
        human_title: "Line Numbers",
        category: OptionCategory::Diff,
        toml: ("view", "line_number"),
        description: "Show source line numbers in diff, blob, and main views",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_line_number,
        prev_fn: toggle_line_number,
        set_fn: set_line_number,
    },
    /// Commit date display format (`date`).
    Date {
        field: date_format,
        kind: config_enum(DateFormat, view.date),
        action: "toggle-date",
        canonical: "date",
        aliases: &[],
        menu_label: "dates",
        human_title: "Commit Date",
        category: OptionCategory::History,
        toml: ("view", "date"),
        description: "Commit timestamp format (relative, short, iso, or hidden)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_date,
        prev_fn: prev_date,
        set_fn: set_date,
    },
    /// Commit author display format (`author`).
    Author {
        field: author_format,
        kind: config_enum(AuthorFormat, view.author),
        action: "toggle-author",
        canonical: "author",
        aliases: &[],
        menu_label: "author",
        human_title: "Commit Author",
        category: OptionCategory::History,
        toml: ("view", "author"),
        description: "Commit author column style (full, abbreviated, email, hidden)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_author,
        prev_fn: prev_author,
        set_fn: set_author,
    },
    /// Display committer instead of or alongside author (`committer`).
    Committer {
        field: committer,
        kind: bool(view.committer),
        action: "toggle-committer",
        canonical: "committer",
        aliases: &[],
        menu_label: "committer",
        human_title: "Log Committer Header",
        category: OptionCategory::History,
        toml: ("view", "committer"),
        description: "Show Committer and CommitDate instead of Author and Date in log view",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_committer,
        prev_fn: toggle_committer,
        set_fn: set_committer,
    },
    /// Box-drawing graphics style (`line-graphics`).
    LineGraphics {
        field: line_graphics,
        kind: config_enum(LineGraphics, general.line_graphics),
        action: "toggle-graphic",
        canonical: "line-graphics",
        aliases: &["graphics", "graphic"],
        menu_label: "graphics",
        human_title: "Box & Graph Chars",
        category: OptionCategory::Appearance,
        toml: ("general", "line_graphics"),
        description: "Box-drawing character style (utf-8 or ascii)",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: true,
        toggle_fn: toggle_line_graphics,
        prev_fn: prev_line_graphics,
        set_fn: set_line_graphics,
    },
    /// Commit DAG graph display mode (`commit-title-graph`).
    CommitTitleGraph {
        field: commit_title_graph,
        kind: config_enum(GraphDisplay, view.commit_title_graph),
        action: "toggle-rev-graph",
        canonical: "commit-title-graph",
        aliases: &["rev-graph"],
        menu_label: "revision graph",
        human_title: "Revision Graph",
        category: OptionCategory::History,
        toml: ("view", "commit_title_graph"),
        description: "Commit DAG revision graph rendering mode (auto, v2, no)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_commit_title_graph,
        prev_fn: prev_commit_title_graph,
        set_fn: set_commit_title_graph,
    },
    /// Display file names in diff/tree/status (`file-name`).
    FileName {
        field: file_name,
        kind: bool_str(view.file_name, "always", "no"),
        action: "toggle-filename",
        canonical: "file-name",
        aliases: &["filename"],
        menu_label: "file names",
        human_title: "File Name Column",
        category: OptionCategory::Files,
        toml: ("view", "file_name"),
        description: "Show file name column in diff, tree, and status views",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_file_name,
        prev_fn: toggle_file_name,
        set_fn: set_file_name,
    },
    /// Display file sizes in tree view (`file-size`).
    FileSize {
        field: file_size,
        kind: bool_str(view.file_size, "default", "no"),
        action: "toggle-file-size",
        canonical: "file-size",
        aliases: &[],
        menu_label: "file sizes",
        human_title: "File Size Column",
        category: OptionCategory::Files,
        toml: ("view", "file_size"),
        description: "Show file size column in tree view",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_file_size,
        prev_fn: toggle_file_size,
        set_fn: set_file_size,
    },
    /// Ignore whitespace differences in diffs (`ignore-space`).
    IgnoreSpace {
        field: ignore_space,
        kind: config_enum(IgnoreSpace, view.ignore_space),
        action: "toggle-ignore-space",
        canonical: "ignore-space",
        aliases: &[],
        menu_label: "space changes",
        human_title: "Ignore Whitespace",
        category: OptionCategory::Diff,
        toml: ("view", "ignore_space"),
        description: "Ignore whitespace changes in diffs (no, all, some, at-eol)",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_ignore_space,
        prev_fn: prev_ignore_space,
        set_fn: set_ignore_space,
    },
    /// Word-level emphasis within modified diff lines (`word-diff`).
    WordDiff {
        field: word_diff,
        kind: bool(view.word_diff),
        action: "toggle-word-diff",
        canonical: "word-diff",
        aliases: &["word_diff"],
        menu_label: "word diff",
        human_title: "Inline Word Diff",
        category: OptionCategory::Diff,
        toml: ("view", "word_diff"),
        description: "Highlight changed tokens within modified diff lines",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_word_diff,
        prev_fn: toggle_word_diff,
        set_fn: set_word_diff,
    },
    /// Commit sorting order in log/main view (`commit-order`).
    CommitOrder {
        field: commit_order,
        kind: config_enum_if_changed(CommitOrder, view.commit_order),
        action: "toggle-commit-order",
        canonical: "commit-order",
        aliases: &[],
        menu_label: "commit order",
        human_title: "Commit Sort Order",
        category: OptionCategory::History,
        toml: ("view", "commit_order"),
        description: "Commit sort order in main view (default, topo, date, author-date, reverse)",
        effect: OptionEffect::ReloadHistory,
        invalidates_screen: false,
        toggle_fn: toggle_commit_order,
        prev_fn: prev_commit_order,
        set_fn: set_commit_order,
    },
    /// Display branch heads and tag ref labels (`commit-title-refs`).
    CommitTitleRefs {
        field: commit_title_refs,
        kind: bool(view.commit_title_refs),
        action: "toggle-refs",
        canonical: "commit-title-refs",
        aliases: &["refs"],
        menu_label: "reference display",
        human_title: "Branch & Tag Badges",
        category: OptionCategory::History,
        toml: ("view", "commit_title_refs"),
        description: "Show branch and tag ref badges on commit titles",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_commit_title_refs,
        prev_fn: toggle_commit_title_refs,
        set_fn: set_commit_title_refs,
    },
    /// Display local uncommitted changes in main view (`show-changes`).
    ShowChanges {
        field: show_changes,
        kind: bool(view.show_changes),
        action: "toggle-show-changes",
        canonical: "show-changes",
        aliases: &["show_changes"],
        menu_label: "local change display",
        human_title: "Uncommitted Changes",
        category: OptionCategory::Files,
        toml: ("view", "show_changes"),
        description: "Show staged/unstaged working tree changes in main view",
        effect: OptionEffect::RefreshChanges,
        invalidates_screen: false,
        toggle_fn: toggle_show_changes,
        prev_fn: toggle_show_changes,
        set_fn: set_show_changes,
    },
    /// Include untracked files among local changes in main view (`show-untracked`).
    ShowUntracked {
        field: show_untracked,
        kind: bool(view.show_untracked),
        action: "toggle-show-untracked",
        canonical: "show-untracked",
        aliases: &["show_untracked"],
        menu_label: "untracked change display",
        human_title: "Untracked Files",
        category: OptionCategory::Files,
        toml: ("view", "show_untracked"),
        description: "Show untracked working tree files in main/status views",
        effect: OptionEffect::RefreshChanges,
        invalidates_screen: false,
        toggle_fn: toggle_show_untracked,
        prev_fn: toggle_show_untracked,
        set_fn: set_show_untracked,
    },
    /// Display commit SHA IDs in main view (`id`).
    Id {
        field: commit_id,
        kind: bool(view.id),
        action: "toggle-id",
        canonical: "id",
        aliases: &[],
        menu_label: "commit ID display",
        human_title: "Commit SHA Column",
        category: OptionCategory::History,
        toml: ("view", "id"),
        description: "Show abbreviated commit SHA column in main view",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_id,
        prev_fn: toggle_id,
        set_fn: set_id,
    },
    /// Filter diff view to single file (`file-filter`).
    FileFilter {
        field: file_filter,
        kind: bool(view.file_filter),
        action: "toggle-file-filter",
        canonical: "file-filter",
        aliases: &[],
        menu_label: "file filtering",
        human_title: "Pathspec Filter",
        category: OptionCategory::Files,
        toml: ("view", "file_filter"),
        description: "Filter commits and diffs by active path filter",
        effect: OptionEffect::ReloadHistory,
        invalidates_screen: false,
        toggle_fn: toggle_file_filter,
        prev_fn: toggle_file_filter,
        set_fn: set_file_filter,
    },
    /// Filter revisions in main view (`rev-filter`).
    RevFilter {
        field: rev_filter,
        kind: bool(view.rev_filter),
        action: "toggle-rev-filter",
        canonical: "rev-filter",
        aliases: &[],
        menu_label: "revision filtering",
        human_title: "Revision Filter",
        category: OptionCategory::Files,
        toml: ("view", "rev_filter"),
        description: "Filter main view commits by active revision arguments",
        effect: OptionEffect::ReloadHistory,
        invalidates_screen: false,
        toggle_fn: toggle_rev_filter,
        prev_fn: toggle_rev_filter,
        set_fn: set_rev_filter,
    },
    /// Highlight commit title overflow past column threshold (`commit-title-overflow`).
    CommitTitleOverflow {
        field: commit_title_overflow,
        kind: custom(value_commit_title_overflow, display_commit_title_overflow),
        action: "toggle-title-overflow",
        canonical: "commit-title-overflow",
        aliases: &["title-overflow"],
        menu_label: "commit title overflow display",
        human_title: "Title Overflow (>50c)",
        category: OptionCategory::History,
        toml: ("view", "commit_title_overflow"),
        description: "Highlight commit subjects exceeding 50 columns",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_commit_title_overflow,
        prev_fn: toggle_commit_title_overflow,
        set_fn: set_commit_title_overflow,
    },
    /// Show untracked directories as single entries in status view (`status-show-untracked-dirs`).
    StatusShowUntrackedDirs {
        field: status_show_untracked_dirs,
        kind: bool(view.status_show_untracked_dirs),
        action: "toggle-untracked-dirs",
        canonical: "status-show-untracked-dirs",
        aliases: &["untracked-dirs"],
        menu_label: "untracked directory info",
        human_title: "Expand Untracked Dirs",
        category: OptionCategory::Files,
        toml: ("view", "status_show_untracked_dirs"),
        description: "List files inside untracked dirs in status view (Off collapses dirs)",
        effect: OptionEffect::RefreshChanges,
        invalidates_screen: false,
        toggle_fn: toggle_status_show_untracked_dirs,
        prev_fn: toggle_status_show_untracked_dirs,
        set_fn: set_status_show_untracked_dirs,
    },
    /// Split view orientation (`vertical-split`: `auto`, `horizontal`, `vertical`).
    VerticalSplit {
        field: vertical_split,
        kind: config_enum(VerticalSplitMode, general.vertical_split),
        action: "toggle-vertical-split",
        canonical: "vertical-split",
        aliases: &[],
        menu_label: "view split",
        human_title: "Split Orientation",
        category: OptionCategory::Appearance,
        toml: ("general", "vertical_split"),
        description: "Dual-pane split orientation (auto, horizontal, or vertical)",
        effect: OptionEffect::None,
        invalidates_screen: true,
        toggle_fn: toggle_vertical_split,
        prev_fn: prev_vertical_split,
        set_fn: set_vertical_split,
    },
    /// Diff presentation style: banner, fancy, or classic (`diff-presentation`).
    DiffPresentation {
        field: diff_presentation,
        kind: config_enum(DiffPresentation, view.diff_presentation),
        action: "toggle-diff-presentation",
        canonical: "diff-presentation",
        aliases: &["presentation"],
        menu_label: "presentation style",
        human_title: "Diff Header Style",
        category: OptionCategory::Diff,
        toml: ("view", "diff_presentation"),
        description: "Diff header and hunk decoration style (banner, fancy, or classic)",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_diff_presentation,
        prev_fn: prev_diff_presentation,
        set_fn: set_diff_presentation,
    },
    /// Diff layout mode: unified or side-by-side (`diff-layout`).
    DiffLayout {
        field: diff_layout,
        kind: config_enum_custom_set(DiffLayout, view.diff_layout),
        action: "toggle-diff-layout",
        canonical: "diff-layout",
        aliases: &[
            "layout",
            "diff-mode",
            "side-by-side",
            "side-to-side",
            "single",
            "unified",
        ],
        menu_label: "diff layout",
        human_title: "Diff Layout",
        category: OptionCategory::Diff,
        toml: ("view", "diff_layout"),
        description: "Compare old and new files in unified or side-by-side panes",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_diff_layout,
        prev_fn: prev_diff_layout,
        set_fn: set_diff_layout,
    },
    /// Diff indicator (+/-) column presentation mode (`diff-indicator`).
    DiffIndicator {
        field: diff_indicator,
        kind: config_enum(DiffIndicator, view.diff_indicator),
        action: "toggle-diff-indicator",
        canonical: "diff-indicator",
        aliases: &["indicator"],
        menu_label: "diff +/- indicators",
        human_title: "Diff +/- Signs",
        category: OptionCategory::Diff,
        toml: ("view", "diff_indicator"),
        description: "Leading +/- indicator column in diff view (auto, yes, no)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_diff_indicator,
        prev_fn: prev_diff_indicator,
        set_fn: set_diff_indicator,
    },
    /// Word diff line pairing algorithm (`word-diff-pairing`).
    WordDiffPairing {
        field: word_diff_pairing,
        kind: config_enum(WordDiffPairing, view.word_diff_pairing),
        action: "toggle-word-diff-pairing",
        canonical: "word-diff-pairing",
        aliases: &["pairing"],
        menu_label: "word diff pairing",
        human_title: "Word Diff Pairing",
        category: OptionCategory::Diff,
        toml: ("view", "word_diff_pairing"),
        description: "Word diff line pairing algorithm (similarity or positional)",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_word_diff_pairing,
        prev_fn: prev_word_diff_pairing,
        set_fn: set_word_diff_pairing,
    },
    /// Mouse tracking support (`mouse`).
    Mouse {
        field: mouse,
        kind: bool(general.mouse),
        action: "toggle-mouse",
        canonical: "mouse",
        aliases: &[],
        menu_label: "mouse support",
        human_title: "Mouse Support",
        category: OptionCategory::Appearance,
        toml: ("general", "mouse"),
        description: "Enable mouse clicks, split dragging, context menus, and wheel scrolling",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_mouse,
        prev_fn: toggle_mouse,
        set_fn: set_mouse,
    },
    /// Lines scrolled per vertical mouse wheel notch (`mouse-scroll`, `1..=20`).
    MouseScroll {
        field: mouse_scroll,
        kind: custom(value_mouse_scroll, display_mouse_scroll),
        action: "toggle-mouse-scroll",
        canonical: "mouse-scroll",
        aliases: &["mouse_scroll"],
        menu_label: "mouse scroll lines",
        human_title: "Mouse Scroll",
        category: OptionCategory::Appearance,
        toml: ("general", "mouse_scroll"),
        description: "Lines scrolled per vertical mouse wheel notch (1-20)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_mouse_scroll,
        prev_fn: prev_mouse_scroll,
        set_fn: set_mouse_scroll,
    },
    /// Code syntax highlighting in diff, blob, and blame views (`syntax-highlighting`).
    SyntaxHighlighting {
        field: syntax_highlighting,
        kind: bool(view.syntax_highlighting),
        action: "toggle-syntax-highlighting",
        canonical: "syntax-highlighting",
        aliases: &["syntax-highlight", "syntax"],
        menu_label: "syntax highlighting",
        human_title: "Syntax Highlighting",
        category: OptionCategory::Appearance,
        toml: ("view", "syntax_highlighting"),
        description: "Enable Tree-sitter / syntect syntax highlighting in code views",
        effect: OptionEffect::RefreshSyntax,
        invalidates_screen: false,
        toggle_fn: toggle_syntax_highlighting,
        prev_fn: toggle_syntax_highlighting,
        set_fn: set_syntax_highlighting,
    },
    /// Active syntax highlighting color theme (`syntax-theme`).
    SyntaxTheme {
        field: syntax_theme,
        kind: custom(value_syntax_theme, display_syntax_theme),
        action: "cycle-syntax-theme",
        canonical: "syntax-theme",
        aliases: &["theme"],
        menu_label: "syntax theme",
        human_title: "Code Syntax Theme",
        category: OptionCategory::Appearance,
        toml: ("view", "syntax_theme"),
        description: "Color theme for syntax highlighting (Dracula, Nord, etc.)",
        effect: OptionEffect::RefreshSyntax,
        invalidates_screen: false,
        toggle_fn: cycle_syntax_theme,
        prev_fn: prev_syntax_theme,
        set_fn: set_syntax_theme,
    },
    /// Read-only repository protection mode (`read-only`).
    ReadOnly {
        field: read_only,
        kind: bool_custom(general.read_only),
        action: "toggle-read-only",
        canonical: "read-only",
        aliases: &["readonly", "read_only", "ro"],
        menu_label: "read-only mode",
        human_title: "Read-Only Lock",
        category: OptionCategory::Appearance,
        toml: ("general", "read_only"),
        description: "Prevent repository state mutations (staging, commits, stash)",
        effect: OptionEffect::None,
        invalidates_screen: true,
        toggle_fn: toggle_read_only,
        prev_fn: toggle_read_only,
        set_fn: set_read_only,
    },
    /// Active UI color theme across all views and chrome (`ui-theme`).
    UiTheme {
        field: ui_theme,
        kind: custom(value_ui_theme, display_ui_theme),
        action: "cycle-ui-theme",
        canonical: "ui-theme",
        aliases: &["color-theme", "ui_theme", "color_theme", "uitheme"],
        menu_label: "UI color theme",
        human_title: "UI Color Theme",
        category: OptionCategory::Appearance,
        toml: ("view", "ui_theme"),
        description: "Full UI color theme (Adaptive, Dark, Light, High-Contrast)",
        effect: OptionEffect::RefreshSyntax,
        invalidates_screen: true,
        toggle_fn: cycle_ui_theme,
        prev_fn: prev_ui_theme,
        set_fn: set_ui_theme,
    },
    /// Soft line wrapping for long code lines (`wrap-lines`).
    WrapLines {
        field: wrap_lines,
        kind: bool(view.wrap_lines),
        action: "toggle-wrap-lines",
        canonical: "wrap-lines",
        aliases: &["wrap_lines", "wrap", "line-wrap"],
        menu_label: "wrap long lines",
        human_title: "Soft Wrap Lines",
        category: OptionCategory::Diff,
        toml: ("view", "wrap_lines"),
        description: "Soft-wrap long code lines in diff view instead of horizontal clipping",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_wrap_lines,
        prev_fn: toggle_wrap_lines,
        set_fn: set_wrap_lines,
    },
    /// Highlight moved/relocated code blocks in diffs (`color-moved`).
    ColorMoved {
        field: color_moved,
        kind: bool(view.color_moved),
        action: "toggle-color-moved",
        canonical: "color-moved",
        aliases: &["color_moved", "moved-blocks"],
        menu_label: "color moved blocks",
        human_title: "Moved Code Detection",
        category: OptionCategory::Diff,
        toml: ("view", "color_moved"),
        description: "Highlight relocated code blocks with distinct moved-from / moved-to tints",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_color_moved,
        prev_fn: toggle_color_moved,
        set_fn: set_color_moved,
    },
    /// Pin adaptive sticky file and function header in diff view (`diff-sticky-header`).
    DiffStickyHeader {
        field: diff_sticky_header,
        kind: bool(view.diff_sticky_header),
        action: "toggle-diff-sticky-header",
        canonical: "diff-sticky-header",
        aliases: &["diff_sticky_header", "sticky-header", "sticky_header"],
        menu_label: "sticky file header",
        human_title: "Sticky File Header",
        category: OptionCategory::Diff,
        toml: ("view", "diff_sticky_header"),
        description: "Pin an adaptive sticky file and function header when scrolling",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_diff_sticky_header,
        prev_fn: toggle_diff_sticky_header,
        set_fn: set_diff_sticky_header,
    },
    /// Contextual action hint chips in diff file banners (`diff-hints`).
    DiffHints {
        field: diff_hints,
        kind: config_enum(DiffHintsMode, view.diff_hints),
        action: "toggle-diff-hints",
        canonical: "diff-hints",
        aliases: &["diff_hints", "banner-hints"],
        menu_label: "diff banner hints",
        human_title: "Banner Key Hints",
        category: OptionCategory::Diff,
        toml: ("view", "diff_hints"),
        description: "Action key hints in diff file banners (auto, always, never)",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_diff_hints,
        prev_fn: prev_diff_hints,
        set_fn: set_diff_hints,
    },
    /// Automatically collapse files marked `linguist-generated` in `.gitattributes` (`diff-collapse-generated`).
    DiffCollapseGenerated {
        field: diff_collapse_generated,
        kind: bool(view.diff_collapse_generated),
        action: "toggle-diff-collapse-generated",
        canonical: "diff-collapse-generated",
        aliases: &["diff_collapse_generated", "collapse-generated"],
        menu_label: "collapse generated files",
        human_title: "Collapse Generated Files",
        category: OptionCategory::Diff,
        toml: ("view", "diff_collapse_generated"),
        description: "Automatically collapse files marked linguist-generated in .gitattributes",
        effect: OptionEffect::RefreshDiff,
        invalidates_screen: false,
        toggle_fn: toggle_diff_collapse_generated,
        prev_fn: toggle_diff_collapse_generated,
        set_fn: set_diff_collapse_generated,
    },
    /// Author column coloring mode in main view (`main-author-color`).
    MainAuthorColor {
        field: main_author_color,
        kind: config_enum(MainAuthorColor, view.main_author_color),
        action: "toggle-main-author-color",
        canonical: "main-author-color",
        aliases: &["main_author_color", "author-color", "author_color"],
        menu_label: "author color",
        human_title: "Author Coloring",
        category: OptionCategory::History,
        toml: ("view", "main_author_color"),
        description: "Author column color mode in main view (hash, me, off)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_author_color,
        prev_fn: prev_main_author_color,
        set_fn: set_main_author_color,
    },
    /// Interactive same-author / ancestry spotlight in main view (`main-spotlight`).
    MainSpotlight {
        field: main_spotlight,
        kind: config_enum(MainSpotlight, view.main_spotlight),
        action: "toggle-main-spotlight",
        canonical: "main-spotlight",
        aliases: &["main_spotlight", "spotlight"],
        menu_label: "author/ancestry spotlight",
        human_title: "Commit Spotlight",
        category: OptionCategory::History,
        toml: ("view", "main_spotlight"),
        description: "Interactive spotlight in main view (off, author, ancestry)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_spotlight,
        prev_fn: prev_main_spotlight,
        set_fn: set_main_spotlight,
    },
    /// Dim non-matching rows when a spotlight is active (`main-spotlight-dim-others`).
    MainSpotlightDimOthers {
        field: main_spotlight_dim_others,
        kind: bool(view.main_spotlight_dim_others),
        action: "toggle-main-spotlight-dim-others",
        canonical: "main-spotlight-dim-others",
        aliases: &["main_spotlight_dim_others", "spotlight-dim-others"],
        menu_label: "spotlight dim others",
        human_title: "Spotlight Dim Others",
        category: OptionCategory::History,
        toml: ("view", "main_spotlight_dim_others"),
        description: "Dim non-matching rows when author/ancestry spotlight is active",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_spotlight_dim_others,
        prev_fn: toggle_main_spotlight_dim_others,
        set_fn: set_main_spotlight_dim_others,
    },
    /// Dim commits not reachable from `HEAD` (`main-dim-unreachable`).
    MainDimUnreachable {
        field: main_dim_unreachable,
        kind: bool(view.main_dim_unreachable),
        action: "toggle-main-dim-unreachable",
        canonical: "main-dim-unreachable",
        aliases: &["main_dim_unreachable", "dim-unreachable"],
        menu_label: "dim unreachable",
        human_title: "Dim Unreachable Commits",
        category: OptionCategory::History,
        toml: ("view", "main_dim_unreachable"),
        description: "Dim commits not reachable from HEAD when browsing --all",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_dim_unreachable,
        prev_fn: toggle_main_dim_unreachable,
        set_fn: set_main_dim_unreachable,
    },
    /// Color commit SHAs by push/upstream status (`main-push-status`).
    MainPushStatus {
        field: main_push_status,
        kind: bool(view.main_push_status),
        action: "toggle-main-push-status",
        canonical: "main-push-status",
        aliases: &["main_push_status", "push-status"],
        menu_label: "push status indicator",
        human_title: "Push Status Indicator",
        category: OptionCategory::History,
        toml: ("view", "main_push_status"),
        description: "Highlight ahead/unpushed (↑) and unmerged commit SHAs in main view",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_push_status,
        prev_fn: toggle_main_push_status,
        set_fn: set_main_push_status,
    },
    /// Apply 6-bucket age heatmap gradient to Date column (`main-date-heat`).
    MainDateHeat {
        field: main_date_heat,
        kind: bool(view.main_date_heat),
        action: "toggle-main-date-heat",
        canonical: "main-date-heat",
        aliases: &["main_date_heat", "date-heat"],
        menu_label: "date heatmap",
        human_title: "Date Age Heatmap",
        category: OptionCategory::History,
        toml: ("view", "main_date_heat"),
        description: "Apply 6-bucket age heatmap gradient to Date column in main view",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_date_heat,
        prev_fn: toggle_main_date_heat,
        set_fn: set_main_date_heat,
    },
    /// Apply semantic subject highlighting rules (`main-subject-rules`).
    MainSubjectRules {
        field: main_subject_rules,
        kind: bool(view.main_subject_rules),
        action: "toggle-main-subject-rules",
        canonical: "main-subject-rules",
        aliases: &["main_subject_rules", "subject-rules"],
        menu_label: "subject rules",
        human_title: "Commit Subject Rules",
        category: OptionCategory::History,
        toml: ("view", "main_subject_rules"),
        description: "Highlight fixup!, Revert, WIP, conventional prefixes, and #123 in subjects",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_subject_rules,
        prev_fn: toggle_main_subject_rules,
        set_fn: set_main_subject_rules,
    },
    /// Highlight shortest unique SHA prefix (`main-unique-prefix`).
    MainUniquePrefix {
        field: main_unique_prefix,
        kind: bool(view.main_unique_prefix),
        action: "toggle-main-unique-prefix",
        canonical: "main-unique-prefix",
        aliases: &["main_unique_prefix", "unique-prefix"],
        menu_label: "unique SHA prefix",
        human_title: "Unique SHA Prefix",
        category: OptionCategory::History,
        toml: ("view", "main_unique_prefix"),
        description: "Bold shortest unique SHA prefix when id column is shown",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_unique_prefix,
        prev_fn: toggle_main_unique_prefix,
        set_fn: set_main_unique_prefix,
    },
    /// Dim merge commit subject boilerplate (`main-dim-merges`).
    MainDimMerges {
        field: main_dim_merges,
        kind: bool(view.main_dim_merges),
        action: "toggle-main-dim-merges",
        canonical: "main-dim-merges",
        aliases: &["main_dim_merges", "dim-merges"],
        menu_label: "dim merge subjects",
        human_title: "Dim Merge Subjects",
        category: OptionCategory::History,
        toml: ("view", "main_dim_merges"),
        description: "Dim Merge branch / Merge pull request boilerplate in commit subjects",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_main_dim_merges,
        prev_fn: toggle_main_dim_merges,
        set_fn: set_main_dim_merges,
    },
    /// UI display language (`language`, applied on restart).
    Language {
        field: language,
        kind: custom(value_language, display_language),
        action: "toggle-language",
        canonical: "language",
        aliases: &["lang", "locale"],
        menu_label: "language",
        human_title: "Language",
        category: OptionCategory::Appearance,
        toml: ("general", "language"),
        description: "UI display language (restart tigrs to apply)",
        effect: OptionEffect::None,
        invalidates_screen: false,
        toggle_fn: toggle_language,
        prev_fn: prev_language,
        set_fn: set_language,
    },
}

/// Returns `true` if `variable` names `read-only` or any read-only / update-mode alias.
#[must_use]
pub fn targets_read_only(variable: &str) -> bool {
    let lower = variable.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "update-mode" | "update_mode" | "rw") {
        return true;
    }
    find_descriptor(&lower).is_some_and(|desc| desc.id == OptionId::ReadOnly)
}

/// Returns `true` if `variable` names `mouse` or any of its aliases.
#[must_use]
pub fn targets_mouse(variable: &str) -> bool {
    let lower = variable.trim().to_ascii_lowercase();
    find_descriptor(&lower).is_some_and(|desc| desc.id == OptionId::Mouse)
}

/// Returns `true` if `variable` names `line-graphics` or any of its aliases.
#[must_use]
pub fn targets_line_graphics(variable: &str) -> bool {
    let lower = variable.trim().to_ascii_lowercase();
    find_descriptor(&lower).is_some_and(|desc| desc.id == OptionId::LineGraphics)
}

/// Returns `true` if `variable` names `file-filter` or any of its aliases.
#[must_use]
pub fn targets_file_filter(variable: &str) -> bool {
    let lower = variable.trim().to_ascii_lowercase();
    find_descriptor(&lower).is_some_and(|desc| desc.id == OptionId::FileFilter)
}

/// Returns `true` if `variable` names `rev-filter` or any of its aliases.
#[must_use]
pub fn targets_rev_filter(variable: &str) -> bool {
    let lower = variable.trim().to_ascii_lowercase();
    find_descriptor(&lower).is_some_and(|desc| desc.id == OptionId::RevFilter)
}

/// Looks up an [`OptionDescriptor`] in [`OPTIONS_REGISTRY`] by canonical name or alias (case-insensitive).
#[must_use]
pub fn find_descriptor(name: &str) -> Option<&'static OptionDescriptor> {
    OPTIONS_REGISTRY.iter().find(|d| {
        d.canonical_name.eq_ignore_ascii_case(name)
            || d.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
    })
}

impl ViewOptions {
    /// Toggles an option by its `OptionId`, returning the status message and required view refresh side effect.
    pub fn toggle_by_id(&mut self, id: OptionId) -> (String, OptionEffect) {
        let desc = id.descriptor();
        let msg = (desc.toggle)(self);
        (msg, desc.effect)
    }

    /// Cycles an option backward by its `OptionId`, returning the status message and required view refresh side effect.
    pub fn prev_by_id(&mut self, id: OptionId) -> (String, OptionEffect) {
        let desc = id.descriptor();
        let msg = (desc.prev)(self);
        (msg, desc.effect)
    }

    /// Resets a single option to its value in `ViewOptions::default()`.
    pub fn reset_by_id(&mut self, id: OptionId) -> (String, OptionEffect) {
        let prev_val = self.option_value_string(id);
        let def = Self::default();
        let val = def.option_value_string(id);
        let desc = id.descriptor();
        let set_msg = if prev_val == val {
            None
        } else {
            (desc.set)(self, desc.canonical_name, &val)
                .ok()
                .map(|(m, _)| m)
        };
        let new_val = self.option_value_string(id);
        let effect = if new_val == prev_val {
            OptionEffect::None
        } else {
            desc.effect
        };
        let msg = match id {
            OptionId::Language => {
                let cat = catalog(self.locale());
                if self.active_locale_source() != LocaleSource::Config {
                    fmt2(
                        cat.options.lang_set_override_toast,
                        self.language.as_str(),
                        self.locale().native_name(),
                    )
                    .replacen(":set ", ":reset ", 1)
                } else if self.has_pending_language_change() {
                    fmt1(cat.options.lang_set_restart_toast, self.language.as_str())
                        .replacen(":set ", ":reset ", 1)
                } else {
                    format!(":reset {} = {new_val}", desc.canonical_name)
                }
            }
            OptionId::ReadOnly if new_val != prev_val => set_msg.map_or_else(
                || format!(":reset {} = {new_val}", desc.canonical_name),
                |m| m.replacen(":set ", ":reset ", 1),
            ),
            _ => format!(":reset {} = {new_val}", desc.canonical_name),
        };
        (msg, effect)
    }

    /// Applies an option menu entry activation, returning the status message and
    /// required view refresh side effect.
    pub fn apply_menu_action(&mut self, action: MenuAction) -> (String, OptionEffect) {
        match action {
            MenuAction::Toggle(id) => self.toggle_by_id(id),
            MenuAction::Prev(id) => self.prev_by_id(id),
            MenuAction::DiffContext(delta) => {
                let prev = self.diff_context;
                let msg = self.toggle_diff_context(delta);
                let effect = if self.diff_context == prev {
                    OptionEffect::None
                } else {
                    OptionEffect::RefreshDiff
                };
                (msg, effect)
            }
            MenuAction::ResetDiffContext => {
                let prev = self.diff_context;
                let default_ctx = Self::default().diff_context;
                self.diff_context = default_ctx;
                let effect = if self.diff_context == prev {
                    OptionEffect::None
                } else {
                    OptionEffect::RefreshDiff
                };
                (format!(":reset diff-context = {default_ctx}"), effect)
            }
            MenuAction::Reset(id) => self.reset_by_id(id),
            MenuAction::ResetAll => {
                let preserved_colors = self.colors.clone();
                let preserved_author_colors = self.author_colors.clone();
                let preserved_subject_rules = self.custom_subject_rules.clone();
                let preserved_no_color = self.no_color;
                let preserved_system_locale = self.system_locale;
                let preserved_active_locale = self.active_locale;
                let preserved_active_locale_source = self.active_locale_source;
                let preserved_startup_config_locale = self.startup_config_locale;
                *self = Self::default();
                self.colors = preserved_colors;
                self.author_colors = preserved_author_colors;
                self.custom_subject_rules = preserved_subject_rules;
                self.no_color = preserved_no_color;
                self.system_locale = preserved_system_locale;
                self.active_locale = preserved_active_locale;
                self.active_locale_source = preserved_active_locale_source;
                self.startup_config_locale = preserved_startup_config_locale;
                let cat = catalog(self.locale());
                let msg = if self.has_pending_language_change() {
                    cat.options.reset_all_restart_toast
                } else {
                    cat.options.reset_all_toast
                };
                (msg.to_string(), OptionEffect::RefreshSyntax)
            }
        }
    }

    fn value_commit_title_overflow(&self) -> String {
        self.commit_title_overflow
            .map_or_else(|| "no".to_string(), |v| v.to_string())
    }

    fn value_syntax_theme(&self) -> String {
        self.syntax_theme.clone()
    }

    fn value_ui_theme(&self) -> String {
        self.ui_theme.as_str().to_string()
    }

    fn value_language(&self) -> String {
        self.language.as_str().to_string()
    }

    fn value_mouse_scroll(&self) -> String {
        self.mouse_scroll.to_string()
    }

    /// Preset cycle order for interactive `mouse-scroll` stepping.
    const MOUSE_SCROLL_PRESETS: [u16; 6] = [1, 2, 3, 5, 8, 10];

    /// Cycles `mouse-scroll` forward through `[1, 2, 3, 5, 8, 10]`, wrapping around.
    /// Non-preset values step to the nearest preset above (or wrap to `1`).
    pub fn toggle_mouse_scroll(&mut self) -> String {
        let next = Self::MOUSE_SCROLL_PRESETS
            .iter()
            .copied()
            .find(|&p| p > self.mouse_scroll)
            .unwrap_or(Self::MOUSE_SCROLL_PRESETS[0]);
        self.mouse_scroll = next;
        format!(":set mouse-scroll = {next}")
    }

    /// Cycles `mouse-scroll` backward through `[1, 2, 3, 5, 8, 10]`, wrapping around.
    /// Non-preset values step to the nearest preset below (or wrap to `10`).
    pub fn prev_mouse_scroll(&mut self) -> String {
        let prev = Self::MOUSE_SCROLL_PRESETS
            .iter()
            .rev()
            .copied()
            .find(|&p| p < self.mouse_scroll)
            .unwrap_or(Self::MOUSE_SCROLL_PRESETS[Self::MOUSE_SCROLL_PRESETS.len() - 1]);
        self.mouse_scroll = prev;
        format!(":set mouse-scroll = {prev}")
    }

    /// Sets `mouse-scroll` strictly to an integer in `1..=20`, leaving the last value
    /// intact on invalid input.
    pub fn set_mouse_scroll(
        &mut self,
        _key: &str,
        value: &str,
    ) -> Result<(String, OptionEffect), String> {
        let trimmed = value.trim();
        let min = tigrs_core::config::MIN_MOUSE_SCROLL;
        let max = tigrs_core::config::MAX_MOUSE_SCROLL;
        match trimmed.parse::<u16>() {
            Ok(n) if (min..=max).contains(&n) => {
                self.mouse_scroll = n;
                Ok((format!(":set mouse-scroll = {n}"), OptionEffect::None))
            }
            _ => Err(format!(
                "Invalid value for 'mouse-scroll': '{value}' (expected integer {min}..={max})"
            )),
        }
    }

    fn display_mouse_scroll(&self, locale: Locale) -> String {
        let cat = catalog(locale);
        fmt_plural1(
            locale,
            usize::from(self.mouse_scroll),
            cat.options.mouse_scroll_lines_one,
            cat.options.mouse_scroll_lines_many,
        )
    }

    fn display_commit_title_overflow(&self, locale: Locale) -> String {
        match self.commit_title_overflow {
            Some(limit_col) => limit_col.to_string(),
            None => catalog(locale).options.val_off.to_string(),
        }
    }

    fn display_syntax_theme(&self, _locale: Locale) -> String {
        self.syntax_theme.clone()
    }

    fn display_ui_theme(&self, _locale: Locale) -> String {
        self.ui_theme.as_str().to_string()
    }

    fn display_language(&self, locale: Locale) -> String {
        let cat = catalog(locale);
        match self.language {
            Language::Auto => fmt1(
                cat.options.lang_auto_label,
                self.system_locale().native_name(),
            ),
            explicit => explicit
                .resolve(self.system_locale())
                .native_name()
                .to_string(),
        }
    }

    /// Formats the plain-text current value for `action` in the Options & Config drawer.
    #[must_use]
    pub fn option_display_value(&self, action: MenuAction, locale: Locale) -> String {
        let cat = catalog(locale);
        match action {
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                if self.diff_context == Self::DIFF_CONTEXT_FULL {
                    cat.options.diff_context_full.to_string()
                } else {
                    fmt_plural1(
                        locale,
                        self.diff_context,
                        cat.options.diff_context_lines_one,
                        cat.options.diff_context_lines_many,
                    )
                }
            }
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                self.option_id_display_value(id, locale)
            }
            MenuAction::ResetAll => String::new(),
        }
    }

    /// Returns `true` if the given menu action's underlying option differs between `self` and `other`.
    #[must_use]
    pub fn option_differs_from(&self, other: &Self, action: MenuAction) -> bool {
        match action {
            MenuAction::DiffContext(_) | MenuAction::ResetDiffContext => {
                self.diff_context != other.diff_context
            }
            MenuAction::Toggle(id) | MenuAction::Prev(id) | MenuAction::Reset(id) => {
                self.option_value_string(id) != other.option_value_string(id)
            }
            MenuAction::ResetAll => self != other,
        }
    }

    /// Counts how many menu items in `TOGGLE_MENU_ITEMS` differ between `self` and `other`.
    #[must_use]
    pub fn count_modified_from(&self, other: &Self) -> usize {
        TOGGLE_MENU_ITEMS
            .iter()
            .filter(|it| self.option_differs_from(other, it.action))
            .count()
    }

    /// Toggles an option by its canonical Tig name string, returning both the status
    /// message and the required view refresh side effect.
    pub fn toggle_by_name_with_effect(
        &mut self,
        name: &str,
    ) -> Result<(String, OptionEffect), String> {
        if let Some(desc) = find_descriptor(name) {
            let msg = (desc.toggle)(self);
            return Ok((msg, desc.effect));
        }
        match name.to_ascii_lowercase().as_str() {
            "diff-context" | "context" => {
                Ok((self.toggle_diff_context(1), OptionEffect::RefreshDiff))
            }
            "update-mode" | "update_mode" | "rw" => {
                Ok((self.toggle_read_only(), OptionEffect::None))
            }
            "memory-profile" | "memory_profile" => {
                self.memory_profile = self.memory_profile.next();
                Ok((
                    format!(":set memory-profile = {}", self.memory_profile.as_str()),
                    OptionEffect::RefreshDiff,
                ))
            }
            "ignore-case" | "ignore_case" => {
                self.ignore_case = self.ignore_case.next();
                Ok((
                    format!(":set ignore-case = {}", self.ignore_case.as_str()),
                    OptionEffect::None,
                ))
            }
            "wrap-search" | "wrap_search" => {
                self.wrap_search = !self.wrap_search;
                Ok((
                    format!(
                        ":set wrap-search = {}",
                        if self.wrap_search { "yes" } else { "no" }
                    ),
                    OptionEffect::None,
                ))
            }
            "editor-line-number" | "editor_line_number" => {
                self.editor_line_number = !self.editor_line_number;
                Ok((
                    format!(
                        ":set editor-line-number = {}",
                        if self.editor_line_number { "yes" } else { "no" }
                    ),
                    OptionEffect::None,
                ))
            }
            _ => Err(format!("Unknown option: '{name}'")),
        }
    }

    /// Toggles an option by its canonical Tig name string.
    pub fn toggle_by_name(&mut self, name: &str) -> Result<String, String> {
        self.toggle_by_name_with_effect(name).map(|(msg, _)| msg)
    }

    /// Sets an option by name to `value` via `:set <variable> = <value>`,
    /// returning the status message and required view refresh side effect.
    pub fn set_by_name(
        &mut self,
        variable: &str,
        value: &str,
    ) -> Result<(String, OptionEffect), String> {
        if value.trim().eq_ignore_ascii_case("toggle") {
            return self.toggle_by_name_with_effect(variable);
        }
        if let Some(desc) = find_descriptor(variable) {
            return (desc.set)(self, variable, value);
        }
        let key_lower = variable.to_ascii_lowercase();
        match key_lower.as_str() {
            "update-mode" | "update_mode" | "rw" => {
                if let Some(b) = parse_bool(value) {
                    let ro = !b;
                    let ro_str = if ro { "true" } else { "false" };
                    self.set_read_only("read-only", ro_str)
                } else {
                    Err(format!(
                        "Invalid value for '{key_lower}': '{value}' (expected true/false/yes/no)"
                    ))
                }
            }
            "memory-profile" | "memory_profile" => match value.parse::<MemoryProfile>() {
                Ok(profile) => {
                    self.memory_profile = profile;
                    Ok((
                        format!(":set memory-profile = {}", profile.as_str()),
                        OptionEffect::RefreshDiff,
                    ))
                }
                Err(_) => Err(format!(
                    "Invalid value for 'memory-profile': '{value}' (expected lean, balanced, or greedy)"
                )),
            },
            "ignore-case" | "ignore_case" => match value.parse::<IgnoreCaseMode>() {
                Ok(mode) => {
                    self.ignore_case = mode;
                    Ok((
                        format!(":set ignore-case = {}", mode.as_str()),
                        OptionEffect::None,
                    ))
                }
                Err(_) => Err(format!(
                    "Invalid value for 'ignore-case': '{value}' (expected {})",
                    IgnoreCaseMode::EXPECTED.join("/")
                )),
            },
            "wrap-search" | "wrap_search" => {
                if let Some(b) = parse_bool(value) {
                    self.wrap_search = b;
                    Ok((
                        format!(":set wrap-search = {}", if b { "yes" } else { "no" }),
                        OptionEffect::None,
                    ))
                } else {
                    Err(format!(
                        "Invalid value for 'wrap-search': '{value}' (expected yes/no/on/off)"
                    ))
                }
            }
            "editor-line-number" | "editor_line_number" => {
                if let Some(b) = parse_bool(value) {
                    self.editor_line_number = b;
                    Ok((
                        format!(":set editor-line-number = {}", if b { "yes" } else { "no" }),
                        OptionEffect::None,
                    ))
                } else {
                    Err(format!(
                        "Invalid value for 'editor-line-number': '{value}' (expected yes/no/on/off)"
                    ))
                }
            }
            "split-view-height" | "split_view_height" => match value.parse::<SplitSize>() {
                Ok(size) => {
                    self.split_view_height = size;
                    Ok((
                        format!(":set split-view-height = {size}"),
                        OptionEffect::None,
                    ))
                }
                Err(_) => Err(format!(
                    "Invalid value for 'split-view-height': '{value}' (expected percentage e.g. 67% or positive integer)"
                )),
            },
            "split-view-width" | "split_view_width" => match value.parse::<SplitSize>() {
                Ok(size) => {
                    self.split_view_width = size;
                    Ok((
                        format!(":set split-view-width = {size}"),
                        OptionEffect::None,
                    ))
                }
                Err(_) => Err(format!(
                    "Invalid value for 'split-view-width': '{value}' (expected percentage e.g. 50% or positive integer)"
                )),
            },
            "horizontal-scroll" | "horizontal_scroll" => {
                match value.parse::<HorizontalScrollStep>() {
                    Ok(step) => {
                        self.horizontal_scroll = step;
                        Ok((
                            format!(":set horizontal-scroll = {step}"),
                            OptionEffect::None,
                        ))
                    }
                    Err(_) => Err(format!(
                        "Invalid value for 'horizontal-scroll': '{value}' (expected percentage e.g. 50% or positive integer)"
                    )),
                }
            }
            "history-size" | "history_size" => {
                if let Ok(n) = value.trim().parse::<usize>() {
                    self.history_size = n;
                    Ok((format!(":set history-size = {n}"), OptionEffect::None))
                } else {
                    Err(format!(
                        "Invalid value for 'history-size': '{value}' (expected non-negative integer)"
                    ))
                }
            }
            "side-by-side-min-width" | "side-to-side-min-width" => {
                if let Ok(min_w) = value.trim().parse::<u16>()
                    && min_w > 0
                {
                    self.side_by_side_min_width = min_w;
                    Ok((
                        format!(":set {key_lower} = {min_w}"),
                        OptionEffect::RefreshDiff,
                    ))
                } else {
                    Err(format!(
                        "Invalid value for '{key_lower}': '{value}' (expected positive integer)"
                    ))
                }
            }
            "diff-context" | "diff_context" | "context" => {
                match value.trim().parse::<tigrs_core::DiffContextLines>() {
                    Ok(tigrs_core::DiffContextLines::Full) => {
                        self.diff_context = Self::DIFF_CONTEXT_FULL;
                        Ok((
                            ":set diff-context = full".to_string(),
                            OptionEffect::RefreshDiff,
                        ))
                    }
                    Ok(tigrs_core::DiffContextLines::Lines(n))
                        if usize::try_from(n).is_ok_and(|v| v != Self::DIFF_CONTEXT_FULL) =>
                    {
                        self.diff_context = n as usize;
                        Ok((
                            format!(":set diff-context = {n}"),
                            OptionEffect::RefreshDiff,
                        ))
                    }
                    _ => Err(format!(
                        "Invalid value for 'diff-context': '{value}' (expected non-negative integer or 'full')"
                    )),
                }
            }
            "tab-size" | "tab_size" => {
                if let Ok(n) = value.trim().parse::<usize>() {
                    if (1..=32).contains(&n) {
                        self.tab_size = n;
                        Ok((format!(":set tab-size = {n}"), OptionEffect::RefreshDiff))
                    } else {
                        Err(format!(
                            "Invalid value for 'tab-size': '{value}' (must be 1-32)"
                        ))
                    }
                } else {
                    Err(format!(
                        "Invalid value for 'tab-size': '{value}' (expected integer)"
                    ))
                }
            }
            other => Err(format!(
                "Option '{other}' cannot be set via :set; use :toggle {other}"
            )),
        }
    }

    // ---- Custom option setters (for the 5 options with specialized semantics) ---

    fn set_commit_title_overflow(
        &mut self,
        _var: &str,
        value: &str,
    ) -> Result<(String, OptionEffect), String> {
        if let Ok(n) = value.trim().parse::<usize>() {
            self.commit_title_overflow = if n > 0 { Some(n) } else { None };
            Ok((
                format!(
                    ":set commit-title-overflow = {}",
                    if n > 0 {
                        n.to_string()
                    } else {
                        "no".to_string()
                    }
                ),
                OptionId::CommitTitleOverflow.descriptor().effect,
            ))
        } else if let Some(b) = parse_bool(value) {
            self.commit_title_overflow = if b { Some(50) } else { None };
            Ok((
                format!(
                    ":set commit-title-overflow = {}",
                    if b { "50" } else { "no" }
                ),
                OptionId::CommitTitleOverflow.descriptor().effect,
            ))
        } else {
            Err(format!(
                "Invalid value for 'commit-title-overflow': '{value}' (expected column number or yes/no)"
            ))
        }
    }

    fn set_diff_layout(
        &mut self,
        var: &str,
        value: &str,
    ) -> Result<(String, OptionEffect), String> {
        let key_lower = var.to_ascii_lowercase();
        let val_text = value.trim().to_ascii_lowercase();
        match key_lower.as_str() {
            "side-by-side" | "side-to-side" => {
                let Some(b) = parse_bool(value) else {
                    return Err(format!(
                        "Invalid value for '{key_lower}': '{value}' (expected yes/no/true/false/1/0)"
                    ));
                };
                self.diff_layout = if b {
                    DiffLayout::SideBySide
                } else {
                    DiffLayout::Unified
                };
                Ok((
                    format!(":set {key_lower} = {}", if b { "yes" } else { "no" }),
                    OptionId::DiffLayout.descriptor().effect,
                ))
            }
            "single" | "unified" => {
                let Some(b) = parse_bool(value) else {
                    return Err(format!(
                        "Invalid value for '{key_lower}': '{value}' (expected yes/no/true/false/1/0)"
                    ));
                };
                self.diff_layout = if b {
                    DiffLayout::Unified
                } else {
                    DiffLayout::SideBySide
                };
                Ok((
                    format!(":set {key_lower} = {}", if b { "yes" } else { "no" }),
                    OptionId::DiffLayout.descriptor().effect,
                ))
            }
            _ => match value.parse::<DiffLayout>() {
                Ok(DiffLayout::SideBySide) => {
                    self.diff_layout = DiffLayout::SideBySide;
                    let disp = if val_text.contains("to") {
                        "side-to-side"
                    } else {
                        "side-by-side"
                    };
                    Ok((
                        format!(":set {key_lower} = {disp}"),
                        OptionId::DiffLayout.descriptor().effect,
                    ))
                }
                Ok(DiffLayout::Unified) => {
                    self.diff_layout = DiffLayout::Unified;
                    let disp = if val_text == "single" {
                        "single"
                    } else {
                        "unified"
                    };
                    Ok((
                        format!(":set {key_lower} = {disp}"),
                        OptionId::DiffLayout.descriptor().effect,
                    ))
                }
                Err(_) => Err(format!(
                    "Invalid value for '{key_lower}': '{value}' (expected side-by-side/side-to-side or unified/single)"
                )),
            },
        }
    }

    fn set_syntax_theme(
        &mut self,
        _var: &str,
        value: &str,
    ) -> Result<(String, OptionEffect), String> {
        let val_text = value.trim().to_ascii_lowercase();
        let cat = catalog(self.locale());
        if value == "?" || val_text == "list" {
            let themes = crate::highlight::available_theme_names().join(", ");
            Ok((
                fmt1(cat.options.available_syntax_themes, &themes),
                OptionEffect::None,
            ))
        } else if let Some((canonical, _)) = crate::highlight::resolve_theme(value) {
            self.syntax_theme = canonical.to_string();
            Ok((
                format!(":set syntax-theme = {canonical}"),
                OptionId::SyntaxTheme.descriptor().effect,
            ))
        } else {
            Err(format!(
                "Unknown syntax theme: '{value}' (use ':set syntax-theme ?' to list available themes)"
            ))
        }
    }

    fn set_read_only(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
        let cat = catalog(self.locale());
        if let Some(b) = parse_bool(value) {
            self.read_only = b;
            let status = if b {
                cat.options.read_only_enabled_set
            } else {
                cat.options.read_only_disabled_set
            };
            Ok((status.to_string(), OptionId::ReadOnly.descriptor().effect))
        } else {
            Err(format!(
                "Invalid value for 'read-only': '{value}' (expected true/false/yes/no/on/off)"
            ))
        }
    }

    fn set_ui_theme(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
        let val_text = value.trim().to_ascii_lowercase();
        let cat = catalog(self.locale());
        if val_text == "?" || val_text == "list" {
            let names: Vec<String> = UiThemeId::ALL
                .iter()
                .map(|t| format!("{} ({})", t.as_str(), cat.options.theme_family_label(*t)))
                .collect();
            return Ok((
                fmt1(cat.options.available_ui_themes, &names.join(", ")),
                OptionEffect::None,
            ));
        }
        if let Ok(theme) = val_text.parse::<UiThemeId>() {
            self.ui_theme = theme;
            self.syntax_theme =
                crate::highlight::canonical_theme_name(theme.paired_syntax_theme()).to_string();
            Ok((
                fmt2(
                    cat.options.ui_theme_set_toast,
                    theme.as_str(),
                    cat.options.theme_family_label(theme),
                ),
                OptionId::UiTheme.descriptor().effect,
            ))
        } else {
            Err(format!(
                "Unknown UI color theme: '{value}' (use ':set ui-theme ?' to list available themes)"
            ))
        }
    }

    fn format_language_change_toast(&self) -> String {
        let cat = catalog(self.locale());
        if self.active_locale_source() != LocaleSource::Config {
            fmt2(
                cat.options.lang_set_override_toast,
                self.language.as_str(),
                self.locale().native_name(),
            )
        } else if self.has_pending_language_change() {
            fmt1(cat.options.lang_set_restart_toast, self.language.as_str())
        } else {
            format!(":set language = {}", self.language.as_str())
        }
    }

    /// Cycles the configured UI display language forward (`:toggle language` or Options drawer).
    pub fn toggle_language(&mut self) -> String {
        self.language = self.language.next();
        self.format_language_change_toast()
    }

    /// Cycles the configured UI display language backward (`Left` / `[` in Options drawer).
    pub fn prev_language(&mut self) -> String {
        self.language = self.language.prev();
        self.format_language_change_toast()
    }

    fn set_language(&mut self, _var: &str, value: &str) -> Result<(String, OptionEffect), String> {
        let val_text = value.trim();
        let cat = catalog(self.locale());
        if val_text == "?" || val_text.eq_ignore_ascii_case("list") {
            return Ok((
                fmt1(cat.options.lang_list_toast, &Language::EXPECTED.join(", ")),
                OptionEffect::None,
            ));
        }
        match val_text.parse::<Language>() {
            Ok(lang) => {
                self.language = lang;
                Ok((
                    self.format_language_change_toast(),
                    OptionId::Language.descriptor().effect,
                ))
            }
            Err(_) => Err(format!(
                "Invalid value for 'language': '{value}' (expected {})",
                Language::EXPECTED.join("/")
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_options_registry_integrity_and_human_titles() {
        let mut seen_ids = HashSet::new();
        let mut seen_names = HashSet::new();

        for (idx, desc) in OPTIONS_REGISTRY.iter().enumerate() {
            assert_eq!(
                desc.id as usize, idx,
                "OPTIONS_REGISTRY index {idx} must match OptionId discriminant {:?}",
                desc.id
            );
            assert!(
                seen_ids.insert(desc.id),
                "Duplicate OptionId in OPTIONS_REGISTRY: {:?}",
                desc.id
            );
            assert!(
                seen_names.insert(desc.canonical_name),
                "Duplicate canonical_name in OPTIONS_REGISTRY: {}",
                desc.canonical_name
            );
            assert!(!desc.toml_section.is_empty() && !desc.toml_key.is_empty());
            assert!(!desc.human_title.is_empty());
            assert!(
                !desc.description.is_empty(),
                "Description for {:?} must not be empty",
                desc.id
            );
        }
    }

    #[test]
    fn test_diff_header_options_set_and_widget_formatting() {
        let mut opts = ViewOptions::default();

        // 1. diff-presentation = banner / fancy / classic
        assert_eq!(
            opts.option_value_string(OptionId::DiffPresentation),
            "banner"
        );
        (OptionId::DiffPresentation.descriptor().set)(&mut opts, "diff-presentation", "fancy")
            .unwrap();
        assert_eq!(opts.diff_presentation, DiffPresentation::Fancy);
        (OptionId::DiffPresentation.descriptor().set)(&mut opts, "diff-presentation", "banner")
            .unwrap();
        assert_eq!(opts.diff_presentation, DiffPresentation::Banner);

        // 2. diff-sticky-header
        assert!(opts.diff_sticky_header);
        (OptionId::DiffStickyHeader.descriptor().set)(&mut opts, "diff-sticky-header", "no")
            .unwrap();
        assert!(!opts.diff_sticky_header);

        // 3. diff-hints = auto / always / never
        (OptionId::DiffHints.descriptor().set)(&mut opts, "diff-hints", "always").unwrap();
        assert_eq!(opts.diff_hints, tigrs_core::DiffHintsMode::Always);
        (OptionId::DiffHints.descriptor().set)(&mut opts, "diff-hints", "never").unwrap();
        assert_eq!(opts.diff_hints, tigrs_core::DiffHintsMode::Never);
        assert!(
            (OptionId::DiffHints.descriptor().set)(&mut opts, "diff-hints", "invalid").is_err()
        );

        // 4. diff-collapse-generated
        (OptionId::DiffCollapseGenerated.descriptor().set)(
            &mut opts,
            "diff-collapse-generated",
            "off",
        )
        .unwrap();
        assert!(!opts.diff_collapse_generated);
        assert!(
            (OptionId::DiffCollapseGenerated.descriptor().set)(
                &mut opts,
                "diff-collapse-generated",
                "bad"
            )
            .is_err()
        );
    }

    #[test]
    fn test_set_by_name_toggle_by_name_and_language_error_and_success_paths() {
        let mut opts = ViewOptions::default();

        // toggle_by_name_with_effect across special non-descriptor names
        let (msg, eff) = opts.toggle_by_name_with_effect("update-mode").unwrap();
        assert!(msg.contains("read-only") || msg.contains("update"));
        assert_eq!(eff, OptionEffect::None);
        let (_, eff) = opts.toggle_by_name_with_effect("memory-profile").unwrap();
        assert_eq!(eff, OptionEffect::RefreshDiff);
        let (_, eff) = opts.toggle_by_name_with_effect("ignore-case").unwrap();
        assert_eq!(eff, OptionEffect::None);
        let (_, eff) = opts.toggle_by_name_with_effect("wrap-search").unwrap();
        assert_eq!(eff, OptionEffect::None);
        let (_, eff) = opts
            .toggle_by_name_with_effect("editor-line-number")
            .unwrap();
        assert_eq!(eff, OptionEffect::None);
        let (_, eff) = opts.toggle_by_name_with_effect("diff-context").unwrap();
        assert_eq!(eff, OptionEffect::RefreshDiff);
        assert!(opts.toggle_by_name("no-such-option").is_err());

        // set_by_name valid & invalid values for all non-descriptor special branches
        assert!(opts.set_by_name("update-mode", "yes").is_ok());
        assert!(!opts.read_only);
        assert!(opts.set_by_name("update-mode", "invalid").is_err());

        assert!(opts.set_by_name("memory-profile", "lean").is_ok());
        assert_eq!(opts.memory_profile, MemoryProfile::Lean);
        assert!(opts.set_by_name("memory-profile", "turbo").is_err());

        assert!(opts.set_by_name("ignore-case", "smart-case").is_ok());
        assert!(opts.set_by_name("ignore-case", "bogus").is_err());

        assert!(opts.set_by_name("wrap-search", "no").is_ok());
        assert!(!opts.wrap_search);
        assert!(opts.set_by_name("wrap-search", "maybe").is_err());

        assert!(opts.set_by_name("editor-line-number", "no").is_ok());
        assert!(!opts.editor_line_number);
        assert!(opts.set_by_name("editor-line-number", "nope").is_err());

        assert!(opts.set_by_name("split-view-height", "55%").is_ok());
        assert!(opts.set_by_name("split-view-height", "0%").is_err());

        assert!(opts.set_by_name("split-view-width", "40%").is_ok());
        assert!(opts.set_by_name("split-view-width", "bad").is_err());

        assert!(opts.set_by_name("horizontal-scroll", "25%").is_ok());
        assert!(opts.set_by_name("horizontal-scroll", "bogus").is_err());

        assert!(opts.set_by_name("history-size", "250").is_ok());
        assert_eq!(opts.history_size, 250);
        assert!(opts.set_by_name("history-size", "-5").is_err());

        assert!(opts.set_by_name("side-by-side-min-width", "120").is_ok());
        assert_eq!(opts.side_by_side_min_width, 120);
        assert!(opts.set_by_name("side-by-side-min-width", "0").is_err());

        assert!(opts.set_by_name("diff-context", "full").is_ok());
        assert_eq!(opts.diff_context, ViewOptions::DIFF_CONTEXT_FULL);
        assert!(opts.set_by_name("diff-context", "7").is_ok());
        assert_eq!(opts.diff_context, 7);
        assert!(opts.set_by_name("diff-context", "bogus").is_err());

        assert!(opts.set_by_name("tab-size", "4").is_ok());
        assert_eq!(opts.tab_size, 4);
        assert!(opts.set_by_name("tab-size", "0").is_err());
        assert!(opts.set_by_name("tab-size", "99").is_err());
        assert!(opts.set_by_name("tab-size", "abc").is_err());

        // "toggle" value routes through toggle_by_name_with_effect
        assert!(opts.set_by_name("wrap-search", "toggle").is_ok());
        assert!(opts.wrap_search);
        assert!(opts.set_by_name("unknown-option", "1").is_err());

        // set_language list ("?" / "list"), valid language, and invalid error
        let (list_msg, eff) = opts.set_by_name("language", "?").unwrap();
        assert_eq!(eff, OptionEffect::None);
        assert!(list_msg.contains("en"));
        assert!(opts.set_by_name("language", "list").is_ok());
        assert!(opts.set_by_name("language", "ja").is_ok());
        assert_eq!(opts.language, tigrs_core::Language::Ja);
        assert!(opts.set_by_name("language", "klingon").is_err());
        let _ = opts.prev_language();

        // option_differs_from & display_value for ResetAll and DiffContext::Full
        let baseline = ViewOptions::default();
        assert!(opts.option_differs_from(&baseline, MenuAction::ResetAll));
        assert!(
            opts.option_display_value(MenuAction::ResetAll, tigrs_core::Locale::En)
                .is_empty()
        );
        opts.diff_context = ViewOptions::DIFF_CONTEXT_FULL;
        assert!(
            !opts
                .option_display_value(MenuAction::DiffContext(1), tigrs_core::Locale::En)
                .is_empty()
        );
    }
}
