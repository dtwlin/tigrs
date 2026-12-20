// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! String-valued display option enums shared by the config file and the UI.
//!
//! Every one of these settings is reachable from two directions — a
//! `config.toml` key and the interactive `:set` / toggle menu — and each
//! direction historically re-implemented its own
//! `match value.to_lowercase().as_str()` block. Those blocks drifted: some
//! accepted aliases the others rejected, and the config loader silently fell
//! back to the default on a typo.
//!
//! `config_enum!` derives all of it from a single alias table per enum, so
//! parsing, rendering, cycling, and (de)serialization can no longer disagree.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

pub use crate::i18n::Language;

/// Error returned when a configuration value does not name a known variant.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("invalid {type_name} value '{value}' (expected one of: {})", expected.join(", "))]
pub struct ParseConfigEnumError {
    /// Name of the option type that failed to parse (e.g. `"DiffLayout"`).
    pub type_name: &'static str,
    /// The offending value, trimmed.
    pub value: String,
    /// Canonical spellings accepted for this type.
    pub expected: &'static [&'static str],
}

/// Declares a string-valued configuration enum from a single alias table.
///
/// Each variant is written as `Variant = "canonical" , "alias", ...;`. From
/// that the macro generates:
///
/// - [`Self::as_str`] and [`std::fmt::Display`], returning the canonical spelling;
/// - [`Self::ALL`] and [`Self::next`], cycling variants in declaration order;
/// - [`std::str::FromStr`], accepting the canonical spelling and every alias
///   ASCII-case-insensitively and rejecting anything else;
/// - [`serde::Serialize`] / [`serde::Deserialize`] built on the two above, so a
///   `config.toml` file and `:set` accept the exact same syntax, and an
///   unrecognized value is reported instead of silently becoming the default.
///
/// A TOML boolean deserializes as if the strings `"true"` / `"false"` had been
/// written, which lets enums that list those as aliases (such as
/// `DiffIndicator`) accept `diff_indicator = true`.
macro_rules! config_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident = $canonical:literal $(, $alias:literal)* ;
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
        pub enum $name {
            $(
                $(#[$vmeta])*
                $variant,
            )+
        }

        impl $name {
            /// Every variant, in toggle-cycle order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Canonical spellings, in the same order as [`Self::ALL`].
            pub const EXPECTED: &'static [&'static str] = &[$($canonical),+];

            /// Returns the canonical option value representation.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $canonical,)+
                }
            }

            /// Returns the next variant in the toggle cycle, wrapping around.
            #[must_use]
            pub fn next(self) -> Self {
                let idx = Self::ALL
                    .iter()
                    .position(|candidate| *candidate == self)
                    .unwrap_or(0);
                Self::ALL[(idx + 1) % Self::ALL.len()]
            }

            /// Returns the previous variant in the toggle cycle, wrapping around.
            #[must_use]
            pub fn prev(self) -> Self {
                let idx = Self::ALL
                    .iter()
                    .position(|candidate| *candidate == self)
                    .unwrap_or(0);
                Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = ParseConfigEnumError;

            fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
                let value = s.trim();
                $(
                    if value.eq_ignore_ascii_case($canonical)
                        $(|| value.eq_ignore_ascii_case($alias))*
                    {
                        return Ok(Self::$variant);
                    }
                )+
                Err(ParseConfigEnumError {
                    type_name: stringify!($name),
                    value: value.to_string(),
                    expected: Self::EXPECTED,
                })
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                struct Visitor;

                impl de::Visitor<'_> for Visitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "one of: {}", $name::EXPECTED.join(", "))
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                        v.parse().map_err(de::Error::custom)
                    }

                    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                        let as_text = if v { "true" } else { "false" };
                        as_text.parse().map_err(de::Error::custom)
                    }

                    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                        v.to_string().parse().map_err(de::Error::custom)
                    }

                    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                        v.to_string().parse().map_err(de::Error::custom)
                    }
                }

                deserializer.deserialize_any(Visitor)
            }
        }
    };
}

config_enum! {
    /// Line graphics rendering style (Unicode box-drawing vs ASCII).
    pub enum LineGraphics {
        /// UTF-8 Unicode box-drawing characters (`│`, `├`, `─`, `┌`).
        #[default]
        Utf8 = "utf-8", "utf8", "unicode", "default";
        /// ASCII fallback characters (`|`, `\`, `/`, `+`).
        Ascii = "ascii";
    }
}

config_enum! {
    /// Commit sorting order in revision logs.
    pub enum CommitOrder {
        /// Default Git commit ordering (reverse chronological).
        #[default]
        Default = "default", "auto";
        /// Topological sorting (`--topo-order`).
        Topo = "topo", "topo-order";
        /// Date sorting (`--date-order`).
        Date = "date", "date-order";
        /// Author date sorting (`--author-date-order`).
        AuthorDate = "author-date", "author_date";
        /// Reverse commit order (`--reverse`).
        Reverse = "reverse";
    }
}

config_enum! {
    /// Diff presentation mode (single-line banner, fancy diff-so-fancy style, or classic unified).
    pub enum DiffPresentation {
        /// Single-line Gerrit-inspired file banner and human-readable hunk separators (default).
        #[default]
        Banner = "banner", "default", "compact", "gerrit";
        /// Fancy presentation with rule headers, functional context, and empty line markers.
        Fancy = "fancy";
        /// Classic unified diff presentation (`diff --git`, `index`, `---`, `+++`, `@@`).
        Classic = "classic", "git", "raw";
    }
}

config_enum! {
    /// Contextual action hint chips display mode in diff file banners (`[view] diff_hints`).
    pub enum DiffHintsMode {
        /// Automatically show hint chips when terminal width >= 100 columns.
        #[default]
        Auto = "auto", "default";
        /// Always show hint chips in file banners.
        Always = "always", "yes", "true", "on", "1";
        /// Never show hint chips in file banners.
        Never = "never", "no", "false", "off", "0";
    }
}

config_enum! {
    /// Diff layout mode (unified single pane vs side-by-side dual pane).
    pub enum DiffLayout {
        /// Unified diff view.
        #[default]
        Unified = "unified", "single", "default";
        /// Two-pane side-by-side diff view.
        SideBySide = "side-by-side", "side_by_side", "side-to-side", "side_to_side";
    }
}

config_enum! {
    /// Diff indicator (`+`/`-`) column presentation mode.
    pub enum DiffIndicator {
        /// Automatic: signs shown in classic, stripped in fancy (unless monochrome).
        #[default]
        Auto = "auto", "default";
        /// Always display the signs column.
        Yes = "yes", "true", "on", "1";
        /// Always strip the signs column (unless monochrome).
        No = "no", "false", "off", "0";
    }
}

config_enum! {
    /// Word diff line pairing algorithm.
    pub enum WordDiffPairing {
        /// Token similarity-based pairing.
        #[default]
        Similarity = "similarity", "default";
        /// Positional 1:1 pairing (equal-length runs only).
        Positional = "positional";
    }
}

config_enum! {
    /// Whitespace difference handling in diffs.
    pub enum IgnoreSpace {
        /// Respect all whitespace changes.
        #[default]
        No = "no", "false", "off", "0", "none", "default";
        /// Ignore all whitespace (`-w` / `--ignore-all-space`).
        All = "all", "yes", "true", "on", "1";
        /// Ignore whitespace amount changes (`-b` / `--ignore-space-change`).
        Some = "some";
        /// Ignore whitespace at end of lines (`--ignore-space-at-eol`).
        AtEol = "at-eol", "at_eol";
    }
}

config_enum! {
    /// Commit date display formatting mode.
    pub enum DateFormat {
        /// Human-friendly relative date (e.g. `"2d ago"`, `"3h ago"`).
        #[default]
        Relative = "relative", "default", "relative-compact", "yes", "true", "on", "1";
        /// Short ISO date (`"YYYY-MM-DD"`).
        Short = "short";
        /// Full ISO timestamp (`"YYYY-MM-DD HH:MM"`).
        Iso = "iso", "custom", "local";
        /// Disable date column.
        Off = "no", "false", "off", "0";
    }
}

config_enum! {
    /// Commit author display formatting mode.
    pub enum AuthorFormat {
        /// Full author name (e.g. `"Linus Torvalds"`).
        #[default]
        Full = "full", "default", "yes", "true", "on", "1";
        /// Abbreviated author name (e.g. `"L. Torvalds"`).
        Abbreviated = "abbreviated", "abbr", "abbrev";
        /// Author email username before `@`.
        Email = "email", "email-user";
        /// Disable author column.
        Off = "no", "false", "off", "0";
    }
}

config_enum! {
    /// Commit graph display mode.
    pub enum GraphDisplay {
        /// Automatically show graph when log order allows.
        Auto = "auto", "yes", "true", "on", "1", "v1";
        /// Extended v2 graph algorithm (default).
        #[default]
        V2 = "v2", "default";
        /// Disable graph drawing.
        No = "no", "false", "off", "0";
    }
}

config_enum! {
    /// Search case-sensitivity mode (`[general] ignore_case`).
    pub enum IgnoreCaseMode {
        /// Case-sensitive search (default).
        #[default]
        No = "no", "default", "false", "off", "0";
        /// Always ignore case during search.
        Yes = "yes", "true", "on", "1";
        /// Smart case: ignore case unless the pattern contains an uppercase character.
        SmartCase = "smart-case", "smart_case", "smart", "auto";
    }
}

config_enum! {
    /// Split view orientation (`[general] vertical_split`).
    pub enum VerticalSplitMode {
        /// Automatically choose split orientation based on terminal dimensions (default).
        #[default]
        Auto = "auto", "default";
        /// Horizontal split (stacked top/bottom).
        Horizontal = "horizontal", "no", "false", "off", "0";
        /// Vertical split (side-by-side left/right).
        Vertical = "vertical", "yes", "true", "on", "1";
    }
}

/// Parses either a percentage string (`"1%"..="100%"`) or a positive `u16` cell count.
fn parse_percent_or_u16(
    raw: &str,
    type_name: &'static str,
    expected: &'static [&'static str],
) -> std::result::Result<std::result::Result<u8, u16>, ParseConfigEnumError> {
    let trimmed = raw.trim();
    if let Some(pct_str) = trimmed.strip_suffix('%')
        && let Ok(pct) = pct_str.trim().parse::<u8>()
        && (1..=100).contains(&pct)
    {
        return Ok(Ok(pct));
    }
    if let Ok(n) = trimmed.parse::<u16>()
        && n >= 1
    {
        return Ok(Err(n));
    }
    Err(ParseConfigEnumError {
        type_name,
        value: trimmed.to_string(),
        expected,
    })
}

/// Split pane size expressed as either a viewport percentage (`"67%"`) or an absolute cell count (`12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SplitSize {
    /// Percentage of parent viewport dimension (`1..=100`).
    Percent(u8),
    /// Fixed number of terminal rows or columns (`>= 1`).
    Cells(u16),
}

impl Default for SplitSize {
    fn default() -> Self {
        Self::Percent(50)
    }
}

impl SplitSize {
    const EXPECTED: &'static [&'static str] = &["<1..=100>%", "<positive integer>"];
}

impl fmt::Display for SplitSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Percent(p) => write!(f, "{p}%"),
            Self::Cells(n) => write!(f, "{n}"),
        }
    }
}

impl std::str::FromStr for SplitSize {
    type Err = ParseConfigEnumError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match parse_percent_or_u16(s, "SplitSize", Self::EXPECTED)? {
            Ok(pct) => Ok(Self::Percent(pct)),
            Err(cells) => Ok(Self::Cells(cells)),
        }
    }
}

impl Serialize for SplitSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Percent(p) => serializer.serialize_str(&format!("{p}%")),
            Self::Cells(n) => serializer.serialize_i64(i64::from(*n)),
        }
    }
}

impl<'de> Deserialize<'de> for SplitSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = SplitSize;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a percentage string (e.g. \"67%\") or positive integer")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                v.parse().map_err(de::Error::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let n = u16::try_from(v).ok().filter(|&n| n >= 1).ok_or_else(|| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "SplitSize",
                        value: v.to_string(),
                        expected: SplitSize::EXPECTED,
                    })
                })?;
                Ok(SplitSize::Cells(n))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                let n = u16::try_from(v).ok().filter(|&n| n >= 1).ok_or_else(|| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "SplitSize",
                        value: v.to_string(),
                        expected: SplitSize::EXPECTED,
                    })
                })?;
                Ok(SplitSize::Cells(n))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Horizontal scroll step expressed as either a viewport percentage (`"50%"`) or a column count (`4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HorizontalScrollStep {
    /// Percentage of viewport width (`1..=100`).
    Percent(u8),
    /// Fixed number of columns (`>= 1`).
    Columns(u16),
}

impl Default for HorizontalScrollStep {
    fn default() -> Self {
        Self::Percent(50)
    }
}

impl HorizontalScrollStep {
    const EXPECTED: &'static [&'static str] = &["<1..=100>%", "<positive integer>"];
}

impl fmt::Display for HorizontalScrollStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Percent(p) => write!(f, "{p}%"),
            Self::Columns(n) => write!(f, "{n}"),
        }
    }
}

impl std::str::FromStr for HorizontalScrollStep {
    type Err = ParseConfigEnumError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match parse_percent_or_u16(s, "HorizontalScrollStep", Self::EXPECTED)? {
            Ok(pct) => Ok(Self::Percent(pct)),
            Err(cols) => Ok(Self::Columns(cols)),
        }
    }
}

impl Serialize for HorizontalScrollStep {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Percent(p) => serializer.serialize_str(&format!("{p}%")),
            Self::Columns(n) => serializer.serialize_i64(i64::from(*n)),
        }
    }
}

impl<'de> Deserialize<'de> for HorizontalScrollStep {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = HorizontalScrollStep;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a percentage string (e.g. \"50%\") or positive integer")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                v.parse().map_err(de::Error::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let n = u16::try_from(v).ok().filter(|&n| n >= 1).ok_or_else(|| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "HorizontalScrollStep",
                        value: v.to_string(),
                        expected: HorizontalScrollStep::EXPECTED,
                    })
                })?;
                Ok(HorizontalScrollStep::Columns(n))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                let n = u16::try_from(v).ok().filter(|&n| n >= 1).ok_or_else(|| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "HorizontalScrollStep",
                        value: v.to_string(),
                        expected: HorizontalScrollStep::EXPECTED,
                    })
                })?;
                Ok(HorizontalScrollStep::Columns(n))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Number of context lines shown around diff hunks (`[view] diff_context`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiffContextLines {
    /// Fixed number of context lines around each hunk (default: `3`).
    Lines(u32),
    /// Expand full-file context around hunks (`"full"`).
    Full,
}

impl Default for DiffContextLines {
    fn default() -> Self {
        Self::Lines(3)
    }
}

impl DiffContextLines {
    const EXPECTED: &'static [&'static str] = &["<non-negative integer>", "full"];
}

impl fmt::Display for DiffContextLines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lines(n) => write!(f, "{n}"),
            Self::Full => f.write_str("full"),
        }
    }
}

impl std::str::FromStr for DiffContextLines {
    type Err = ParseConfigEnumError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("full") {
            return Ok(Self::Full);
        }
        if let Ok(n) = trimmed.parse::<u32>() {
            return Ok(Self::Lines(n));
        }
        Err(ParseConfigEnumError {
            type_name: "DiffContextLines",
            value: trimmed.to_string(),
            expected: Self::EXPECTED,
        })
    }
}

impl Serialize for DiffContextLines {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Lines(n) => serializer.serialize_i64(i64::from(*n)),
            Self::Full => serializer.serialize_str("full"),
        }
    }
}

impl<'de> Deserialize<'de> for DiffContextLines {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = DiffContextLines;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative integer or \"full\"")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                v.parse().map_err(de::Error::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let n = u32::try_from(v).map_err(|_| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "DiffContextLines",
                        value: v.to_string(),
                        expected: DiffContextLines::EXPECTED,
                    })
                })?;
                Ok(DiffContextLines::Lines(n))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                let n = u32::try_from(v).map_err(|_| {
                    de::Error::custom(ParseConfigEnumError {
                        type_name: "DiffContextLines",
                        value: v.to_string(),
                        expected: DiffContextLines::EXPECTED,
                    })
                })?;
                Ok(DiffContextLines::Lines(n))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

config_enum! {
    /// Built-in UI view color theme across Adaptive, Dark, Light, and High-Contrast families.
    pub enum UiThemeId {
        /// Terminal-native adaptive ANSI palette preserving default foreground/background.
        #[default]
        Default = "default", "ansi", "adaptive", "terminal", "auto";
        /// Catppuccin Mocha soothing dark pastel palette.
        CatppuccinMocha = "catppuccin-mocha", "catppuccin_mocha", "catppuccin", "mocha", "dark";
        /// Dracula vibrant dark purple/cyan palette.
        Dracula = "dracula";
        /// Tokyo Night modern indigo dark palette.
        TokyoNight = "tokyo-night", "tokyo_night", "tokyonight";
        /// Gruvbox Dark warm retro earthy palette.
        GruvboxDark = "gruvbox-dark", "gruvbox_dark", "gruvbox";
        /// Nord arctic bluish dark palette.
        Nord = "nord";
        /// Solarized Dark precision CIELAB dark palette.
        SolarizedDark = "solarized-dark", "solarized_dark", "solarized";
        /// GitHub Primer Dark high-contrast dark palette.
        GithubDark = "github-dark", "github_dark", "githubdark";
        /// Catppuccin Latte warm daylight pastel light palette.
        CatppuccinLatte = "catppuccin-latte", "catppuccin_latte", "latte";
        /// GitHub Primer Light daylight palette.
        GithubLight = "github-light", "github_light", "githublight", "light";
        /// Solarized Light warm ivory daylight palette.
        SolarizedLight = "solarized-light", "solarized_light", "solarizedlight";
        /// Gruvbox Light warm paper daylight palette.
        GruvboxLight = "gruvbox-light", "gruvbox_light", "gruvboxlight";
        /// WCAG AAA High-Contrast Dark pitch-black palette.
        HighContrastDark = "high-contrast-dark", "high_contrast_dark", "hc-dark", "hc_dark", "high-contrast", "high_contrast", "hc";
        /// WCAG AAA High-Contrast Light pure-white palette.
        HighContrastLight = "high-contrast-light", "high_contrast_light", "hc-light", "hc_light";
    }
}

impl UiThemeId {
    /// Returns the 1-based position of this theme in [`Self::ALL`] (`1..=14`).
    #[must_use]
    pub const fn position(self) -> usize {
        match self {
            Self::Default => 1,
            Self::CatppuccinMocha => 2,
            Self::Dracula => 3,
            Self::TokyoNight => 4,
            Self::GruvboxDark => 5,
            Self::Nord => 6,
            Self::SolarizedDark => 7,
            Self::GithubDark => 8,
            Self::CatppuccinLatte => 9,
            Self::GithubLight => 10,
            Self::SolarizedLight => 11,
            Self::GruvboxLight => 12,
            Self::HighContrastDark => 13,
            Self::HighContrastLight => 14,
        }
    }

    /// Returns the human-readable family label (`"Adaptive"`, `"Dark"`, `"Light"`, or `"High-Contrast"`).
    #[must_use]
    pub const fn family_label(self) -> &'static str {
        match self {
            Self::Default => "Adaptive",
            Self::CatppuccinMocha
            | Self::Dracula
            | Self::TokyoNight
            | Self::GruvboxDark
            | Self::Nord
            | Self::SolarizedDark
            | Self::GithubDark => "Dark",
            Self::CatppuccinLatte
            | Self::GithubLight
            | Self::SolarizedLight
            | Self::GruvboxLight => "Light",
            Self::HighContrastDark | Self::HighContrastLight => "High-Contrast",
        }
    }

    /// Returns `true` when this theme is designed for a light/daylight background.
    #[must_use]
    pub const fn is_light(self) -> bool {
        matches!(
            self,
            Self::CatppuccinLatte
                | Self::GithubLight
                | Self::SolarizedLight
                | Self::GruvboxLight
                | Self::HighContrastLight
        )
    }

    /// Returns the recommended canonical `syntect` syntax highlighting theme paired with this UI theme.
    #[must_use]
    pub const fn paired_syntax_theme(self) -> &'static str {
        match self {
            Self::Default | Self::Dracula => "Dracula",
            Self::CatppuccinMocha => "base16-mocha.dark",
            Self::TokyoNight | Self::Nord => "Nord",
            Self::GruvboxDark => "gruvbox-dark",
            Self::SolarizedDark => "Solarized (dark)",
            Self::GithubDark => "TwoDark",
            Self::CatppuccinLatte | Self::SolarizedLight => "Solarized (light)",
            Self::GithubLight | Self::HighContrastLight => "GitHub",
            Self::GruvboxLight => "gruvbox-light",
            Self::HighContrastDark => "DarkNeon",
        }
    }
}

config_enum! {
    /// Memory-for-speed caching and speculative prefetch profile (`[performance] memory_profile`).
    pub enum MemoryProfile {
        /// Conservative memory footprint (~410 MB on a 1.5M-commit repo).
        Lean = "lean", "low", "minimal";
        /// Mid-tier caches and prefetch depth (~700 MB on a 1.5M-commit repo).
        Balanced = "balanced", "medium", "normal";
        /// Aggressive caching, larger delta-base/object caches, and wider prefetch (~1.5 GB on a 1.5M-commit repo).
        #[default]
        Greedy = "greedy", "high", "max", "fast", "default";
    }
}

config_enum! {
    /// Author coloring mode in main and log views (`[view] main_author_color`).
    pub enum MainAuthorColor {
        /// Deterministic 10-hue palette hash per author identity (lazygit-style, default).
        #[default]
        Hash = "hash", "auto", "default", "yes", "true", "on", "1";
        /// Highlight only the current repository user's commits; mute other authors.
        Me = "me", "self", "mine";
        /// Uniform theme `author_fg` color for all authors (classic tig style).
        Off = "off", "no", "false", "0", "none";
    }
}

config_enum! {
    /// Interactive spotlight mode in main view (`[view] main_spotlight`).
    pub enum MainSpotlight {
        /// Spotlight disabled.
        Off = "off", "no", "false", "0", "none";
        /// Highlight all commits authored by the currently selected commit's author (default).
        #[default]
        Author = "author", "same-author", "same_author", "who", "yes", "true", "on", "1", "default";
        /// Highlight all commits that are ancestors of the currently selected commit.
        Ancestry = "ancestry", "branch", "lineage", "parents", "dag";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_spelling_round_trips_through_parsing() {
        macro_rules! check_enum {
            ($ty:ty) => {
                for variant in <$ty>::ALL {
                    assert_eq!(variant.as_str().parse::<$ty>().unwrap(), *variant);
                }
                if let Ok(parsed_default) = "default".parse::<$ty>() {
                    assert_eq!(
                        parsed_default,
                        <$ty>::default(),
                        concat!(
                            stringify!($ty),
                            ": \"default\" alias must match Default::default()"
                        )
                    );
                }
            };
        }

        check_enum!(LineGraphics);
        check_enum!(CommitOrder);
        check_enum!(DiffPresentation);
        check_enum!(DiffHintsMode);
        check_enum!(DiffLayout);
        check_enum!(DiffIndicator);
        check_enum!(WordDiffPairing);
        check_enum!(IgnoreSpace);
        check_enum!(DateFormat);
        check_enum!(AuthorFormat);
        check_enum!(GraphDisplay);
        check_enum!(IgnoreCaseMode);
        check_enum!(VerticalSplitMode);
        check_enum!(UiThemeId);
        check_enum!(MemoryProfile);
        check_enum!(MainAuthorColor);
        check_enum!(MainSpotlight);

        assert_eq!(
            "abbr".parse::<AuthorFormat>().unwrap(),
            AuthorFormat::Abbreviated
        );
        assert_eq!("default".parse::<GraphDisplay>().unwrap(), GraphDisplay::V2);
        assert_eq!(
            "default".parse::<IgnoreCaseMode>().unwrap(),
            IgnoreCaseMode::No
        );
    }

    #[test]
    fn test_aliases_and_case_insensitivity() {
        assert_eq!(
            "SIDE_TO_SIDE".parse::<DiffLayout>().unwrap(),
            DiffLayout::SideBySide
        );
        assert_eq!("Single".parse::<DiffLayout>().unwrap(), DiffLayout::Unified);
        assert_eq!(
            "  auto  ".parse::<CommitOrder>().unwrap(),
            CommitOrder::Default
        );
        assert_eq!("UTF8".parse::<LineGraphics>().unwrap(), LineGraphics::Utf8);
        assert_eq!("On".parse::<DiffIndicator>().unwrap(), DiffIndicator::Yes);
    }

    /// A typo must be reported, not silently swallowed into the default.
    #[test]
    fn test_unknown_value_is_rejected_with_a_helpful_message() {
        let err = "sidebyside".parse::<DiffLayout>().unwrap_err();
        assert_eq!(err.value, "sidebyside");
        let text = err.to_string();
        assert!(text.contains("DiffLayout"), "{text}");
        assert!(text.contains("side-by-side"), "{text}");
    }

    #[test]
    fn test_next_cycles_in_declaration_order_and_wraps() {
        assert_eq!(CommitOrder::Default.next(), CommitOrder::Topo);
        assert_eq!(CommitOrder::Topo.next(), CommitOrder::Date);
        assert_eq!(CommitOrder::Date.next(), CommitOrder::AuthorDate);
        assert_eq!(CommitOrder::AuthorDate.next(), CommitOrder::Reverse);
        assert_eq!(CommitOrder::Reverse.next(), CommitOrder::Default);

        assert_eq!(LineGraphics::Utf8.next(), LineGraphics::Ascii);
        assert_eq!(LineGraphics::Ascii.next(), LineGraphics::Utf8);
    }

    #[test]
    fn test_serde_uses_canonical_strings_and_accepts_bools() {
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct Wrapper {
            layout: DiffLayout,
            indicator: DiffIndicator,
        }

        let toml_text = "layout = \"side_to_side\"\nindicator = true\n";
        let parsed: Wrapper = toml::from_str(toml_text).unwrap();
        assert_eq!(parsed.layout, DiffLayout::SideBySide);
        assert_eq!(parsed.indicator, DiffIndicator::Yes);

        let emitted = toml::to_string(&parsed).unwrap();
        assert!(emitted.contains("layout = \"side-by-side\""), "{emitted}");
        assert!(emitted.contains("indicator = \"yes\""), "{emitted}");
    }

    #[test]
    fn test_serde_rejects_unknown_value() {
        let err = toml::from_str::<DiffPresentation>("\"plaid\"").unwrap_err();
        assert!(err.to_string().contains("plaid"), "{err}");
    }

    #[test]
    fn test_typed_scalar_and_mode_config_values() {
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct Sample {
            ignore_case: IgnoreCaseMode,
            vertical_split: VerticalSplitMode,
            split_h: SplitSize,
            split_w: SplitSize,
            hscroll: HorizontalScrollStep,
            diff_ctx_num: DiffContextLines,
            diff_ctx_full: DiffContextLines,
        }

        let input = r#"
ignore_case = "auto"
vertical_split = true
split_h = "67%"
split_w = 40
hscroll = 4
diff_ctx_num = 5
diff_ctx_full = "full"
"#;
        let parsed: Sample = toml::from_str(input).unwrap();
        assert_eq!(parsed.ignore_case, IgnoreCaseMode::SmartCase);
        assert_eq!(parsed.vertical_split, VerticalSplitMode::Vertical);
        assert_eq!(parsed.split_h, SplitSize::Percent(67));
        assert_eq!(parsed.split_w, SplitSize::Cells(40));
        assert_eq!(parsed.hscroll, HorizontalScrollStep::Columns(4));
        assert_eq!(parsed.diff_ctx_num, DiffContextLines::Lines(5));
        assert_eq!(parsed.diff_ctx_full, DiffContextLines::Full);

        let serialized = toml::to_string(&parsed).unwrap();
        let reparsed: Sample = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed, parsed);

        assert!("0%".parse::<SplitSize>().is_err());
        assert!("101%".parse::<SplitSize>().is_err());
        assert!("0".parse::<SplitSize>().is_err());
        assert!("0%".parse::<HorizontalScrollStep>().is_err());
        assert!("-1".parse::<DiffContextLines>().is_err());
        assert!("bogus".parse::<DiffContextLines>().is_err());
        assert!("18446744073709551615".parse::<DiffContextLines>().is_err());
    }

    #[test]
    fn test_legacy_integer_config_enums_and_invalid_integer_diagnostics() {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct LegacyInts {
            vertical_split: VerticalSplitMode,
            ignore_case: IgnoreCaseMode,
            date: DateFormat,
            author: AuthorFormat,
            graph: GraphDisplay,
        }
        #[derive(Debug, Deserialize)]
        struct WrapSplit {
            #[allow(dead_code)]
            s: SplitSize,
        }
        #[derive(Debug, Deserialize)]
        struct WrapCtx {
            #[allow(dead_code)]
            c: DiffContextLines,
        }

        let legacy: LegacyInts = toml::from_str(
            "vertical_split = 1\nignore_case = 1\ndate = 0\nauthor = 1\ngraph = 0\n",
        )
        .expect("legacy 0/1 integers must deserialize cleanly");
        assert_eq!(legacy.vertical_split, VerticalSplitMode::Vertical);
        assert_eq!(legacy.ignore_case, IgnoreCaseMode::Yes);
        assert_eq!(legacy.date, DateFormat::Off);
        assert_eq!(legacy.author, AuthorFormat::Full);
        assert_eq!(legacy.graph, GraphDisplay::No);

        for bad in ["s = 0", "s = -1", "s = 70000"] {
            let err = toml::from_str::<WrapSplit>(bad).unwrap_err();
            assert!(err.to_string().contains("expected one of"), "{err}");
        }
        let ctx_err = toml::from_str::<WrapCtx>("c = -1").unwrap_err();
        assert!(ctx_err.to_string().contains("expected one of"), "{ctx_err}");
    }

    #[test]
    fn test_all_config_enums_prev_display_and_roundtrip() {
        macro_rules! check_cycle_and_display {
            ($ty:ty) => {
                for &v in <$ty>::ALL {
                    assert_eq!(v.to_string(), v.as_str());
                    assert_eq!(v.next().prev(), v);
                    assert_eq!(v.prev().next(), v);
                }
                assert_eq!(
                    <$ty>::ALL[0].prev(),
                    *<$ty>::ALL.last().unwrap(),
                    concat!(stringify!($ty), ": prev() from first must wrap to last")
                );
            };
        }

        check_cycle_and_display!(LineGraphics);
        check_cycle_and_display!(CommitOrder);
        check_cycle_and_display!(DiffPresentation);
        check_cycle_and_display!(DiffHintsMode);
        check_cycle_and_display!(DiffLayout);
        check_cycle_and_display!(DiffIndicator);
        check_cycle_and_display!(WordDiffPairing);
        check_cycle_and_display!(IgnoreSpace);
        check_cycle_and_display!(DateFormat);
        check_cycle_and_display!(AuthorFormat);
        check_cycle_and_display!(GraphDisplay);
        check_cycle_and_display!(IgnoreCaseMode);
        check_cycle_and_display!(VerticalSplitMode);
        check_cycle_and_display!(UiThemeId);
        check_cycle_and_display!(MemoryProfile);
        check_cycle_and_display!(MainAuthorColor);
        check_cycle_and_display!(MainSpotlight);
    }

    #[test]
    fn test_ui_theme_id_metadata_helpers() {
        assert_eq!(UiThemeId::ALL.len(), 14);
        for (idx, &theme) in UiThemeId::ALL.iter().enumerate() {
            assert_eq!(theme.position(), idx + 1, "position mismatch for {theme:?}");
            assert!(
                !theme.paired_syntax_theme().is_empty(),
                "paired_syntax_theme must be non-empty for {theme:?}"
            );
            let family = theme.family_label();
            assert!(
                matches!(family, "Adaptive" | "Dark" | "Light" | "High-Contrast"),
                "unexpected family {family:?} for {theme:?}"
            );
            if family == "Light" {
                assert!(
                    theme.is_light(),
                    "{theme:?} in Light family must be is_light()"
                );
            } else if family == "Dark" || family == "Adaptive" {
                assert!(
                    !theme.is_light(),
                    "{theme:?} in {family} family must not be is_light()"
                );
            }
        }
        assert!(UiThemeId::HighContrastLight.is_light());
        assert!(!UiThemeId::HighContrastDark.is_light());
        assert_eq!(UiThemeId::Default.paired_syntax_theme(), "Dracula");
        assert_eq!(UiThemeId::Nord.paired_syntax_theme(), "Nord");
        assert_eq!(UiThemeId::GithubLight.paired_syntax_theme(), "GitHub");
        assert_eq!(
            UiThemeId::HighContrastDark.paired_syntax_theme(),
            "DarkNeon"
        );
    }

    #[test]
    fn test_scalar_config_display_boundaries_and_serde_rejections() {
        #[derive(Debug, Deserialize)]
        struct WrapH {
            #[allow(dead_code)]
            h: HorizontalScrollStep,
        }
        #[derive(Debug, Deserialize)]
        struct WrapCtx {
            #[allow(dead_code)]
            c: DiffContextLines,
        }
        #[derive(Debug, Deserialize)]
        struct WrapLayout {
            #[allow(dead_code)]
            l: DiffLayout,
        }

        // Display -> FromStr roundtrips and boundary values
        for s in [
            SplitSize::Percent(1),
            SplitSize::Percent(100),
            SplitSize::Cells(1),
            SplitSize::Cells(u16::MAX),
        ] {
            assert_eq!(s.to_string().parse::<SplitSize>().unwrap(), s);
        }
        assert_eq!(SplitSize::default(), SplitSize::Percent(50));
        assert_eq!(
            " 50 % ".parse::<SplitSize>().unwrap(),
            SplitSize::Percent(50)
        );

        for h in [
            HorizontalScrollStep::Percent(1),
            HorizontalScrollStep::Percent(100),
            HorizontalScrollStep::Columns(1),
            HorizontalScrollStep::Columns(u16::MAX),
        ] {
            assert_eq!(h.to_string().parse::<HorizontalScrollStep>().unwrap(), h);
        }
        assert_eq!(
            HorizontalScrollStep::default(),
            HorizontalScrollStep::Percent(50)
        );
        assert!("101%".parse::<HorizontalScrollStep>().is_err());
        assert!("0".parse::<HorizontalScrollStep>().is_err());
        assert!("abc".parse::<HorizontalScrollStep>().is_err());

        for c in [
            DiffContextLines::Lines(0),
            DiffContextLines::Lines(u32::MAX),
            DiffContextLines::Full,
        ] {
            assert_eq!(c.to_string().parse::<DiffContextLines>().unwrap(), c);
        }
        assert_eq!(
            "FULL".parse::<DiffContextLines>().unwrap(),
            DiffContextLines::Full
        );
        assert_eq!(DiffContextLines::default(), DiffContextLines::Lines(3));

        for bad_h in ["h = 0", "h = -5", "h = 70000", "h = true"] {
            assert!(
                toml::from_str::<WrapH>(bad_h).is_err(),
                "expected error for {bad_h}"
            );
        }
        // DiffContextLines overflows u32 on i64::MAX
        assert!(toml::from_str::<WrapCtx>(&format!("c = {}", u64::from(u32::MAX) + 1)).is_err());
        assert!(toml::from_str::<WrapCtx>("c = true").is_err());

        // Enums without bool/int aliases reject TOML bools and integers
        assert!(toml::from_str::<WrapLayout>("l = true").is_err());
        assert!(toml::from_str::<WrapLayout>("l = false").is_err());
        assert!(toml::from_str::<WrapLayout>("l = 1").is_err());
    }

    #[test]
    fn test_serde_visit_u64_expecting_and_serialize_all_variants() {
        use serde::de::value::{Error as DeValError, U64Deserializer, UnitDeserializer};

        #[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
        struct PercentAndCols {
            split_pct: SplitSize,
            split_cells: SplitSize,
            h_pct: HorizontalScrollStep,
            h_cols: HorizontalScrollStep,
        }

        let u64_de = U64Deserializer::<DeValError>::new;
        let unit_de = UnitDeserializer::<DeValError>::new;

        // Exercise visit_u64 (which TOML's i64 integers never reach) for SplitSize,
        // HorizontalScrollStep, DiffContextLines, and config_enum! types.
        assert_eq!(
            SplitSize::deserialize(u64_de(42)).unwrap(),
            SplitSize::Cells(42)
        );
        assert!(SplitSize::deserialize(u64_de(0)).is_err());
        assert!(SplitSize::deserialize(u64_de(u64::MAX)).is_err());
        assert!(SplitSize::deserialize(unit_de()).is_err());

        assert_eq!(
            HorizontalScrollStep::deserialize(u64_de(8)).unwrap(),
            HorizontalScrollStep::Columns(8)
        );
        assert!(HorizontalScrollStep::deserialize(u64_de(0)).is_err());
        assert!(HorizontalScrollStep::deserialize(u64_de(u64::MAX)).is_err());
        assert!(HorizontalScrollStep::deserialize(unit_de()).is_err());

        assert_eq!(
            DiffContextLines::deserialize(u64_de(0)).unwrap(),
            DiffContextLines::Lines(0)
        );
        assert_eq!(
            DiffContextLines::deserialize(u64_de(u64::from(u32::MAX))).unwrap(),
            DiffContextLines::Lines(u32::MAX)
        );
        assert!(DiffContextLines::deserialize(u64_de(u64::MAX)).is_err());
        assert!(DiffContextLines::deserialize(unit_de()).is_err());

        // config_enum! visit_u64 and expecting()
        assert_eq!(
            DiffIndicator::deserialize(u64_de(1)).unwrap(),
            DiffIndicator::Yes
        );
        assert_eq!(
            DiffIndicator::deserialize(u64_de(0)).unwrap(),
            DiffIndicator::No
        );
        assert!(DiffIndicator::deserialize(u64_de(99)).is_err());
        let unit_err = DiffIndicator::deserialize(unit_de()).unwrap_err();
        assert!(unit_err.to_string().contains("one of:"), "{unit_err}");

        // Serialize both Percent and Cells/Columns variants
        let sample = PercentAndCols {
            split_pct: SplitSize::Percent(60),
            split_cells: SplitSize::Cells(25),
            h_pct: HorizontalScrollStep::Percent(33),
            h_cols: HorizontalScrollStep::Columns(12),
        };
        let encoded = toml::to_string(&sample).unwrap();
        assert!(encoded.contains("split_pct = \"60%\""), "{encoded}");
        assert!(encoded.contains("split_cells = 25"), "{encoded}");
        assert!(encoded.contains("h_pct = \"33%\""), "{encoded}");
        assert!(encoded.contains("h_cols = 12"), "{encoded}");
        let decoded: PercentAndCols = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, sample);
    }
}
