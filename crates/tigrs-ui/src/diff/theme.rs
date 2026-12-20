// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Theme and styling definitions for diff presentation.
//!
//! Provides `DiffStyle` and `DiffTheme` modeling colors, attributes, and
//! presentation modes across different terminal capabilities.

use crate::canvas::{CellAttrs, Color, Style};
use crate::diff::document::LineMarker;
use crate::options::{DiffIndicator, DiffPresentation};
use crate::term_cap::{ColorProfile, TerminalCapabilities};

/// Text attribute flags for diff styling.
///
/// Diff styles and rendered terminal cells describe the exact same SGR
/// attribute set, so this is an alias rather than a parallel type.
pub type Attrs = CellAttrs;

/// Unified foreground, background, and attribute style specification.
///
/// Alias for [`crate::canvas::Style`] so diff themes, UI palettes, and canvas
/// cells share one style type with zero conversion cost.
pub type DiffStyle = Style;

/// A custom dynamic line prefix color rule matching upstream Tig `color "<prefix>" fg bg [attr]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineColorRule {
    /// Prefix to match (case-insensitively).
    pub prefix: String,
    /// Style to apply when line matches.
    pub style: DiffStyle,
}

/// Theme describing the color and formatting rules for diff rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffTheme {
    /// Commit metadata and generic diff headers.
    pub header: DiffStyle,
    /// Commit ID header (`commit <hash>`).
    pub commit: DiffStyle,
    /// Merge commit parents header (`Merge: <parents>`).
    pub merge: DiffStyle,
    /// Author name and email headers.
    pub author: DiffStyle,
    /// Committer name and email headers.
    pub committer: DiffStyle,
    /// Author / committer date headers.
    pub date: DiffStyle,
    /// First line of commit message (subject).
    pub message_title: DiffStyle,
    /// Body lines of commit message.
    pub message_body: DiffStyle,
    /// Git commit message trailer (e.g. `Signed-off-by:`, `Reviewed-by:`).
    pub trailer: DiffStyle,
    /// Single file line in the diffstat summary table.
    pub stat_file: DiffStyle,
    /// Aggregated diffstat summary line.
    pub stat_summary: DiffStyle,
    /// Text exceeding commit title overflow column limit.
    pub overflow: DiffStyle,
    /// Old file path / removal header.
    pub file_old: DiffStyle,
    /// New file path / addition header.
    pub file_new: DiffStyle,
    /// Hunk range header (`@@ ... @@`).
    pub hunk_header: DiffStyle,
    /// Unchanged context lines.
    pub context: DiffStyle,
    /// Added diff lines.
    pub add: DiffStyle,
    /// Removed diff lines.
    pub del: DiffStyle,
    /// Intra-line added word emphasis.
    pub add_emphasis: DiffStyle,
    /// Intra-line removed word emphasis.
    pub del_emphasis: DiffStyle,
    /// Rule lines, separators, and delimiters.
    pub delimiter: DiffStyle,
    /// Line number gutter.
    pub gutter: DiffStyle,
    /// Empty line block indicator for added/removed whitespace-only lines.
    pub empty_block: DiffStyle,
    /// Side-by-side added line background tint.
    pub sbs_add_bg: Option<Color>,
    /// Side-by-side removed line background tint.
    pub sbs_del_bg: Option<Color>,
    /// Moved-to (added) block background tint.
    pub moved_add_bg: Option<Color>,
    /// Moved-from (removed) block background tint.
    pub moved_del_bg: Option<Color>,
    /// Side-by-side intra-line added word emphasis background tint.
    pub sbs_add_emph_bg: Option<Color>,
    /// Side-by-side intra-line removed word emphasis background tint.
    pub sbs_del_emph_bg: Option<Color>,
    /// Moved-to intra-line word emphasis background tint.
    pub moved_add_emph_bg: Option<Color>,
    /// Moved-from intra-line word emphasis background tint.
    pub moved_del_emph_bg: Option<Color>,
    /// Shaded filler background for unpaired half-rows in side-by-side mode.
    pub sbs_filler_bg: Option<Color>,
    /// Subtle TrueColor-only background tint for syntax-highlighted added lines in unified mode.
    pub syntax_add_bg: Option<Color>,
    /// Subtle TrueColor-only background tint for syntax-highlighted removed lines in unified mode.
    pub syntax_del_bg: Option<Color>,
    /// Whether this theme targets light-polarity surfaces.
    pub is_light: bool,
    /// Whether leading `+`/`-`/` ` sign characters should be stripped during paint.
    pub strip_signs: bool,
    /// Custom dynamic line prefix rules (evaluated in order).
    pub custom_rules: Vec<LineColorRule>,
    /// Negotiated terminal color profile for downsampling syntax colors.
    pub profile: ColorProfile,
}

impl DiffTheme {
    /// Classic upstream Tig diff theme (color-per-line, leading signs preserved).
    #[must_use]
    pub fn classic() -> Self {
        Self {
            header: DiffStyle::fg(Color::Yellow),
            commit: DiffStyle::fg(Color::Green),
            merge: DiffStyle::fg(Color::Blue),
            author: DiffStyle::fg(Color::Cyan),
            committer: DiffStyle::fg(Color::Magenta),
            date: DiffStyle::fg(Color::Yellow),
            message_title: DiffStyle::fg_attrs(Color::White, Attrs::BOLD),
            message_body: DiffStyle::default(),
            trailer: DiffStyle::fg(Color::Yellow),
            stat_file: DiffStyle::default(),
            stat_summary: DiffStyle::fg_attrs(Color::White, Attrs::BOLD),
            overflow: DiffStyle::fg(Color::Red),
            file_old: DiffStyle::fg(Color::Red),
            file_new: DiffStyle::fg(Color::Green),
            hunk_header: DiffStyle::fg(Color::Cyan),
            context: DiffStyle::default(),
            add: DiffStyle::fg(Color::Green),
            del: DiffStyle::fg(Color::Red),
            add_emphasis: DiffStyle {
                fg: None,
                bg: Some(Color::Ansi256(22)),
                attrs: Attrs::BOLD,
            },
            del_emphasis: DiffStyle {
                fg: None,
                bg: Some(Color::Ansi256(52)),
                attrs: Attrs::BOLD,
            },
            delimiter: DiffStyle::attrs_only(Attrs::DIM),
            gutter: DiffStyle::attrs_only(Attrs::DIM),
            empty_block: DiffStyle::reverse(Some(Color::Green), None),
            sbs_add_bg: Some(Color::Rgb(20, 44, 28)),
            sbs_del_bg: Some(Color::Rgb(54, 24, 30)),
            moved_add_bg: Some(Color::Rgb(18, 46, 62)),
            moved_del_bg: Some(Color::Rgb(48, 28, 66)),
            sbs_add_emph_bg: Some(Color::Rgb(45, 94, 64)),
            sbs_del_emph_bg: Some(Color::Rgb(110, 48, 59)),
            moved_add_emph_bg: Some(Color::Rgb(32, 86, 118)),
            moved_del_emph_bg: Some(Color::Rgb(92, 48, 128)),
            sbs_filler_bg: Some(Color::Rgb(30, 32, 42)),
            syntax_add_bg: Some(Color::Rgb(20, 44, 28)),
            syntax_del_bg: Some(Color::Rgb(54, 24, 30)),
            is_light: false,
            strip_signs: false,
            custom_rules: Vec::new(),
            profile: ColorProfile::TrueColor,
        }
    }

    /// Fancy diff-so-fancy style theme (rule banners, human hunk headers, stripped signs).
    #[must_use]
    pub fn fancy() -> Self {
        Self {
            header: DiffStyle::fg_attrs(Color::Yellow, Attrs::BOLD),
            commit: DiffStyle::fg_attrs(Color::Green, Attrs::BOLD),
            merge: DiffStyle::fg_attrs(Color::Blue, Attrs::BOLD),
            author: DiffStyle::fg_attrs(Color::Cyan, Attrs::BOLD),
            committer: DiffStyle::fg_attrs(Color::Magenta, Attrs::BOLD),
            date: DiffStyle::fg(Color::Yellow),
            message_title: DiffStyle::fg_attrs(Color::BrightWhite, Attrs::BOLD),
            message_body: DiffStyle::default(),
            trailer: DiffStyle::fg_attrs(Color::Yellow, Attrs::BOLD),
            stat_file: DiffStyle::default(),
            stat_summary: DiffStyle::fg_attrs(Color::White, Attrs::BOLD),
            overflow: DiffStyle::fg_attrs(Color::BrightRed, Attrs::BOLD),
            file_old: DiffStyle::fg_attrs(Color::Red, Attrs::BOLD),
            file_new: DiffStyle::fg_attrs(Color::Green, Attrs::BOLD),
            hunk_header: DiffStyle::fg_attrs(Color::Cyan, Attrs::BOLD),
            context: DiffStyle::default(),
            add: DiffStyle::fg(Color::Green),
            del: DiffStyle::fg(Color::Red),
            add_emphasis: DiffStyle::fg_attrs(Color::BrightGreen, Attrs::BOLD),
            del_emphasis: DiffStyle::fg_attrs(Color::BrightRed, Attrs::BOLD),
            delimiter: DiffStyle::attrs_only(Attrs::DIM),
            gutter: DiffStyle::attrs_only(Attrs::DIM),
            empty_block: DiffStyle::reverse(Some(Color::Green), None),
            sbs_add_bg: Some(Color::Rgb(20, 44, 28)),
            sbs_del_bg: Some(Color::Rgb(54, 24, 30)),
            moved_add_bg: Some(Color::Rgb(18, 46, 62)),
            moved_del_bg: Some(Color::Rgb(48, 28, 66)),
            sbs_add_emph_bg: Some(Color::Rgb(45, 94, 64)),
            sbs_del_emph_bg: Some(Color::Rgb(110, 48, 59)),
            moved_add_emph_bg: Some(Color::Rgb(32, 86, 118)),
            moved_del_emph_bg: Some(Color::Rgb(92, 48, 128)),
            sbs_filler_bg: Some(Color::Rgb(30, 32, 42)),
            syntax_add_bg: Some(Color::Rgb(20, 44, 28)),
            syntax_del_bg: Some(Color::Rgb(54, 24, 30)),
            is_light: false,
            strip_signs: true,
            custom_rules: Vec::new(),
            profile: ColorProfile::TrueColor,
        }
    }

    /// Gerrit-style single-line banner theme (compact file banner, human hunk separators,
    /// leading `+`/`-` signs preserved by default in Unified mode).
    #[must_use]
    pub fn banner() -> Self {
        let mut theme = Self::classic();
        theme.header = DiffStyle::fg_attrs(Color::Yellow, Attrs::BOLD);
        theme.hunk_header = DiffStyle::fg_attrs(Color::Cyan, Attrs::BOLD);
        theme
    }

    /// Applies color overrides and custom line rules from a Tig/Tigrs configuration color map.
    pub fn apply_custom_colors(
        &mut self,
        colors: &indexmap::IndexMap<String, tigrs_core::ColorSpec>,
    ) {
        for (area, spec) in colors {
            let style = style_from_spec(spec);
            let key = area.trim();
            match key.to_ascii_lowercase().as_str() {
                "diff-header" | "diff_header" => self.header = style,
                "diff-add" | "diff_add" => self.add = style,
                "diff-del" | "diff_del" => self.del = style,
                "diff-add-emphasis" | "diff_add_emphasis" => self.add_emphasis = style,
                "diff-del-emphasis" | "diff_del_emphasis" => self.del_emphasis = style,
                "diff-stat" | "diff_stat" => {
                    self.stat_file = style;
                    self.stat_summary = style;
                }
                "commit" => self.commit = style,
                "author" => self.author = style,
                "committer" => self.committer = style,
                "date" => self.date = style,
                "trailer" => self.trailer = style,
                "delimiter" => self.delimiter = style,
                "line-number" | "line_number" | "gutter" => self.gutter = style,
                "overflow" => self.overflow = style,
                "hunk-header" | "hunk_header" => self.hunk_header = style,
                "file-old" | "file_old" => self.file_old = style,
                "file-new" | "file_new" => self.file_new = style,
                _ => {
                    let unquoted = key.trim_matches('"');
                    let lower = unquoted.to_ascii_lowercase();
                    match lower.as_str() {
                        "author: " => self.author = style,
                        "commit: " | "committer " | "tagger: " => self.committer = style,
                        "merge: " | "parent " | "tree " => self.merge = style,
                        "date: " | "authordate: " | "commitdate: " | "taggerdate: " => {
                            self.date = style;
                        }
                        "commit " => self.commit = style,
                        // Skip non-diff UI/chrome color keys and scoped `<view>.<area>` entries so
                        // configuring `[colors] id/cursor/status/default` never overrides diff lines.
                        "" | "default" | "cursor" | "cursor-blur" | "cursor_blur" | "status"
                        | "status-warning" | "status_warning" | "title-focus" | "title_focus"
                        | "title-blur" | "title_blur" | "header" | "footer" | "search" | "main"
                        | "id" | "diff-index" | "diff_index" | "diff-chunk" | "diff_chunk"
                        | "graph-commit" | "graph_commit" | "main-revgraph" | "main_revgraph"
                        | "main-tracked" | "main_tracked" | "main-remote" | "main_remote"
                        | "main-tag" | "main_tag" | "main-local-tag" | "main_local_tag"
                        | "main-head" | "main_head" | "tree-dir" | "tree_dir" | "tree-file"
                        | "tree_file" | "commit-title" | "commit_title" => {}
                        _ if lower.contains('.')
                            || lower.starts_with("palette-")
                            || lower.starts_with("palette_") => {}
                        _ => {
                            self.custom_rules.push(LineColorRule {
                                prefix: unquoted.to_string(),
                                style,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Populates surface background tints for the active light/dark polarity and `self.profile`.
    pub fn refresh_surface_tints(&mut self) {
        let profile = self.profile;
        if profile == ColorProfile::Monochrome {
            self.sbs_add_bg = None;
            self.sbs_del_bg = None;
            self.moved_add_bg = None;
            self.moved_del_bg = None;
            self.sbs_add_emph_bg = None;
            self.sbs_del_emph_bg = None;
            self.moved_add_emph_bg = None;
            self.moved_del_emph_bg = None;
            self.sbs_filler_bg = None;
            self.syntax_add_bg = None;
            self.syntax_del_bg = None;
            return;
        }
        let ds = |r: u8, g: u8, b: u8| Some(Color::Rgb(r, g, b).downsample(profile));
        if self.is_light {
            self.sbs_add_bg = ds(218, 251, 225);
            self.sbs_del_bg = ds(255, 224, 229);
            self.moved_add_bg = ds(216, 243, 255);
            self.moved_del_bg = ds(237, 224, 255);
            self.sbs_add_emph_bg = ds(166, 227, 161);
            self.sbs_del_emph_bg = ds(245, 169, 184);
            self.moved_add_emph_bg = ds(166, 220, 250);
            self.moved_del_emph_bg = ds(210, 180, 250);
            self.sbs_filler_bg = ds(235, 237, 242);
        } else {
            self.sbs_add_bg = ds(20, 44, 28);
            self.sbs_del_bg = ds(54, 24, 30);
            self.moved_add_bg = ds(18, 46, 62);
            self.moved_del_bg = ds(48, 28, 66);
            self.sbs_add_emph_bg = ds(45, 94, 64);
            self.sbs_del_emph_bg = ds(110, 48, 59);
            self.moved_add_emph_bg = ds(32, 86, 118);
            self.moved_del_emph_bg = ds(92, 48, 128);
            self.sbs_filler_bg = ds(30, 32, 42);
        }
        // Subtle syntax-diff row tint is TrueColor-only so Ansi256 downsampling
        // cannot collide with `del_emphasis` (`Ansi256(52)`), and follows the
        // active light/dark polarity via `sbs_add_bg`/`sbs_del_bg`.
        if profile == ColorProfile::TrueColor {
            self.syntax_add_bg = self.sbs_add_bg;
            self.syntax_del_bg = self.sbs_del_bg;
        } else {
            self.syntax_add_bg = None;
            self.syntax_del_bg = None;
        }
    }

    /// Returns the base side-by-side row background tint for `marker`.
    #[inline]
    #[must_use]
    pub const fn sbs_diff_bg(&self, marker: LineMarker) -> Option<Color> {
        match marker {
            LineMarker::Add => self.sbs_add_bg,
            LineMarker::Del => self.sbs_del_bg,
            _ => None,
        }
    }

    /// Returns the moved-block background tint for `marker`.
    #[inline]
    #[must_use]
    pub const fn moved_diff_bg(&self, marker: LineMarker) -> Option<Color> {
        match marker {
            LineMarker::Add => self.moved_add_bg,
            LineMarker::Del => self.moved_del_bg,
            _ => None,
        }
    }

    /// Returns the side-by-side intra-line word emphasis background tint for `marker`.
    #[inline]
    #[must_use]
    pub const fn sbs_emph_bg(&self, marker: LineMarker) -> Option<Color> {
        match marker {
            LineMarker::Add => self.sbs_add_emph_bg,
            LineMarker::Del => self.sbs_del_emph_bg,
            _ => None,
        }
    }

    /// Returns the moved-block intra-line word emphasis background tint for `marker`.
    #[inline]
    #[must_use]
    pub const fn moved_emph_bg(&self, marker: LineMarker) -> Option<Color> {
        match marker {
            LineMarker::Add => self.moved_add_emph_bg,
            LineMarker::Del => self.moved_del_emph_bg,
            _ => None,
        }
    }

    /// Returns the subtle `TrueColor` background tint for syntax-highlighted unified diff lines.
    #[inline]
    #[must_use]
    pub const fn syntax_diff_bg(&self, marker: LineMarker) -> Option<Color> {
        match marker {
            LineMarker::Add => self.syntax_add_bg,
            LineMarker::Del => self.syntax_del_bg,
            _ => None,
        }
    }

    /// Applies semantic colors from a [`crate::ui_theme::UiPalette`] onto this diff theme.
    pub fn apply_ui_palette(&mut self, palette: &crate::ui_theme::UiPalette) {
        self.is_light = palette.id.is_light();
        self.refresh_surface_tints();
        if palette.id == tigrs_core::UiThemeId::Default {
            return;
        }
        let body_style = DiffStyle {
            fg: palette.text_fg,
            bg: palette.canvas_bg,
            attrs: Attrs::empty(),
        };
        self.header = palette.diff_header;
        self.commit = DiffStyle {
            fg: Some(palette.status_staged_fg),
            bg: palette.canvas_bg,
            attrs: if self.strip_signs {
                Attrs::BOLD
            } else {
                Attrs::empty()
            },
        };
        self.merge = DiffStyle {
            fg: Some(palette.tree_dir_fg),
            bg: palette.canvas_bg,
            attrs: if self.strip_signs {
                Attrs::BOLD
            } else {
                Attrs::empty()
            },
        };
        self.author = DiffStyle {
            fg: Some(palette.author_fg),
            bg: palette.canvas_bg,
            attrs: if self.strip_signs {
                Attrs::BOLD
            } else {
                Attrs::empty()
            },
        };
        self.committer = DiffStyle {
            fg: Some(palette.committer_fg),
            bg: palette.canvas_bg,
            attrs: if self.strip_signs {
                Attrs::BOLD
            } else {
                Attrs::empty()
            },
        };
        self.date = DiffStyle {
            fg: Some(palette.date_fg),
            bg: palette.canvas_bg,
            attrs: Attrs::empty(),
        };
        self.message_title = palette.diff_message_title;
        self.message_body = body_style;
        self.trailer = palette.diff_header;
        self.stat_file = body_style;
        self.stat_summary = palette.diff_stat_summary;
        self.overflow = DiffStyle {
            fg: Some(palette.title_overflow_fg),
            bg: palette.canvas_bg,
            attrs: Attrs::BOLD,
        };
        self.file_old = DiffStyle {
            fg: Some(palette.status_unstaged_fg),
            bg: palette.canvas_bg,
            attrs: Attrs::BOLD,
        };
        self.file_new = DiffStyle {
            fg: Some(palette.status_staged_fg),
            bg: palette.canvas_bg,
            attrs: Attrs::BOLD,
        };
        self.hunk_header = palette.diff_hunk_header;
        self.context = body_style;
        self.add = palette.diff_add;
        self.del = palette.diff_del;
        self.add_emphasis = palette.diff_add_emphasis;
        self.del_emphasis = palette.diff_del_emphasis;
        self.delimiter = palette.muted_style;
        self.gutter = palette.muted_style;
    }

    /// Resolves base theme according to `presentation`.
    #[must_use]
    pub fn for_presentation(presentation: DiffPresentation) -> Self {
        match presentation {
            DiffPresentation::Banner => Self::banner(),
            DiffPresentation::Classic => Self::classic(),
            DiffPresentation::Fancy => Self::fancy(),
        }
    }

    /// Builds a complete [`DiffTheme`] from [`crate::options::ViewOptions`] and [`TerminalCapabilities`],
    /// layering the active `ui_theme` palette and any custom `[colors]` overrides.
    #[must_use]
    pub fn from_options(
        options: &crate::options::ViewOptions,
        caps: &TerminalCapabilities,
    ) -> Self {
        let mut theme = Self::for_presentation(options.diff_presentation)
            .for_capabilities(caps, options.diff_indicator);
        let palette = options.ui_palette();
        theme.apply_ui_palette(&palette);
        if !options.colors.is_empty() {
            theme.apply_custom_colors(&options.colors);
        }
        theme
    }

    /// Adapts the theme to negotiated terminal capabilities and user indicator choice.
    ///
    /// Non-negotiable architectural invariant:
    /// When `ColorProfile::Monochrome` is detected (e.g. `NO_COLOR`, `TERM=dumb`),
    /// `strip_signs` is unconditionally force-disabled because sign characters are
    /// the only remaining disambiguation signal.
    #[must_use]
    pub fn for_capabilities(
        mut self,
        caps: &TerminalCapabilities,
        indicator: DiffIndicator,
    ) -> Self {
        self.profile = caps.color_profile;
        if caps.color_profile == ColorProfile::Monochrome {
            // Hard forced-enable override: sign stripping is forbidden in monochrome!
            self.strip_signs = false;
        } else {
            match indicator {
                DiffIndicator::Auto => {
                    // Respect theme default (false in classic, true in fancy)
                }
                DiffIndicator::Yes => {
                    self.strip_signs = false;
                }
                DiffIndicator::No => {
                    self.strip_signs = true;
                }
            }
        }
        self.refresh_surface_tints();
        self
    }
}

/// Maps a `config.toml` attribute name to its [`Attrs`] bit.
///
/// Unknown names are ignored so a typo in a color rule degrades to "no extra
/// attribute" rather than failing the whole theme.
fn attr_from_config_name(name: &str) -> Option<Attrs> {
    match name.to_ascii_lowercase().as_str() {
        "bold" => Some(Attrs::BOLD),
        "dim" => Some(Attrs::DIM),
        "italic" => Some(Attrs::ITALIC),
        "underline" => Some(Attrs::UNDERLINE),
        "reverse" | "standout" => Some(Attrs::REVERSE),
        "strike" | "strikethrough" => Some(Attrs::STRIKE),
        _ => None,
    }
}

/// Parses a [`tigrs_core::ColorSpec`] into a [`DiffStyle`].
#[must_use]
pub fn style_from_spec(spec: &tigrs_core::ColorSpec) -> DiffStyle {
    match spec {
        tigrs_core::ColorSpec::String(s) => {
            let mut fg = None;
            let mut bg = None;
            let mut attrs = Attrs::empty();
            let mut color_slot = 0u8;
            for tok in s.split_whitespace() {
                if let Some(attr) = attr_from_config_name(tok) {
                    attrs |= attr;
                } else if tok.eq_ignore_ascii_case("default") || tok.eq_ignore_ascii_case("none") {
                    color_slot = color_slot.saturating_add(1);
                } else if let Some(col) = Color::parse(tok) {
                    match color_slot {
                        0 => fg = Some(col),
                        1 => bg = Some(col),
                        _ => {}
                    }
                    color_slot = color_slot.saturating_add(1);
                }
            }
            DiffStyle { fg, bg, attrs }
        }
        tigrs_core::ColorSpec::Table { fg, bg, attributes } => {
            let fg_col = Color::parse(fg);
            let bg_col = Color::parse(bg);
            let attrs = attributes
                .iter()
                .filter_map(|attr| attr_from_config_name(attr))
                .fold(Attrs::empty(), std::ops::BitOr::bitor);
            DiffStyle {
                fg: fg_col,
                bg: bg_col,
                attrs,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_diff_style_constructors_and_attr_parsing() {
        let fg_only = DiffStyle::fg(Color::Green);
        assert_eq!(fg_only.fg, Some(Color::Green));
        assert_eq!(fg_only.bg, None);
        assert!(fg_only.attrs.is_empty());

        let fg_bold = DiffStyle::fg_attrs(Color::Red, Attrs::BOLD | Attrs::UNDERLINE);
        assert!(fg_bold.attrs.contains(Attrs::BOLD));
        assert!(fg_bold.attrs.contains(Attrs::UNDERLINE));

        assert_eq!(attr_from_config_name("BOLD"), Some(Attrs::BOLD));
        assert_eq!(attr_from_config_name("standout"), Some(Attrs::REVERSE));
        assert_eq!(attr_from_config_name("strikethrough"), Some(Attrs::STRIKE));
        assert_eq!(attr_from_config_name("unknown_attr"), None);
    }

    #[test]
    fn test_diff_theme_from_presentation_and_color_profiles() {
        let caps_tc = TerminalCapabilities {
            color_profile: ColorProfile::TrueColor,
            supports_kitty_keyboard: true,
            supports_unicode_box: true,
            supports_synchronized_output: true,
        };
        let caps_mono = TerminalCapabilities {
            color_profile: ColorProfile::Monochrome,
            supports_kitty_keyboard: false,
            supports_unicode_box: false,
            supports_synchronized_output: false,
        };

        // Fancy presentation with TrueColor and DiffIndicator::Auto strips +/- signs by default
        let mut fancy_tc = DiffTheme::for_presentation(DiffPresentation::Fancy)
            .for_capabilities(&caps_tc, DiffIndicator::Auto);
        assert!(
            fancy_tc.strip_signs,
            "Fancy TrueColor with Indicator::Auto must strip +/- signs"
        );
        assert!(fancy_tc.add_emphasis.attrs.contains(Attrs::BOLD));
        assert!(fancy_tc.empty_block.attrs.contains(Attrs::REVERSE));

        // Default gutter and delimiter use terminal default foreground (fg == None) + Attrs::DIM
        assert_eq!(fancy_tc.gutter, DiffStyle::attrs_only(Attrs::DIM));
        assert_eq!(fancy_tc.delimiter, DiffStyle::attrs_only(Attrs::DIM));

        // Test apply_custom_colors override (including line-number)
        let mut custom_colors = indexmap::IndexMap::new();
        custom_colors.insert(
            "diff-add".to_string(),
            tigrs_core::ColorSpec::String("cyan".to_string()),
        );
        custom_colors.insert(
            "line-number".to_string(),
            tigrs_core::ColorSpec::String("yellow".to_string()),
        );
        fancy_tc.apply_custom_colors(&custom_colors);
        assert_eq!(fancy_tc.add.fg, Some(Color::Cyan));
        assert_eq!(fancy_tc.gutter.fg, Some(Color::Yellow));

        // Monochrome terminal MUST NEVER strip +/- signs even if Indicator::No is requested
        let mono_theme = DiffTheme::for_presentation(DiffPresentation::Fancy)
            .for_capabilities(&caps_mono, DiffIndicator::No);
        assert!(
            !mono_theme.strip_signs,
            "Monochrome terminal must preserve +/- signs for accessibility"
        );

        // Classic presentation with Indicator::Yes preserves signs and uses adaptive DIM gutter
        let classic = DiffTheme::for_presentation(DiffPresentation::Classic)
            .for_capabilities(&caps_tc, DiffIndicator::Yes);
        assert!(!classic.strip_signs);
        assert_eq!(classic.gutter, DiffStyle::attrs_only(Attrs::DIM));
    }

    #[test]
    fn test_light_ui_themes_use_light_syntax_diff_backgrounds() {
        use crate::options::ViewOptions;
        use tigrs_core::UiThemeId;

        let caps_tc = TerminalCapabilities::default();
        for theme_id in [
            UiThemeId::GithubLight,
            UiThemeId::CatppuccinLatte,
            UiThemeId::SolarizedLight,
            UiThemeId::GruvboxLight,
            UiThemeId::HighContrastLight,
        ] {
            let opts = ViewOptions {
                ui_theme: theme_id,
                ..Default::default()
            };
            let theme = DiffTheme::from_options(&opts, &caps_tc);
            assert!(theme.is_light, "{theme_id:?} must set is_light");
            let Some(Color::Rgb(ar, ag, ab)) = theme.syntax_add_bg else {
                panic!("{theme_id:?} expected TrueColor syntax_add_bg");
            };
            let Some(Color::Rgb(dr, dg, db)) = theme.syntax_del_bg else {
                panic!("{theme_id:?} expected TrueColor syntax_del_bg");
            };
            assert!(
                ar > 180 && ag > 200 && ab > 180,
                "{theme_id:?} syntax_add_bg must be light pastel, got ({ar},{ag},{ab})"
            );
            assert!(
                dr > 200 && dg > 180 && db > 180,
                "{theme_id:?} syntax_del_bg must be light pastel, got ({dr},{dg},{db})"
            );
        }
    }

    #[test]
    fn test_round23_ui_p0_3_custom_colors_skip_ui_chrome_and_palette_keys() {
        let caps = TerminalCapabilities::default();
        let mut theme = DiffTheme::for_presentation(DiffPresentation::Fancy)
            .for_capabilities(&caps, DiffIndicator::No);
        let mut custom = indexmap::IndexMap::new();
        for key in [
            "",
            "main.cursor",
            "palette-accent",
            "palette_surface",
            "id",
            "cursor",
            "status",
            "title-focus",
            "diff-index",
            "diff-chunk",
            "graph-commit",
        ] {
            custom.insert(
                key.to_string(),
                tigrs_core::ColorSpec::String("magenta".to_string()),
            );
        }
        custom.insert(
            "diff-add".to_string(),
            tigrs_core::ColorSpec::String("cyan".to_string()),
        );
        custom.insert(
            "\"custom-prefix \"".to_string(),
            tigrs_core::ColorSpec::String("yellow".to_string()),
        );

        theme.apply_custom_colors(&custom);
        assert_eq!(theme.add.fg, Some(Color::Cyan));
        assert_eq!(theme.custom_rules.len(), 1);
        assert_eq!(theme.custom_rules[0].prefix, "custom-prefix ");
    }

    #[test]
    fn test_style_from_spec_table_and_default_bg_slot_skipping() {
        let table = tigrs_core::ColorSpec::Table {
            fg: "bright-green".to_string(),
            bg: "#112233".to_string(),
            attributes: vec![
                "bold".to_string(),
                "italic".to_string(),
                "bogus".to_string(),
            ],
        };
        let parsed = style_from_spec(&table);
        assert_eq!(parsed.fg, Some(Color::BrightGreen));
        assert_eq!(parsed.bg, Some(Color::Rgb(0x11, 0x22, 0x33)));
        assert!(parsed.attrs.contains(Attrs::BOLD));
        assert!(parsed.attrs.contains(Attrs::ITALIC));

        // "default" / "none" skips the fg slot so the next color populates bg; extra colors ignored
        let bg_only = tigrs_core::ColorSpec::String("default blue red underline".to_string());
        let parsed_bg = style_from_spec(&bg_only);
        assert_eq!(parsed_bg.fg, None);
        assert_eq!(parsed_bg.bg, Some(Color::Blue));
        assert!(parsed_bg.attrs.contains(Attrs::UNDERLINE));
    }

    #[test]
    fn test_moved_backgrounds_and_custom_stat_date_overrides() {
        let caps_tc = TerminalCapabilities {
            color_profile: ColorProfile::TrueColor,
            ..Default::default()
        };
        let dark = DiffTheme::for_presentation(DiffPresentation::Fancy)
            .for_capabilities(&caps_tc, DiffIndicator::Auto);
        assert!(dark.moved_diff_bg(LineMarker::Add).is_some());
        assert!(dark.moved_diff_bg(LineMarker::Del).is_some());
        assert_eq!(dark.moved_diff_bg(LineMarker::Context), None);
        assert!(dark.moved_emph_bg(LineMarker::Add).is_some());
        assert!(dark.moved_emph_bg(LineMarker::Del).is_some());
        assert_eq!(dark.moved_emph_bg(LineMarker::None), None);
        assert_ne!(
            dark.moved_diff_bg(LineMarker::Add),
            dark.moved_diff_bg(LineMarker::Del)
        );
        assert_ne!(
            dark.moved_diff_bg(LineMarker::Add),
            dark.moved_emph_bg(LineMarker::Add)
        );

        let mut custom = indexmap::IndexMap::new();
        custom.insert(
            "diff-stat".to_string(),
            tigrs_core::ColorSpec::String("yellow bold".to_string()),
        );
        custom.insert(
            "date".to_string(),
            tigrs_core::ColorSpec::String("magenta".to_string()),
        );
        let mut theme = dark;
        theme.apply_custom_colors(&custom);
        assert_eq!(theme.stat_file.fg, Some(Color::Yellow));
        assert_eq!(theme.date.fg, Some(Color::Magenta));
    }
}
