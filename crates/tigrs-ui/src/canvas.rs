// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Direct cell-grid [`Canvas`] renderer, compact 16-byte [`Cell`], renderer-owned
//! [`GraphemeTable`], unified [`Style`], single differential SGR encoder, and
//! bounded OSC 52 clipboard encoding.
//!
//! Every view and overlay paints structured [`Cell`] values directly onto a
//! [`Canvas`] backed by [`ScreenGrid`] and a single renderer-owned
//! [`GraphemeTable`]. Terminal ANSI escape sequences are emitted in exactly one
//! place (`PenState` / `write_row_to_spool`), eliminating intermediate
//! `HeadlessTerminal` re-parsing and guaranteeing consistent cell-level damage
//! tracking across single-codepoint glyphs and extended Unicode grapheme clusters.

use crate::highlight::SyntaxSpan;
use crate::term_cap::{ColorProfile, TerminalCapabilities};
use arrayvec::ArrayVec;
use indexmap::IndexSet;
use std::io::Write;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Maximum raw UTF-8 byte length encoded into a single OSC 52 clipboard write (`64 KiB`).
///
/// Bounding the payload keeps terminal emulator OSC buffers well within common
/// limits (such as `xterm`, `kitty`, `Alacritty`, `iTerm2`, and `tmux`).
pub const MAX_OSC52_BYTES: usize = 64 * 1024;

/// An ANSI color attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Color {
    /// Standard ANSI black (index 0).
    Black,
    /// Standard ANSI red (index 1).
    Red,
    /// Standard ANSI green (index 2).
    Green,
    /// Standard ANSI yellow (index 3).
    Yellow,
    /// Standard ANSI blue (index 4).
    Blue,
    /// Standard ANSI magenta (index 5).
    Magenta,
    /// Standard ANSI cyan (index 6).
    Cyan,
    /// Standard ANSI white (index 7).
    White,
    /// Bright ANSI black / dark gray (index 8).
    BrightBlack,
    /// Bright ANSI red (index 9).
    BrightRed,
    /// Bright ANSI green (index 10).
    BrightGreen,
    /// Bright ANSI yellow (index 11).
    BrightYellow,
    /// Bright ANSI blue (index 12).
    BrightBlue,
    /// Bright ANSI magenta (index 13).
    BrightMagenta,
    /// Bright ANSI cyan (index 14).
    BrightCyan,
    /// Bright ANSI white (index 15).
    BrightWhite,
    /// 8-bit 256-color palette index (`0..=255`).
    Ansi256(u8),
    /// 24-bit truecolor `(r, g, b)`.
    Rgb(u8, u8, u8),
}

impl Color {
    /// Parses a color name or specifier string into a `Color`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        if s == "default" || s.is_empty() {
            return None;
        }
        match s.as_str() {
            "black" => Some(Self::Black),
            "red" => Some(Self::Red),
            "green" => Some(Self::Green),
            "yellow" => Some(Self::Yellow),
            "blue" => Some(Self::Blue),
            "magenta" => Some(Self::Magenta),
            "cyan" => Some(Self::Cyan),
            "white" => Some(Self::White),
            "brightblack" | "bright-black" | "gray" | "grey" => Some(Self::BrightBlack),
            "brightred" | "bright-red" => Some(Self::BrightRed),
            "brightgreen" | "bright-green" => Some(Self::BrightGreen),
            "brightyellow" | "bright-yellow" => Some(Self::BrightYellow),
            "brightblue" | "bright-blue" => Some(Self::BrightBlue),
            "brightmagenta" | "bright-magenta" => Some(Self::BrightMagenta),
            "brightcyan" | "bright-cyan" => Some(Self::BrightCyan),
            "brightwhite" | "bright-white" => Some(Self::BrightWhite),
            other => {
                if let Some(num_str) = other.strip_prefix("color")
                    && let Ok(n) = num_str.parse::<u8>()
                {
                    return Some(Self::Ansi256(n));
                }
                if let Some(hex_str) = other.strip_prefix('#').or_else(|| other.strip_prefix("0x"))
                    && hex_str.len() == 6
                    && hex_str.is_ascii()
                    && let (Ok(r), Ok(g), Ok(b)) = (
                        u8::from_str_radix(&hex_str[0..2], 16),
                        u8::from_str_radix(&hex_str[2..4], 16),
                        u8::from_str_radix(&hex_str[4..6], 16),
                    )
                {
                    return Some(Self::Rgb(r, g, b));
                }
                if let Ok(n) = other.parse::<u8>() {
                    return Some(Self::Ansi256(n));
                }
                None
            }
        }
    }

    /// Maps an ANSI 16-color index (`0..=15` or SGR code `30..=37` / `90..=97`) to a `Color`.
    #[must_use]
    pub const fn from_ansi16(code: u8) -> Self {
        match code {
            0 | 30 | 40 => Self::Black,
            1 | 31 | 41 => Self::Red,
            2 | 32 | 42 => Self::Green,
            3 | 33 | 43 => Self::Yellow,
            4 | 34 | 44 => Self::Blue,
            5 | 35 | 45 => Self::Magenta,
            6 | 36 | 46 => Self::Cyan,
            7 | 37 | 47 => Self::White,
            8 | 90 | 100 => Self::BrightBlack,
            9 | 91 | 101 => Self::BrightRed,
            10 | 92 | 102 => Self::BrightGreen,
            11 | 93 | 103 => Self::BrightYellow,
            12 | 94 | 104 => Self::BrightBlue,
            13 | 95 | 105 => Self::BrightMagenta,
            14 | 96 | 106 => Self::BrightCyan,
            _ => Self::BrightWhite,
        }
    }

    /// Downsamples this color to the target terminal color capability profile.
    #[must_use]
    pub fn downsample(self, profile: ColorProfile) -> Self {
        use crate::term_cap::{ansi256_to_ansi16, rgb_to_ansi256};
        match profile {
            ColorProfile::Ansi256 => match self {
                Self::Rgb(r, g, b) => Self::Ansi256(rgb_to_ansi256(r, g, b)),
                other => other,
            },
            ColorProfile::Ansi16 => match self {
                Self::Rgb(r, g, b) => {
                    let idx = rgb_to_ansi256(r, g, b);
                    Self::from_ansi16(ansi256_to_ansi16(idx, false))
                }
                Self::Ansi256(idx) => Self::from_ansi16(ansi256_to_ansi16(idx, false)),
                other => other,
            },
            ColorProfile::TrueColor | ColorProfile::Monochrome => self,
        }
    }
}

bitflags::bitflags! {
    /// SGR text attributes carried by a terminal cell or a theme style.
    ///
    /// Collapsing these into one byte keeps [`Cell`] at 16 bytes and reduces
    /// attribute comparison in the damage-tracking renderer to a single byte compare.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
    pub struct CellAttrs: u8 {
        /// Bold (SGR 1).
        const BOLD = 1 << 0;
        /// Dim / faint (SGR 2).
        const DIM = 1 << 1;
        /// Italic (SGR 3).
        const ITALIC = 1 << 2;
        /// Underline (SGR 4).
        const UNDERLINE = 1 << 3;
        /// Reverse video / inverted colors (SGR 7).
        const REVERSE = 1 << 4;
        /// Strikethrough (SGR 9).
        const STRIKE = 1 << 5;
    }
}

impl CellAttrs {
    /// Each attribute paired with its SGR "on" parameter, in emission order.
    pub const SGR_PARAMS: [(Self, u16); 6] = [
        (Self::BOLD, 1),
        (Self::DIM, 2),
        (Self::ITALIC, 3),
        (Self::UNDERLINE, 4),
        (Self::REVERSE, 7),
        (Self::STRIKE, 9),
    ];
}

/// Unified foreground, background, and text attribute specification used by
/// [`Canvas`], [`crate::ui_theme::UiPalette`], and [`crate::diff::DiffTheme`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Style {
    /// Foreground color (`None` = terminal default).
    pub fg: Option<Color>,
    /// Background color (`None` = terminal default).
    pub bg: Option<Color>,
    /// Text attributes.
    pub attrs: CellAttrs,
}

impl Style {
    /// Creates a style with only a foreground color.
    #[must_use]
    pub const fn fg(color: Color) -> Self {
        Self {
            fg: Some(color),
            bg: None,
            attrs: CellAttrs::empty(),
        }
    }

    /// Creates a style with a foreground color and attributes.
    #[must_use]
    pub const fn fg_attrs(color: Color, attrs: CellAttrs) -> Self {
        Self {
            fg: Some(color),
            bg: None,
            attrs,
        }
    }

    /// Creates a style with explicit foreground, background, and attributes.
    #[must_use]
    pub const fn fg_bg(fg: Color, bg: Color, attrs: CellAttrs) -> Self {
        Self {
            fg: Some(fg),
            bg: Some(bg),
            attrs,
        }
    }

    /// Creates a style with only text attributes, preserving terminal default colors.
    #[must_use]
    pub const fn attrs_only(attrs: CellAttrs) -> Self {
        Self {
            fg: None,
            bg: None,
            attrs,
        }
    }

    /// Creates a style with reverse video.
    #[must_use]
    pub const fn reverse(fg: Option<Color>, bg: Option<Color>) -> Self {
        Self {
            fg,
            bg,
            attrs: CellAttrs::REVERSE,
        }
    }

    /// Returns a copy of this style with `fg` replaced.
    #[must_use]
    pub const fn with_fg(mut self, fg: Option<Color>) -> Self {
        self.fg = fg;
        self
    }

    /// Returns a copy of this style with `bg` replaced.
    #[must_use]
    pub const fn with_bg(mut self, bg: Option<Color>) -> Self {
        self.bg = bg;
        self
    }

    /// Returns a copy of this style with `attrs` replaced.
    #[must_use]
    pub const fn with_attrs(mut self, attrs: CellAttrs) -> Self {
        self.attrs = attrs;
        self
    }

    /// Returns a copy of this style with `extra` attributes unioned in.
    #[must_use]
    pub const fn add_attrs(mut self, extra: CellAttrs) -> Self {
        self.attrs = self.attrs.union(extra);
        self
    }
}

/// A compact 16-byte `Copy` cell in the terminal screen grid.
///
/// Single-codepoint glyphs store `grapheme_id = 0` and their Unicode scalar in
/// `ch`. Multi-codepoint extended grapheme clusters (combining marks, variation
/// selectors, ZWJ emoji sequences, regional indicator flags) store a 1-based
/// index in `grapheme_id` pointing into the renderer-owned [`GraphemeTable`]
/// and their base scalar in `ch`. The trailing column of any 2-cell wide glyph
/// is marked by `ch == '\0'` and `grapheme_id == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    /// Base Unicode scalar value (`'\0'` for wide-character continuation cells).
    pub ch: char,
    /// Foreground color.
    pub fg: Option<Color>,
    /// Background color.
    pub bg: Option<Color>,
    /// 1-based index into the renderer-owned [`GraphemeTable`], or `0` for single-codepoint `ch`.
    pub grapheme_id: u16,
    /// Active SGR text attributes.
    pub attrs: CellAttrs,
}

const _: () = assert!(std::mem::size_of::<Cell>() == 16);

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: None,
            bg: None,
            grapheme_id: 0,
            attrs: CellAttrs::empty(),
        }
    }
}

impl Cell {
    /// Creates a single-codepoint cell styled with `style`.
    #[inline]
    #[must_use]
    pub const fn new(ch: char, style: Style) -> Self {
        Self {
            ch,
            fg: style.fg,
            bg: style.bg,
            grapheme_id: 0,
            attrs: style.attrs,
        }
    }

    /// Creates a wide-glyph trailing continuation cell styled with `style`.
    #[inline]
    #[must_use]
    pub const fn continuation(style: Style) -> Self {
        Self {
            ch: '\0',
            fg: style.fg,
            bg: style.bg,
            grapheme_id: 0,
            attrs: style.attrs,
        }
    }
}

/// Renderer-owned interning table for multi-codepoint extended grapheme clusters.
///
/// Front and back [`ScreenGrid`]s inside a single renderer share one
/// [`GraphemeTable`], guaranteeing that identical `grapheme_id` values always
/// refer to identical cluster text during row damage comparison. When the table
/// reaches [`Self::COMPACT_THRESHOLD`], the renderer clears the table and
/// invalidates the back grid together before starting the next frame so stale
/// IDs can never alias.
#[derive(Debug, Default, Clone)]
pub struct GraphemeTable {
    entries: IndexSet<Box<str>>,
}

impl GraphemeTable {
    /// Number of distinct multi-codepoint clusters at which the renderer
    /// compacts the table and forces a full repaint on the next frame.
    pub const COMPACT_THRESHOLD: usize = 4096;

    /// Creates a new empty [`GraphemeTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns a multi-codepoint cluster and returns its 1-based `u16` ID.
    ///
    /// Returns `0` only if the table has reached the `u16::MAX` ceiling within a
    /// single frame, causing the caller to degrade safely to the base scalar.
    pub fn intern(&mut self, cluster: &str) -> u16 {
        if let Some(idx) = self.entries.get_index_of(cluster) {
            return (idx + 1) as u16;
        }
        if self.entries.len() >= u16::MAX as usize {
            return 0;
        }
        let (idx, _) = self.entries.insert_full(Box::from(cluster));
        (idx + 1) as u16
    }

    /// Resolves a 1-based `grapheme_id` back to its cluster text.
    #[inline]
    #[must_use]
    pub fn get(&self, id: u16) -> Option<&str> {
        id.checked_sub(1)
            .and_then(|idx| self.entries.get_index(idx as usize))
            .map(Box::as_ref)
    }

    /// Returns the number of interned multi-codepoint clusters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no multi-codepoint clusters are interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` if the table has grown past [`Self::COMPACT_THRESHOLD`]
    /// and should be cleared together with the renderer's back grid.
    #[must_use]
    pub fn needs_compaction(&self) -> bool {
        self.entries.len() >= Self::COMPACT_THRESHOLD
    }

    /// Clears all interned clusters.
    ///
    /// Callers must also invalidate any cached back grid referencing prior IDs.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// A single contiguous row-major 2D grid of terminal [`Cell`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenGrid {
    width: usize,
    height: usize,
    cells: Vec<Cell>,
}

impl Default for ScreenGrid {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl ScreenGrid {
    /// Creates a new `ScreenGrid` initialized with default cells.
    #[must_use]
    pub fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            cells: vec![Cell::default(); width * height],
        }
    }

    /// Resizes and clears the grid in place, reusing existing heap capacity.
    pub fn resize_and_clear(&mut self, width: usize, height: usize) {
        self.width = width;
        self.height = height;
        let total = width * height;
        self.cells.clear();
        self.cells.resize(total, Cell::default());
    }

    /// Fills every cell in the grid with a space styled with `style`.
    pub fn fill_style(&mut self, style: Style) {
        self.cells.fill(Cell::new(' ', style));
    }

    /// Maps every cell color into the gamut supported by `profile`, in place.
    ///
    /// `TrueColor` is a no-op. `Monochrome` drops color entirely while keeping
    /// text attributes.
    pub fn downsample(&mut self, profile: ColorProfile) {
        match profile {
            ColorProfile::TrueColor => {}
            ColorProfile::Monochrome => {
                for cell in &mut self.cells {
                    cell.fg = None;
                    cell.bg = None;
                }
            }
            ColorProfile::Ansi256 | ColorProfile::Ansi16 => {
                for cell in &mut self.cells {
                    cell.fg = cell.fg.map(|c| c.downsample(profile));
                    cell.bg = cell.bg.map(|c| c.downsample(profile));
                }
            }
        }
    }

    /// Creates a `ScreenGrid` from existing rows.
    pub fn from_rows<R: AsRef<[Cell]>>(rows: &[R]) -> Self {
        let height = rows.len();
        let width = rows.first().map_or(0, |r| r.as_ref().len());
        let mut cells = Vec::with_capacity(width * height);
        for row in rows {
            cells.extend_from_slice(row.as_ref());
        }
        Self {
            width,
            height,
            cells,
        }
    }

    /// Returns terminal width in columns.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// Returns terminal height in rows.
    #[must_use]
    pub fn height(&self) -> usize {
        self.height
    }

    /// Returns a slice of cells for row `y` if within bounds.
    #[must_use]
    pub fn row(&self, y: usize) -> Option<&[Cell]> {
        if y < self.height {
            let start = y * self.width;
            let end = start + self.width;
            self.cells.get(start..end)
        } else {
            None
        }
    }

    /// Returns a mutable slice of cells for row `y` if within bounds.
    pub fn row_mut(&mut self, y: usize) -> Option<&mut [Cell]> {
        if y < self.height {
            let start = y * self.width;
            let end = start + self.width;
            self.cells.get_mut(start..end)
        } else {
            None
        }
    }

    /// Returns a reference to the cell at `(x, y)` if within bounds.
    #[must_use]
    pub fn cell(&self, x: usize, y: usize) -> Option<&Cell> {
        if x < self.width && y < self.height {
            self.cells.get(y * self.width + x)
        } else {
            None
        }
    }

    /// Returns a mutable reference to the cell at `(x, y)` if within bounds.
    pub fn cell_mut(&mut self, x: usize, y: usize) -> Option<&mut Cell> {
        if x < self.width && y < self.height {
            let idx = y * self.width + x;
            self.cells.get_mut(idx)
        } else {
            None
        }
    }

    /// Converts into a nested vector of rows.
    #[cfg(test)]
    #[must_use]
    pub fn into_vec(self) -> Vec<Vec<Cell>> {
        let mut result = Vec::with_capacity(self.height);
        let stride = self.width.max(1);
        for row in self.cells.chunks_exact(stride) {
            result.push(row.to_vec());
        }
        result
    }
}

impl From<Vec<Vec<Cell>>> for ScreenGrid {
    fn from(rows: Vec<Vec<Cell>>) -> Self {
        Self::from_rows(&rows)
    }
}

impl From<&[Vec<Cell>]> for ScreenGrid {
    fn from(rows: &[Vec<Cell>]) -> Self {
        Self::from_rows(rows)
    }
}

/// Shared read-only rendering parameters passed to every [`crate::view::View::render`] call.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    /// Active runtime display options.
    pub options: &'a crate::options::ViewOptions,
    /// Resolved UI semantic color palette (cached on `options`).
    pub palette: &'a crate::ui_theme::UiPalette,
    /// Resolved diff theme (cached on `options`).
    pub diff_theme: &'a crate::diff::DiffTheme,
    /// Negotiated terminal capabilities.
    pub caps: &'a TerminalCapabilities,
    /// Whether this pane currently holds input focus (`true` in single-pane mode).
    pub is_active_pane: bool,
}

impl RenderContext<'_> {
    /// Returns the effective terminal color profile, honoring `options.no_color`.
    #[inline]
    #[must_use]
    pub fn effective_profile(&self) -> ColorProfile {
        if self.options.no_color {
            ColorProfile::Monochrome
        } else {
            self.caps.color_profile
        }
    }

    /// Base canvas style (`text_fg` on `canvas_bg`, or terminal default in `Default` theme).
    #[inline]
    #[must_use]
    pub fn base_style(&self) -> Style {
        if self.options.no_color {
            Style::default()
        } else {
            Style {
                fg: self.palette.text_fg,
                bg: self.palette.canvas_bg,
                attrs: CellAttrs::empty(),
            }
        }
    }

    /// Selected cursor row style (honors `no_color` by falling back to `REVERSE`).
    #[inline]
    #[must_use]
    pub fn cursor_style(&self) -> Style {
        if self.options.no_color {
            Style::attrs_only(CellAttrs::REVERSE)
        } else {
            self.palette.cursor_row
        }
    }

    /// Code text-selection highlight style (visibly distinct from [`Self::cursor_style`]
    /// across all 14 themes and monochrome/`no_color` terminals).
    #[inline]
    #[must_use]
    pub fn selection_style(&self) -> Style {
        if self.options.no_color || self.caps.color_profile == ColorProfile::Monochrome {
            return Style::attrs_only(CellAttrs::REVERSE | CellAttrs::UNDERLINE);
        }
        match self.palette.category {
            crate::ui_theme::ThemeCategory::Adaptive => Style {
                fg: Some(Color::White),
                bg: Some(Color::Blue),
                attrs: CellAttrs::empty(),
            },
            crate::ui_theme::ThemeCategory::Dark => Style {
                fg: self.palette.text_fg,
                bg: Some(Color::Rgb(0x26, 0x4f, 0x78)),
                attrs: CellAttrs::empty(),
            },
            crate::ui_theme::ThemeCategory::Light => Style {
                fg: self.palette.text_fg,
                bg: Some(Color::Rgb(0xad, 0xd6, 0xff)),
                attrs: CellAttrs::empty(),
            },
            crate::ui_theme::ThemeCategory::HighContrastDark => Style {
                fg: Some(Color::Rgb(0x00, 0x00, 0x00)),
                bg: Some(Color::Rgb(0x66, 0xd9, 0xff)),
                attrs: CellAttrs::BOLD,
            },
            crate::ui_theme::ThemeCategory::HighContrastLight => Style {
                fg: Some(Color::Rgb(0xff, 0xff, 0xff)),
                bg: Some(Color::Rgb(0x00, 0x44, 0xcc)),
                attrs: CellAttrs::BOLD,
            },
        }
    }

    /// Returns `cursor_style()` when `is_selected`, otherwise `base_style()`.
    #[inline]
    #[must_use]
    pub fn row_style(&self, is_selected: bool) -> Style {
        if is_selected {
            self.cursor_style()
        } else {
            self.base_style()
        }
    }

    /// Title bar style for this pane (`title_bar_active` vs `title_bar_inactive`).
    #[inline]
    #[must_use]
    pub fn title_style(&self) -> Style {
        if self.options.no_color {
            if self.is_active_pane {
                Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
            } else {
                Style::attrs_only(CellAttrs::DIM)
            }
        } else if self.is_active_pane {
            self.palette.title_bar_active
        } else {
            self.palette.title_bar_inactive
        }
    }

    /// Bottom status bar style.
    #[inline]
    #[must_use]
    pub fn status_bar_style(&self) -> Style {
        if self.options.no_color {
            Style::attrs_only(CellAttrs::REVERSE)
        } else {
            self.palette.status_bar
        }
    }

    /// Read-only `[RO]` badge style.
    #[inline]
    #[must_use]
    pub fn read_only_badge_style(&self) -> Style {
        if self.options.no_color {
            Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
        } else {
            self.palette.read_only_badge
        }
    }

    /// Muted / secondary text style (`muted_style` with `canvas_bg` on normal rows).
    #[inline]
    #[must_use]
    pub fn muted_style(&self, is_selected: bool) -> Style {
        if is_selected {
            return self.cursor_style();
        }
        if self.options.no_color {
            Style::attrs_only(CellAttrs::DIM)
        } else {
            Style {
                fg: self.palette.muted_style.fg,
                bg: self.palette.muted_style.bg.or(self.palette.canvas_bg),
                attrs: self.palette.muted_style.attrs,
            }
        }
    }

    /// Resolves a semantic foreground color on a normal or selected row.
    ///
    /// On a selected row:
    /// - In `Default` / reverse-video cursor themes (`cursor_row.bg.is_none()`),
    ///   keeps the clean `cursor_row` reverse style so default theme parity holds.
    /// - In named themes (`cursor_row.bg.is_some()`), enforces WCAG contrast via
    ///   [`crate::ui_theme::UiPalette::resolve_row_fg`].
    #[inline]
    #[must_use]
    pub fn semantic_style(&self, fg: Color, attrs: CellAttrs, is_selected: bool) -> Style {
        if self.options.no_color {
            return if is_selected {
                Style::attrs_only(CellAttrs::REVERSE | attrs)
            } else {
                Style::attrs_only(attrs)
            };
        }
        if is_selected {
            let mut st = self.palette.cursor_row;
            st.attrs |= attrs;
            if st.bg.is_some() {
                st.fg = Some(self.palette.resolve_row_fg(fg, true));
            }
            st
        } else {
            Style {
                fg: Some(fg),
                bg: self.palette.canvas_bg,
                attrs,
            }
        }
    }

    /// Returns whether ASCII box-drawing glyphs should be used instead of UTF-8.
    #[inline]
    #[must_use]
    pub fn is_ascii(&self) -> bool {
        self.options.line_graphics == crate::options::LineGraphics::Ascii
    }
}

/// Returns `true` for control characters and `BiDi` overrides that must never
/// enter a terminal cell or grapheme cluster.
#[inline]
fn is_disallowed_cell_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{0080}'..='\u{009F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Measures the clamped terminal display width (`0`, `1`, or `2`) of a single
/// sanitized extended grapheme cluster.
#[inline]
fn grapheme_display_width(cluster: &str) -> usize {
    let mut chars = cluster.chars();
    let Some(first) = chars.next() else {
        return 0;
    };
    if chars.next().is_none() {
        return UnicodeWidthChar::width(first).unwrap_or(0).min(2);
    }
    UnicodeWidthStr::width(cluster).min(2)
}

/// Returns `true` if every byte in `s` is printable ASCII (`0x20..=0x7E`).
#[inline]
fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Clipped, bounds-checked 2D drawing surface backed by a [`ScreenGrid`] and
/// renderer-owned [`GraphemeTable`].
pub struct Canvas<'a> {
    grid: &'a mut ScreenGrid,
    graphemes: &'a mut GraphemeTable,
    origin_x: usize,
    origin_y: usize,
    width: usize,
    height: usize,
}

impl<'a> Canvas<'a> {
    /// Wraps the entire `grid` as a [`Canvas`].
    pub fn new(grid: &'a mut ScreenGrid, graphemes: &'a mut GraphemeTable) -> Self {
        let width = grid.width();
        let height = grid.height();
        Self {
            grid,
            graphemes,
            origin_x: 0,
            origin_y: 0,
            width,
            height,
        }
    }

    /// Creates a clipped sub-canvas within `(x, y, w, h)` relative to this canvas.
    ///
    /// Coordinates and sizes extending past this canvas's bounds are clamped
    /// safely so sub-canvases can never write outside their parent region.
    pub fn sub_canvas(&mut self, x: usize, y: usize, w: usize, h: usize) -> Canvas<'_> {
        let clamped_x = x.min(self.width);
        let clamped_y = y.min(self.height);
        let max_w = self.width.saturating_sub(clamped_x);
        let max_h = self.height.saturating_sub(clamped_y);
        Canvas {
            grid: self.grid,
            graphemes: self.graphemes,
            origin_x: self.origin_x + clamped_x,
            origin_y: self.origin_y + clamped_y,
            width: w.min(max_w),
            height: h.min(max_h),
        }
    }

    /// Width of this canvas in columns.
    #[inline]
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// Height of this canvas in rows.
    #[inline]
    #[must_use]
    pub fn height(&self) -> usize {
        self.height
    }

    /// Returns a read-only view of cell `(x, y)` relative to this canvas.
    #[must_use]
    pub fn cell(&self, x: usize, y: usize) -> Option<&Cell> {
        if x < self.width && y < self.height {
            self.grid.cell(self.origin_x + x, self.origin_y + y)
        } else {
            None
        }
    }

    /// Resolves a cell's full text (either single-codepoint `ch` or interned cluster).
    #[must_use]
    pub fn cell_grapheme(&self, id: u16) -> Option<&str> {
        self.graphemes.get(id)
    }

    /// Clears the entire canvas with spaces styled by `style`.
    pub fn clear(&mut self, style: Style) {
        self.fill_rect(0, 0, self.width, self.height, ' ', style);
    }

    /// Fills a single row `y` across `[0, self.width)` with spaces styled by `style`.
    pub fn fill_row(&mut self, y: usize, style: Style) {
        if y >= self.height || self.width == 0 {
            return;
        }
        let abs_y = self.origin_y + y;
        let abs_start = self.origin_x;
        let abs_end = abs_start + self.width;
        if let Some(row) = self.grid.row_mut(abs_y) {
            if abs_start > 0 && row[abs_start].ch == '\0' {
                row[abs_start - 1].ch = ' ';
                row[abs_start - 1].grapheme_id = 0;
            }
            if abs_end < row.len() && row[abs_end].ch == '\0' {
                row[abs_end].ch = ' ';
                row[abs_end].grapheme_id = 0;
            }
            row[abs_start..abs_end].fill(Cell::new(' ', style));
        }
    }

    /// Fills row `y` from column `x` through the right edge of the canvas with spaces in `style`.
    pub fn fill_row_from(&mut self, x: usize, y: usize, style: Style) {
        if y >= self.height || x >= self.width {
            return;
        }
        let abs_y = self.origin_y + y;
        let abs_start = self.origin_x + x;
        let abs_end = self.origin_x + self.width;
        if let Some(row) = self.grid.row_mut(abs_y) {
            // Clear any orphaned wide glyph head on the left or continuation cell on the right.
            if abs_start > 0 && row[abs_start].ch == '\0' {
                row[abs_start - 1].ch = ' ';
                row[abs_start - 1].grapheme_id = 0;
            }
            if abs_end < row.len() && row[abs_end].ch == '\0' {
                row[abs_end].ch = ' ';
                row[abs_end].grapheme_id = 0;
            }
            row[abs_start..abs_end].fill(Cell::new(' ', style));
        }
    }

    /// Fills the rectangle `(x, y, w, h)` with a single-width character `ch` and `style`.
    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, ch: char, style: Style) {
        if x >= self.width || y >= self.height || w == 0 || h == 0 {
            return;
        }
        let clean_ch = if is_disallowed_cell_char(ch) || UnicodeWidthChar::width(ch) != Some(1) {
            ' '
        } else {
            ch
        };
        let end_x = (x + w).min(self.width);
        let end_y = (y + h).min(self.height);
        let fill_cell = Cell::new(clean_ch, style);
        for rel_y in y..end_y {
            let abs_y = self.origin_y + rel_y;
            let abs_start = self.origin_x + x;
            let abs_end = self.origin_x + end_x;
            if let Some(row) = self.grid.row_mut(abs_y) {
                if abs_start > 0 && row[abs_start].ch == '\0' {
                    row[abs_start - 1].ch = ' ';
                    row[abs_start - 1].grapheme_id = 0;
                }
                if abs_end < row.len() && row[abs_end].ch == '\0' {
                    row[abs_end].ch = ' ';
                    row[abs_end].grapheme_id = 0;
                }
                row[abs_start..abs_end].fill(fill_cell);
            }
        }
    }

    /// Re-styles an already-painted horizontal cell span `(x..x+w)` on row `y` without
    /// altering glyph characters or grapheme IDs (expanding to cover straddling wide glyphs).
    pub fn restyle_span(&mut self, x: usize, y: usize, w: usize, style: Style) {
        if x >= self.width || y >= self.height || w == 0 {
            return;
        }
        let abs_y = self.origin_y + y;
        let mut abs_start = self.origin_x + x;
        let mut abs_end = self.origin_x + (x + w).min(self.width);
        let Some(row) = self.grid.row_mut(abs_y) else {
            return;
        };
        if abs_start > self.origin_x && abs_start < row.len() && row[abs_start].ch == '\0' {
            abs_start -= 1;
        }
        if abs_end < self.origin_x + self.width && abs_end < row.len() && row[abs_end].ch == '\0' {
            abs_end += 1;
        }
        let end = abs_end.min(row.len());
        for cell in &mut row[abs_start..end] {
            cell.fg = style.fg;
            cell.bg = style.bg;
            cell.attrs = style.attrs;
        }
    }

    /// Writes a pre-validated glyph (1 or 2 columns) at `(x, y)` while preserving
    /// wide-character continuation invariants.
    #[inline]
    fn write_glyph_raw(
        &mut self,
        x: usize,
        y: usize,
        ch: char,
        grapheme_id: u16,
        cell_width: usize,
        style: Style,
    ) -> usize {
        if y >= self.height || x >= self.width || cell_width == 0 {
            return 0;
        }
        let abs_y = self.origin_y + y;
        let abs_x = self.origin_x + x;
        let Some(row) = self.grid.row_mut(abs_y) else {
            return 0;
        };

        // Clear orphaned leading half if overwriting the continuation cell of a previous wide glyph.
        if abs_x > 0 && row[abs_x].ch == '\0' {
            row[abs_x - 1].ch = ' ';
            row[abs_x - 1].grapheme_id = 0;
        }

        if cell_width > 1 {
            if x + 1 >= self.width {
                // Wide glyph does not fit in the final column: clear any right-edge continuation
                // beyond this sub-canvas and pad cleanly with a styled space.
                if abs_x + 1 < row.len() && row[abs_x + 1].ch == '\0' {
                    row[abs_x + 1].ch = ' ';
                    row[abs_x + 1].grapheme_id = 0;
                }
                row[abs_x] = Cell::new(' ', style);
                return 0;
            }
            // If the second column was the leading half of a previously wide glyph, clear its tail.
            if abs_x + 2 < row.len() && row[abs_x + 1].ch != '\0' && row[abs_x + 2].ch == '\0' {
                row[abs_x + 2].ch = ' ';
                row[abs_x + 2].grapheme_id = 0;
            }
            row[abs_x] = Cell {
                ch,
                fg: style.fg,
                bg: style.bg,
                grapheme_id,
                attrs: style.attrs,
            };
            row[abs_x + 1] = Cell::continuation(style);
            2
        } else {
            // Overwriting the leading half of a previous wide glyph: clear its orphaned continuation cell.
            if abs_x + 1 < row.len() && row[abs_x + 1].ch == '\0' {
                row[abs_x + 1].ch = ' ';
                row[abs_x + 1].grapheme_id = 0;
            }
            row[abs_x] = Cell {
                ch,
                fg: style.fg,
                bg: style.bg,
                grapheme_id,
                attrs: style.attrs,
            };
            1
        }
    }

    /// Writes a single Unicode scalar at `(x, y)` and returns the number of
    /// columns advanced (`0`, `1`, or `2`).
    pub fn put_char(&mut self, x: usize, y: usize, ch: char, style: Style) -> usize {
        if is_disallowed_cell_char(ch) {
            return 0;
        }
        let w = UnicodeWidthChar::width(ch).unwrap_or(0).min(2);
        if w == 0 {
            return 0;
        }
        self.write_glyph_raw(x, y, ch, 0, w, style)
    }

    /// Writes a single extended grapheme cluster at `(x, y)` and returns the
    /// number of columns advanced (`0`, `1`, or `2`).
    pub fn put_grapheme(&mut self, x: usize, y: usize, cluster: &str, style: Style) -> usize {
        if y >= self.height || x >= self.width || cluster.is_empty() {
            return 0;
        }
        if cluster == "\t" {
            return self.write_glyph_raw(x, y, ' ', 0, 1, style);
        }
        let mut filtered_buf = String::new();
        let clean: &str = if cluster.chars().any(is_disallowed_cell_char) {
            for c in cluster.chars() {
                if !is_disallowed_cell_char(c) {
                    filtered_buf.push(c);
                }
            }
            if filtered_buf.is_empty() {
                return 0;
            }
            &filtered_buf
        } else {
            cluster
        };

        let mut w = grapheme_display_width(clean);
        if w == 0 {
            return 0;
        }
        let mut chars = clean.chars();
        let Some(first) = chars.next() else {
            return 0;
        };
        let is_multi = chars.next().is_some();
        let gid = if is_multi {
            self.graphemes.intern(clean)
        } else {
            0
        };
        if is_multi && gid == 0 {
            // Table saturated at `u16::MAX`; fall back cleanly to the base scalar's width.
            w = UnicodeWidthChar::width(first).unwrap_or(1).clamp(1, 2);
        }
        self.write_glyph_raw(x, y, first, gid, w, style)
    }

    /// Writes `s` starting at `(x, y)`, clipped to the canvas right edge.
    ///
    /// Returns the number of terminal columns written.
    pub fn put_str(&mut self, x: usize, y: usize, s: &str, style: Style) -> usize {
        self.put_str_max(x, y, s, self.width.saturating_sub(x), style)
    }

    /// Writes `s` starting at `(x, y)`, clipped to at most `max_cols` columns
    /// and the canvas right edge.
    ///
    /// Returns the number of terminal columns written.
    pub fn put_str_max(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        max_cols: usize,
        style: Style,
    ) -> usize {
        self.put_str_max_checked(x, y, s, max_cols, style).0
    }

    /// Writes `s` starting at `(x, y)`, clipped to at most `max_cols` columns
    /// and the canvas right edge, returning `(cols_written, was_truncated)`.
    ///
    /// Chained multi-segment painters should check `!was_truncated` before
    /// emitting subsequent segments so a wide glyph clipped at `max_cols - 1`
    /// never causes later segments to splice into the leftover single column.
    pub fn put_str_max_checked(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        max_cols: usize,
        style: Style,
    ) -> (usize, bool) {
        if s.is_empty() {
            return (0, false);
        }
        if y >= self.height || x >= self.width || max_cols == 0 {
            return (0, true);
        }
        let limit = max_cols.min(self.width.saturating_sub(x));
        if limit == 0 {
            return (0, true);
        }

        // Fast path for printable ASCII: avoids UAX #29 segmentation and width lookups.
        if is_printable_ascii(s) {
            let bytes = s.as_bytes();
            let count = bytes.len().min(limit);
            let abs_y = self.origin_y + y;
            let abs_x = self.origin_x + x;
            if let Some(row) = self.grid.row_mut(abs_y) {
                if abs_x > 0 && row[abs_x].ch == '\0' {
                    row[abs_x - 1].ch = ' ';
                    row[abs_x - 1].grapheme_id = 0;
                }
                let abs_end = abs_x + count;
                if abs_end < row.len() && row[abs_end].ch == '\0' {
                    row[abs_end].ch = ' ';
                    row[abs_end].grapheme_id = 0;
                }
                for (i, &b) in bytes[..count].iter().enumerate() {
                    row[abs_x + i] = Cell {
                        ch: b as char,
                        fg: style.fg,
                        bg: style.bg,
                        grapheme_id: 0,
                        attrs: style.attrs,
                    };
                }
            }
            return (count, bytes.len() > limit);
        }

        let mut col = 0usize;
        let mut truncated = false;
        for g in s.graphemes(true) {
            if g == "\t" {
                if col >= limit {
                    truncated = true;
                    break;
                }
                let w = self.write_glyph_raw(x + col, y, ' ', 0, 1, style);
                col += w;
                continue;
            }
            let gw = if g.chars().any(is_disallowed_cell_char) {
                let filtered: String = g.chars().filter(|&c| !is_disallowed_cell_char(c)).collect();
                if filtered.is_empty() {
                    continue;
                }
                let fw = grapheme_display_width(&filtered);
                if fw == 0 {
                    continue;
                }
                if col + fw > limit {
                    truncated = true;
                    break;
                }
                self.put_grapheme(x + col, y, &filtered, style)
            } else {
                let gw = grapheme_display_width(g);
                if gw == 0 {
                    continue;
                }
                if col + gw > limit {
                    truncated = true;
                    break;
                }
                self.put_grapheme(x + col, y, g, style)
            };
            if gw == 0 {
                truncated = true;
                break;
            }
            col += gw;
        }
        (col, truncated)
    }

    /// Writes `s` truncated cleanly to `max_cols` columns (alias of [`Self::put_str_max`]).
    #[inline]
    pub fn put_truncated(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        max_cols: usize,
        style: Style,
    ) -> usize {
        self.put_str_max(x, y, s, max_cols, style)
    }

    /// Writes `s` truncated to `target_cols` and pads the remaining columns up
    /// to `target_cols` with spaces in `style`.
    ///
    /// Returns the total columns written (`target_cols.min(remaining_width)`).
    pub fn put_str_padded(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        target_cols: usize,
        style: Style,
    ) -> usize {
        let limit = target_cols.min(self.width.saturating_sub(x));
        if limit == 0 || y >= self.height {
            return 0;
        }
        let written = self.put_str_max(x, y, s, limit, style);
        if written < limit {
            self.fill_rect(x + written, y, limit - written, 1, ' ', style);
        }
        limit
    }

    /// Writes `s` right-aligned inside a column span of `target_cols` padded with spaces in `style`.
    ///
    /// Returns the total columns written (`target_cols.min(remaining_width)`).
    pub fn put_str_right_aligned(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        target_cols: usize,
        style: Style,
    ) -> usize {
        let limit = target_cols.min(self.width.saturating_sub(x));
        if limit == 0 || y >= self.height {
            return 0;
        }
        let vis_w = display_width_graphemes(s);
        if vis_w >= limit {
            return self.put_str_padded(x, y, s, limit, style);
        }
        let pad = limit - vis_w;
        self.fill_rect(x, y, pad, 1, ' ', style);
        let written = self.put_str_max(x + pad, y, s, limit - pad, style);
        if pad + written < limit {
            self.fill_rect(x + pad + written, y, limit - pad - written, 1, ' ', style);
        }
        limit
    }

    /// Writes `s` expanding `\t` to `tab_size` stops, skipping `col_offset`
    /// leading display columns, and clipping to `max_cols`.
    ///
    /// Returns the number of terminal columns written.
    #[allow(clippy::too_many_arguments)]
    pub fn put_str_tabs(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        tab_size: usize,
        col_offset: usize,
        max_cols: usize,
        style: Style,
    ) -> usize {
        if y >= self.height || x >= self.width || max_cols == 0 {
            return 0;
        }
        let limit = max_cols.min(self.width.saturating_sub(x));
        let tab = tab_size.clamp(1, 32);
        let mut src_col = 0usize;
        let mut written = 0usize;

        for g in s.graphemes(true) {
            if written >= limit {
                break;
            }
            if g == "\t" {
                let spaces = tab - (src_col % tab);
                for _ in 0..spaces {
                    if src_col >= col_offset {
                        if written >= limit {
                            break;
                        }
                        self.write_glyph_raw(x + written, y, ' ', 0, 1, style);
                        written += 1;
                    }
                    src_col += 1;
                }
                continue;
            }

            let mut filtered_buf = String::new();
            let clean: &str = if g.chars().any(is_disallowed_cell_char) {
                for c in g.chars() {
                    if !is_disallowed_cell_char(c) {
                        filtered_buf.push(c);
                    }
                }
                if filtered_buf.is_empty() {
                    continue;
                }
                &filtered_buf
            } else {
                g
            };

            let gw = grapheme_display_width(clean);
            if gw == 0 {
                continue;
            }

            if src_col + gw <= col_offset {
                src_col += gw;
                continue;
            }
            if src_col < col_offset && src_col + gw > col_offset {
                // Wide glyph straddles the horizontal scroll boundary: emit a placeholder space.
                self.write_glyph_raw(x + written, y, ' ', 0, 1, style);
                written += 1;
                src_col += gw;
                continue;
            }
            if written + gw > limit {
                break;
            }
            let adv = self.put_grapheme(x + written, y, clean, style);
            if adv == 0 {
                break;
            }
            written += adv;
            src_col += gw;
        }
        written
    }

    /// Writes a syntax-highlighted source line directly onto the canvas using
    /// structured [`SyntaxSpan`] tokens, expanding tabs and applying `col_offset`.
    ///
    /// Intended for `BlobView` and `BlameView`. Uses an $O(1)$ amortized
    /// monotonic span index across grapheme clusters.
    #[allow(clippy::too_many_arguments)]
    pub fn put_highlighted_str(
        &mut self,
        x: usize,
        y: usize,
        line: &str,
        spans: &[SyntaxSpan],
        col_offset: usize,
        tab_size: usize,
        base_style: Style,
        profile: ColorProfile,
        max_cols: usize,
    ) -> usize {
        if y >= self.height || x >= self.width || max_cols == 0 {
            return 0;
        }
        if spans.is_empty() || profile == ColorProfile::Monochrome {
            return self.put_str_tabs(x, y, line, tab_size, col_offset, max_cols, base_style);
        }
        let limit = max_cols.min(self.width.saturating_sub(x));
        let tab = tab_size.clamp(1, 32);
        let mut src_col = 0usize;
        let mut written = 0usize;
        let mut char_idx = 0u32;
        let mut span_idx = 0usize;

        for g in line.graphemes(true) {
            if written >= limit {
                break;
            }
            let g_chars = g.chars().count() as u32;
            while span_idx < spans.len() && spans[span_idx].end <= char_idx {
                span_idx += 1;
            }
            let style = if span_idx < spans.len() && spans[span_idx].start <= char_idx {
                let sp = &spans[span_idx];
                let mut attrs = base_style.attrs;
                if sp.bold {
                    attrs |= CellAttrs::BOLD;
                }
                if sp.italic {
                    attrs |= CellAttrs::ITALIC;
                }
                Style {
                    fg: Some(sp.fg),
                    bg: base_style.bg,
                    attrs,
                }
            } else {
                base_style
            };
            char_idx = char_idx.saturating_add(g_chars);

            if g == "\t" {
                let spaces = tab - (src_col % tab);
                for _ in 0..spaces {
                    if src_col >= col_offset {
                        if written >= limit {
                            break;
                        }
                        self.write_glyph_raw(x + written, y, ' ', 0, 1, base_style);
                        written += 1;
                    }
                    src_col += 1;
                }
                continue;
            }

            let mut filtered_buf = String::new();
            let clean: &str = if g.chars().any(is_disallowed_cell_char) {
                for c in g.chars() {
                    if !is_disallowed_cell_char(c) {
                        filtered_buf.push(c);
                    }
                }
                if filtered_buf.is_empty() {
                    continue;
                }
                &filtered_buf
            } else {
                g
            };

            let gw = grapheme_display_width(clean);
            if gw == 0 {
                continue;
            }
            if src_col + gw <= col_offset {
                src_col += gw;
                continue;
            }
            if src_col < col_offset && src_col + gw > col_offset {
                self.write_glyph_raw(x + written, y, ' ', 0, 1, style);
                written += 1;
                src_col += gw;
                continue;
            }
            if written + gw > limit {
                break;
            }
            let adv = self.put_grapheme(x + written, y, clean, style);
            if adv == 0 {
                break;
            }
            written += adv;
            src_col += gw;
        }
        written
    }

    /// Parses an ANSI SGR-styled string (such as piped `git diff --color=always`
    /// in `PagerView` or external `diff_formatter` output) directly onto this
    /// canvas, stripping all non-SGR escape sequences and control characters.
    ///
    /// SGR resets (`\x1b[0m` / `\x1b[m`) restore `base_style`. Horizontal scroll
    /// (`col_offset`) preserves SGR state accumulated across skipped leading text.
    ///
    /// Returns the number of terminal columns written.
    #[allow(clippy::too_many_arguments)]
    pub fn put_sgr_str(
        &mut self,
        x: usize,
        y: usize,
        s: &str,
        col_offset: usize,
        tab_size: usize,
        base_style: Style,
        max_cols: usize,
    ) -> usize {
        if y >= self.height || x >= self.width || max_cols == 0 || s.is_empty() {
            return 0;
        }
        let limit = max_cols.min(self.width.saturating_sub(x));
        let tab = tab_size.clamp(1, 32);
        let bytes = s.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        let mut src_col = 0usize;
        let mut written = 0usize;

        let mut fg_override: Option<Color> = None;
        let mut bg_override: Option<Color> = None;
        let mut sgr_attrs = CellAttrs::empty();

        let current_style = |fg: Option<Color>, bg: Option<Color>, attrs: CellAttrs| -> Style {
            Style {
                fg: fg.or(base_style.fg),
                bg: bg.or(base_style.bg),
                attrs: base_style.attrs | attrs,
            }
        };

        'outer: while i < len && written < limit {
            if bytes[i] == 0x1b {
                let next = parse_or_skip_escape(
                    bytes,
                    i,
                    &mut fg_override,
                    &mut bg_override,
                    &mut sgr_attrs,
                );
                i = next;
                continue;
            }
            // Find the next ESC byte so we segment the literal text run into grapheme clusters.
            let text_start = i;
            while i < len && bytes[i] != 0x1b {
                i += 1;
            }
            let chunk = &s[text_start..i];
            let style = current_style(fg_override, bg_override, sgr_attrs);

            for g in chunk.graphemes(true) {
                if written >= limit {
                    break 'outer;
                }
                if g == "\t" {
                    let spaces = tab - (src_col % tab);
                    for _ in 0..spaces {
                        if src_col >= col_offset {
                            if written >= limit {
                                break 'outer;
                            }
                            self.write_glyph_raw(x + written, y, ' ', 0, 1, style);
                            written += 1;
                        }
                        src_col += 1;
                    }
                    continue;
                }

                let mut filtered_buf = String::new();
                let clean: &str = if g.chars().any(is_disallowed_cell_char) {
                    for c in g.chars() {
                        if !is_disallowed_cell_char(c) {
                            filtered_buf.push(c);
                        }
                    }
                    if filtered_buf.is_empty() {
                        continue;
                    }
                    &filtered_buf
                } else {
                    g
                };

                let gw = grapheme_display_width(clean);
                if gw == 0 {
                    continue;
                }
                if src_col + gw <= col_offset {
                    src_col += gw;
                    continue;
                }
                if src_col < col_offset && src_col + gw > col_offset {
                    self.write_glyph_raw(x + written, y, ' ', 0, 1, style);
                    written += 1;
                    src_col += gw;
                    continue;
                }
                if written + gw > limit {
                    break 'outer;
                }
                let adv = self.put_grapheme(x + written, y, clean, style);
                if adv == 0 {
                    break 'outer;
                }
                written += adv;
                src_col += gw;
            }
        }

        written
    }
}

/// Computes the visual terminal display width of `s` across extended grapheme clusters,
/// ignoring disallowed control/BiDi characters and clamping each cluster to at most 2 cells.
#[must_use]
pub fn display_width_graphemes(s: &str) -> usize {
    if is_printable_ascii(s) {
        return s.len();
    }
    let mut total = 0usize;
    for g in s.graphemes(true) {
        total += cell_grapheme_width(g);
    }
    total
}

/// Computes the cell display width of a single extended grapheme cluster using
/// the exact same rules as [`display_width_graphemes`] and [`Canvas::put_str`].
fn cell_grapheme_width(g: &str) -> usize {
    if g == "\t" {
        1
    } else if g.chars().any(is_disallowed_cell_char) {
        let clean: String = g.chars().filter(|&c| !is_disallowed_cell_char(c)).collect();
        grapheme_display_width(&clean)
    } else {
        grapheme_display_width(g)
    }
}

/// Returns the longest prefix of `s` along extended grapheme cluster boundaries
/// whose [`display_width_graphemes`] width does not exceed `max_width`.
#[must_use]
pub fn truncate_graphemes_to_width(s: &str, max_width: usize) -> &str {
    if is_printable_ascii(s) {
        return &s[..s.len().min(max_width)];
    }
    let mut total = 0usize;
    let mut byte_end = 0usize;
    for (byte_idx, g) in s.grapheme_indices(true) {
        let w = cell_grapheme_width(g);
        if total + w > max_width {
            break;
        }
        total += w;
        byte_end = byte_idx + g.len();
    }
    &s[..byte_end]
}

/// Returns the longest suffix of `s` along extended grapheme cluster boundaries
/// whose [`display_width_graphemes`] width does not exceed `max_width`.
#[must_use]
pub fn truncate_graphemes_tail_to_width(s: &str, max_width: usize) -> &str {
    if is_printable_ascii(s) {
        let start = s.len().saturating_sub(max_width);
        return &s[start..];
    }
    let mut total = 0usize;
    let mut byte_start = s.len();
    for (byte_idx, g) in s.grapheme_indices(true).rev() {
        let w = cell_grapheme_width(g);
        if total + w > max_width {
            break;
        }
        total += w;
        byte_start = byte_idx;
    }
    &s[byte_start..]
}

/// Applies SGR parameters from an inline CSI sequence (`\x1b[...m`) or skips
/// any non-SGR escape sequence starting at `bytes[start] == 0x1b`.
fn parse_or_skip_escape(
    bytes: &[u8],
    start: usize,
    fg: &mut Option<Color>,
    bg: &mut Option<Color>,
    attrs: &mut CellAttrs,
) -> usize {
    let len = bytes.len();
    if start + 1 >= len {
        return len;
    }
    match bytes[start + 1] {
        b'[' => {
            // CSI: collect numeric params until final byte 0x40..=0x7E
            let mut j = start + 2;
            let mut params: ArrayVec<u16, 24> = ArrayVec::new();
            let mut subparams: ArrayVec<u16, 8> = ArrayVec::new();
            let mut has_colon = false;
            let mut cur: u16 = 0;
            let mut has_digit = false;
            let mut valid_sgr_chars = true;

            let push_sgr_group = |params: &mut ArrayVec<u16, 24>,
                                  subparams: &mut ArrayVec<u16, 8>,
                                  has_colon: &mut bool,
                                  cur: u16,
                                  has_digit: bool| {
                let val = if has_digit { cur } else { 0 };
                if *has_colon {
                    let _ = subparams.try_push(val);
                    let lead = subparams.first().copied().unwrap_or(0);
                    match (lead, subparams.as_slice()) {
                        // ITU-T T.416 colon-separated extended colors:
                        // `38:5:idx`, `48:5:idx`, `58:5:idx`
                        (38 | 48 | 58, [code, 5, idx, ..]) => {
                            let _ = params.try_push(*code);
                            let _ = params.try_push(5);
                            let _ = params.try_push(*idx);
                        }
                        // `38:2:cs:r:g:b` (or `38:2::r:g:b`) with colorspace subparam
                        (38 | 48 | 58, [code, 2, _cs, r, g, b, ..]) => {
                            let _ = params.try_push(*code);
                            let _ = params.try_push(2);
                            let _ = params.try_push(*r);
                            let _ = params.try_push(*g);
                            let _ = params.try_push(*b);
                        }
                        // `38:2:r:g:b` shorthand without colorspace subparam
                        (38 | 48 | 58, [code, 2, r, g, b]) => {
                            let _ = params.try_push(*code);
                            let _ = params.try_push(2);
                            let _ = params.try_push(*r);
                            let _ = params.try_push(*g);
                            let _ = params.try_push(*b);
                        }
                        // Underline sub-styles: `4:0` (none) vs `4:1..=4:5` (single/double/curly/dotted/dashed)
                        (4, [4, 0, ..]) => {
                            let _ = params.try_push(24);
                        }
                        (4, [4, _, ..]) => {
                            let _ = params.try_push(4);
                        }
                        // Unknown colon-qualified param: never leak sub-parameters as standalone SGR codes.
                        _ => {}
                    }
                    subparams.clear();
                    *has_colon = false;
                } else {
                    let _ = params.try_push(val);
                }
            };

            while j < len {
                let b = bytes[j];
                match b {
                    b'0'..=b'9' => {
                        cur = cur.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                        has_digit = true;
                        j += 1;
                    }
                    b':' => {
                        let _ = subparams.try_push(if has_digit { cur } else { 0 });
                        has_colon = true;
                        cur = 0;
                        has_digit = false;
                        j += 1;
                    }
                    b';' => {
                        push_sgr_group(&mut params, &mut subparams, &mut has_colon, cur, has_digit);
                        cur = 0;
                        has_digit = false;
                        j += 1;
                    }
                    b'm' => {
                        if valid_sgr_chars {
                            if has_digit || has_colon || !params.is_empty() {
                                push_sgr_group(
                                    &mut params,
                                    &mut subparams,
                                    &mut has_colon,
                                    cur,
                                    has_digit,
                                );
                            }
                            apply_sgr_params(&params, fg, bg, attrs);
                        }
                        return j + 1;
                    }
                    0x40..=0x7e => {
                        // Non-SGR CSI command: drop safely.
                        return j + 1;
                    }
                    _ => {
                        valid_sgr_chars = false;
                        j += 1;
                    }
                }
            }
            len
        }
        b']' => {
            // OSC: terminated by BEL (0x07) or ST (\x1b\\)
            let mut j = start + 2;
            while j < len {
                if bytes[j] == 0x07 {
                    return j + 1;
                }
                if bytes[j] == 0x1b && j + 1 < len && bytes[j + 1] == b'\\' {
                    return j + 2;
                }
                j += 1;
            }
            len
        }
        b'P' | b'X' | b'^' | b'_' => {
            // DCS / SOS / PM / APC: terminated by ST (\x1b\\)
            let mut j = start + 2;
            while j < len {
                if bytes[j] == 0x1b && j + 1 < len && bytes[j + 1] == b'\\' {
                    return j + 2;
                }
                j += 1;
            }
            len
        }
        0x20..=0x2f => {
            // nF escape sequence (e.g. ISO-2022 charset switch `\x1b(B`):
            // intermediate bytes `0x20..=0x2f` followed by optional final `0x30..=0x7e`.
            let mut j = start + 2;
            while j < len && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            if j < len && (0x30..=0x7e).contains(&bytes[j]) {
                j + 1
            } else {
                j
            }
        }
        0x30..=0x7e => start + 2,
        _ => start + 1,
    }
}

/// Applies parsed CSI SGR numeric parameters to `(fg, bg, attrs)`.
pub(crate) fn apply_sgr_params(
    params: &[u16],
    fg: &mut Option<Color>,
    bg: &mut Option<Color>,
    attrs: &mut CellAttrs,
) {
    if params.is_empty() {
        *fg = None;
        *bg = None;
        *attrs = CellAttrs::empty();
        return;
    }

    let mut i = 0;
    while i < params.len() {
        match params[i] {
            0 => {
                *fg = None;
                *bg = None;
                *attrs = CellAttrs::empty();
            }
            1 => attrs.insert(CellAttrs::BOLD),
            2 => attrs.insert(CellAttrs::DIM),
            3 => attrs.insert(CellAttrs::ITALIC),
            4 => attrs.insert(CellAttrs::UNDERLINE),
            7 => attrs.insert(CellAttrs::REVERSE),
            9 => attrs.insert(CellAttrs::STRIKE),
            21 => attrs.remove(CellAttrs::BOLD),
            22 => attrs.remove(CellAttrs::BOLD | CellAttrs::DIM),
            23 => attrs.remove(CellAttrs::ITALIC),
            24 => attrs.remove(CellAttrs::UNDERLINE),
            27 => attrs.remove(CellAttrs::REVERSE),
            29 => attrs.remove(CellAttrs::STRIKE),
            30 => *fg = Some(Color::Black),
            31 => *fg = Some(Color::Red),
            32 => *fg = Some(Color::Green),
            33 => *fg = Some(Color::Yellow),
            34 => *fg = Some(Color::Blue),
            35 => *fg = Some(Color::Magenta),
            36 => *fg = Some(Color::Cyan),
            37 => *fg = Some(Color::White),
            39 => *fg = None,
            40 => *bg = Some(Color::Black),
            41 => *bg = Some(Color::Red),
            42 => *bg = Some(Color::Green),
            43 => *bg = Some(Color::Yellow),
            44 => *bg = Some(Color::Blue),
            45 => *bg = Some(Color::Magenta),
            46 => *bg = Some(Color::Cyan),
            47 => *bg = Some(Color::White),
            49 => *bg = None,
            90 => *fg = Some(Color::BrightBlack),
            91 => *fg = Some(Color::BrightRed),
            92 => *fg = Some(Color::BrightGreen),
            93 => *fg = Some(Color::BrightYellow),
            94 => *fg = Some(Color::BrightBlue),
            95 => *fg = Some(Color::BrightMagenta),
            96 => *fg = Some(Color::BrightCyan),
            97 => *fg = Some(Color::BrightWhite),
            100 => *bg = Some(Color::BrightBlack),
            101 => *bg = Some(Color::BrightRed),
            102 => *bg = Some(Color::BrightGreen),
            103 => *bg = Some(Color::BrightYellow),
            104 => *bg = Some(Color::BrightBlue),
            105 => *bg = Some(Color::BrightMagenta),
            106 => *bg = Some(Color::BrightCyan),
            107 => *bg = Some(Color::BrightWhite),
            38 => {
                if i + 2 < params.len() && params[i + 1] == 5 {
                    *fg = Some(Color::Ansi256(params[i + 2] as u8));
                    i += 2;
                } else if i + 4 < params.len() && params[i + 1] == 2 {
                    *fg = Some(Color::Rgb(
                        params[i + 2] as u8,
                        params[i + 3] as u8,
                        params[i + 4] as u8,
                    ));
                    i += 4;
                } else if i + 1 < params.len() && (params[i + 1] == 2 || params[i + 1] == 5) {
                    i = params.len().saturating_sub(1);
                }
            }
            48 => {
                if i + 2 < params.len() && params[i + 1] == 5 {
                    *bg = Some(Color::Ansi256(params[i + 2] as u8));
                    i += 2;
                } else if i + 4 < params.len() && params[i + 1] == 2 {
                    *bg = Some(Color::Rgb(
                        params[i + 2] as u8,
                        params[i + 3] as u8,
                        params[i + 4] as u8,
                    ));
                    i += 4;
                } else if i + 1 < params.len() && (params[i + 1] == 2 || params[i + 1] == 5) {
                    i = params.len().saturating_sub(1);
                }
            }
            58 => {
                // Consume underline color sequence (`58;5;idx` or `58;2;r;g;b`) cleanly so its
                // sub-parameters never leak as standalone SGR attributes (like `2` = DIM).
                if i + 2 < params.len() && params[i + 1] == 5 {
                    i += 2;
                } else if i + 4 < params.len() && params[i + 1] == 2 {
                    i += 4;
                } else if i + 1 < params.len() && (params[i + 1] == 2 || params[i + 1] == 5) {
                    i = params.len().saturating_sub(1);
                }
            }
            // Unhandled SGR codes (including 59 = reset underline color) are no-ops.
            _ => {}
        }
        i += 1;
    }
}

/// SGR parameter accumulator for a single pen transition.
///
/// The worst case is a full reset followed by every attribute and both 24-bit
/// colors: `0;1;2;3;4;7;9;38;2;r;g;b;48;2;r;g;b` — 18 parameters.
type SgrParams = ArrayVec<u16, 24>;

/// Active terminal styling state tracking SGR attributes and colors.
///
/// This is the single canonical SGR encoder for the entire `tigrs` UI crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PenState {
    pub attrs: CellAttrs,
    pub fg: Option<Color>,
    pub bg: Option<Color>,
}

impl PenState {
    #[inline]
    #[must_use]
    pub fn from_cell(cell: &Cell) -> Self {
        Self {
            attrs: cell.attrs,
            fg: cell.fg,
            bg: cell.bg,
        }
    }

    /// Appends the SGR parameters needed for `color` to `params`.
    fn append_color_params(params: &mut SgrParams, color: Color, is_bg: bool) {
        let base = if is_bg { 40 } else { 30 };
        let bright_base = if is_bg { 100 } else { 90 };
        match color {
            Color::Black => params.push(base),
            Color::Red => params.push(base + 1),
            Color::Green => params.push(base + 2),
            Color::Yellow => params.push(base + 3),
            Color::Blue => params.push(base + 4),
            Color::Magenta => params.push(base + 5),
            Color::Cyan => params.push(base + 6),
            Color::White => params.push(base + 7),
            Color::BrightBlack => params.push(bright_base),
            Color::BrightRed => params.push(bright_base + 1),
            Color::BrightGreen => params.push(bright_base + 2),
            Color::BrightYellow => params.push(bright_base + 3),
            Color::BrightBlue => params.push(bright_base + 4),
            Color::BrightMagenta => params.push(bright_base + 5),
            Color::BrightCyan => params.push(bright_base + 6),
            Color::BrightWhite => params.push(bright_base + 7),
            Color::Ansi256(c) => {
                let p = if is_bg { 48 } else { 38 };
                params.push(p);
                params.push(5);
                params.push(u16::from(c));
            }
            Color::Rgb(r, g, b) => {
                let p = if is_bg { 48 } else { 38 };
                params.push(p);
                params.push(2);
                params.push(u16::from(r));
                params.push(u16::from(g));
                params.push(u16::from(b));
            }
        }
    }

    /// Appends SGR escape sequence(s) to `spool` to transition from `self` to `target`.
    pub fn transition_to_spool(&mut self, target: &PenState, spool: &mut Vec<u8>) {
        if self == target {
            return;
        }

        let turned_off = self.attrs.difference(target.attrs) != CellAttrs::empty()
            || (self.fg.is_some() && target.fg.is_none())
            || (self.bg.is_some() && target.bg.is_none());

        let mut params = SgrParams::new();

        let attrs_to_emit = if turned_off {
            params.push(0);
            target.attrs
        } else {
            target.attrs.difference(self.attrs)
        };
        for (flag, param) in CellAttrs::SGR_PARAMS {
            if attrs_to_emit.contains(flag) {
                params.push(param);
            }
        }
        if (turned_off || self.fg != target.fg)
            && let Some(fg) = target.fg
        {
            Self::append_color_params(&mut params, fg, false);
        }
        if (turned_off || self.bg != target.bg)
            && let Some(bg) = target.bg
        {
            Self::append_color_params(&mut params, bg, true);
        }

        if !params.is_empty() {
            spool.extend_from_slice(b"\x1b[");
            let mut itoa_buf = itoa::Buffer::new();
            for (idx, p) in params.iter().enumerate() {
                if idx > 0 {
                    spool.push(b';');
                }
                spool.extend_from_slice(itoa_buf.format(*p).as_bytes());
            }
            spool.push(b'm');
        }

        *self = *target;
    }

    /// Emits SGR escape sequence(s) to transition from `self` to `target`.
    #[cfg(test)]
    pub fn transition_to<W: Write>(
        &mut self,
        target: &PenState,
        writer: &mut W,
    ) -> tigrs_core::error::Result<()> {
        if self == target {
            return Ok(());
        }
        let mut spool = Vec::with_capacity(32);
        self.transition_to_spool(target, &mut spool);
        if !spool.is_empty() {
            writer.write_all(&spool)?;
        }
        Ok(())
    }
}

/// Appends a single row of cells with differential SGR styling to `spool`.
///
/// After emitting any multi-codepoint grapheme cluster (`grapheme_id != 0`),
/// explicitly re-positions the terminal cursor (`\x1b[{row};{col}H`) so column
/// alignment remains exact even if the host terminal disagrees on emoji/ZWJ widths.
pub(crate) fn write_row_to_spool(
    row: &[Cell],
    graphemes: &GraphemeTable,
    term_row: usize,
    spool: &mut Vec<u8>,
) {
    let mut num_buf = itoa::Buffer::new();
    spool.extend_from_slice(b"\x1b[");
    spool.extend_from_slice(num_buf.format(term_row).as_bytes());
    spool.extend_from_slice(b";1H");

    let default_cell = Cell::default();
    let effective_end = row
        .iter()
        .rposition(|c| *c != default_cell && c.ch != '\0')
        .map_or(0, |idx| {
            if idx + 1 < row.len() && row[idx + 1].ch == '\0' {
                idx + 2
            } else {
                idx + 1
            }
        });

    if effective_end == 0 {
        spool.extend_from_slice(b"\x1b[0m\x1b[K");
        return;
    }

    let mut pen = PenState::default();
    let mut ch_buf = [0u8; 4];

    for (col, cell) in row[..effective_end].iter().enumerate() {
        if cell.ch == '\0' {
            continue;
        }

        let cell_pen = PenState::from_cell(cell);
        pen.transition_to_spool(&cell_pen, spool);

        if cell.grapheme_id != 0
            && let Some(cluster) = graphemes.get(cell.grapheme_id)
        {
            let advance = if col + 1 < row.len() && row[col + 1].ch == '\0' {
                2
            } else {
                1
            };
            if advance == 2 {
                // Pre-clear both cells with active `cell_pen` before drawing the 2-col
                // cluster so narrow-rendering terminals never retain stale glyphs/styles
                // in column `col + 1` on incremental updates.
                spool.extend_from_slice(b"  \x1b[");
                spool.extend_from_slice(num_buf.format(term_row).as_bytes());
                spool.push(b';');
                spool.extend_from_slice(num_buf.format(col + 1).as_bytes());
                spool.push(b'H');
            }
            spool.extend_from_slice(cluster.as_bytes());
            // Re-synchronize cursor column after multi-codepoint clusters because
            // terminal emulators disagree on ZWJ/VS16/flag visual advance widths.
            let next_col = col + advance;
            if next_col < row.len() {
                spool.extend_from_slice(b"\x1b[");
                spool.extend_from_slice(num_buf.format(term_row).as_bytes());
                spool.push(b';');
                spool.extend_from_slice(num_buf.format(next_col + 1).as_bytes());
                spool.push(b'H');
            }
        } else if cell.ch.is_ascii() {
            spool.push(cell.ch as u8);
        } else {
            let s = cell.ch.encode_utf8(&mut ch_buf);
            spool.extend_from_slice(s.as_bytes());
        }
    }

    if pen != PenState::default() {
        spool.extend_from_slice(b"\x1b[0m");
    }
    if effective_end < row.len() {
        spool.extend_from_slice(b"\x1b[K");
    }
}

/// Appends damaged rows from a contiguous [`ScreenGrid`] to `spool`.
pub(crate) fn write_screen_grid_to_spool(
    grid: &ScreenGrid,
    previous_grid: Option<&ScreenGrid>,
    graphemes: &GraphemeTable,
    spool: &mut Vec<u8>,
) {
    for row_idx in 0..grid.height() {
        let Some(row_cells) = grid.row(row_idx) else {
            continue;
        };
        if let Some(prev) = previous_grid
            && prev.row(row_idx) == Some(row_cells)
        {
            continue;
        }
        write_row_to_spool(row_cells, graphemes, row_idx + 1, spool);
    }
}

/// Renders any [`crate::view::View`] directly through [`Canvas`] and flushes the
/// resulting SGR byte stream to `writer`.
///
/// Used by standalone view `.render(...)` convenience methods and tests so 100%
/// of view rendering flows through the single [`Canvas`] pipeline.
pub fn render_view_to_writer<V: crate::view::View + ?Sized, W: Write>(
    view: &V,
    writer: &mut W,
    width: u16,
    height: u16,
    options: &crate::options::ViewOptions,
    caps: &TerminalCapabilities,
) -> tigrs_core::error::Result<()> {
    if width == 0 || height == 0 {
        return Ok(());
    }
    let palette = options.ui_palette();
    let diff_theme = options.diff_theme(caps);
    let mut grid = ScreenGrid::new(width as usize, height as usize);
    let mut graphemes = GraphemeTable::new();
    let ctx = RenderContext {
        options,
        palette: &palette,
        diff_theme: &diff_theme,
        caps,
        is_active_pane: true,
    };
    {
        let mut canvas = Canvas::new(&mut grid, &mut graphemes);
        if !options.no_color && palette.canvas_bg.is_some() {
            canvas.clear(ctx.base_style());
        }
        view.render(&mut canvas, &ctx);
    }
    grid.downsample(ctx.effective_profile());
    let mut spool = Vec::with_capacity(width as usize * height as usize + 256);
    write_screen_grid_to_spool(&grid, None, &graphemes, &mut spool);
    if !spool.is_empty() {
        writer.write_all(&spool)?;
    }
    Ok(())
}

/// Standard RFC 4648 base64 encoding alphabet.
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` into standard RFC 4648 base64 (with `=` padding) appended directly to `out`.
pub fn encode_base64_into(input: &[u8], out: &mut Vec<u8>) {
    out.reserve(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(BASE64_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(BASE64_TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(BASE64_TABLE[(n & 0x3f) as usize]);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(BASE64_TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(BASE64_TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(BASE64_TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(BASE64_TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(BASE64_TABLE[((n >> 6) & 0x3f) as usize]);
            out.push(b'=');
        }
        _ => {}
    }
}

/// Truncates `text` to at most [`MAX_OSC52_BYTES`] bytes on a valid UTF-8
/// character boundary, returning `(bounded_slice, was_truncated)`.
#[must_use]
pub fn bound_osc52_payload(text: &str) -> (&str, bool) {
    if text.len() <= MAX_OSC52_BYTES {
        (text, false)
    } else {
        let cut = text.floor_char_boundary(MAX_OSC52_BYTES);
        (&text[..cut], true)
    }
}

/// Appends a bounded OSC 52 system clipboard write sequence (`\x1b]52;c;<base64>\x07`)
/// to `spool`.
///
/// The payload is truncated safely to [`MAX_OSC52_BYTES`] on a UTF-8 character
/// boundary. Because RFC 4648 base64 emits only `[A-Za-z0-9+/=]`, arbitrary
/// control characters (including BEL/ESC) in `text` cannot break out of the
/// OSC envelope. Returns `true` if `text` was truncated.
pub fn write_osc52_clipboard_to_spool(text: &str, spool: &mut Vec<u8>) -> bool {
    let (bounded, truncated) = bound_osc52_payload(text);
    spool.extend_from_slice(b"\x1b]52;c;");
    encode_base64_into(bounded.as_bytes(), spool);
    spool.push(0x07);
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cell_is_16_bytes_copy() {
        assert_eq!(std::mem::size_of::<Cell>(), 16);
        let c = Cell::default();
        let copy = c;
        assert_eq!(c, copy);
        assert_eq!(c.grapheme_id, 0);
    }

    #[test]
    fn test_grapheme_clusters_combining_zwj_cjk_and_cursor_resync() {
        let mut grid = ScreenGrid::new(24, 2);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            let style = Style::fg(Color::Green);
            // Combining mark: e + U+0301 -> 1 col, grapheme_id != 0
            let w1 = canvas.put_str(0, 0, "e\u{0301}X", style);
            assert_eq!(w1, 2);
            // ZWJ family emoji -> 2 cols, grapheme_id != 0 + continuation cell
            let w2 = canvas.put_str(3, 0, "👨\u{200D}👩\u{200D}👧\u{200D}👦Z", style);
            assert_eq!(w2, 3);
            // CJK wide char -> 2 cols, grapheme_id == 0 + continuation cell
            let w3 = canvas.put_str(7, 0, "零A", style);
            assert_eq!(w3, 3);
        }

        // Verify cell layout invariants
        let c0 = grid.cell(0, 0).unwrap();
        assert_eq!(c0.ch, 'e');
        assert_ne!(c0.grapheme_id, 0);
        assert_eq!(table.get(c0.grapheme_id), Some("e\u{0301}"));
        assert_eq!(grid.cell(1, 0).unwrap().ch, 'X');

        let c3 = grid.cell(3, 0).unwrap();
        assert_ne!(c3.grapheme_id, 0);
        assert_eq!(
            table.get(c3.grapheme_id),
            Some("👨\u{200D}👩\u{200D}👧\u{200D}👦")
        );
        assert_eq!(grid.cell(4, 0).unwrap().ch, '\0');
        assert_eq!(grid.cell(5, 0).unwrap().ch, 'Z');

        let c7 = grid.cell(7, 0).unwrap();
        assert_eq!(c7.ch, '零');
        assert_eq!(c7.grapheme_id, 0);
        assert_eq!(grid.cell(8, 0).unwrap().ch, '\0');
        assert_eq!(grid.cell(9, 0).unwrap().ch, 'A');

        // Verify emitted row contains explicit cursor repositioning after BOTH clusters
        let mut spool = Vec::new();
        write_row_to_spool(grid.row(0).unwrap(), &table, 1, &mut spool);
        let out = String::from_utf8(spool).unwrap();
        assert!(
            out.contains("e\u{0301}\x1b[1;2HX"),
            "Expected CUP re-sync to col 2 after combining cluster, got: {out:?}"
        );
        assert!(
            out.contains("👨\u{200D}👩\u{200D}👧\u{200D}👦\x1b[1;6HZ"),
            "Expected CUP re-sync to col 6 after 2-col ZWJ cluster, got: {out:?}"
        );
    }

    #[test]
    fn test_wide_char_edge_clipping_and_overwrite_hygiene() {
        let mut grid = ScreenGrid::new(5, 1);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            // Put two wide CJK chars at cols 0..4, then a 3rd wide char at col 4 (cannot fit!)
            assert_eq!(canvas.put_str(0, 0, "零拷分", Style::default()), 4);
            assert_eq!(canvas.cell(0, 0).unwrap().ch, '零');
            assert_eq!(canvas.cell(1, 0).unwrap().ch, '\0');
            assert_eq!(canvas.cell(2, 0).unwrap().ch, '拷');
            assert_eq!(canvas.cell(3, 0).unwrap().ch, '\0');
            assert_eq!(canvas.cell(4, 0).unwrap().ch, ' ');

            // Overwrite second half of '零' at col 1 -> col 0 must be cleared to space
            assert_eq!(canvas.put_char(1, 0, 'a', Style::default()), 1);
            assert_eq!(canvas.cell(0, 0).unwrap().ch, ' ');
            assert_eq!(canvas.cell(1, 0).unwrap().ch, 'a');

            // Overwrite first half of '拷' at col 2 with narrow 'b' -> col 3 continuation cleared
            assert_eq!(canvas.put_char(2, 0, 'b', Style::default()), 1);
            assert_eq!(canvas.cell(2, 0).unwrap().ch, 'b');
            assert_eq!(canvas.cell(3, 0).unwrap().ch, ' ');
        }
    }

    #[test]
    fn test_sub_canvas_clipping_and_put_sgr_str() {
        let mut grid = ScreenGrid::new(20, 4);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            let mut sub = canvas.sub_canvas(5, 1, 8, 2);
            assert_eq!(sub.width(), 8);
            assert_eq!(sub.height(), 2);

            let base = Style::attrs_only(CellAttrs::REVERSE);
            // Colored text with ESC reset + dangerous OSC title injection attempt
            let input = "\x1b]0;pwned\x07\x1b[32mhi\x1b[0m \x1b[1;31mworldlongtext";
            let w = sub.put_sgr_str(0, 0, input, 0, 8, base, 8);
            assert_eq!(w, 8);
        }

        // Verify left/right neighbors outside sub_canvas were untouched
        assert_eq!(grid.cell(4, 1).unwrap().ch, ' ');
        assert_eq!(grid.cell(13, 1).unwrap().ch, ' ');

        // Verify SGR colors and REVERSE preservation across \x1b[0m
        let c5 = grid.cell(5, 1).unwrap();
        assert_eq!(c5.ch, 'h');
        assert_eq!(c5.fg, Some(Color::Green));
        assert!(c5.attrs.contains(CellAttrs::REVERSE));

        let c7 = grid.cell(7, 1).unwrap();
        assert_eq!(c7.ch, ' ');
        assert_eq!(c7.fg, None);
        assert!(c7.attrs.contains(CellAttrs::REVERSE));

        let c8 = grid.cell(8, 1).unwrap();
        assert_eq!(c8.ch, 'w');
        assert_eq!(c8.fg, Some(Color::Red));
        assert!(c8.attrs.contains(CellAttrs::BOLD | CellAttrs::REVERSE));
    }

    #[test]
    fn test_base64_and_osc52_bounding_utf8_safety() {
        // RFC 4648 test vectors
        for (plain, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut out = Vec::new();
            encode_base64_into(plain.as_bytes(), &mut out);
            assert_eq!(String::from_utf8(out).unwrap(), expected);
        }

        // Control chars / BEL / ESC in input cannot break out of OSC 52 envelope
        let mut spool = Vec::new();
        let truncated = write_osc52_clipboard_to_spool("hi\x07\x1b[2J", &mut spool);
        assert!(!truncated);
        assert!(spool.starts_with(b"\x1b]52;c;"));
        assert_eq!(spool.last(), Some(&0x07));
        let payload = &spool[7..spool.len() - 1];
        assert!(
            payload
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='),
            "OSC 52 base64 payload must contain only RFC 4648 base64 bytes"
        );

        // 64 KiB boundary on multi-byte UTF-8 ('é' is 2 bytes, '🚀' is 4 bytes)
        let big = "🚀".repeat(MAX_OSC52_BYTES / 2);
        let (bounded, was_trunc) = bound_osc52_payload(&big);
        assert!(was_trunc);
        assert!(bounded.len() <= MAX_OSC52_BYTES);
        assert_eq!(bounded.len() % 4, 0);
        assert!(std::str::from_utf8(bounded.as_bytes()).is_ok());
    }

    #[test]
    fn test_put_sgr_str_esc_followed_by_multibyte_utf8_and_iso2022_no_panic() {
        let mut grid = ScreenGrid::new(30, 2);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            let s = "\x1b\u{00e9} \x1b零 \x1b🚀 \x1b(Bhello";
            let written = canvas.put_sgr_str(0, 0, s, 0, 8, Style::default(), 30);
            assert!(written > 0);
        }
        let row0: String = grid
            .row(0)
            .unwrap()
            .iter()
            .filter(|c| c.ch != '\0')
            .map(|c| c.ch)
            .collect();
        assert!(
            row0.starts_with("é 零 🚀 hello"),
            "ESC + multibyte UTF-8 and ISO-2022 nF escape must not panic or leak 'B': {row0:?}"
        );
    }

    #[test]
    fn test_incremental_vs16_cluster_over_ascii_clears_stale_second_column() {
        let mut grid1 = ScreenGrid::new(12, 1);
        let mut grid2 = ScreenGrid::new(12, 1);
        let mut table = GraphemeTable::new();
        {
            let mut c1 = Canvas::new(&mut grid1, &mut table);
            c1.put_str(0, 0, "ABCDEF", Style::fg(Color::Red));
        }
        {
            let mut c2 = Canvas::new(&mut grid2, &mut table);
            c2.put_str(0, 0, "❤\u{FE0F}XYZ", Style::fg(Color::Green));
        }

        let mut f1 = Vec::new();
        write_screen_grid_to_spool(&grid1, None, &table, &mut f1);
        let mut f2_inc = Vec::new();
        write_screen_grid_to_spool(&grid2, Some(&grid1), &table, &mut f2_inc);
        let mut f2_cold = Vec::new();
        write_screen_grid_to_spool(&grid2, None, &table, &mut f2_cold);

        let mut term_inc = crate::headless::HeadlessTerminal::new(12, 1);
        term_inc.write_all(&f1).unwrap();
        term_inc.write_all(&f2_inc).unwrap();

        let mut term_cold = crate::headless::HeadlessTerminal::new(12, 1);
        term_cold.write_all(&f2_cold).unwrap();

        assert_eq!(
            term_inc.line_cells(0),
            term_cold.line_cells(0),
            "Incremental VS16 cluster must clear stale col 1 and match cold full repaint"
        );
        assert_ne!(term_inc.cell(1, 0).unwrap().ch, 'B');
        assert_eq!(term_inc.cell(2, 0).unwrap().ch, 'X');
    }

    #[test]
    fn test_sub_canvas_wide_char_boundary_overwrite_hygiene() {
        let assert_no_orphans = |grid: &ScreenGrid, label: &str| {
            let row = grid.row(0).unwrap();
            for x in 0..row.len() {
                if row[x].ch == '\0' {
                    assert!(
                        x > 0 && UnicodeWidthChar::width(row[x - 1].ch).unwrap_or(0) > 1,
                        "{label}: orphaned continuation cell at col {x}: {row:?}"
                    );
                } else if UnicodeWidthChar::width(row[x].ch).unwrap_or(0) > 1 {
                    assert!(
                        x + 1 < row.len() && row[x + 1].ch == '\0',
                        "{label}: orphaned wide leading cell {:?} at col {x}: {row:?}",
                        row[x].ch
                    );
                }
            }
        };

        // 1. fill_row on a sub_canvas spanning (1..4) across wide glyphs at (0..2), (2..4), (4..6)
        let mut grid = ScreenGrid::new(6, 1);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            canvas.put_str(0, 0, "零拷分", Style::default());
            let mut sub = canvas.sub_canvas(1, 0, 2, 1);
            sub.fill_row(0, Style::default());
        }
        assert_no_orphans(&grid, "sub_canvas::fill_row");
        assert_eq!(grid.cell(0, 0).unwrap().ch, ' ');
        assert_eq!(grid.cell(3, 0).unwrap().ch, ' ');

        // 2. ASCII fast path put_str_max on sub_canvas straddling both edges
        let mut grid2 = ScreenGrid::new(6, 1);
        {
            let mut canvas = Canvas::new(&mut grid2, &mut table);
            canvas.put_str(0, 0, "零拷分", Style::default());
            let mut sub = canvas.sub_canvas(1, 0, 2, 1);
            sub.put_str(0, 0, "AB", Style::default());
        }
        assert_no_orphans(&grid2, "sub_canvas::put_str ASCII");
        assert_eq!(grid2.cell(0, 0).unwrap().ch, ' ');
        assert_eq!(grid2.cell(1, 0).unwrap().ch, 'A');
        assert_eq!(grid2.cell(2, 0).unwrap().ch, 'B');
        assert_eq!(grid2.cell(3, 0).unwrap().ch, ' ');

        // 3. Wide-clip at sub_canvas right edge overlapping wide head at col 2
        let mut grid3 = ScreenGrid::new(6, 1);
        {
            let mut canvas = Canvas::new(&mut grid3, &mut table);
            canvas.put_str(0, 0, "零拷分", Style::default());
            let mut sub = canvas.sub_canvas(2, 0, 1, 1);
            assert_eq!(sub.put_char(0, 0, '中', Style::default()), 0);
        }
        assert_no_orphans(&grid3, "sub_canvas::wide_clip");
        assert_eq!(grid3.cell(2, 0).unwrap().ch, ' ');
        assert_eq!(grid3.cell(3, 0).unwrap().ch, ' ');
    }

    #[test]
    fn test_put_sgr_str_wide_char_clip_does_not_splice_following_sgr_chunks() {
        let mut grid = ScreenGrid::new(10, 2);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            // 7-col clip of "你好世界" (8 cols) followed by SGR reset and ";"
            let w1 =
                canvas.put_sgr_str(0, 0, "\x1b[32m你好世界\x1b[0m;", 0, 8, Style::default(), 7);
            assert_eq!(w1, 6);
            // 3-col clip of chained wide SGR runs followed by "END"
            let w2 = canvas.put_sgr_str(
                0,
                1,
                "\x1b[32m零\x1b[31m拷\x1b[33m分\x1b[0mEND",
                0,
                8,
                Style::default(),
                3,
            );
            assert_eq!(w2, 2);
        }
        assert_eq!(
            grid.cell(6, 0).unwrap().ch,
            ' ',
            "';' must not splice into col 6"
        );
        assert_eq!(
            grid.cell(2, 1).unwrap().ch,
            ' ',
            "'E' must not splice into col 2"
        );
    }

    #[test]
    fn test_round23_ui_p0_6_canvas_colon_sgr_and_underline_color_and_truncation() {
        let mut grid = ScreenGrid::new(16, 1);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            let input = "\x1b[38:2::255:128:64;48:2::10:20:30mA\x1b[0m\
                         \x1b[38:2:12:34:56mB\x1b[0m\
                         \x1b[38:5:196mC\x1b[0m\
                         \x1b[4:3;58:2::1:2:3mD\x1b[59;4:0mE\x1b[0m\
                         \x1b[38;2mZ";
            canvas.put_sgr_str(0, 0, input, 0, 16, Style::default(), 16);
        }
        let cell_a = grid.cell(0, 0).unwrap();
        assert_eq!(cell_a.ch, 'A');
        assert_eq!(cell_a.fg, Some(Color::Rgb(255, 128, 64)));
        assert_eq!(cell_a.bg, Some(Color::Rgb(10, 20, 30)));

        let cell_b = grid.cell(1, 0).unwrap();
        assert_eq!(cell_b.ch, 'B');
        assert_eq!(cell_b.fg, Some(Color::Rgb(12, 34, 56)));

        let cell_c = grid.cell(2, 0).unwrap();
        assert_eq!(cell_c.ch, 'C');
        assert_eq!(cell_c.fg, Some(Color::Ansi256(196)));

        let cell_d = grid.cell(3, 0).unwrap();
        assert_eq!(cell_d.ch, 'D');
        assert!(cell_d.attrs.contains(CellAttrs::UNDERLINE));

        let cell_e = grid.cell(4, 0).unwrap();
        assert_eq!(cell_e.ch, 'E');
        assert!(!cell_e.attrs.contains(CellAttrs::UNDERLINE));

        let cell_z = grid.cell(5, 0).unwrap();
        assert_eq!(cell_z.ch, 'Z');
        assert!(!cell_z.attrs.contains(CellAttrs::DIM));
    }

    #[test]
    fn test_color_parse_all_variants_and_invalid_inputs() {
        assert_eq!(Color::parse(""), None);
        assert_eq!(Color::parse("  default  "), None);
        assert_eq!(Color::parse("black"), Some(Color::Black));
        assert_eq!(Color::parse("red"), Some(Color::Red));
        assert_eq!(Color::parse("green"), Some(Color::Green));
        assert_eq!(Color::parse("yellow"), Some(Color::Yellow));
        assert_eq!(Color::parse("blue"), Some(Color::Blue));
        assert_eq!(Color::parse("magenta"), Some(Color::Magenta));
        assert_eq!(Color::parse("cyan"), Some(Color::Cyan));
        assert_eq!(Color::parse("white"), Some(Color::White));
        assert_eq!(Color::parse("gray"), Some(Color::BrightBlack));
        assert_eq!(Color::parse("bright-black"), Some(Color::BrightBlack));
        assert_eq!(Color::parse("brightred"), Some(Color::BrightRed));
        assert_eq!(Color::parse("bright-green"), Some(Color::BrightGreen));
        assert_eq!(Color::parse("bright-yellow"), Some(Color::BrightYellow));
        assert_eq!(Color::parse("bright-blue"), Some(Color::BrightBlue));
        assert_eq!(Color::parse("bright-magenta"), Some(Color::BrightMagenta));
        assert_eq!(Color::parse("bright-cyan"), Some(Color::BrightCyan));
        assert_eq!(Color::parse("bright-white"), Some(Color::BrightWhite));
        assert_eq!(Color::parse("color196"), Some(Color::Ansi256(196)));
        assert_eq!(Color::parse("42"), Some(Color::Ansi256(42)));
        assert_eq!(Color::parse("#1a2b3c"), Some(Color::Rgb(0x1a, 0x2b, 0x3c)));
        assert_eq!(Color::parse("0x010203"), Some(Color::Rgb(1, 2, 3)));
        assert_eq!(Color::parse("#12345"), None);
        assert_eq!(Color::parse("#zzzzzz"), None);
        assert_eq!(Color::parse("color999"), None);
        assert_eq!(Color::parse("not-a-color"), None);
    }

    #[test]
    fn test_style_builders_grid_from_and_render_context_inactive_nocolor() {
        let st = Style::default()
            .with_fg(Some(Color::Cyan))
            .with_bg(Some(Color::Black))
            .with_attrs(CellAttrs::BOLD | CellAttrs::ITALIC);
        assert_eq!(st.fg, Some(Color::Cyan));
        assert_eq!(st.bg, Some(Color::Black));
        assert!(st.attrs.contains(CellAttrs::BOLD | CellAttrs::ITALIC));

        let mut empty_grid = ScreenGrid::new(0, 0);
        assert!(empty_grid.cells.is_empty());
        assert!(empty_grid.row(0).is_none());
        assert!(empty_grid.row_mut(0).is_none());
        let empty_table = GraphemeTable::new();
        assert!(empty_table.is_empty());

        let mut g = ScreenGrid::new(3, 2);
        g.fill_style(st);
        assert_eq!(g.cell(2, 1).unwrap().fg, Some(Color::Cyan));

        let rows = vec![vec![Cell::new('A', st), Cell::new('B', st)]];
        let g_from_slice = ScreenGrid::from(rows.as_slice());
        assert_eq!(g_from_slice.cell(1, 0).unwrap().ch, 'B');
        let g_from_vec = ScreenGrid::from(rows);
        assert_eq!(g_from_vec.cell(0, 0).unwrap().ch, 'A');
    }

    #[test]
    fn test_put_str_tabs_highlighted_sgr_scroll_boundary_and_escape_skipping() {
        let mut grid = ScreenGrid::new(12, 4);
        let mut table = GraphemeTable::new();
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            // Row 0: put_str_max_checked with tab, disallowed BiDi/control chars, wide clip, and bounds checks
            assert_eq!(
                canvas.put_str_max_checked(0, 0, "", 10, Style::default()),
                (0, false)
            );
            assert_eq!(
                canvas.put_str_max_checked(0, 99, "hi", 10, Style::default()),
                (0, true)
            );
            let (cols, trunc) =
                canvas.put_str_max_checked(0, 0, "a\t\u{202E}b\x07中中中中中", 8, Style::default());
            assert_eq!(cols, 7); // 'a' (1) + ' ' (1) + 'b' (1) + '中' (2) + '中' (2) = 7, next '中' doesn't fit in 8
            assert!(trunc);

            // Row 1: put_str_tabs with col_offset straddling a wide char ("中" cols 0..2, offset 1 -> placeholder ' ')
            let w_tabs = canvas.put_str_tabs(0, 1, "中\tx\u{202E}y", 4, 1, 10, Style::default());
            assert_eq!(w_tabs, 5); // placeholder ' ' (1) + 2 tab spaces to col 4 + 'x' + 'y'

            // Row 2: put_highlighted_str with spans, tab, BiDi, wide straddle, and Monochrome fallback
            let spans = vec![crate::highlight::SyntaxSpan {
                start: 0,
                end: 2,
                fg: Color::Green,
                bold: true,
                italic: true,
            }];
            let w_hl = canvas.put_highlighted_str(
                0,
                2,
                "中\t\u{202E}ok",
                &spans,
                1,
                4,
                Style::default(),
                crate::ColorProfile::TrueColor,
                10,
            );
            assert_eq!(w_hl, 5);

            // Row 3: put_sgr_str with OSC (BEL and ST), DCS (ST), ISO-2022 nF, non-SGR CSI, wide straddle, and tabs
            let sgr_input = "\x1b]0;title\x07\x1b]2;st\x1b\\\x1bPdcs\x1b\\\x1b(B\x1b[2J\x1b[1;31m中\t\x1b[m\u{202E}Z";
            let w_sgr = canvas.put_sgr_str(0, 3, sgr_input, 1, 4, Style::default(), 10);
            assert_eq!(w_sgr, 4); // placeholder ' ' + 2 tab spaces + 'Z'
        }
        assert_eq!(grid.cell(0, 1).unwrap().ch, ' ');
        assert_eq!(grid.cell(3, 1).unwrap().ch, 'x');
        assert_eq!(grid.cell(4, 1).unwrap().ch, 'y');

        assert_eq!(grid.cell(0, 2).unwrap().fg, Some(Color::Green));
        assert!(
            grid.cell(0, 2)
                .unwrap()
                .attrs
                .contains(CellAttrs::BOLD | CellAttrs::ITALIC)
        );
        assert_eq!(grid.cell(3, 2).unwrap().ch, 'o');
        assert_eq!(grid.cell(4, 2).unwrap().ch, 'k');

        assert_eq!(grid.cell(0, 3).unwrap().fg, Some(Color::Red));
        assert_eq!(grid.cell(3, 3).unwrap().ch, 'Z');
        assert_eq!(grid.cell(3, 3).unwrap().fg, None);
    }

    #[test]
    fn test_truncate_graphemes_head_and_tail_wide_and_combining() {
        assert_eq!(truncate_graphemes_to_width("hello", 3), "hel");
        assert_eq!(truncate_graphemes_to_width("中a界", 3), "中a");
        assert_eq!(truncate_graphemes_to_width("中界", 1), "");
        assert_eq!(truncate_graphemes_tail_to_width("hello", 3), "llo");
        assert_eq!(truncate_graphemes_tail_to_width("中a界", 3), "a界");
        assert_eq!(truncate_graphemes_tail_to_width("中界", 1), "");
        // Combining mark attached to 'e' stays intact inside width 1
        assert_eq!(truncate_graphemes_to_width("e\u{0301}x", 1), "e\u{0301}");
        assert_eq!(
            truncate_graphemes_tail_to_width("xe\u{0301}", 1),
            "e\u{0301}"
        );
    }

    #[test]
    fn test_canvas_restyle_selection_style_fill_and_grapheme_bounds() {
        use tigrs_core::config_enums::UiThemeId;

        // `GraphemeTable` compaction threshold & clear.
        let mut gt = GraphemeTable::new();
        assert_eq!(gt.get(0), None);
        for i in 0..GraphemeTable::COMPACT_THRESHOLD - 1 {
            let s = format!("e\u{0301}{i}");
            assert_ne!(gt.intern(&s), 0);
        }
        assert!(!gt.needs_compaction());
        assert_ne!(gt.intern("e\u{0301}last"), 0);
        assert!(gt.needs_compaction());
        gt.clear();
        assert!(gt.is_empty());

        // `RenderContext::selection_style`, `read_only_badge_style`, and `muted_style`.
        let caps_tc = TerminalCapabilities::default();
        let caps_mono = TerminalCapabilities {
            color_profile: ColorProfile::Monochrome,
            ..Default::default()
        };
        for theme_id in [
            UiThemeId::Default,
            UiThemeId::TokyoNight,
            UiThemeId::GithubLight,
            UiThemeId::HighContrastDark,
            UiThemeId::HighContrastLight,
        ] {
            let opts = crate::options::ViewOptions {
                ui_theme: theme_id,
                ..Default::default()
            };
            let pal = opts.ui_palette();
            let dt = opts.diff_theme(&caps_tc);
            let ctx = RenderContext {
                options: &opts,
                palette: &pal,
                diff_theme: &dt,
                caps: &caps_tc,
                is_active_pane: true,
            };
            assert_ne!(ctx.selection_style(), ctx.cursor_style());
            assert_eq!(ctx.muted_style(true), ctx.cursor_style());
        }
        let mut opts_nc = crate::options::ViewOptions {
            no_color: true,
            ..Default::default()
        };
        let pal = opts_nc.ui_palette();
        let dt = opts_nc.diff_theme(&caps_mono);
        let ctx_nc = RenderContext {
            options: &opts_nc,
            palette: &pal,
            diff_theme: &dt,
            caps: &caps_tc,
            is_active_pane: true,
        };
        assert_eq!(
            ctx_nc.read_only_badge_style(),
            Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
        );
        assert_eq!(
            ctx_nc.selection_style(),
            Style::attrs_only(CellAttrs::REVERSE | CellAttrs::UNDERLINE)
        );
        opts_nc.no_color = false;
        let ctx_mono = RenderContext {
            options: &opts_nc,
            palette: &pal,
            diff_theme: &dt,
            caps: &caps_mono,
            is_active_pane: true,
        };
        assert_eq!(
            ctx_mono.selection_style(),
            Style::attrs_only(CellAttrs::REVERSE | CellAttrs::UNDERLINE)
        );

        // `fill_row_from`, `fill_rect`, and `restyle_span` wide-glyph hygiene + OOB.
        let mut grid = ScreenGrid::new(6, 2);
        assert!(grid.cell_mut(9, 0).is_none());
        let mut table = GraphemeTable::new();
        let hl = Style::fg_bg(Color::Black, Color::Yellow, CellAttrs::BOLD);
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            assert!(canvas.cell(9, 0).is_none());
            canvas.fill_row(9, hl);
            canvas.fill_row_from(9, 0, hl);
            canvas.fill_rect(9, 0, 1, 1, ' ', hl);
            canvas.restyle_span(9, 0, 1, hl);
            canvas.restyle_span(0, 0, 0, hl);

            // Row 0: "中a界b" -> cols 0..2 '中', 2 'a', 3..5 '界', 5 'b'.
            canvas.put_str(0, 0, "中a界b", Style::default());
            // Restyle starting on '中' continuation (col 1) through '界' head (col 3) -> expands 0..5.
            canvas.restyle_span(1, 0, 3, hl);
            for col in 0..5 {
                assert_eq!(canvas.cell(col, 0).unwrap().bg, Some(Color::Yellow));
            }
            assert_eq!(canvas.cell(0, 0).unwrap().ch, '中');
            assert_eq!(canvas.cell(3, 0).unwrap().ch, '界');
            assert_eq!(canvas.cell(5, 0).unwrap().bg, None);

            // `fill_rect` with wide char replaces it with ' ' and clears straddling wide heads/tails.
            canvas.fill_rect(1, 0, 3, 1, '中', Style::default());
            assert_eq!(canvas.cell(0, 0).unwrap().ch, ' ');
            assert_eq!(canvas.cell(4, 0).unwrap().ch, ' ');

            // `fill_row_from` clears orphaned head on left and continuation on sub-canvas right edge.
            canvas.put_str(0, 1, "中界x", Style::default());
            {
                let mut sub = canvas.sub_canvas(1, 1, 2, 1);
                sub.fill_row_from(0, 0, hl);
            }
            assert_eq!(canvas.cell(0, 1).unwrap().ch, ' ');
            assert_eq!(canvas.cell(3, 1).unwrap().ch, ' ');

            // `put_char`, `put_grapheme`, `cell_grapheme`, `put_truncated`, `put_str_right_aligned`.
            assert_eq!(canvas.put_char(0, 0, '\x07', Style::default()), 0);
            assert_eq!(canvas.put_char(0, 0, '\u{200b}', Style::default()), 0);
            assert_eq!(canvas.put_grapheme(0, 9, "a", Style::default()), 0);
            assert_eq!(canvas.put_grapheme(0, 0, "", Style::default()), 0);
            assert_eq!(canvas.put_grapheme(0, 0, "\t", Style::default()), 1);
            assert_eq!(canvas.put_grapheme(0, 0, "\x07\x1b", Style::default()), 0);
            assert_eq!(canvas.put_grapheme(0, 0, "\u{200b}", Style::default()), 0);
            assert_eq!(
                canvas.put_grapheme(0, 0, "e\u{0301}\u{202e}", Style::default()),
                1
            );
            let grapheme_id = canvas.cell(0, 0).unwrap().grapheme_id;
            assert_eq!(canvas.cell_grapheme(grapheme_id), Some("e\u{0301}"));
            assert_eq!(
                canvas.put_str_max_checked(0, 0, "abc", 0, Style::default()),
                (0, true)
            );
            assert_eq!(
                canvas.put_str_max_checked(0, 0, "e\u{0301}\u{200b}中界", 2, Style::default()),
                (1, true)
            );
            assert_eq!(
                canvas.put_str_max_checked(0, 0, "a\x07中\u{202e}", 2, Style::default()),
                (1, true)
            );
            assert_eq!(canvas.put_truncated(0, 0, "abcdef", 3, Style::default()), 3);
            assert_eq!(
                canvas.put_str_right_aligned(0, 0, "hi", 0, Style::default()),
                0
            );
            assert_eq!(
                canvas.put_str_right_aligned(0, 0, "hi", 4, Style::default()),
                4
            );
            assert_eq!(canvas.cell(2, 0).unwrap().ch, 'h');
            assert_eq!(
                canvas.put_str_right_aligned(0, 0, "abcdef", 3, Style::default()),
                3
            );
        }
    }

    #[test]
    fn test_canvas_tabs_highlighted_sgr_escapes_and_apply_sgr_params() {
        let mut grid = ScreenGrid::new(5, 3);
        let mut table = GraphemeTable::new();
        let span = crate::highlight::SyntaxSpan {
            start: 0,
            end: 8,
            fg: Color::Cyan,
            bold: true,
            italic: true,
        };
        {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            assert_eq!(canvas.put_str_tabs(9, 0, "a", 4, 0, 5, Style::default()), 0);
            assert_eq!(
                canvas.put_str_tabs(0, 0, "\t\u{200b}x", 8, 0, 2, Style::default()),
                2
            );
            assert_eq!(
                canvas.put_str_tabs(0, 0, "e\u{0301}\u{202e}\x07中界", 4, 0, 2, Style::default()),
                1
            );

            assert_eq!(
                canvas.put_highlighted_str(
                    9,
                    0,
                    "a",
                    std::slice::from_ref(&span),
                    0,
                    4,
                    Style::default(),
                    ColorProfile::TrueColor,
                    5,
                ),
                0
            );
            assert_eq!(
                canvas.put_highlighted_str(
                    0,
                    1,
                    "\t\u{200b}a",
                    std::slice::from_ref(&span),
                    0,
                    8,
                    Style::default(),
                    ColorProfile::TrueColor,
                    2,
                ),
                2
            );
            let w_hl = canvas.put_highlighted_str(
                0,
                1,
                "中\u{200b}e\u{0301}\u{202e}界",
                std::slice::from_ref(&span),
                1,
                4,
                Style::default(),
                ColorProfile::TrueColor,
                3,
            );
            assert_eq!(w_hl, 2);

            assert_eq!(canvas.put_sgr_str(0, 2, "", 0, 4, Style::default(), 5), 0);
            assert_eq!(
                canvas.put_sgr_str(0, 2, "\tx", 0, 8, Style::default(), 2),
                2
            );
            let _ = canvas.put_sgr_str(0, 2, "a\x07e\u{0301}\u{202e}", 0, 4, Style::default(), 5);
        }
        assert_eq!(display_width_graphemes("e\u{0301}\u{202e}"), 1);

        // `parse_or_skip_escape` malformed/unterminated/colon sequences.
        for seq in [
            b"\x1b".as_slice(),
            b"\x1b[99:1:2m",
            b"\x1b[1!2m",
            b"\x1b[31",
            b"\x1b]0;unterminated",
            b"\x1bPunterminated",
            b"\x1b((B",
            b"\x1b(\xff",
        ] {
            let mut fg = None;
            let mut bg = None;
            let mut attrs = CellAttrs::empty();
            let next = parse_or_skip_escape(seq, 0, &mut fg, &mut bg, &mut attrs);
            assert!(next > 0 && next <= seq.len(), "seq={seq:?} next={next}");
            assert_eq!((fg, bg, attrs), (None, None, CellAttrs::empty()));
        }

        // `apply_sgr_params` covering 21, 41/43/45/47, 101, 58;5;idx, and truncated 38/48/58.
        let mut fg = None;
        let mut bg = None;
        let mut attrs = CellAttrs::BOLD | CellAttrs::DIM;
        apply_sgr_params(
            &[21, 41, 43, 45, 47, 101, 58, 5, 12],
            &mut fg,
            &mut bg,
            &mut attrs,
        );
        assert_eq!(attrs, CellAttrs::DIM);
        assert_eq!(bg, Some(Color::BrightRed));
        apply_sgr_params(&[48, 2, 1, 2], &mut fg, &mut bg, &mut attrs);
        assert_eq!(bg, Some(Color::BrightRed));
        apply_sgr_params(&[0, 58, 2, 1], &mut fg, &mut bg, &mut attrs);
        assert_eq!(attrs, CellAttrs::empty());
        apply_sgr_params(&[], &mut fg, &mut bg, &mut attrs);
        assert_eq!((fg, bg, attrs), (None, None, CellAttrs::empty()));
    }
}
