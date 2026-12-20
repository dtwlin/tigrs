// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Headless terminal emulator for testing and snapshot verification.
//!
//! Provides an in-memory 2D screen grid that interprets ANSI escape sequences
//! (cursor positioning, screen/line clearing, SGR styles, truecolor and 256 colors)
//! to enable robust headless testing of TUI views without an attached terminal.

use std::borrow::Cow;
use std::io::Write;
use unicode_width::UnicodeWidthChar;

pub use crate::canvas::{Cell, CellAttrs, Color, GraphemeTable};

/// Internal parser state for ANSI escape sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
}

/// An in-memory headless terminal with a fixed 2D grid.
#[derive(Debug)]
pub struct HeadlessTerminal {
    width: usize,
    height: usize,
    cursor_x: usize,
    cursor_y: usize,
    /// Row-major cell buffer holding exactly `width * height` cells.
    grid: Vec<Cell>,
    /// Interning table for multi-codepoint extended grapheme clusters received by this terminal.
    graphemes: GraphemeTable,
    /// Coordinates of the most recently written base cell (for combining marks / ZWJ sequences).
    last_cell: Option<(usize, usize)>,
    attrs: CellAttrs,
    fg: Option<Color>,
    bg: Option<Color>,
    state: ParserState,
    csi_params: Vec<u16>,
    current_param: u16,
    has_param: bool,
    is_private_csi: bool,
    pending_utf8: arrayvec::ArrayVec<u8, 4>,
}

impl Default for HeadlessTerminal {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl HeadlessTerminal {
    /// Creates a new headless terminal of the given dimensions initialized with spaces.
    pub fn new(width: u16, height: u16) -> Self {
        let w = width as usize;
        let h = height as usize;
        let grid = vec![Cell::default(); w * h];
        Self {
            width: w,
            height: h,
            cursor_x: 0,
            cursor_y: 0,
            grid,
            graphemes: GraphemeTable::new(),
            last_cell: None,
            attrs: CellAttrs::empty(),
            fg: None,
            bg: None,
            state: ParserState::Ground,
            csi_params: Vec::with_capacity(8),
            current_param: 0,
            has_param: false,
            is_private_csi: false,
            pending_utf8: arrayvec::ArrayVec::new(),
        }
    }

    /// Returns the terminal width in columns.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Returns the terminal height in rows.
    pub fn height(&self) -> usize {
        self.height
    }

    /// Returns the current cursor position `(col, row)` (0-indexed).
    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_x, self.cursor_y)
    }

    /// Sets the write cursor to 0-indexed `(col, row)`, clamped to terminal bounds.
    #[inline]
    pub fn set_cursor(&mut self, col: usize, row: usize) {
        if self.width > 0 {
            self.cursor_x = col.min(self.width - 1);
        }
        if self.height > 0 {
            self.cursor_y = row.min(self.height - 1);
        }
        self.last_cell = None;
    }

    /// Clears the entire grid back to default empty cells and moves cursor to (0, 0).
    pub fn clear(&mut self) {
        self.grid.fill(Cell::default());
        self.graphemes.clear();
        self.last_cell = None;
        self.cursor_x = 0;
        self.cursor_y = 0;
        self.reset_styles();
        self.state = ParserState::Ground;
        self.csi_params.clear();
        self.current_param = 0;
        self.has_param = false;
        self.is_private_csi = false;
        self.pending_utf8.clear();
    }

    /// Resizes the terminal grid in-place if dimensions changed and resets all cells and parser state.
    pub fn resize_and_clear(&mut self, width: u16, height: u16) {
        let w = width as usize;
        let h = height as usize;
        if self.width != w || self.height != h {
            self.width = w;
            self.height = h;
            self.grid.clear();
            self.grid.resize(w * h, Cell::default());
        }
        self.clear();
    }

    /// Returns the flat index of `(x, y)`, or `None` if out of bounds.
    fn index_of(&self, x: usize, y: usize) -> Option<usize> {
        (x < self.width && y < self.height).then(|| y * self.width + x)
    }

    /// Returns the half-open flat range covering row `y`, or `None` if out of bounds.
    fn row_range(&self, y: usize) -> Option<std::ops::Range<usize>> {
        (y < self.height).then(|| {
            let start = y * self.width;
            start..start + self.width
        })
    }

    /// Returns a reference to the cell at `(x, y)` if within bounds.
    pub fn cell(&self, x: usize, y: usize) -> Option<&Cell> {
        self.index_of(x, y).and_then(|i| self.grid.get(i))
    }

    /// Returns a mutable reference to the cell at `(x, y)` if within bounds.
    pub fn cell_mut(&mut self, x: usize, y: usize) -> Option<&mut Cell> {
        self.index_of(x, y).and_then(|i| self.grid.get_mut(i))
    }

    /// Returns the whole screen as one row-major slice of `width * height` cells.
    pub fn cells(&self) -> &[Cell] {
        &self.grid
    }

    /// Consumes the terminal and returns the row-major cell buffer.
    pub fn into_cells(self) -> Vec<Cell> {
        self.grid
    }

    /// Returns the row of cells at `y` if within bounds.
    pub fn line_cells(&self, y: usize) -> Option<&[Cell]> {
        self.row_range(y).and_then(|r| self.grid.get(r))
    }

    /// Returns a mutable slice over the row of cells at `y` if within bounds.
    pub fn line_cells_mut(&mut self, y: usize) -> Option<&mut [Cell]> {
        self.row_range(y).and_then(|r| self.grid.get_mut(r))
    }

    /// Resolves a multi-codepoint cluster interned in this headless terminal.
    #[must_use]
    pub fn grapheme(&self, id: u16) -> Option<&str> {
        self.graphemes.get(id)
    }

    /// Returns the rendered text of cell `(x, y)` (resolving multi-codepoint grapheme clusters).
    #[must_use]
    pub fn cell_text(&self, x: usize, y: usize) -> Option<Cow<'_, str>> {
        let cell = self.cell(x, y)?;
        if cell.ch == '\0' {
            return Some(Cow::Borrowed(""));
        }
        if cell.grapheme_id != 0
            && let Some(g) = self.graphemes.get(cell.grapheme_id)
        {
            return Some(Cow::Borrowed(g));
        }
        Some(Cow::Owned(cell.ch.to_string()))
    }

    /// Returns the text content of line `y`, trimmed of trailing whitespace.
    pub fn line_text(&self, y: usize) -> String {
        self.line_text_raw(y).trim_end().to_string()
    }

    /// Returns the exact raw text of line `y`.
    pub fn line_text_raw(&self, y: usize) -> String {
        if let Some(row) = self.line_cells(y) {
            let mut s = String::with_capacity(row.len());
            for c in row {
                if c.ch == '\0' {
                    continue;
                }
                if c.grapheme_id != 0
                    && let Some(g) = self.graphemes.get(c.grapheme_id)
                {
                    s.push_str(g);
                } else {
                    s.push(c.ch);
                }
            }
            s
        } else {
            String::new()
        }
    }

    /// Returns the entire screen text with trailing whitespace trimmed from each line.
    pub fn screen_text(&self) -> String {
        (0..self.height)
            .map(|y| self.line_text(y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Returns the raw screen text with exact line widths.
    pub fn screen_text_raw(&self) -> String {
        (0..self.height)
            .map(|y| self.line_text_raw(y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Returns true if the cell at `(x, y)` has every attribute in `attrs` set.
    pub fn cell_has(&self, x: usize, y: usize, attrs: CellAttrs) -> bool {
        self.cell(x, y).is_some_and(|c| c.attrs.contains(attrs))
    }

    /// Returns true if the cell at `(x, y)` has the reverse attribute set.
    pub fn is_reverse(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::REVERSE)
    }

    /// Returns true if the cell at `(x, y)` has the bold attribute set.
    pub fn is_bold(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::BOLD)
    }

    /// Returns true if the cell at `(x, y)` has the dim attribute set.
    pub fn is_dim(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::DIM)
    }

    /// Returns true if the cell at `(x, y)` has the italic attribute set.
    pub fn is_italic(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::ITALIC)
    }

    /// Returns true if the cell at `(x, y)` has the underline attribute set.
    pub fn is_underline(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::UNDERLINE)
    }

    /// Returns true if the cell at `(x, y)` has the strikethrough attribute set.
    pub fn is_strike(&self, x: usize, y: usize) -> bool {
        self.cell_has(x, y, CellAttrs::STRIKE)
    }

    /// Returns true if any non-blank cell on line `y` has the reverse attribute.
    pub fn line_has_reverse(&self, y: usize) -> bool {
        self.line_cells(y).is_some_and(|row| {
            row.iter()
                .any(|c| c.attrs.contains(CellAttrs::REVERSE) && c.ch != ' ')
        })
    }

    /// Searches for `needle` in the terminal screen and returns its first `(x, y)` cell coordinates.
    pub fn find_text(&self, needle: &str) -> Option<(usize, usize)> {
        for y in 0..self.height {
            let Some(row) = self.line_cells(y) else {
                continue;
            };
            let mut visible = String::with_capacity(self.width);
            let mut byte_to_col = Vec::with_capacity(self.width);
            for (col, cell) in row.iter().enumerate() {
                if cell.ch != '\0' {
                    if cell.grapheme_id != 0
                        && let Some(g) = self.graphemes.get(cell.grapheme_id)
                    {
                        visible.push_str(g);
                    } else {
                        visible.push(cell.ch);
                    }
                    while byte_to_col.len() < visible.len() {
                        byte_to_col.push(col);
                    }
                }
            }
            if let Some(byte_idx) = visible.find(needle)
                && let Some(&col) = byte_to_col.get(byte_idx)
            {
                return Some((col, y));
            }
        }
        None
    }

    /// Asserts that line `y` contains `expected` text.
    pub fn assert_line_contains(&self, y: usize, expected: &str) {
        let text = self.line_text(y);
        assert!(
            text.contains(expected),
            "Line {y} expected to contain \"{expected}\", but got:\n\"{text}\""
        );
    }

    /// Formats the screen into a clean visual snapshot string.
    pub fn snapshot(&self) -> String {
        self.screen_text()
    }

    /// Builds a cell holding `ch` with the pen's current colors and attributes.
    fn pen_cell(&self, ch: char) -> Cell {
        Cell {
            ch,
            attrs: self.attrs,
            fg: self.fg,
            bg: self.bg,
            grapheme_id: 0,
        }
    }

    fn reset_styles(&mut self) {
        self.attrs = CellAttrs::empty();
        self.fg = None;
        self.bg = None;
    }

    fn apply_sgr(&mut self, params: &[u16]) {
        crate::canvas::apply_sgr_params(params, &mut self.fg, &mut self.bg, &mut self.attrs);
    }

    fn append_to_last_cell(&mut self, ch: char) -> bool {
        let Some((lx, ly)) = self.last_cell else {
            return false;
        };
        if ly != self.cursor_y {
            return false;
        }
        let Some(idx) = self.index_of(lx, ly) else {
            return false;
        };
        let mut buf = String::new();
        let gid = self.grid[idx].grapheme_id;
        if gid != 0
            && let Some(existing) = self.graphemes.get(gid)
        {
            buf.push_str(existing);
        } else {
            buf.push(self.grid[idx].ch);
        }
        buf.push(ch);
        self.grid[idx].grapheme_id = self.graphemes.intern(&buf);
        true
    }

    fn last_cell_ends_with_zwj(&self) -> bool {
        let Some((lx, ly)) = self.last_cell else {
            return false;
        };
        if ly != self.cursor_y {
            return false;
        }
        let Some(cell) = self.cell(lx, ly) else {
            return false;
        };
        cell.grapheme_id != 0
            && self
                .graphemes
                .get(cell.grapheme_id)
                .is_some_and(|s| s.ends_with('\u{200D}'))
    }

    fn put_char(&mut self, ch: char) {
        if ch == '\r' {
            self.cursor_x = 0;
            self.last_cell = None;
            return;
        }
        if ch == '\n' {
            if self.height > 0 {
                self.cursor_y = (self.cursor_y + 1).min(self.height - 1);
            }
            self.cursor_x = 0;
            self.last_cell = None;
            return;
        }
        if ch == '\t' {
            let next_tab = (self.cursor_x + 8) & !7;
            self.cursor_x = next_tab.min(self.width);
            self.last_cell = None;
            return;
        }
        if ch == '\x08' {
            self.cursor_x = self.cursor_x.saturating_sub(1);
            self.last_cell = None;
            return;
        }

        // Attach ZWJ continuation codepoints and zero-width combining marks / variation
        // selectors onto the preceding base cell so extended grapheme clusters round-trip.
        if self.last_cell_ends_with_zwj() && self.append_to_last_cell(ch) {
            return;
        }

        let (ch, char_width) = match UnicodeWidthChar::width(ch) {
            Some(0) => {
                let _ = self.append_to_last_cell(ch);
                return;
            }
            Some(w) => (ch, w),
            None => (char::REPLACEMENT_CHARACTER, 1),
        };

        if let Some(idx) = self.index_of(self.cursor_x, self.cursor_y) {
            // If overwriting the second half of a wide char, clear the orphaned leading half
            if self.grid[idx].ch == '\0' && self.cursor_x > 0 && idx > 0 {
                self.grid[idx - 1].ch = ' ';
                self.grid[idx - 1].grapheme_id = 0;
            }
            if char_width > 1 && self.cursor_x + 1 >= self.width {
                // Wide character at last column cannot fit; pad with space
                self.grid[idx] = self.pen_cell(' ');
                if self.cursor_x + 1 < self.width
                    && idx + 1 < self.grid.len()
                    && self.grid[idx + 1].ch == '\0'
                {
                    self.grid[idx + 1].ch = ' ';
                    self.grid[idx + 1].grapheme_id = 0;
                }
                self.cursor_x = self.width;
                self.last_cell = None;
                return;
            }

            self.grid[idx] = self.pen_cell(ch);
            self.last_cell = Some((self.cursor_x, self.cursor_y));

            // If wide character (width 2), fill subsequent cell with '\0' continuation marker
            if char_width > 1 && self.cursor_x + 1 < self.width {
                if idx + 1 < self.grid.len() {
                    if self.cursor_x + 2 < self.width
                        && idx + 2 < self.grid.len()
                        && self.grid[idx + 1].ch != '\0'
                        && self.grid[idx + 2].ch == '\0'
                    {
                        self.grid[idx + 2].ch = ' ';
                        self.grid[idx + 2].grapheme_id = 0;
                    }
                    self.grid[idx + 1] = self.pen_cell('\0');
                }
            } else if char_width == 1
                && self.cursor_x + 1 < self.width
                && idx + 1 < self.grid.len()
                && self.grid[idx + 1].ch == '\0'
            {
                // Overwrote first half of a wide character with a narrow character
                self.grid[idx + 1].ch = ' ';
                self.grid[idx + 1].grapheme_id = 0;
            }
        }

        self.cursor_x = (self.cursor_x + char_width).min(self.width);
    }

    fn process_bytes(&mut self, data: &[u8]) {
        let mut i = 0;
        let len = data.len();

        while i < len {
            match self.state {
                ParserState::Ground => {
                    let b = data[i];
                    if b == 0x1b {
                        self.state = ParserState::Escape;
                        i += 1;
                    } else if (0x20..=0x7e).contains(&b) {
                        // Fast-path for contiguous printable ASCII runs (skips per-char UnicodeWidth lookup)
                        let base_cell = self.pen_cell(' ');
                        let row_start = self.cursor_y * self.width;
                        while i < len {
                            let c = data[i];
                            if !(0x20..=0x7e).contains(&c) {
                                break;
                            }
                            if self.cursor_x < self.width && self.cursor_y < self.height {
                                let idx = row_start + self.cursor_x;
                                if idx < self.grid.len() {
                                    if self.grid[idx].ch == '\0' && self.cursor_x > 0 && idx > 0 {
                                        self.grid[idx - 1].ch = ' ';
                                        self.grid[idx - 1].grapheme_id = 0;
                                    }
                                    if self.cursor_x + 1 < self.width
                                        && idx + 1 < self.grid.len()
                                        && self.grid[idx + 1].ch == '\0'
                                    {
                                        self.grid[idx + 1].ch = ' ';
                                        self.grid[idx + 1].grapheme_id = 0;
                                    }
                                    let mut cell = base_cell;
                                    cell.ch = c as char;
                                    self.grid[idx] = cell;
                                    self.last_cell = Some((self.cursor_x, self.cursor_y));
                                }
                                self.cursor_x += 1;
                            }
                            i += 1;
                        }
                    } else if b < 0x80 {
                        self.put_char(b as char);
                        i += 1;
                    } else {
                        // Multibyte UTF-8 decoding
                        let ch_len = match b {
                            0b1100_0000..=0b1101_1111 => 2,
                            0b1110_0000..=0b1110_1111 => 3,
                            0b1111_0000..=0b1111_0111 => 4,
                            _ => 1,
                        };

                        if i + ch_len <= len {
                            if ch_len > 1 {
                                if let Ok(s) = std::str::from_utf8(&data[i..i + ch_len]) {
                                    if let Some(ch) = s.chars().next() {
                                        self.put_char(ch);
                                    }
                                    i += ch_len;
                                } else {
                                    self.put_char(char::REPLACEMENT_CHARACTER);
                                    i += 1;
                                }
                            } else {
                                self.put_char(char::REPLACEMENT_CHARACTER);
                                i += 1;
                            }
                        } else {
                            // Incomplete UTF-8 sequence at end of buffer: save for next write
                            let _ = self.pending_utf8.try_extend_from_slice(&data[i..]);
                            break;
                        }
                    }
                }
                ParserState::Escape => {
                    let b = data[i];
                    match b {
                        b'[' => {
                            self.state = ParserState::Csi;
                            self.csi_params.clear();
                            self.current_param = 0;
                            self.has_param = false;
                            self.is_private_csi = false;
                            i += 1;
                        }
                        b']' => {
                            self.state = ParserState::Osc;
                            i += 1;
                        }
                        0x1b => {
                            // Consecutive escape
                            i += 1;
                        }
                        _ => {
                            // 2-byte escape sequence completed
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                    }
                }
                ParserState::Csi => {
                    let b = data[i];
                    match b {
                        b'0'..=b'9' => {
                            self.current_param = self
                                .current_param
                                .saturating_mul(10)
                                .saturating_add(u16::from(b - b'0'));
                            self.has_param = true;
                            i += 1;
                        }
                        b';' => {
                            self.csi_params.push(if self.has_param {
                                self.current_param
                            } else {
                                0
                            });
                            self.current_param = 0;
                            self.has_param = false;
                            i += 1;
                        }
                        b'?' => {
                            self.is_private_csi = true;
                            i += 1;
                        }
                        b'H' | b'f' => {
                            // Cursor Position: \x1b[{row};{col}H
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let row = self.csi_params.first().copied().unwrap_or(1);
                            let col = self.csi_params.get(1).copied().unwrap_or(1);
                            if self.height > 0 {
                                self.cursor_y =
                                    (row.saturating_sub(1) as usize).min(self.height - 1);
                            }
                            if self.width > 0 {
                                self.cursor_x =
                                    (col.saturating_sub(1) as usize).min(self.width - 1);
                            }
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'A' => {
                            // Cursor Up: \x1b[{n}A
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let n = self.csi_params.first().copied().unwrap_or(1).max(1) as usize;
                            self.cursor_y = self.cursor_y.saturating_sub(n);
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'B' => {
                            // Cursor Down: \x1b[{n}B
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let n = self.csi_params.first().copied().unwrap_or(1).max(1) as usize;
                            if self.height > 0 {
                                self.cursor_y = (self.cursor_y + n).min(self.height - 1);
                            }
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'C' => {
                            // Cursor Forward: \x1b[{n}C
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let n = self.csi_params.first().copied().unwrap_or(1).max(1) as usize;
                            if self.width > 0 {
                                self.cursor_x = (self.cursor_x + n).min(self.width - 1);
                            }
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'D' => {
                            // Cursor Back: \x1b[{n}D
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let n = self.csi_params.first().copied().unwrap_or(1).max(1) as usize;
                            self.cursor_x = self.cursor_x.saturating_sub(n);
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'J' => {
                            // Erase in Display: \x1b[{n}J
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let code = self.csi_params.first().copied().unwrap_or(0);
                            if code == 2 {
                                self.grid.fill(Cell::default());
                                self.graphemes.clear();
                            }
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'K' => {
                            // Erase in Line: \x1b[{n}K
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let code = self.csi_params.first().copied().unwrap_or(0);
                            let cursor_x = self.cursor_x;
                            let width = self.width;
                            if let Some(row) = self.line_cells_mut(self.cursor_y) {
                                let span = match code {
                                    // Erase from cursor to end of line
                                    0 => Some(cursor_x.min(width)..width),
                                    // Erase from start to cursor (inclusive)
                                    1 => Some(0..(cursor_x + 1).min(width)),
                                    // Erase entire line
                                    2 => Some(0..width),
                                    _ => None,
                                };
                                if let Some(span) = span {
                                    row[span].fill(Cell::default());
                                }
                            }
                            self.last_cell = None;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        b'm' => {
                            // SGR Style
                            if self.has_param {
                                self.csi_params.push(self.current_param);
                            }
                            let params = std::mem::take(&mut self.csi_params);
                            self.apply_sgr(&params);
                            self.csi_params = params;
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        0x40..=0x7e => {
                            // Final CSI character
                            self.state = ParserState::Ground;
                            i += 1;
                        }
                        _ => {
                            // Parameter or intermediate character, skip
                            i += 1;
                        }
                    }
                }
                ParserState::Osc => {
                    let b = data[i];
                    if b == 0x07 {
                        self.state = ParserState::Ground;
                    } else if b == 0x1b {
                        self.state = ParserState::OscEsc;
                    }
                    i += 1;
                }
                ParserState::OscEsc => {
                    let b = data[i];
                    if b == b'\\' || b == 0x07 {
                        self.state = ParserState::Ground;
                    } else if b != 0x1b {
                        self.state = ParserState::Osc;
                    }
                    i += 1;
                }
            }
        }
    }
}

impl Write for HeadlessTerminal {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending_utf8.is_empty() {
            self.process_bytes(buf);
            return Ok(buf.len());
        }

        // Stitch split UTF-8 codepoint on the stack without heap allocation.
        let prev_len = self.pending_utf8.len();
        let mut stitched = arrayvec::ArrayVec::<u8, 8>::new();
        let _ = stitched.try_extend_from_slice(&self.pending_utf8);
        self.pending_utf8.clear();

        let take = buf.len().min(4);
        let _ = stitched.try_extend_from_slice(&buf[..take]);

        let first_byte = stitched[0];
        let expected_len = match first_byte {
            0b1100_0000..=0b1101_1111 => 2,
            0b1110_0000..=0b1110_1111 => 3,
            0b1111_0000..=0b1111_0111 => 4,
            _ => 1,
        };

        if stitched.len() >= expected_len {
            if let Ok(s) = std::str::from_utf8(&stitched[..expected_len]) {
                if let Some(ch) = s.chars().next() {
                    self.put_char(ch);
                }
                let consumed_from_buf = expected_len.saturating_sub(prev_len);
                self.process_bytes(&buf[consumed_from_buf..]);
            } else {
                // Pending UTF-8 prefix was invalid; emit replacement character and process full buf
                self.put_char(char::REPLACEMENT_CHARACTER);
                self.process_bytes(buf);
            }
        } else {
            let _ = self.pending_utf8.try_extend_from_slice(&stitched);
        }

        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_headless_terminal_plain_text() {
        let mut term = HeadlessTerminal::new(20, 5);
        write!(term, "Hello, World!").unwrap();
        assert_eq!(term.line_text(0), "Hello, World!");
        assert_eq!(term.cursor(), (13, 0));
    }

    #[test]
    fn test_headless_terminal_cursor_positioning_and_sgr() {
        let mut term = HeadlessTerminal::new(20, 5);
        // Move to row 2 col 5 (1-based: row 2, col 5 -> (4, 1) in 0-based)
        write!(term, "\x1b[2;5H\x1b[1m\x1b[7mTest\x1b[0m").unwrap();
        assert_eq!(term.cursor(), (8, 1));
        assert_eq!(term.line_text(1), "    Test");
        assert!(term.is_bold(4, 1));
        assert!(term.is_reverse(4, 1));
        assert!(!term.is_bold(8, 1));
        assert!(!term.is_reverse(8, 1));
    }

    #[test]
    fn test_headless_terminal_line_clearing() {
        let mut term = HeadlessTerminal::new(20, 5);
        write!(term, "Full line content here").unwrap();
        assert_eq!(term.line_text(0), "Full line content he"); // Truncated at 20

        // Clear entire line
        write!(term, "\x1b[1;1H\x1b[2KCleared").unwrap();
        assert_eq!(term.line_text(0), "Cleared");
    }

    #[test]
    fn test_headless_terminal_utf8_handling() {
        let mut term = HeadlessTerminal::new(30, 5);
        write!(term, "🦀 Rust TUI — done").unwrap();
        assert_eq!(term.line_text(0), "🦀 Rust TUI — done");
    }

    #[test]
    fn test_headless_terminal_split_utf8_byte_by_byte() {
        let mut term = HeadlessTerminal::new(30, 5);
        let input = "🦀 Rust TUI — done".as_bytes();
        for &b in input {
            term.write_all(&[b]).unwrap();
        }
        assert_eq!(term.line_text(0), "🦀 Rust TUI — done");
    }

    #[test]
    fn test_headless_terminal_comprehensive() {
        let mut term = HeadlessTerminal::new(30, 10);
        assert_eq!(term.width(), 30);
        assert_eq!(term.height(), 10);
        assert_eq!(term.cursor(), (0, 0));

        // Test tabs, backspace, \r, \n
        write!(term, "abc\tdef\x08X\rZ\nNext").unwrap();
        assert_eq!(term.line_text(0), "Zbc     deX");
        assert_eq!(term.line_text(1), "Next");

        // Cursor navigation: Up, Down, Forward, Back
        write!(term, "\x1b[2C").unwrap(); // Forward 2 -> col 6
        assert_eq!(term.cursor(), (6, 1));
        write!(term, "\x1b[1D").unwrap(); // Back 1 -> col 5
        assert_eq!(term.cursor(), (5, 1));
        write!(term, "\x1b[2B").unwrap(); // Down 2 -> row 3
        assert_eq!(term.cursor(), (5, 3));
        write!(term, "\x1b[1A").unwrap(); // Up 1 -> row 2
        assert_eq!(term.cursor(), (5, 2));

        // Clear in line: 0K (cursor to end), 1K (start to cursor)
        write!(term, "\x1b[1;1H1234567890\x1b[1;5H\x1b[0K").unwrap();
        assert_eq!(term.line_text(0), "1234");
        write!(term, "\x1b[1;1H1234567890\x1b[1;5H\x1b[1K").unwrap();
        assert_eq!(term.line_text(0), "     67890");

        // 2J (erase in display)
        write!(term, "\x1b[2J").unwrap();
        assert_eq!(term.line_text(0), "");

        // SGR colors: standard, bright, 256, RGB, resets
        write!(
            term,
            "\x1b[1;1H\x1b[31;42mRedOnGreen\x1b[39;49mDefault\x1b[91;102mBrightRedOnBrightGreen\x1b[0m"
        )
        .unwrap();
        assert_eq!(term.cell(0, 0).unwrap().fg, Some(Color::Red));
        assert_eq!(term.cell(0, 0).unwrap().bg, Some(Color::Green));

        write!(
            term,
            "\x1b[2;1H\x1b[38;5;123;48;5;234m256Color\x1b[38;2;10;20;30;48;2;40;50;60mRgbColor\x1b[0m"
        )
        .unwrap();
        assert_eq!(term.cell(0, 1).unwrap().fg, Some(Color::Ansi256(123)));
        assert_eq!(term.cell(0, 1).unwrap().bg, Some(Color::Ansi256(234)));
        assert_eq!(term.cell(8, 1).unwrap().fg, Some(Color::Rgb(10, 20, 30)));
        assert_eq!(term.cell(8, 1).unwrap().bg, Some(Color::Rgb(40, 50, 60)));

        // SGR 22 (bold off), 27 (reverse off)
        write!(
            term,
            "\x1b[3;1H\x1b[1mBold\x1b[22mNotBold\x1b[7mRev\x1b[27mNotRev"
        )
        .unwrap();
        assert!(!term.is_bold(10, 2));
        assert!(!term.is_reverse(16, 2));
        assert!(term.line_has_reverse(2));

        // Wide unicode character handling
        write!(term, "\x1b[4;1H你好世界").unwrap();
        assert_eq!(term.line_text(3), "你好世界");
        assert_eq!(term.cell(0, 3).unwrap().ch, '你');
        assert_eq!(term.cell(1, 3).unwrap().ch, '\0');

        // Chunked multi-byte UTF-8 split across write calls
        let utf8_bytes = "🚀 rocket".as_bytes();
        let _ = term.write(&utf8_bytes[..2]).unwrap();
        let _ = term.write(&utf8_bytes[2..]).unwrap();
        assert!(term.line_text(3).contains("🚀 rocket"));

        // OSC sequences (e.g. window title: \x1b]0;Title\x07 or \x1b]0;Title\x1b\)
        write!(term, "\x1b]0;Title\x07\x1b]0;Title2\x1b\\Visible").unwrap();
        assert!(term.line_text(3).contains("Visible"));

        // Consecutive escapes and 2-byte escape
        write!(term, "\x1b\x1b[5;1H\x1bMAtRow5").unwrap();
        assert_eq!(term.line_text(4), "AtRow5");

        // Utility inspection methods
        assert!(term.line_cells(0).is_some());
        assert!(!term.line_text_raw(0).is_empty());
        assert!(!term.screen_text().is_empty());
        assert!(!term.screen_text_raw().is_empty());
        assert_eq!(term.snapshot(), term.screen_text());
        assert_eq!(term.find_text("AtRow5"), Some((0, 4)));
        assert_eq!(term.find_text("nonexistent_string_404"), None);
        term.assert_line_contains(4, "AtRow5");

        // Cell mutation and flat-buffer accessors
        if let Some(c) = term.cell_mut(0, 4) {
            c.ch = 'X';
        }
        assert_eq!(term.cell(0, 4).unwrap().ch, 'X');
        let (w, h) = (term.width(), term.height());
        assert_eq!(term.cells().len(), w * h);
        assert_eq!(term.line_cells(4).unwrap().len(), w);
        assert_eq!(term.line_cells_mut(4).unwrap()[0].ch, 'X');
        assert!(term.line_cells(h).is_none());
        assert!(term.line_cells_mut(h).is_none());

        // clear()
        term.clear();
        assert_eq!(term.cursor(), (0, 0));
        assert_eq!(term.line_text(0), "");

        // into_cells()
        let cells = term.into_cells();
        assert_eq!(cells.len(), w * h);
    }

    #[test]
    fn test_headless_terminal_sgr_attributes() {
        let mut term = HeadlessTerminal::new(40, 5);
        // Test SGR 2 (dim), SGR 3 (italic), SGR 4 (underline), SGR 9 (strike)
        write!(
            term,
            "\x1b[1;1H\x1b[2mDim\x1b[22m\x1b[3mItalic\x1b[23m\x1b[4mUnder\x1b[24m\x1b[9mStrike\x1b[29m"
        )
        .unwrap();

        assert!(term.is_dim(0, 0));
        assert!(!term.is_dim(3, 0));

        assert!(term.is_italic(3, 0));
        assert!(!term.is_italic(9, 0));

        assert!(term.is_underline(9, 0));
        assert!(!term.is_underline(14, 0));

        assert!(term.is_strike(14, 0));
        assert!(!term.is_strike(20, 0));

        // Test SGR 0 resets all attributes
        write!(term, "\x1b[2;1H\x1b[1;2;3;4;7;9mAllOn\x1b[0mAllOff").unwrap();
        assert!(term.is_bold(0, 1));
        assert!(term.is_dim(0, 1));
        assert!(term.is_italic(0, 1));
        assert!(term.is_underline(0, 1));
        assert!(term.is_reverse(0, 1));
        assert!(term.is_strike(0, 1));

        assert!(!term.is_bold(5, 1));
        assert!(!term.is_dim(5, 1));
        assert!(!term.is_italic(5, 1));
        assert!(!term.is_underline(5, 1));
        assert!(!term.is_reverse(5, 1));
        assert!(!term.is_strike(5, 1));
    }

    #[test]
    fn test_color_from_ansi16_and_downsample() {
        use crate::term_cap::ColorProfile;

        for code in 0..=15 {
            let c = Color::from_ansi16(code);
            // Verify each ANSI16 code downsamples to itself
            assert_eq!(c.downsample(ColorProfile::Ansi16), c);
            assert_eq!(c.downsample(ColorProfile::Ansi256), c);
            assert_eq!(c.downsample(ColorProfile::TrueColor), c);
        }
        assert_eq!(Color::from_ansi16(99), Color::BrightWhite);

        let rgb = Color::Rgb(200, 100, 50);
        assert_eq!(rgb.downsample(ColorProfile::TrueColor), rgb);
        assert_eq!(rgb.downsample(ColorProfile::Monochrome), rgb);
        assert!(matches!(
            rgb.downsample(ColorProfile::Ansi256),
            Color::Ansi256(_)
        ));
        assert!(!matches!(
            rgb.downsample(ColorProfile::Ansi16),
            Color::Rgb(_, _, _) | Color::Ansi256(_)
        ));

        let c256 = Color::Ansi256(196);
        assert_eq!(c256.downsample(ColorProfile::Ansi256), c256);
        assert!(!matches!(
            c256.downsample(ColorProfile::Ansi16),
            Color::Ansi256(_)
        ));
    }

    #[test]
    fn test_headless_default_resize_set_cursor_wide_repair_and_split_utf8() {
        let mut term = HeadlessTerminal::default();
        assert_eq!((term.width(), term.height()), (0, 0));
        assert_eq!(term.line_text(0), "");

        term.resize_and_clear(6, 3);
        assert_eq!((term.width(), term.height()), (6, 3));

        // Clamped set_cursor and wide char overwrite repair:
        // Write "中界" at cols 0..4, then overwrite col 1 (second half of '中') with 'X',
        // which must clear orphaned col 0 (' ') and col 2 when a wide char spans cols 1..3.
        term.set_cursor(0, 0);
        write!(term, "中界").unwrap();
        term.set_cursor(1, 0);
        write!(term, "漢").unwrap();
        assert_eq!(term.cell(0, 0).unwrap().ch, ' ');
        assert_eq!(term.cell(1, 0).unwrap().ch, '漢');
        assert_eq!(term.cell(2, 0).unwrap().ch, '\0');
        assert_eq!(term.cell(3, 0).unwrap().ch, ' ');

        // Wide char at last column cannot fit -> padded with space
        term.set_cursor(5, 0);
        write!(term, "中").unwrap();
        assert_eq!(term.cell(5, 0).unwrap().ch, ' ');

        // Overwrite first half of wide char with narrow char -> clears continuation cell
        term.set_cursor(1, 0);
        write!(term, "a").unwrap();
        assert_eq!(term.cell(1, 0).unwrap().ch, 'a');
        assert_eq!(term.cell(2, 0).unwrap().ch, ' ');

        // Split multi-byte UTF-8 across write() calls + invalid UTF-8 recovery + grapheme interning
        term.set_cursor(0, 1);
        let bytes = "é".as_bytes();
        assert_eq!(term.write(&bytes[..1]).unwrap(), 1);
        assert_eq!(term.write(&bytes[1..]).unwrap(), 1);
        assert_eq!(term.cell(0, 1).unwrap().ch, 'é');

        // Split 3-byte UTF-8 delivered 1 byte at a time
        let cjk = "中".as_bytes();
        assert_eq!(term.write(&cjk[..1]).unwrap(), 1);
        assert_eq!(term.write(&cjk[1..2]).unwrap(), 1);
        assert_eq!(term.write(&cjk[2..]).unwrap(), 1);
        assert_eq!(term.cell(1, 1).unwrap().ch, '中');

        // Invalid UTF-8 prefix followed by ASCII emits replacement char + ASCII
        term.set_cursor(0, 2);
        assert_eq!(term.write(&[0xE2, 0x82]).unwrap(), 2);
        assert_eq!(term.write(b"Z").unwrap(), 1);
        assert_eq!(term.cell(0, 2).unwrap().ch, char::REPLACEMENT_CHARACTER);
        assert_eq!(term.cell(1, 2).unwrap().ch, 'Z');

        // Combining mark attaches to preceding cell and exposes interned grapheme
        term.set_cursor(3, 2);
        write!(term, "e\u{0301}").unwrap();
        let gid = term.cell(3, 2).unwrap().grapheme_id;
        assert_eq!(term.grapheme(gid), Some("e\u{0301}"));
        assert_eq!(term.cell_text(3, 2).as_deref(), Some("e\u{0301}"));

        // OSC with ST terminator, backspace, tab, and empty write
        assert_eq!(term.write(b"").unwrap(), 0);
        write!(term, "\x1b]0;hi\x1b\\\r\t\x08").unwrap();
        assert_eq!(term.cursor().0, 5); // clamped to width 6 then backspaced once
        term.flush().unwrap();
    }
}
