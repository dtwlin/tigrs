// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Direct [`Canvas`] terminal screen rendering, split compositing, and damage tracking.

use super::AppState;
use super::layout::{PaneLayout, ViewLayout};
use crate::canvas::{
    Canvas, CellAttrs, GraphemeTable, RenderContext, Style, write_screen_grid_to_spool,
};
use crate::term_cap::ColorProfile;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tigrs_core::error::Result;

pub use crate::canvas::ScreenGrid;

static GLOBAL_DEBUG_FRAME_STATS: AtomicBool = AtomicBool::new(false);

/// Enables or disables global frame statistics logging to stderr (`--debug-frame-stats`).
pub fn set_debug_frame_stats(enabled: bool) {
    GLOBAL_DEBUG_FRAME_STATS.store(enabled, Ordering::Relaxed);
}

pub(crate) struct CountingWriter<W> {
    inner: W,
    bytes_written: usize,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Cached check of the `TIGRS_FRAME_STATS` environment variable so per-frame
/// rendering never acquires the global env lock or scans `environ`.
static ENV_FRAME_STATS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

#[inline]
fn env_frame_stats_enabled() -> bool {
    *ENV_FRAME_STATS.get_or_init(|| std::env::var_os("TIGRS_FRAME_STATS").is_some())
}

/// Renders the currently active view of `app` to `writer`.
pub fn render_active<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<()> {
    let t0 = Instant::now();
    let log_stats = app.config.debug_frame_stats
        || GLOBAL_DEBUG_FRAME_STATS.load(Ordering::Relaxed)
        || env_frame_stats_enabled();
    let mut counting = CountingWriter {
        inner: writer,
        bytes_written: 0,
    };

    // Color-profile reduction and DEC 2026 synchronized output framing happen
    // inside `render_active_direct` so unchanged frames emit 0 bytes.
    let res = render_active_direct(app, &mut counting, width, height);

    if log_stats && res.is_ok() {
        let dur = t0.elapsed();
        let bytes = counting.bytes_written;
        eprintln!("[tigrs frame] render: {dur:?}, bytes: {bytes}, size: {width}x{height}");
    }

    res
}

/// Stateful terminal renderer maintaining double-buffered [`ScreenGrid`]s and a
/// single shared [`GraphemeTable`] for zero-allocation differential frame output.
#[derive(Debug)]
pub struct TerminalRenderer {
    front_grid: ScreenGrid,
    back_grid: ScreenGrid,
    graphemes: GraphemeTable,
    pub(crate) has_valid_back_grid: bool,
    /// Last emitted hardware cursor visibility state (`None` = unknown after invalidation).
    cursor_visible: Option<bool>,
    frame_spool: Vec<u8>,
}

impl Default for TerminalRenderer {
    fn default() -> Self {
        Self {
            front_grid: ScreenGrid::default(),
            back_grid: ScreenGrid::default(),
            graphemes: GraphemeTable::new(),
            has_valid_back_grid: false,
            cursor_visible: Some(false),
            frame_spool: Vec::with_capacity(64 * 1024),
        }
    }
}

impl TerminalRenderer {
    /// Creates a new `TerminalRenderer`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidates the damage-tracking back buffer so the next frame performs a full repaint
    /// and re-synchronizes hardware cursor visibility.
    pub fn invalidate(&mut self) {
        self.has_valid_back_grid = false;
        self.cursor_visible = None;
    }

    /// Returns whether a valid back grid is currently cached.
    #[must_use]
    pub fn has_valid_back_grid(&self) -> bool {
        self.has_valid_back_grid
    }

    /// Prepares `front_grid` and compacts the shared `GraphemeTable` whenever
    /// the back buffer is invalid, dimensions changed, or the cluster table
    /// crosses its compaction watermark.
    fn begin_frame(&mut self, width: usize, height: usize) {
        let resized = self.back_grid.width() != width || self.back_grid.height() != height;
        if !self.has_valid_back_grid || resized || self.graphemes.needs_compaction() {
            self.graphemes.clear();
            self.has_valid_back_grid = false;
        }
        self.front_grid.resize_and_clear(width, height);
    }
}

static DEFAULT_VIEW_OPTIONS: std::sync::LazyLock<crate::options::ViewOptions> =
    std::sync::LazyLock::new(crate::options::ViewOptions::default);

/// Paints any active Options Panel drawer, command/search prompt, or status message
/// directly onto `canvas`, returning an optional 1-based hardware cursor column for
/// active text-entry prompts.
fn paint_overlay_to_canvas(
    app: &AppState,
    canvas: &mut Canvas<'_>,
    palette: &crate::ui_theme::UiPalette,
) -> Option<usize> {
    let width = canvas.width();
    let height = canvas.height();
    if height == 0 || width == 0 {
        return None;
    }
    let bar_style = if app.config.options.no_color {
        Style::attrs_only(CellAttrs::REVERSE)
    } else {
        palette.status_bar
    };

    if let Some(ref modal) = app.modal {
        match modal {
            crate::prompt::ModalState::OptionMenu(menu) if height >= 8 && width >= 30 => {
                let max_panel_rows = (height * 3 / 5).clamp(6, 18);
                let panel_h = menu.panel_height_for_locale(
                    width,
                    max_panel_rows,
                    app.config.options.locale(),
                );
                let start_y = height.saturating_sub(panel_h);
                let disk_current = app.effective_disk_options();
                menu.render_panel_to_canvas_with_disk(
                    canvas,
                    start_y,
                    &app.config.options,
                    &disk_current,
                    &app.config.saved_options_baseline,
                    &DEFAULT_VIEW_OPTIONS,
                    &app.ui.keymap,
                    app.config.config_file_path.as_deref(),
                    max_panel_rows,
                );
                None
            }
            crate::prompt::ModalState::OptionMenu(_) => {
                let (text, cursor_x) = modal.render_line(width);
                let cursor_col_1based = cursor_x.min(width.saturating_sub(1)) + 1;
                canvas.fill_row(height - 1, bar_style);
                canvas.put_str(0, height - 1, &text, bar_style);
                Some(cursor_col_1based)
            }
            crate::prompt::ModalState::Prompt(prompt) => {
                let (prompt_text, cursor_x) = prompt.render_line(width);
                let cursor_col_1based = cursor_x.min(width.saturating_sub(1)) + 1;
                canvas.fill_row(height - 1, bar_style);
                canvas.put_str(0, height - 1, &prompt_text, bar_style);
                Some(cursor_col_1based)
            }
            crate::prompt::ModalState::Confirm(confirm) => {
                let (confirm_text, cursor_x) = confirm.render_line(width);
                let cursor_col_1based = cursor_x.min(width.saturating_sub(1)) + 1;
                canvas.fill_row(height - 1, bar_style);
                canvas.put_str(0, height - 1, &confirm_text, bar_style);
                Some(cursor_col_1based)
            }
        }
    } else if let Some(ref msg) = app.ui.status_message {
        let clean = tigrs_core::ansi::strip_control_chars(msg);
        canvas.fill_row(height - 1, bar_style);
        canvas.put_str(0, height - 1, &clean, bar_style);
        None
    } else {
        None
    }
}

/// Renders one pane into its clipped [`Canvas`] rectangle.
fn render_pane_to_canvas(
    app: &AppState,
    canvas: &mut Canvas<'_>,
    pane: &PaneLayout,
    ctx: &RenderContext<'_>,
) {
    if let Some(view) = app.view_ref(pane.kind) {
        let mut sub = canvas.sub_canvas(
            pane.x as usize,
            pane.y as usize,
            pane.width as usize,
            pane.height as usize,
        );
        view.render(&mut sub, ctx);
    }
}

/// Presents the composed `front_grid`: reduces it to the terminal's color gamut,
/// appends only rows that differ from the previous frame into `renderer.frame_spool`,
/// and promotes `front_grid` to `back_grid`.
fn present_frame_to_spool(renderer: &mut TerminalRenderer, profile: ColorProfile) {
    renderer.front_grid.downsample(profile);
    let prev = renderer.has_valid_back_grid.then_some(&renderer.back_grid);
    write_screen_grid_to_spool(
        &renderer.front_grid,
        prev,
        &renderer.graphemes,
        &mut renderer.frame_spool,
    );
    std::mem::swap(&mut renderer.front_grid, &mut renderer.back_grid);
    renderer.has_valid_back_grid = true;
}

fn flush_rendered_frame<W: Write>(
    app: &AppState,
    renderer: &mut TerminalRenderer,
    writer: &mut W,
    height: u16,
    cursor_col: Option<usize>,
) -> Result<()> {
    let sync = app.config.caps.supports_synchronized_output;
    renderer.frame_spool.clear();
    if sync {
        renderer.frame_spool.extend_from_slice(b"\x1b[?2026h");
    }
    let prefix_len = renderer.frame_spool.len();
    let effective_profile = if app.config.options.no_color {
        ColorProfile::Monochrome
    } else {
        app.config.caps.color_profile
    };
    present_frame_to_spool(renderer, effective_profile);
    if let Some(col_1based) = cursor_col {
        let _ = write!(renderer.frame_spool, "\x1b[{height};{col_1based}H");
        if renderer.cursor_visible != Some(true) {
            renderer.frame_spool.extend_from_slice(b"\x1b[?25h");
            renderer.cursor_visible = Some(true);
        }
    } else if renderer.cursor_visible != Some(false) {
        renderer.frame_spool.extend_from_slice(b"\x1b[?25l");
        renderer.cursor_visible = Some(false);
    }
    let pending_yank = app.ui.pending_clipboard_yank.borrow_mut().take();
    if renderer.frame_spool.len() > prefix_len {
        if sync {
            renderer.frame_spool.extend_from_slice(b"\x1b[?2026l");
        }
        if let Some(ref payload) = pending_yank {
            crate::canvas::write_osc52_clipboard_to_spool(payload, &mut renderer.frame_spool);
        }
        writer.write_all(&renderer.frame_spool)?;
    } else if let Some(ref payload) = pending_yank {
        renderer.frame_spool.clear();
        crate::canvas::write_osc52_clipboard_to_spool(payload, &mut renderer.frame_spool);
        writer.write_all(&renderer.frame_spool)?;
    } else {
        renderer.frame_spool.clear();
    }
    Ok(())
}

pub(crate) fn render_active_direct<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<()> {
    if width == 0 || height == 0 {
        if let Some(payload) = app.ui.pending_clipboard_yank.borrow_mut().take() {
            let mut osc = Vec::new();
            crate::canvas::write_osc52_clipboard_to_spool(&payload, &mut osc);
            writer.write_all(&osc)?;
        }
        return Ok(());
    }

    let mut renderer_guard = app.ui.renderer.borrow_mut();
    let renderer = &mut *renderer_guard;
    if app
        .ui
        .screen_dirty
        .swap(false, std::sync::atomic::Ordering::Relaxed)
    {
        renderer.invalidate();
    }

    let w = width as usize;
    let h = height as usize;
    renderer.begin_frame(w, h);

    let palette = app.config.options.ui_palette();
    let diff_theme = app.config.options.diff_theme(&app.config.caps);
    let base_style = if app.config.options.no_color {
        Style::default()
    } else {
        Style {
            fg: palette.text_fg,
            bg: palette.canvas_bg,
            attrs: CellAttrs::empty(),
        }
    };

    let cursor_col = {
        let mut canvas = Canvas::new(&mut renderer.front_grid, &mut renderer.graphemes);
        if !app.config.options.no_color && palette.canvas_bg.is_some() {
            canvas.clear(base_style);
        }

        match app.view_layout(width, height) {
            Some(ViewLayout::Split {
                primary,
                secondary,
                vertical,
            }) => {
                let active = app.active_view();
                let primary_ctx = RenderContext {
                    options: &app.config.options,
                    palette: &palette,
                    diff_theme: &diff_theme,
                    caps: &app.config.caps,
                    is_active_pane: active == Some(primary.kind),
                };
                let secondary_ctx = RenderContext {
                    options: &app.config.options,
                    palette: &palette,
                    diff_theme: &diff_theme,
                    caps: &app.config.caps,
                    is_active_pane: active == Some(secondary.kind),
                };

                render_pane_to_canvas(app, &mut canvas, &primary, &primary_ctx);

                if vertical {
                    let sep_char = match app.config.options.line_graphics {
                        crate::options::LineGraphics::Ascii => '|',
                        crate::options::LineGraphics::Utf8 => '│',
                    };
                    let sep_style = if app.config.options.no_color {
                        Style::default()
                    } else {
                        Style {
                            fg: Some(palette.split_separator_fg),
                            bg: palette.canvas_bg,
                            attrs: CellAttrs::empty(),
                        }
                    };
                    let sep_x = primary.width as usize;
                    if sep_x < w {
                        canvas.fill_rect(sep_x, 0, 1, h, sep_char, sep_style);
                    }
                }

                render_pane_to_canvas(app, &mut canvas, &secondary, &secondary_ctx);
            }
            Some(ViewLayout::Single(pane)) => {
                let ctx = RenderContext {
                    options: &app.config.options,
                    palette: &palette,
                    diff_theme: &diff_theme,
                    caps: &app.config.caps,
                    is_active_pane: true,
                };
                render_pane_to_canvas(app, &mut canvas, &pane, &ctx);
            }
            None => {}
        }

        paint_overlay_to_canvas(app, &mut canvas, &palette)
    };

    flush_rendered_frame(app, renderer, writer, height, cursor_col)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Cell, Color, PenState, write_row_to_spool};

    fn write_row_to<W: Write>(row: &[Cell], term_row: usize, writer: &mut W) -> Result<()> {
        let graphemes = GraphemeTable::new();
        let mut spool = Vec::with_capacity(row.len() * 2 + 32);
        write_row_to_spool(row, &graphemes, term_row, &mut spool);
        writer.write_all(&spool)?;
        Ok(())
    }

    fn write_screen_grid_to<W: Write>(
        grid: &ScreenGrid,
        previous_grid: Option<&ScreenGrid>,
        writer: &mut W,
    ) -> Result<()> {
        let graphemes = GraphemeTable::new();
        let mut spool = Vec::with_capacity(grid.width() * grid.height() + 256);
        write_screen_grid_to_spool(grid, previous_grid, &graphemes, &mut spool);
        if !spool.is_empty() {
            writer.write_all(&spool)?;
        }
        Ok(())
    }

    #[test]
    fn test_write_row_to() {
        let mut term = crate::headless::HeadlessTerminal::new(20, 3);
        write!(term, "\x1b[2;3H\x1b[1;32mHello Direct\x1b[K").unwrap();
        assert_eq!(term.line_text(1), "  Hello Direct");
        assert_eq!(term.cell(2, 1).unwrap().fg, Some(Color::Green));
        assert!(term.cell(2, 1).unwrap().attrs.contains(CellAttrs::BOLD));

        let mut out = Vec::new();
        write_row_to(term.line_cells(1).unwrap(), 2, &mut out).unwrap();
        assert!(!out.is_empty());
    }

    #[test]
    fn test_screen_grid_basic_operations() {
        let mut grid = ScreenGrid::new(10, 5);
        assert_eq!(grid.width(), 10);
        assert_eq!(grid.height(), 5);

        assert_eq!(grid.cell(0, 0).unwrap().ch, ' ');
        assert!(grid.cell(0, 0).unwrap().attrs.is_empty());

        if let Some(c) = grid.cell_mut(3, 2) {
            c.ch = 'Z';
            c.attrs |= CellAttrs::BOLD;
            c.fg = Some(Color::Cyan);
        }
        assert_eq!(grid.cell(3, 2).unwrap().ch, 'Z');
        assert!(grid.cell(3, 2).unwrap().attrs.contains(CellAttrs::BOLD));
        assert_eq!(grid.cell(3, 2).unwrap().fg, Some(Color::Cyan));

        let row2 = grid.row(2).unwrap();
        assert_eq!(row2.len(), 10);
        assert_eq!(row2[3].ch, 'Z');

        assert!(grid.cell(10, 0).is_none());
        assert!(grid.cell(0, 5).is_none());
        assert!(grid.row(5).is_none());

        let nested = vec![
            vec![
                Cell {
                    ch: 'a',
                    ..Default::default()
                },
                Cell {
                    ch: 'b',
                    ..Default::default()
                },
            ],
            vec![
                Cell {
                    ch: 'c',
                    ..Default::default()
                },
                Cell {
                    ch: 'd',
                    ..Default::default()
                },
            ],
        ];
        let from = ScreenGrid::from_rows(&nested);
        assert_eq!(from.width(), 2);
        assert_eq!(from.height(), 2);
        assert_eq!(from.into_vec(), nested);
    }

    #[test]
    fn test_pen_state_differential_transitions() {
        let mut pen = PenState::default();

        let mut buf = Vec::new();
        let target_bold = PenState {
            attrs: CellAttrs::BOLD,
            ..Default::default()
        };
        pen.transition_to(&target_bold, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "\x1b[1m");
        assert_eq!(pen, target_bold);

        let mut buf = Vec::new();
        pen.transition_to(&target_bold, &mut buf).unwrap();
        assert!(buf.is_empty());

        let mut buf = Vec::new();
        let target_bold_red = PenState {
            attrs: CellAttrs::BOLD,
            fg: Some(Color::Red),
            ..Default::default()
        };
        pen.transition_to(&target_bold_red, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "\x1b[31m");
        assert_eq!(pen, target_bold_red);

        let mut buf = Vec::new();
        let target_bold_green = PenState {
            attrs: CellAttrs::BOLD,
            fg: Some(Color::Green),
            ..Default::default()
        };
        pen.transition_to(&target_bold_green, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "\x1b[32m");
        assert_eq!(pen, target_bold_green);

        let mut buf = Vec::new();
        let target_default = PenState::default();
        pen.transition_to(&target_default, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "\x1b[0m");
        assert_eq!(pen, target_default);

        let mut buf = Vec::new();
        let target_complex = PenState {
            attrs: CellAttrs::BOLD | CellAttrs::ITALIC,
            fg: Some(Color::Ansi256(42)),
            bg: Some(Color::Rgb(10, 20, 30)),
        };
        pen.transition_to(&target_complex, &mut buf).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "\x1b[1;3;38;5;42;48;2;10;20;30m"
        );
        assert_eq!(pen, target_complex);
    }

    #[test]
    fn test_write_screen_grid_to_damage_tracking() {
        let mut grid1 = ScreenGrid::new(4, 2);
        grid1.cell_mut(0, 0).unwrap().ch = 'H';
        grid1.cell_mut(1, 0).unwrap().ch = 'i';
        grid1.cell_mut(0, 1).unwrap().ch = 'O';
        grid1.cell_mut(1, 1).unwrap().ch = 'k';

        let mut buf1 = Vec::new();
        write_screen_grid_to(&grid1, None, &mut buf1).unwrap();
        let text1 = String::from_utf8(buf1).unwrap();
        assert!(text1.contains("\x1b[1;1H"));
        assert!(text1.contains("\x1b[2;1H"));
        assert!(text1.contains("Hi"));
        assert!(text1.contains("Ok"));

        let mut buf2 = Vec::new();
        write_screen_grid_to(&grid1, Some(&grid1), &mut buf2).unwrap();
        assert!(buf2.is_empty(), "identical frame must emit 0 bytes");

        let mut grid2 = grid1.clone();
        grid2.cell_mut(0, 1).unwrap().ch = 'N';
        grid2.cell_mut(1, 1).unwrap().ch = 'o';

        let mut buf3 = Vec::new();
        write_screen_grid_to(&grid2, Some(&grid1), &mut buf3).unwrap();
        let text3 = String::from_utf8(buf3).unwrap();
        assert!(!text3.contains("\x1b[1;1H"), "row 1 must not be repainted");
        assert!(text3.contains("\x1b[2;1H"), "row 2 must be repainted");
        assert!(text3.contains("No"));
    }

    #[test]
    fn test_screen_grid_downsample_per_profile() {
        let make = || {
            let mut g = ScreenGrid::new(2, 1);
            if let Some(c) = g.cell_mut(0, 0) {
                c.fg = Some(Color::Rgb(0xd7, 0x00, 0x00));
                c.bg = Some(Color::Ansi256(240));
                c.attrs |= CellAttrs::BOLD;
            }
            g
        };

        let mut truecolor = make();
        truecolor.downsample(ColorProfile::TrueColor);
        assert_eq!(truecolor, make());

        let mut indexed = make();
        indexed.downsample(ColorProfile::Ansi256);
        let cell = indexed.cell(0, 0).unwrap();
        assert!(matches!(cell.fg, Some(Color::Ansi256(_))));
        assert_eq!(cell.bg, Some(Color::Ansi256(240)));

        let mut basic = make();
        basic.downsample(ColorProfile::Ansi16);
        let cell = basic.cell(0, 0).unwrap();
        assert!(!matches!(cell.fg, Some(Color::Rgb(..) | Color::Ansi256(_))));
        assert!(!matches!(cell.bg, Some(Color::Rgb(..) | Color::Ansi256(_))));

        let mut mono = make();
        mono.downsample(ColorProfile::Monochrome);
        let cell = mono.cell(0, 0).unwrap();
        assert_eq!(cell.fg, None);
        assert_eq!(cell.bg, None);
        assert!(cell.attrs.contains(CellAttrs::BOLD));
    }

    #[test]
    fn test_write_row_to_spool_empty_row_fast_path_and_headless_parity() {
        let mut grid1 = ScreenGrid::new(20, 2);
        for (i, ch) in "Hello colored row".chars().enumerate() {
            let c = grid1.cell_mut(i, 0).unwrap();
            c.ch = ch;
            c.fg = Some(Color::Green);
            c.attrs = CellAttrs::BOLD;
        }
        for (i, ch) in "Second line text".chars().enumerate() {
            grid1.cell_mut(i, 1).unwrap().ch = ch;
        }

        let mut term = crate::headless::HeadlessTerminal::new(20, 2);
        let mut buf1 = Vec::new();
        write_screen_grid_to(&grid1, None, &mut buf1).unwrap();
        term.write_all(&buf1).unwrap();
        assert!(term.line_text(0).starts_with("Hello colored row"));
        assert!(term.line_text(1).starts_with("Second line text"));

        let mut grid2 = grid1.clone();
        for x in 0..20 {
            *grid2.cell_mut(x, 0).unwrap() = Cell::default();
        }
        let mut buf2 = Vec::new();
        write_screen_grid_to(&grid2, Some(&grid1), &mut buf2).unwrap();
        let text2 = String::from_utf8(buf2.clone()).unwrap();
        assert_eq!(
            text2, "\x1b[1;1H\x1b[0m\x1b[K",
            "Clearing a non-empty row to default spaces must use the fast-path EL sequence"
        );
        term.write_all(&buf2).unwrap();
        assert_eq!(term.line_text(0).trim(), "");
        assert!(term.line_text(1).starts_with("Second line text"));

        let mut grid3 = grid2.clone();
        let mid = grid3.cell_mut(7, 1).unwrap();
        mid.ch = 'X';
        mid.fg = Some(Color::Yellow);

        let mut buf3 = Vec::new();
        write_screen_grid_to(&grid3, Some(&grid2), &mut buf3).unwrap();
        term.write_all(&buf3).unwrap();

        let mut fresh_term = crate::headless::HeadlessTerminal::new(20, 2);
        let mut fresh_buf = Vec::new();
        write_screen_grid_to(&grid3, None, &mut fresh_buf).unwrap();
        fresh_term.write_all(&fresh_buf).unwrap();

        for y in 0..2_usize {
            for x in 0..20_usize {
                assert_eq!(
                    term.cell(x, y),
                    fresh_term.cell(x, y),
                    "Incremental damage render diverged from full render at ({x}, {y})"
                );
            }
        }
    }

    #[test]
    fn test_grapheme_table_compaction_invalidates_back_grid_and_preserves_clusters() {
        let mut renderer = TerminalRenderer::new();
        renderer.begin_frame(30, 2);
        {
            let mut canvas = Canvas::new(&mut renderer.front_grid, &mut renderer.graphemes);
            canvas.put_str(
                0,
                0,
                "caf\u{0065}\u{0301} 👨\u{200D}👩\u{200D}👧\u{200D}👦 ok",
                Style::default(),
            );
        }
        present_frame_to_spool(&mut renderer, ColorProfile::TrueColor);
        assert!(renderer.has_valid_back_grid());

        // Populate the table past its compaction watermark to force a compaction on next begin_frame.
        for i in 0..4100u32 {
            let cluster = format!("a\u{0301}{i}");
            let _ = renderer.graphemes.intern(&cluster);
        }
        assert!(renderer.graphemes.needs_compaction());

        renderer.begin_frame(30, 2);
        assert!(
            !renderer.has_valid_back_grid(),
            "compacting GraphemeTable must invalidate back_grid so stale IDs cannot collide"
        );
        assert_eq!(renderer.graphemes.len(), 0);

        {
            let mut canvas = Canvas::new(&mut renderer.front_grid, &mut renderer.graphemes);
            canvas.put_str(
                0,
                0,
                "caf\u{0065}\u{0301} 👨\u{200D}👩\u{200D}👧\u{200D}👦 ok",
                Style::default(),
            );
        }
        renderer.frame_spool.clear();
        present_frame_to_spool(&mut renderer, ColorProfile::TrueColor);

        let mut term = crate::headless::HeadlessTerminal::new(30, 2);
        term.write_all(&renderer.frame_spool).unwrap();
        assert_eq!(term.cell_text(3, 0).as_deref(), Some("e\u{0301}"));
        assert_eq!(
            term.cell_text(5, 0).as_deref(),
            Some("👨\u{200D}👩\u{200D}👧\u{200D}👦")
        );
        assert_eq!(term.cell(6, 0).unwrap().ch, '\0');
        assert_eq!(term.cell(8, 0).unwrap().ch, 'o');
        assert_eq!(term.cell(9, 0).unwrap().ch, 'k');
    }

    #[test]
    fn test_prompt_close_with_invalidate_screen_emits_cursor_hide() {
        let mut app = AppState::default();
        app.views.open_help(crate::view::HelpView::new());

        // Open `:` command prompt -> must show hardware cursor (`\x1b[?25h`)
        app.modal = Some(crate::prompt::ModalState::prompt(
            crate::prompt::PromptKind::Command,
        ));
        let mut frame_open = Vec::new();
        render_active(&app, &mut frame_open, 80, 12).unwrap();
        assert!(
            String::from_utf8_lossy(&frame_open).contains("\x1b[?25h"),
            "active prompt must emit cursor-show sequence"
        );

        // Close prompt AND invalidate screen (as `:set`, `:toggle`, `:source` do) ->
        // next frame MUST still emit `\x1b[?25l` to hide the hardware cursor!
        app.modal = None;
        app.invalidate_screen();
        let mut frame_close = Vec::new();
        render_active(&app, &mut frame_close, 80, 12).unwrap();
        assert!(
            String::from_utf8_lossy(&frame_close).contains("\x1b[?25l"),
            "closing prompt with invalidate_screen() must emit cursor-hide sequence"
        );

        // Subsequent unchanged frame must emit 0 bytes
        let mut frame_idle = Vec::new();
        render_active(&app, &mut frame_idle, 80, 12).unwrap();
        assert!(
            frame_idle.is_empty(),
            "unchanged frame after cursor hide must emit 0 bytes"
        );
    }
}
