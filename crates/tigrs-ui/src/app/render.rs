// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Direct [`Canvas`] terminal screen rendering, split compositing, and damage tracking.

use super::AppState;
use super::layout::{PaneLayout, ViewKind, ViewLayout};
use super::mouse::{PresentedHitMap, PresentedModalKind, PresentedPaneHit, record_pane_hits};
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

/// Renders the currently active view of `app` to `writer` and commits presented hit metadata
/// on successful write (used by public callers and headless terminal tests).
pub fn render_active<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<()> {
    let res = render_active_buffered(app, writer, width, height);
    match res {
        Ok(_) => {
            let _ = app.commit_presented_hits();
            Ok(())
        }
        Err(err) => {
            app.invalidate_presented_hits();
            Err(err)
        }
    }
}

/// Renders the currently active view into `writer` (typically a `BufWriter`) WITHOUT promoting
/// `pending_hits` yet, returning `Ok(mapping_changed)` so the live event loop can invalidate
/// the reader's `hit_revision` before `tty.flush()` and publish the new revision only after
/// the outer flush succeeds.
pub(crate) fn render_active_buffered<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<bool> {
    let t0 = Instant::now();
    let log_stats = app.config.debug_frame_stats
        || GLOBAL_DEBUG_FRAME_STATS.load(Ordering::Relaxed)
        || env_frame_stats_enabled();
    let mut counting = CountingWriter {
        inner: writer,
        bytes_written: 0,
    };

    // Color-profile reduction and DEC 2026 synchronized output framing happen
    // inside `render_active_direct_buffered` so unchanged frames emit 0 bytes.
    let res = render_active_direct_buffered(app, &mut counting, width, height);

    if log_stats && res.is_ok() {
        let dur = t0.elapsed();
        let bytes = counting.bytes_written;
        eprintln!("[tigrs frame] render: {dur:?}, bytes: {bytes}, size: {width}x{height}");
    }

    res
}

/// Stateful terminal renderer maintaining double-buffered [`ScreenGrid`]s, a
/// single shared [`GraphemeTable`], and reusable candidate/presented hit maps.
#[derive(Debug)]
pub struct TerminalRenderer {
    front_grid: ScreenGrid,
    back_grid: ScreenGrid,
    graphemes: GraphemeTable,
    pub(crate) has_valid_back_grid: bool,
    /// Last emitted hardware cursor visibility state (`None` = unknown after invalidation).
    cursor_visible: Option<bool>,
    frame_spool: Vec<u8>,
    /// Candidate hit metadata recorded during the latest composition pass (unpromoted until flush).
    pending_hits: PresentedHitMap,
    /// Last successfully presented hit metadata used for pointer coordinate resolution.
    presented_hits: PresentedHitMap,
    /// Scratch buffer reused across frames when recording painted `DiffView` rows (never cloned into hit maps).
    diff_rows_scratch: Vec<crate::diff::paint::PaintedDiffRow>,
    /// Monotonic structural hit-map revision counter.
    next_hit_revision: u64,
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
            pending_hits: PresentedHitMap::default(),
            presented_hits: PresentedHitMap::default(),
            diff_rows_scratch: Vec::new(),
            next_hit_revision: 0,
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

    /// Returns the last successfully presented hit map.
    #[inline]
    pub(crate) fn presented_hits(&self) -> &PresentedHitMap {
        &self.presented_hits
    }

    /// Invalidates both candidate and presented hit metadata (e.g. write/flush error, zero size, handover).
    pub(crate) fn invalidate_hits(&mut self) {
        self.pending_hits.invalidate();
        self.presented_hits.invalidate();
    }

    /// Promotes `pending_hits` to `presented_hits` after a successful write/flush, bumping
    /// `revision` ONLY when structural geometry or visible row identities changed.
    pub(crate) fn commit_pending_hits(&mut self) -> u64 {
        if !self.pending_hits.valid {
            self.presented_hits.invalidate();
            return 0;
        }
        let rev = if !self.presented_hits.valid
            || self.pending_hits.structural_hash != self.presented_hits.structural_hash
        {
            self.next_hit_revision = self.next_hit_revision.wrapping_add(1).max(1);
            self.next_hit_revision
        } else {
            self.presented_hits.revision.max(1)
        };
        self.pending_hits.revision = rev;
        std::mem::swap(&mut self.pending_hits, &mut self.presented_hits);
        rev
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

/// Paints the 1-cell ephemeral split-divider preview guide and clipped size readout badge
/// while a divider drag has moved along its resizing axis and the rendered layout still matches.
fn paint_divider_drag_guide(
    app: &AppState,
    layout: Option<ViewLayout>,
    canvas: &mut Canvas<'_>,
    palette: &crate::ui_theme::UiPalette,
) {
    let Some(drag) = app.ui.mouse.divider_drag else {
        return;
    };
    if !drag.moved_axis || app.modal.is_some() {
        return;
    }
    let w = canvas.width();
    let h = canvas.height();
    if w == 0 || h == 0 || w != usize::from(drag.term_width) || h != usize::from(drag.term_height) {
        return;
    }
    let layout_matches = matches!(
        layout,
        Some(ViewLayout::Split {
            primary,
            secondary,
            vertical,
        }) if vertical == (drag.axis == super::ui_session::SplitDragAxis::Vertical)
            && primary.kind == drag.primary_kind
            && secondary.kind == drag.secondary_kind
    );
    if !layout_matches {
        return;
    }

    let guide_style = if app.config.options.no_color {
        Style::attrs_only(CellAttrs::REVERSE | CellAttrs::BOLD)
    } else {
        palette.drawer_header
    };
    let (v_char, h_char) = match app.config.options.line_graphics {
        crate::options::LineGraphics::Ascii => ('|', '-'),
        crate::options::LineGraphics::Utf8 => ('┃', '━'),
    };
    let cat = crate::i18n::catalog(app.config.options.locale());
    let badge = match drag.candidate_size {
        tigrs_core::SplitSize::Percent(pct) => format!(" {pct}% "),
        tigrs_core::SplitSize::Cells(cells) => match drag.axis {
            super::ui_session::SplitDragAxis::Vertical => {
                format!(
                    " {} ",
                    crate::i18n::fmt::fmt1(cat.options.split_drag_cols, &cells.to_string())
                )
            }
            super::ui_session::SplitDragAxis::Horizontal => {
                format!(
                    " {} ",
                    crate::i18n::fmt::fmt1(cat.options.split_drag_rows, &cells.to_string())
                )
            }
        },
    };
    let badge_w = crate::canvas::display_width_graphemes(&badge);

    match drag.axis {
        super::ui_session::SplitDragAxis::Vertical => {
            let x = usize::from(drag.guide_pos);
            if x < w {
                canvas.fill_rect(x, 0, 1, h, v_char, guide_style);
                let badge_y = h / 2;
                let badge_x = if badge_w >= w {
                    0
                } else {
                    x.saturating_sub(badge_w / 2).min(w - badge_w)
                };
                canvas.put_str_max(
                    badge_x,
                    badge_y,
                    &badge,
                    w.saturating_sub(badge_x),
                    guide_style,
                );
            }
        }
        super::ui_session::SplitDragAxis::Horizontal => {
            let y = usize::from(drag.guide_pos);
            if y < h {
                canvas.fill_rect(0, y, w, 1, h_char, guide_style);
                let badge_x = if badge_w >= w {
                    0
                } else {
                    (w / 2).saturating_sub(badge_w / 2).min(w - badge_w)
                };
                canvas.put_str_max(badge_x, y, &badge, w.saturating_sub(badge_x), guide_style);
            }
        }
    }
}

/// Paints any active Options drawer, context menu, command/search prompt, or status message
/// directly onto `canvas`, returning an optional 1-based hardware cursor column and any
/// recorded overlay hit layouts.
fn paint_overlay_to_canvas(
    app: &AppState,
    canvas: &mut Canvas<'_>,
    palette: &crate::ui_theme::UiPalette,
) -> (
    Option<usize>,
    Option<crate::options::menu::DrawerLayout>,
    Option<crate::context_menu::ContextMenuLayout>,
) {
    let width = canvas.width();
    let height = canvas.height();
    if height == 0 || width == 0 {
        return (None, None, None);
    }
    let bar_style = if app.config.options.no_color {
        Style::attrs_only(CellAttrs::REVERSE)
    } else {
        palette.status_bar
    };

    if let Some(ref modal) = app.modal {
        match modal {
            crate::prompt::ModalState::OptionMenu(menu)
                if height >= crate::options::OptionMenuState::MIN_TERMINAL_HEIGHT
                    && width >= crate::options::OptionMenuState::MIN_DRAWER_WIDTH =>
            {
                let max_panel_rows = crate::options::OptionMenuState::drawer_max_rows(height);
                let panel_h = menu.panel_height_for_locale(
                    width,
                    max_panel_rows,
                    app.config.options.locale(),
                );
                let start_y = height.saturating_sub(panel_h);
                let disk_current = app.effective_disk_options();
                let drawer_layout = menu.render_panel_to_canvas_with_disk_recording(
                    canvas,
                    start_y,
                    &app.config.options,
                    &disk_current,
                    &app.config.saved_options_baseline,
                    max_panel_rows,
                );
                (None, Some(drawer_layout), None)
            }
            crate::prompt::ModalState::OptionMenu(menu) => {
                let disk_current = app.effective_disk_options();
                let drawer_layout = menu.render_panel_to_canvas_with_disk_recording(
                    canvas,
                    height - 1,
                    &app.config.options,
                    &disk_current,
                    &app.config.saved_options_baseline,
                    1,
                );
                (None, Some(drawer_layout), None)
            }
            crate::prompt::ModalState::ContextMenu(menu) => {
                let cm_layout = crate::context_menu::render_context_menu_to_canvas(
                    menu,
                    canvas,
                    &app.config.options,
                    palette,
                );
                (None, None, Some(cm_layout))
            }
            crate::prompt::ModalState::Prompt(prompt) => {
                let (prompt_text, cursor_x) = prompt.render_line(width);
                let cursor_col_1based = cursor_x.min(width.saturating_sub(1)) + 1;
                canvas.fill_row(height - 1, bar_style);
                canvas.put_str(0, height - 1, &prompt_text, bar_style);
                (Some(cursor_col_1based), None, None)
            }
            crate::prompt::ModalState::Confirm(confirm) => {
                let (confirm_text, cursor_x) = confirm.render_line(width);
                let cursor_col_1based = cursor_x.min(width.saturating_sub(1)) + 1;
                canvas.fill_row(height - 1, bar_style);
                canvas.put_str(0, height - 1, &confirm_text, bar_style);
                (Some(cursor_col_1based), None, None)
            }
        }
    } else if let Some(ref msg) = app.ui.status_message {
        let clean = tigrs_core::ansi::strip_control_chars(msg);
        canvas.fill_row(height - 1, bar_style);
        canvas.put_str(0, height - 1, &clean, bar_style);
        (None, None, None)
    } else {
        (None, None, None)
    }
}

/// Renders one pane into its clipped [`Canvas`] rectangle while optionally recording its visible hit rows.
fn render_pane_to_canvas(
    app: &AppState,
    canvas: &mut Canvas<'_>,
    pane: &PaneLayout,
    ctx: &RenderContext<'_>,
    record_hits: bool,
    diff_rows_scratch: &mut Vec<crate::diff::paint::PaintedDiffRow>,
    pane_hit: &mut PresentedPaneHit,
) {
    let mut file_details_visible = false;
    if pane.kind == ViewKind::Diff {
        if let Some(dv) = app.views.diff() {
            let mut sub = canvas.sub_canvas(
                pane.x as usize,
                pane.y as usize,
                pane.width as usize,
                pane.height as usize,
            );
            let rec = record_hits.then_some(&mut *diff_rows_scratch);
            file_details_visible = dv.render_to_canvas_recording(&mut sub, ctx, rec);
        } else if record_hits {
            diff_rows_scratch.clear();
        }
    } else if let Some(view) = app.view_ref(pane.kind) {
        let mut sub = canvas.sub_canvas(
            pane.x as usize,
            pane.y as usize,
            pane.width as usize,
            pane.height as usize,
        );
        view.render(&mut sub, ctx);
    }
    if record_hits {
        record_pane_hits(
            app,
            pane,
            if pane.kind == ViewKind::Diff {
                diff_rows_scratch.as_slice()
            } else {
                &[]
            },
            pane_hit,
            file_details_visible,
        );
    }
}

/// Prepares the composed `front_grid` into `renderer.frame_spool` by reducing it to
/// the terminal's color gamut and emitting only rows that differ from `back_grid`.
///
/// Does NOT swap `front_grid` into `back_grid` or mark `has_valid_back_grid` until the
/// caller verifies `writer.write_all` succeeded, preventing write failures from corrupting
/// damage tracking on subsequent retries.
fn prepare_frame_to_spool(renderer: &mut TerminalRenderer, profile: ColorProfile) {
    renderer.front_grid.downsample(profile);
    let prev = renderer.has_valid_back_grid.then_some(&renderer.back_grid);
    write_screen_grid_to_spool(
        &renderer.front_grid,
        prev,
        &renderer.graphemes,
        &mut renderer.frame_spool,
    );
}

#[cfg(test)]
fn present_frame_to_spool(renderer: &mut TerminalRenderer, profile: ColorProfile) {
    prepare_frame_to_spool(renderer, profile);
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
    prepare_frame_to_spool(renderer, effective_profile);
    let next_cursor_visible = if let Some(col_1based) = cursor_col {
        let _ = write!(renderer.frame_spool, "\x1b[{height};{col_1based}H");
        if renderer.cursor_visible != Some(true) {
            renderer.frame_spool.extend_from_slice(b"\x1b[?25h");
        }
        Some(true)
    } else {
        if renderer.cursor_visible != Some(false) {
            renderer.frame_spool.extend_from_slice(b"\x1b[?25l");
        }
        Some(false)
    };
    let pending_yank = app.ui.pending_clipboard_yank.borrow().clone();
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
    std::mem::swap(&mut renderer.front_grid, &mut renderer.back_grid);
    renderer.has_valid_back_grid = true;
    renderer.cursor_visible = next_cursor_visible;
    if pending_yank.is_some() {
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn render_active_direct<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<()> {
    match render_active_direct_buffered(app, writer, width, height) {
        Ok(_) => {
            let _ = app.commit_presented_hits();
            Ok(())
        }
        Err(err) => {
            app.invalidate_presented_hits();
            Err(err)
        }
    }
}

pub(crate) fn render_active_direct_buffered<W: Write>(
    app: &AppState,
    writer: &mut W,
    width: u16,
    height: u16,
) -> Result<bool> {
    if width == 0 || height == 0 {
        app.ui.renderer.borrow_mut().invalidate_hits();
        let pending_yank = app.ui.pending_clipboard_yank.borrow().clone();
        if let Some(ref payload) = pending_yank {
            let mut osc = Vec::new();
            crate::canvas::write_osc52_clipboard_to_spool(payload, &mut osc);
            writer.write_all(&osc)?;
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
        }
        return Ok(true);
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

    let layout = app.view_layout(width, height);
    let modal_tag = PresentedModalKind::from_modal(app.modal.as_ref());
    let record_hits = app.config.options.mouse;
    let prompt_fingerprint =
        if record_hits && let Some(crate::prompt::ModalState::Prompt(ref prompt)) = app.modal {
            Some(prompt.hit_fingerprint(w))
        } else {
            None
        };

    let (cursor_col, drawer_layout, context_menu_layout) = {
        let mut canvas = Canvas::new(&mut renderer.front_grid, &mut renderer.graphemes);
        if !app.config.options.no_color && palette.canvas_bg.is_some() {
            canvas.clear(base_style);
        }

        match layout {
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

                let [primary_hit, secondary_hit] = &mut renderer.pending_hits.panes;
                render_pane_to_canvas(
                    app,
                    &mut canvas,
                    &primary,
                    &primary_ctx,
                    record_hits,
                    &mut renderer.diff_rows_scratch,
                    primary_hit,
                );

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

                render_pane_to_canvas(
                    app,
                    &mut canvas,
                    &secondary,
                    &secondary_ctx,
                    record_hits,
                    &mut renderer.diff_rows_scratch,
                    secondary_hit,
                );
                renderer.pending_hits.pane_count = if record_hits { 2 } else { 0 };
            }
            Some(ViewLayout::Single(pane)) => {
                let ctx = RenderContext {
                    options: &app.config.options,
                    palette: &palette,
                    diff_theme: &diff_theme,
                    caps: &app.config.caps,
                    is_active_pane: true,
                };
                render_pane_to_canvas(
                    app,
                    &mut canvas,
                    &pane,
                    &ctx,
                    record_hits,
                    &mut renderer.diff_rows_scratch,
                    &mut renderer.pending_hits.panes[0],
                );
                renderer.pending_hits.pane_count = usize::from(record_hits);
            }
            None => {
                renderer.pending_hits.pane_count = 0;
            }
        }

        paint_divider_drag_guide(app, layout, &mut canvas, &palette);
        paint_overlay_to_canvas(app, &mut canvas, &palette)
    };

    let mapping_changed = if record_hits {
        renderer.pending_hits.drawer_layout = drawer_layout;
        renderer.pending_hits.context_menu_layout = context_menu_layout;
        renderer.pending_hits.prompt_fingerprint = prompt_fingerprint;
        renderer
            .pending_hits
            .finalize(width, height, layout, modal_tag);
        !renderer.presented_hits.valid
            || renderer.pending_hits.structural_hash != renderer.presented_hits.structural_hash
    } else {
        let was_valid = renderer.presented_hits.valid;
        renderer.pending_hits.invalidate();
        was_valid
    };

    if let Err(err) = flush_rendered_frame(app, renderer, writer, height, cursor_col) {
        renderer.invalidate();
        renderer.invalidate_hits();
        return Err(err);
    }
    Ok(mapping_changed)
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

    #[test]
    fn test_round2_b6_failed_write_preserves_redraw_and_pending_clipboard_yank() {
        struct FailOnceWriter;
        impl Write for FailOnceWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated transient write failure",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut app = AppState::default();
        app.views.open_help(crate::view::HelpView::new());
        *app.ui.pending_clipboard_yank.borrow_mut() = Some("copied_payload".to_string());

        let mut failing = FailOnceWriter;
        assert!(render_active(&app, &mut failing, 80, 12).is_err());
        assert!(
            !app.ui.renderer.borrow().has_valid_back_grid,
            "failed write must invalidate back_grid so retry redraws cleanly"
        );
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some("copied_payload"),
            "failed write must preserve pending_clipboard_yank for retry"
        );

        let mut recovered = Vec::new();
        render_active(&app, &mut recovered, 80, 12).expect("recovered write succeeds");
        assert!(
            !recovered.is_empty(),
            "retry after failed write must emit the full frame"
        );
        assert!(
            String::from_utf8_lossy(&recovered).contains("\x1b]52;c;"),
            "retry after failed write must emit preserved OSC 52 clipboard yank"
        );
        assert!(app.ui.pending_clipboard_yank.borrow().is_none());
    }

    #[test]
    fn test_zero_size_render_preserves_clipboard_yank_on_write_failure() {
        struct FailWriter;
        impl Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "simulated zero-size write failure",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let app = AppState::default();
        *app.ui.pending_clipboard_yank.borrow_mut() = Some("keep-me".to_string());

        let mut failing = FailWriter;
        assert!(render_active_direct(&app, &mut failing, 0, 0).is_err());
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some("keep-me"),
            "zero-size write failure must preserve pending_clipboard_yank for retry"
        );

        let mut ok_buf = Vec::new();
        assert!(render_active_direct_buffered(&app, &mut ok_buf, 0, 0).unwrap());
        assert!(String::from_utf8_lossy(&ok_buf).contains("\x1b]52;c;"));
        assert!(app.ui.pending_clipboard_yank.borrow().is_none());
    }

    #[test]
    fn test_paint_divider_drag_guide_and_buffered_hit_commit_paths() {
        use crate::app::ui_session::{DividerDragState, SplitDragAxis};
        use crate::options::{LineGraphics, VerticalSplitMode};
        use tigrs_core::SplitSize;

        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.vertical_split = VerticalSplitMode::Vertical;
        app.views.open_help(crate::view::HelpView::new());
        app.views.open_pager(crate::view::PagerView::new(
            "p".to_string(),
            vec!["x".to_string()],
        ));

        let v_layout = app.view_layout(40, 10);
        assert!(matches!(
            v_layout,
            Some(ViewLayout::Split { vertical: true, .. })
        ));

        let mut drag = DividerDragState {
            axis: SplitDragAxis::Vertical,
            primary_kind: ViewKind::Help,
            secondary_kind: ViewKind::Pager,
            term_width: 40,
            term_height: 10,
            start_col: 20,
            start_row: 5,
            pressed_at: Instant::now(),
            origin_divider_pos: 20,
            initial_size: SplitSize::Cells(19),
            candidate_size: SplitSize::Cells(19),
            guide_pos: 20,
            guide_secondary_cells: 19,
            moved_axis: false,
        };
        let palette = app.config.options.ui_palette();

        // Suppressed when !moved_axis, when modal is open, or on size/layout mismatch.
        let mut grid = ScreenGrid::new(40, 10);
        let mut graphemes = GraphemeTable::new();
        app.ui.mouse.divider_drag = Some(drag);
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_divider_drag_guide(&app, v_layout, &mut canvas, &palette);
        }
        assert_eq!(grid.cell(20, 0).unwrap().ch, ' ');

        drag.moved_axis = true;
        app.ui.mouse.divider_drag = Some(drag);
        app.modal = Some(crate::prompt::ModalState::prompt(
            crate::prompt::PromptKind::Command,
        ));
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_divider_drag_guide(&app, v_layout, &mut canvas, &palette);
        }
        assert_eq!(grid.cell(20, 0).unwrap().ch, ' ');
        app.modal = None;

        // Zero-size canvas and mismatched dimensions/layout are ignored cleanly.
        let mut empty_grid = ScreenGrid::new(0, 0);
        {
            let mut canvas = Canvas::new(&mut empty_grid, &mut graphemes);
            paint_divider_drag_guide(&app, v_layout, &mut canvas, &palette);
        }
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_divider_drag_guide(&app, None, &mut canvas, &palette);
        }
        assert_eq!(grid.cell(20, 0).unwrap().ch, ' ');

        // Vertical guide with Cells, Ascii, and no_color.
        app.config.options.no_color = true;
        app.config.options.line_graphics = LineGraphics::Ascii;
        {
            let mut canvas = Canvas::new(&mut grid, &mut graphemes);
            paint_divider_drag_guide(&app, v_layout, &mut canvas, &palette);
        }
        assert_eq!(grid.cell(20, 0).unwrap().ch, '|');

        // Horizontal guide with Cells (rows) and Utf8 on a narrow terminal where badge_w >= w.
        app.config.options.no_color = false;
        app.config.options.line_graphics = LineGraphics::Utf8;
        app.config.options.vertical_split = VerticalSplitMode::Horizontal;
        let h_layout = Some(ViewLayout::Split {
            primary: PaneLayout {
                kind: ViewKind::Help,
                x: 0,
                y: 0,
                width: 4,
                height: 4,
            },
            secondary: PaneLayout {
                kind: ViewKind::Pager,
                x: 0,
                y: 4,
                width: 4,
                height: 4,
            },
            vertical: false,
        });
        drag.axis = SplitDragAxis::Horizontal;
        drag.term_width = 4;
        drag.term_height = 8;
        drag.guide_pos = 4;
        app.ui.mouse.divider_drag = Some(drag);
        let mut narrow = ScreenGrid::new(4, 8);
        {
            let mut canvas = Canvas::new(&mut narrow, &mut graphemes);
            paint_divider_drag_guide(&app, h_layout, &mut canvas, &palette);
        }
        assert_ne!(narrow.cell(0, 4).unwrap().ch, '\0');

        // Horizontal guide with Percent and wide canvas + Vertical guide with badge_w >= w.
        drag.term_width = 40;
        drag.term_height = 10;
        drag.guide_pos = 5;
        drag.candidate_size = SplitSize::Percent(50);
        app.ui.mouse.divider_drag = Some(drag);
        let mut wide = ScreenGrid::new(40, 10);
        {
            let mut canvas = Canvas::new(&mut wide, &mut graphemes);
            paint_divider_drag_guide(&app, app.view_layout(40, 10), &mut canvas, &palette);
        }
        assert_eq!(wide.cell(0, 5).unwrap().ch, '━');

        app.ui.mouse.divider_drag = None;

        // Buffered render: first frame changes mapping; identical frame keeps revision;
        // disabling mouse clears presented_hits; commit_pending_hits returns 0 when invalid.
        let mut buf = Vec::new();
        assert!(render_active_buffered(&app, &mut buf, 40, 10).unwrap());
        let rev1 = app.commit_presented_hits();
        assert!(rev1 >= 1);
        buf.clear();
        assert!(!render_active_buffered(&app, &mut buf, 40, 10).unwrap());
        assert_eq!(app.commit_presented_hits(), rev1);

        app.config.options.mouse = false;
        buf.clear();
        assert!(render_active_buffered(&app, &mut buf, 40, 10).unwrap());
        assert_eq!(app.commit_presented_hits(), 0);
        assert!(!app.ui.renderer.borrow().presented_hits().valid);

        // CountingWriter::flush forwards cleanly, and render_pane_to_canvas handles absent Diff slot.
        let mut cw = CountingWriter {
            inner: Vec::new(),
            bytes_written: 0,
        };
        cw.flush().unwrap();
        let diff_theme = app.config.options.diff_theme(&app.config.caps);
        let ctx = RenderContext {
            options: &app.config.options,
            palette: &palette,
            diff_theme: &diff_theme,
            caps: &app.config.caps,
            is_active_pane: true,
        };
        let mut scratch = vec![crate::diff::paint::PaintedDiffRow::Empty];
        let mut pane_hit = PresentedPaneHit::default();
        let missing_pane = PaneLayout {
            kind: ViewKind::Diff,
            x: 0,
            y: 0,
            width: 20,
            height: 5,
        };
        {
            let mut canvas = Canvas::new(&mut wide, &mut graphemes);
            render_pane_to_canvas(
                &app,
                &mut canvas,
                &missing_pane,
                &ctx,
                true,
                &mut scratch,
                &mut pane_hit,
            );
        }
        assert!(scratch.is_empty());

        // None layout (no active views) renders cleanly with mouse enabled.
        let mut empty_app = AppState::default();
        empty_app.config.options.mouse = true;
        buf.clear();
        assert!(render_active_buffered(&empty_app, &mut buf, 20, 5).is_ok());
    }
}
