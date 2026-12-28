// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Last-presented hit metadata, pointer routing, selection, double-click, and wheel dispatch.
//!
//! Coordinates are zero-based terminal cells matching [`crossterm::event::MouseEvent`].
//! Every coordinate click resolves against the last **successfully presented** hit map
//! rather than live mutable view state alone, preventing queued clicks from targeting a
//! newly arrived item.

use super::actions::execute_action;
use super::actions::navigation::copy_diff_selection_to_clipboard;
use super::apply_modal_result;
use super::dispatch::{
    NavMotion, dispatch_nav_motion_for_view, main_selection, scroll_view_down,
    scroll_view_left_with_height, scroll_view_right_with_height, scroll_view_up,
    sync_split_status_section_header_click, sync_split_views_after_scroll,
};
use super::layout::{
    HSPLIT_MIN_PANE_HEIGHT, PaneLayout, VSPLIT_MIN_PANE_WIDTH, ViewKind, ViewLayout,
    compute_split_secondary,
};
use super::ui_session::{
    DiffSelectionDrag, DividerDragState, DrawerScrollbarDrag, EventOutcome, LastOptionClick,
    Repaint, SplitDragAxis,
};
use super::{AppState, Flow};
use crate::diff::paint::{DiffCodeSelection, DiffSelectionPoint, PaintedDiffRow};
use crate::keymap::Action;
use crate::options::menu::{ColSpan, DrawerFooterControl, DrawerLayout};
use crate::options::{OptionMenuMode, TOGGLE_MENU_ITEMS};
use crate::prompt::{ModalState, PromptResult};
use crate::tty::input::DragRunBounds;
use crate::view::{ChangesKind, HelpRow, LogLineKind, MainRow, StatusRow, TreeRow, View};
use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::time::{Duration, Instant};
use tigrs_core::SplitSize;
use tigrs_git::{ObjectId, StatusSection};

/// Normalized wheel scroll direction after resolving `Shift`+vertical shortcuts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WheelDir {
    Up,
    Down,
    Left,
    Right,
}

/// Maximum elapsed read-timestamp interval between two left clicks to trigger double-click.
pub(crate) const DOUBLE_CLICK_INTERVAL: Duration = Duration::from_millis(400);

/// Deterministic 64-bit FNV-1a offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// Deterministic 64-bit FNV-1a prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_mix_u64(h: &mut u64, v: u64) {
    *h ^= v;
    *h = h.wrapping_mul(FNV_PRIME);
}

#[inline]
fn fnv_mix_bytes(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        fnv_mix_u64(h, u64::from(b));
    }
    fnv_mix_u64(h, 0xff);
}

/// Mixes a bounded prefix/suffix and total byte length so very long lines (e.g. minified files
/// in `BlobView`, `BlameView`, `LogView`, or `PagerView`) remain strictly O(1) during hit hashing.
#[inline]
fn fnv_mix_bounded_bytes(h: &mut u64, bytes: &[u8]) {
    const MAX_SAMPLE: usize = 64;
    fnv_mix_u64(h, bytes.len() as u64);
    if bytes.len() <= MAX_SAMPLE * 2 {
        fnv_mix_bytes(h, bytes);
    } else {
        fnv_mix_bytes(h, &bytes[..MAX_SAMPLE]);
        fnv_mix_bytes(h, &bytes[bytes.len() - MAX_SAMPLE..]);
    }
}

#[inline]
fn fnv_bytes(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    fnv_mix_bytes(&mut h, bytes);
    h
}

#[inline]
fn fnv_bounded_bytes(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    fnv_mix_bounded_bytes(&mut h, bytes);
    h
}

#[inline]
fn fnv_oid(h: &mut u64, oid: ObjectId) {
    fnv_mix_bytes(h, oid.as_bytes());
}

/// Top-level modal classification recorded inside [`PresentedHitMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PresentedModalKind {
    /// No modal overlay was painted.
    #[default]
    None,
    /// Options drawer (full panel or compact single-line fallback).
    OptionMenu,
    /// Command / search / interactive macro prompt bar.
    Prompt,
    /// External command confirmation bar.
    Confirm,
    /// Right-click context menu or typed Discard confirmation overlay.
    ContextMenu,
}

impl PresentedModalKind {
    /// Classifies the current [`AppState::modal`] for hit-map recording.
    #[inline]
    pub(crate) fn from_modal(modal: Option<&ModalState>) -> Self {
        match modal {
            None => Self::None,
            Some(ModalState::OptionMenu(_)) => Self::OptionMenu,
            Some(ModalState::Prompt(_)) => Self::Prompt,
            Some(ModalState::Confirm(_)) => Self::Confirm,
            Some(ModalState::ContextMenu(_)) => Self::ContextMenu,
        }
    }
}

/// Zero-allocation semantic identity of one visible body row captured at presentation time.
///
/// Independent of selection highlight or hover styling so cosmetic repaints preserve hit
/// revisions while structural row changes immediately invalidate queued clicks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum RowIdentity {
    /// Non-selectable row (spacer, clean notice, filler `~`, past-EOF padding).
    #[default]
    Inert,
    /// Commit row in `MainView`.
    MainCommit(ObjectId),
    /// Synthetic uncommitted-changes row in `MainView`.
    MainChanges(ChangesKind),
    /// Section header row in `StatusView`.
    StatusHeader(StatusSection),
    /// File/directory item row in `StatusView`.
    StatusItem {
        /// Status section containing this item.
        section: StatusSection,
        /// 64-bit hash of raw current and optional old path bytes.
        path_hash: u64,
        /// Status code (`M`, `A`, `D`, `R`, `?`, etc.).
        status_code: char,
    },
    /// Logical document row painted in `DiffView`.
    DiffRow {
        /// Logical row index in the painted document (`primary` or narrow `fallback`).
        row: usize,
        /// `true` when painted from the transient narrow unified fallback document.
        is_fallback: bool,
        /// Deterministic hash of the row's semantic type, file, line numbers, and hunk anchors.
        anchor_hash: u64,
    },
    /// Adaptive sticky file header painted over `DiffView` body row 0.
    DiffSticky {
        /// 0-based file index into `CommitDiff::files`.
        file_idx: usize,
        /// `true` when painted over the transient narrow unified fallback document.
        is_fallback: bool,
    },
    /// Entry or parent-directory row in `TreeView`.
    TreeRow {
        /// `true` for the `..` parent directory row.
        is_parent: bool,
        /// Entry OID (null for parent row).
        oid: ObjectId,
        /// 64-bit hash of the entry path.
        path_hash: u64,
    },
    /// Match row in `GrepView`.
    GrepMatch {
        /// 64-bit hash of the matched file path.
        path_hash: u64,
        /// 1-based line number of the match.
        line_num: usize,
    },
    /// Selectable indexed row in `Blob`, `Blame`, `Log`, `Refs`, `Stash`, `Reflog`, `Pager`, `Help`.
    Indexed {
        /// 0-based logical row index.
        index: usize,
        /// Deterministic 64-bit hash of the row's semantic content/OID.
        key_hash: u64,
    },
}

impl RowIdentity {
    /// Mixes this identity into an FNV-1a structural fingerprint.
    fn mix_into(self, h: &mut u64) {
        match self {
            Self::Inert => fnv_mix_u64(h, 0),
            Self::MainCommit(oid) => {
                fnv_mix_u64(h, 1);
                fnv_oid(h, oid);
            }
            Self::MainChanges(kind) => {
                fnv_mix_u64(h, 2);
                fnv_mix_u64(h, kind as u64);
            }
            Self::StatusHeader(sec) => {
                fnv_mix_u64(h, 3);
                fnv_mix_u64(h, sec as u64);
            }
            Self::StatusItem {
                section,
                path_hash,
                status_code,
            } => {
                fnv_mix_u64(h, 4);
                fnv_mix_u64(h, section as u64);
                fnv_mix_u64(h, path_hash);
                fnv_mix_u64(h, status_code as u64);
            }
            Self::DiffRow {
                row,
                is_fallback,
                anchor_hash,
            } => {
                fnv_mix_u64(h, 5);
                fnv_mix_u64(h, row as u64);
                fnv_mix_u64(h, u64::from(is_fallback));
                fnv_mix_u64(h, anchor_hash);
            }
            Self::DiffSticky {
                file_idx,
                is_fallback,
            } => {
                fnv_mix_u64(h, 6);
                fnv_mix_u64(h, file_idx as u64);
                fnv_mix_u64(h, u64::from(is_fallback));
            }
            Self::TreeRow {
                is_parent,
                oid,
                path_hash,
            } => {
                fnv_mix_u64(h, 7);
                fnv_mix_u64(h, u64::from(is_parent));
                fnv_oid(h, oid);
                fnv_mix_u64(h, path_hash);
            }
            Self::GrepMatch {
                path_hash,
                line_num,
            } => {
                fnv_mix_u64(h, 8);
                fnv_mix_u64(h, path_hash);
                fnv_mix_u64(h, line_num as u64);
            }
            Self::Indexed { index, key_hash } => {
                fnv_mix_u64(h, 9);
                fnv_mix_u64(h, index as u64);
                fnv_mix_u64(h, key_hash);
            }
        }
    }
}

/// Last-painted hit metadata for one visible pane (reused across frames).
#[derive(Debug, Clone)]
pub(crate) struct PresentedPaneHit {
    /// Exact on-screen cell rectangle of this pane.
    pub pane: PaneLayout,
    /// Focus-independent content/document identity hash.
    pub pane_identity: u64,
    /// Painted vertical scroll offset (`scroll_offset` for non-diff views).
    pub scroll_offset: usize,
    /// Painted horizontal scroll offset.
    pub col_offset: usize,
    /// Whether `DiffView`'s File Details popover was actually drawn over this pane.
    pub file_details_popover_visible: bool,
    /// Per-physical-body-row semantic identity (`len == pane.visible_height()`).
    pub row_keys: Vec<RowIdentity>,
    /// Per-physical-body-row painted diff descriptors & text spans (populated only for `ViewKind::Diff`).
    pub diff_rows: Vec<PaintedDiffRow>,
}

impl Default for PresentedPaneHit {
    fn default() -> Self {
        Self {
            pane: PaneLayout {
                kind: ViewKind::Main,
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
            pane_identity: 0,
            scroll_offset: 0,
            col_offset: 0,
            file_details_popover_visible: false,
            row_keys: Vec::new(),
            diff_rows: Vec::new(),
        }
    }
}

/// Complete hit metadata snapshot for the last successfully presented frame.
#[derive(Debug, Clone, Default)]
pub(crate) struct PresentedHitMap {
    /// `true` once a non-zero frame was successfully written/flushed.
    pub valid: bool,
    /// Monotonic revision bumped ONLY when structural targets/layout/overlay bounds change.
    pub revision: u64,
    /// Deterministic structural fingerprint of visible geometry and target identities.
    pub structural_hash: u64,
    /// Terminal width when painted.
    pub width: u16,
    /// Terminal height when painted.
    pub height: u16,
    /// Authoritative layout painted on screen.
    pub layout: Option<ViewLayout>,
    /// Active modal overlay painted on screen.
    pub modal_tag: PresentedModalKind,
    /// Up to two visible panes (primary and optional secondary); buffer capacity is reused.
    pub panes: [PresentedPaneHit; 2],
    /// Number of active entries in `panes` (`0`, `1`, or `2`).
    pub pane_count: usize,
    /// Recorded Options drawer hit geometry when [`Self::modal_tag`] is [`PresentedModalKind::OptionMenu`].
    pub drawer_layout: Option<DrawerLayout>,
    /// Recorded context-menu hit geometry when [`Self::modal_tag`] is [`PresentedModalKind::ContextMenu`].
    pub context_menu_layout: Option<crate::context_menu::ContextMenuLayout>,
    /// Fingerprint of the active prompt text/scroll window when [`Self::modal_tag`] is [`PresentedModalKind::Prompt`].
    pub prompt_fingerprint: Option<u64>,
}

impl PresentedHitMap {
    /// Marks this hit map invalid (e.g. after write/flush failure, zero size, or handover).
    pub(crate) fn invalidate(&mut self) {
        self.valid = false;
        self.revision = 0;
        self.structural_hash = 0;
        self.layout = None;
        self.modal_tag = PresentedModalKind::None;
        self.pane_count = 0;
        self.drawer_layout = None;
        self.context_menu_layout = None;
        self.prompt_fingerprint = None;
    }

    /// Returns the presented pane containing `(col, row)`, if any.
    #[must_use]
    pub(crate) fn pane_at(&self, col: u16, row: u16) -> Option<&PresentedPaneHit> {
        self.panes[..self.pane_count]
            .iter()
            .find(|p| p.pane.contains(col, row))
    }

    /// Computes and stores `structural_hash` across layout, modal tag, and visible pane rows.
    ///
    /// Deliberately excludes selection cursor styling, focus borders, hover highlight,
    /// and off-screen rows below the viewport so cosmetic frames do not churn `revision`.
    pub(crate) fn finalize(
        &mut self,
        width: u16,
        height: u16,
        layout: Option<ViewLayout>,
        modal_tag: PresentedModalKind,
    ) {
        self.valid = width > 0 && height > 0;
        self.width = width;
        self.height = height;
        self.layout = layout;
        self.modal_tag = modal_tag;

        let mut h = FNV_OFFSET;
        fnv_mix_u64(&mut h, u64::from(width));
        fnv_mix_u64(&mut h, u64::from(height));
        fnv_mix_u64(&mut h, modal_tag as u64);
        fnv_mix_u64(&mut h, self.pane_count as u64);
        if let Some(ViewLayout::Split { vertical, .. }) = layout {
            fnv_mix_u64(&mut h, 1 + u64::from(vertical));
        } else {
            fnv_mix_u64(&mut h, 0);
        }
        for pane_hit in &self.panes[..self.pane_count] {
            fnv_mix_u64(&mut h, pane_hit.pane.kind as u64);
            fnv_mix_u64(&mut h, u64::from(pane_hit.pane.x));
            fnv_mix_u64(&mut h, u64::from(pane_hit.pane.y));
            fnv_mix_u64(&mut h, u64::from(pane_hit.pane.width));
            fnv_mix_u64(&mut h, u64::from(pane_hit.pane.height));
            fnv_mix_u64(&mut h, pane_hit.pane_identity);
            fnv_mix_u64(&mut h, pane_hit.scroll_offset as u64);
            fnv_mix_u64(&mut h, pane_hit.col_offset as u64);
            fnv_mix_u64(&mut h, u64::from(pane_hit.file_details_popover_visible));
            fnv_mix_u64(&mut h, pane_hit.row_keys.len() as u64);
            for &rk in &pane_hit.row_keys {
                rk.mix_into(&mut h);
            }
            if pane_hit.pane.kind == ViewKind::Diff {
                let mix_span =
                    |hash: &mut u64, span_opt: Option<crate::diff::paint::PaintedTextSpan>| {
                        match span_opt {
                            None => fnv_mix_u64(hash, 0),
                            Some(span) => {
                                fnv_mix_u64(hash, 1);
                                fnv_mix_u64(hash, u64::from(span.text_start_x));
                                fnv_mix_u64(hash, u64::from(span.text_cols));
                                fnv_mix_u64(hash, u64::from(span.char_start));
                                fnv_mix_u64(hash, u64::from(span.char_end));
                                fnv_mix_u64(hash, u64::from(span.reaches_eol));
                                fnv_mix_u64(hash, u64::from(span.is_continuation));
                            }
                        }
                    };
                for painted in &pane_hit.diff_rows {
                    if let PaintedDiffRow::Document {
                        is_sbs,
                        sbs_sep_x,
                        left_span,
                        right_span,
                        ..
                    } = *painted
                    {
                        fnv_mix_u64(&mut h, u64::from(is_sbs));
                        fnv_mix_u64(&mut h, u64::from(sbs_sep_x));
                        mix_span(&mut h, left_span);
                        mix_span(&mut h, right_span);
                    }
                }
            }
        }
        if let Some(ref drawer) = self.drawer_layout {
            mix_drawer_layout(&mut h, drawer);
        } else {
            fnv_mix_u64(&mut h, 0);
        }
        if let Some(ref cm) = self.context_menu_layout {
            mix_context_menu_layout(&mut h, cm);
        } else {
            fnv_mix_u64(&mut h, 0);
        }
        match self.prompt_fingerprint {
            None => fnv_mix_u64(&mut h, 0),
            Some(fp) => {
                fnv_mix_u64(&mut h, 1);
                fnv_mix_u64(&mut h, fp);
            }
        }
        self.structural_hash = h;
    }
}

fn mix_cell_rect(h: &mut u64, rect: Option<crate::context_menu::CellRect>) {
    match rect {
        None => fnv_mix_u64(h, 0),
        Some(r) => {
            fnv_mix_u64(h, 1);
            fnv_mix_u64(h, u64::from(r.x));
            fnv_mix_u64(h, u64::from(r.y));
            fnv_mix_u64(h, u64::from(r.width));
            fnv_mix_u64(h, u64::from(r.height));
        }
    }
}

fn mix_context_menu_layout(h: &mut u64, cm: &crate::context_menu::ContextMenuLayout) {
    fnv_mix_u64(h, 1);
    fnv_mix_u64(h, cm.menu_id);
    mix_cell_rect(h, Some(cm.rect));
    fnv_mix_u64(h, u64::from(cm.phase_tag));
    fnv_mix_u64(h, cm.first_visible as u64);
    fnv_mix_u64(h, cm.max_visible_rows as u64);
    fnv_mix_u64(h, cm.rows.len() as u64);
    for r in &cm.rows {
        fnv_mix_u64(h, u64::from(r.y));
        fnv_mix_u64(h, r.item_index as u64);
        fnv_mix_u64(h, r.action_id as u64);
        fnv_mix_u64(h, u64::from(r.enabled));
    }
    mix_cell_rect(h, cm.confirm_cancel_rect);
    mix_cell_rect(h, cm.confirm_discard_rect);
    fnv_mix_u64(h, u64::from(cm.confirm_overflowed));
}

fn mix_col_span(h: &mut u64, span: Option<ColSpan>) {
    match span {
        None => fnv_mix_u64(h, 0),
        Some(s) => {
            fnv_mix_u64(h, 1);
            fnv_mix_u64(h, u64::from(s.start));
            fnv_mix_u64(h, u64::from(s.end));
        }
    }
}

fn mix_drawer_layout(h: &mut u64, drawer: &DrawerLayout) {
    fnv_mix_u64(h, 1);
    fnv_mix_u64(h, u64::from(drawer.start_y));
    fnv_mix_u64(h, u64::from(drawer.height));
    fnv_mix_u64(h, u64::from(drawer.width));
    fnv_mix_u64(h, u64::from(drawer.is_compact_fallback));
    fnv_mix_u64(
        h,
        match drawer.mode {
            OptionMenuMode::Browse => 1,
            OptionMenuMode::Search => 2,
            OptionMenuMode::ConfirmResetAll => 3,
        },
    );
    fnv_mix_u64(h, u64::from(drawer.has_notice));
    fnv_mix_u64(h, u64::from(drawer.has_filter));
    fnv_mix_u64(h, drawer.category.map_or(u64::MAX, |c| c as u64));
    fnv_mix_u64(h, drawer.scroll_top as u64);
    fnv_mix_u64(h, u64::from(drawer.tab_row_y.unwrap_or(u16::MAX)));
    fnv_mix_u64(h, drawer.tabs.len() as u64);
    for t in &drawer.tabs {
        fnv_mix_u64(h, u64::from(t.tab));
        mix_col_span(h, Some(t.span));
    }
    mix_col_span(h, drawer.search_bar_span);
    fnv_mix_u64(h, u64::from(drawer.list_start_y));
    fnv_mix_u64(h, u64::from(drawer.list_rows));
    fnv_mix_u64(h, drawer.rows.len() as u64);
    for r in &drawer.rows {
        fnv_mix_u64(h, u64::from(r.y));
        fnv_mix_u64(h, r.item_idx as u64);
        mix_col_span(h, Some(r.label_span));
        mix_col_span(h, r.left_arrow);
        mix_col_span(h, r.value_span);
        mix_col_span(h, r.right_arrow);
    }
    match drawer.scrollbar {
        None => fnv_mix_u64(h, 0),
        Some(sb) => {
            fnv_mix_u64(h, 1);
            fnv_mix_u64(h, u64::from(sb.col));
            fnv_mix_u64(h, u64::from(sb.start_y));
            fnv_mix_u64(h, u64::from(sb.height));
            fnv_mix_u64(h, u64::from(sb.thumb_start));
            fnv_mix_u64(h, u64::from(sb.thumb_size));
            fnv_mix_u64(h, sb.total_items as u64);
            fnv_mix_u64(h, sb.scroll_top as u64);
        }
    }
    fnv_mix_u64(h, u64::from(drawer.footer_y));
    fnv_mix_u64(h, drawer.footer_controls.len() as u64);
    for fc in &drawer.footer_controls {
        fnv_mix_u64(h, fc.control as u64);
        mix_col_span(h, Some(fc.span));
    }
    fnv_mix_u64(h, drawer.compact_item_idx.unwrap_or(usize::MAX) as u64);
    mix_col_span(h, drawer.compact_value_span);
}

/// Computes a focus-independent content identity hash for `kind`.
#[must_use]
pub(crate) fn pane_identity_for_view(app: &AppState, kind: ViewKind) -> u64 {
    let mut h = FNV_OFFSET;
    fnv_mix_u64(&mut h, kind as u64);
    match kind {
        ViewKind::Diff => {
            if let Some(dv) = app.views.diff() {
                fnv_mix_u64(&mut h, dv.document_identity_hash());
            }
        }
        ViewKind::Blob => {
            if let Some(bv) = app.views.blob() {
                fnv_oid(&mut h, bv.commit_oid());
                fnv_oid(&mut h, bv.blob_oid());
                fnv_mix_bytes(&mut h, bv.path().as_bytes());
                fnv_mix_u64(&mut h, u64::from(bv.is_worktree_backed()));
            }
        }
        ViewKind::Blame => {
            if let Some(bl) = app.views.blame() {
                fnv_oid(&mut h, bl.commit_oid());
                fnv_mix_bytes(&mut h, bl.path().as_bytes());
                fnv_mix_u64(&mut h, u64::from(bl.is_loading()));
            }
        }
        ViewKind::Tree => {
            if let Some(t) = app.views.tree() {
                fnv_oid(&mut h, t.commit_oid());
                fnv_mix_bytes(&mut h, t.current_path().as_bytes());
            }
        }
        ViewKind::Grep => {
            if let Some(g) = app.views.grep() {
                fnv_mix_bytes(&mut h, g.pattern().as_bytes());
            }
        }
        ViewKind::Pager => {
            if let Some(p) = app.views.pager() {
                fnv_mix_bytes(&mut h, p.title().as_bytes());
            }
        }
        ViewKind::Main
        | ViewKind::Status
        | ViewKind::Help
        | ViewKind::Refs
        | ViewKind::Stash
        | ViewKind::Reflog
        | ViewKind::Log => {}
    }
    h
}

/// Resolves the live semantic [`RowIdentity`] for a non-Diff view's logical row index.
#[must_use]
pub(crate) fn live_row_identity(app: &AppState, kind: ViewKind, logical_row: usize) -> RowIdentity {
    match kind {
        ViewKind::Main => {
            let Some(m) = app.views.main() else {
                return RowIdentity::Inert;
            };
            match m.row(logical_row) {
                Some(MainRow::Changes(c)) => RowIdentity::MainChanges(c.kind),
                Some(MainRow::Commit(c)) => RowIdentity::MainCommit(c.id),
                None => RowIdentity::Inert,
            }
        }
        ViewKind::Status => {
            let Some(s) = app.views.status() else {
                return RowIdentity::Inert;
            };
            match s.row_at(logical_row) {
                Some(StatusRow::Header { section, .. }) => RowIdentity::StatusHeader(*section),
                Some(StatusRow::Item(it)) => {
                    let mut h = FNV_OFFSET;
                    fnv_mix_bytes(&mut h, it.raw_path_bytes());
                    if let Some(old) = it.os_old_path() {
                        fnv_mix_bytes(&mut h, old.as_encoded_bytes());
                    }
                    RowIdentity::StatusItem {
                        section: it.section,
                        path_hash: h,
                        status_code: it.status_code,
                    }
                }
                Some(StatusRow::Empty | StatusRow::CleanNotice) | None => RowIdentity::Inert,
            }
        }
        ViewKind::Diff => {
            let Some(dv) = app.views.diff() else {
                return RowIdentity::Inert;
            };
            let is_fallback = dv.is_in_fallback_mode();
            let Some(anchor_hash) = dv.row_anchor_hash(logical_row, is_fallback) else {
                return RowIdentity::Inert;
            };
            RowIdentity::DiffRow {
                row: logical_row,
                is_fallback,
                anchor_hash,
            }
        }
        ViewKind::Tree => {
            let Some(t) = app.views.tree() else {
                return RowIdentity::Inert;
            };
            match t.row_at(logical_row) {
                Some(TreeRow::ParentDir) => RowIdentity::TreeRow {
                    is_parent: true,
                    oid: ObjectId::null(t.commit_oid().kind()),
                    path_hash: 0,
                },
                Some(TreeRow::Entry(e)) => RowIdentity::TreeRow {
                    is_parent: false,
                    oid: e.oid,
                    path_hash: fnv_bytes(e.raw_path_bytes()),
                },
                None => RowIdentity::Inert,
            }
        }
        ViewKind::Blob => {
            let Some(b) = app.views.blob() else {
                return RowIdentity::Inert;
            };
            if b.is_binary() || logical_row >= b.line_count() {
                return RowIdentity::Inert;
            }
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, b.blob_oid());
            fnv_mix_bounded_bytes(
                &mut h,
                b.raw_lines().get(logical_row).unwrap_or("").as_bytes(),
            );
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Blame => {
            let Some(bl) = app.views.blame() else {
                return RowIdentity::Inert;
            };
            if bl.is_binary() {
                return RowIdentity::Inert;
            }
            let Some(l) = bl.lines().get(logical_row) else {
                return RowIdentity::Inert;
            };
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, l.commit_id);
            fnv_mix_u64(&mut h, l.line_number as u64);
            fnv_mix_bounded_bytes(&mut h, l.content.as_bytes());
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Log => {
            let Some(lv) = app.views.log() else {
                return RowIdentity::Inert;
            };
            let Some(l) = lv.line_at(logical_row) else {
                return RowIdentity::Inert;
            };
            if matches!(l.kind, LogLineKind::Empty) {
                return RowIdentity::Inert;
            }
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, l.commit_id);
            fnv_mix_bounded_bytes(&mut h, l.raw_text.as_bytes());
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Refs => {
            let Some(rv) = app.views.refs() else {
                return RowIdentity::Inert;
            };
            let Some(r) = rv.entry_at(logical_row) else {
                return RowIdentity::Inert;
            };
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, r.commit_id);
            fnv_mix_bytes(&mut h, r.name.as_bytes());
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Stash => {
            let Some(sv) = app.views.stash() else {
                return RowIdentity::Inert;
            };
            let Some(s) = sv.entry_at(logical_row) else {
                return RowIdentity::Inert;
            };
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, s.commit_id);
            fnv_mix_bytes(&mut h, s.summary.as_bytes());
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Reflog => {
            let Some(rv) = app.views.reflog() else {
                return RowIdentity::Inert;
            };
            let Some(e) = rv.entry_at(logical_row) else {
                return RowIdentity::Inert;
            };
            let mut h = FNV_OFFSET;
            fnv_oid(&mut h, e.new_id);
            fnv_mix_u64(&mut h, e.index as u64);
            fnv_mix_bytes(&mut h, e.message.as_bytes());
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: h,
            }
        }
        ViewKind::Grep => {
            let Some(gv) = app.views.grep() else {
                return RowIdentity::Inert;
            };
            let Some(m) = gv.match_at(logical_row) else {
                return RowIdentity::Inert;
            };
            RowIdentity::GrepMatch {
                path_hash: fnv_bytes(m.raw_path_bytes()),
                line_num: m.line_num,
            }
        }
        ViewKind::Pager => {
            let Some(pv) = app.views.pager() else {
                return RowIdentity::Inert;
            };
            let Some(line) = pv.line_at(logical_row) else {
                return RowIdentity::Inert;
            };
            RowIdentity::Indexed {
                index: logical_row,
                key_hash: fnv_bounded_bytes(line.as_bytes()),
            }
        }
        ViewKind::Help => {
            let Some(hv) = app.views.help() else {
                return RowIdentity::Inert;
            };
            match hv.rows().get(logical_row) {
                Some(HelpRow::Section(s)) => RowIdentity::Indexed {
                    index: logical_row,
                    key_hash: fnv_bytes(s.as_bytes()),
                },
                Some(HelpRow::Binding {
                    key,
                    action,
                    description,
                }) => {
                    let mut h = FNV_OFFSET;
                    fnv_mix_bytes(&mut h, key.as_bytes());
                    fnv_mix_bytes(&mut h, action.as_bytes());
                    fnv_mix_bytes(&mut h, description.as_bytes());
                    RowIdentity::Indexed {
                        index: logical_row,
                        key_hash: h,
                    }
                }
                Some(HelpRow::Blank) | None => RowIdentity::Inert,
            }
        }
    }
}

/// Records visible body row identities into `slot` during pane rendering (reusing buffer capacity).
pub(crate) fn record_pane_hits(
    app: &AppState,
    pane: &PaneLayout,
    diff_rows: &[PaintedDiffRow],
    slot: &mut PresentedPaneHit,
    file_details_popover_visible: bool,
) {
    slot.pane = *pane;
    slot.pane_identity = pane_identity_for_view(app, pane.kind);
    slot.file_details_popover_visible = file_details_popover_visible;
    slot.row_keys.clear();
    slot.diff_rows.clear();

    let visible_height = pane.visible_height();
    slot.row_keys.reserve(visible_height);

    let Some(view) = app.view_ref(pane.kind) else {
        slot.scroll_offset = 0;
        slot.col_offset = 0;
        return;
    };
    slot.scroll_offset = view.scroll_offset();
    slot.col_offset = view.col_offset();

    if pane.kind == ViewKind::Diff {
        slot.diff_rows.reserve(diff_rows.len());
        slot.diff_rows.extend_from_slice(diff_rows);
        if let Some(dv) = app.views.diff() {
            for painted in diff_rows {
                let id = match *painted {
                    PaintedDiffRow::Empty => RowIdentity::Inert,
                    PaintedDiffRow::Sticky {
                        file_idx,
                        is_fallback,
                    } => RowIdentity::DiffSticky {
                        file_idx,
                        is_fallback,
                    },
                    PaintedDiffRow::Document {
                        row, is_fallback, ..
                    } => dv.row_anchor_hash(row, is_fallback).map_or(
                        RowIdentity::Inert,
                        |anchor_hash| RowIdentity::DiffRow {
                            row,
                            is_fallback,
                            anchor_hash,
                        },
                    ),
                };
                slot.row_keys.push(id);
            }
        }
    } else {
        let top = view.scroll_offset();
        for screen_row in 0..visible_height {
            let logical = top.saturating_add(screen_row);
            let id = if view.is_row_selectable(logical) {
                live_row_identity(app, pane.kind, logical)
            } else {
                RowIdentity::Inert
            };
            slot.row_keys.push(id);
        }
    }
}

/// Target remembered across a left-click pair for double-click detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClickTarget {
    /// Body row with its semantic identity at click time.
    Body(RowIdentity),
    /// Pane title bar (`local_y == 0`) for split maximize/restore double-click.
    TitleBar,
}

/// Pending first click tracked for 400 ms double-click pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LastLeftClick {
    /// Pane targeted by the first press.
    pub pane_kind: ViewKind,
    /// Semantic target addressed by the first press.
    pub target: ClickTarget,
    /// Zero-based screen column of the first press.
    pub col: u16,
    /// Zero-based screen row of the first press.
    pub row: u16,
    /// Monotonic read timestamp of the first press.
    pub pressed_at: Instant,
    /// `true` once the matching left release arrived without intervening drag/cancel.
    pub released: bool,
}

/// Returns `true` if `kind` defines an `Action::Enter` drill-down behavior on double-click.
#[inline]
const fn supports_body_double_click_enter(kind: ViewKind) -> bool {
    matches!(
        kind,
        ViewKind::Main
            | ViewKind::Status
            | ViewKind::Diff
            | ViewKind::Tree
            | ViewKind::Blame
            | ViewKind::Log
            | ViewKind::Refs
            | ViewKind::Reflog
            | ViewKind::Stash
            | ViewKind::Grep
    )
}

/// Returns `true` if `pane_kind` is an owned split child whose displayed target lags behind
/// its owner's current selection (e.g. debounced diff or async blob preview in flight).
#[must_use]
fn child_preview_is_stale(app: &AppState, pane_kind: ViewKind) -> bool {
    let Some((owner, child)) = app.split_views() else {
        return false;
    };
    if child != pane_kind {
        return false;
    }
    match child {
        ViewKind::Diff => {
            if app.tasks.pending_diff_target.is_some()
                || app
                    .tasks
                    .in_flight_diff_request_id
                    .is_some_and(|id| app.tasks.diff_task.is_current(id))
            {
                return true;
            }
            let Some(dv) = app.views.diff() else {
                return true;
            };
            if app.views.is_maximized() {
                return false;
            }
            match owner {
                ViewKind::Main => match main_selection(app) {
                    (Some(kind), _) => {
                        dv.status_item().is_some()
                            || dv.diff().synthetic_kind.as_ref()
                                != Some(&kind.to_synthetic_diff_kind())
                            || (kind == ChangesKind::Unstaged && dv.excludes_unmerged())
                            || (kind == ChangesKind::Untracked
                                && dv.untracked_dir_prefix().is_some())
                    }
                    (None, Some(oid)) => dv.status_item().is_some() || dv.commit_id() != oid,
                    (None, None) => false,
                },
                ViewKind::Status => {
                    let Some(sv) = app.views.status() else {
                        return true;
                    };
                    if let Some(item) = sv.selected_item() {
                        if crate::view::StatusView::is_collapsed_untracked_dir(item) {
                            dv.untracked_dir_prefix() != Some(item.raw_path_bytes())
                        } else {
                            dv.status_item() != Some(item)
                        }
                    } else {
                        false
                    }
                }
                ViewKind::Refs
                | ViewKind::Stash
                | ViewKind::Reflog
                | ViewKind::Blame
                | ViewKind::Log => app
                    .view_ref(owner)
                    .and_then(View::selected_commit_id)
                    .is_some_and(|oid| dv.commit_id() != oid),
                _ => false,
            }
        }
        ViewKind::Blob => {
            if app.tasks.blob_preview.running_request_id.is_some()
                || app.tasks.blob_preview.pending_intent.is_some()
            {
                return true;
            }
            let Some(bv) = app.views.blob() else {
                return true;
            };
            if app.views.is_maximized() {
                return false;
            }
            match owner {
                ViewKind::Tree => app.views.tree().is_some_and(|t| match t.selected_row() {
                    Some(TreeRow::Entry(e)) if !e.is_dir() => {
                        bv.commit_oid() != t.commit_oid()
                            || bv.blob_oid() != e.oid
                            || e.exact_utf8_path() != Some(bv.path())
                    }
                    _ => false,
                }),
                ViewKind::Grep => app
                    .views
                    .grep()
                    .and_then(crate::view::GrepView::selected_match)
                    .is_some_and(|m| m.exact_utf8_path() != Some(bv.path())),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Switches focus to `target_kind` ONLY when it is the other visible half of an owned split pair.
///
/// Reuses [`crate::app::ViewManager::cycle_next`] and never calls `focus_only()`.
/// Returns `true` if focus actually changed.
fn focus_split_pane_if_other(app: &mut AppState, target_kind: ViewKind) -> bool {
    if app.views.is_maximized() || app.active_view() == Some(target_kind) {
        return false;
    }
    let Some((primary, secondary)) = app.split_views() else {
        return false;
    };
    if target_kind != primary && target_kind != secondary {
        return false;
    }
    if app.views.cycle_next() {
        app.ui.clear_pending_keymap();
        true
    } else {
        false
    }
}

/// Checks whether a second left click matches `prev` (including sticky header → file header).
fn matches_double_click(
    app: &AppState,
    prev: &LastLeftClick,
    pane_kind: ViewKind,
    target: ClickTarget,
    col: u16,
    row: u16,
    observed_at: Instant,
) -> bool {
    if !prev.released || prev.pane_kind != pane_kind || prev.row != row {
        return false;
    }
    if col.abs_diff(prev.col) > 1 {
        return false;
    }
    if observed_at.saturating_duration_since(prev.pressed_at) > DOUBLE_CLICK_INTERVAL {
        return false;
    }
    if prev.target == target {
        return true;
    }
    // Special case: first click hit a DiffView sticky header (jumping to file_idx's header);
    // second click folds ONLY if the exposed row at that cell is still file_idx's actual header.
    if pane_kind == ViewKind::Diff
        && let ClickTarget::Body(RowIdentity::DiffSticky {
            file_idx,
            is_fallback: prev_fb,
        }) = prev.target
        && let ClickTarget::Body(RowIdentity::DiffRow {
            row: doc_row,
            is_fallback: target_fb,
            ..
        }) = target
        && prev_fb == target_fb
    {
        return app.views.diff().and_then(|dv| dv.file_header_row(file_idx)) == Some(doc_row);
    }
    false
}

/// Zero-allocation snapshot of the presented pane hit metadata needed by a single click at `(col, row)`.
#[derive(Clone, Copy)]
struct PaneClickSnapshot {
    valid: bool,
    width: u16,
    height: u16,
    revision: u64,
    modal_tag: PresentedModalKind,
    layout: Option<ViewLayout>,
    file_details_popover_visible: bool,
    pane_hit: Option<(PaneLayout, u64, usize, RowIdentity)>,
    painted_diff_row: Option<PaintedDiffRow>,
}

/// Extracts only the `Copy` fields needed to resolve a pane click without cloning `PresentedHitMap`.
fn snapshot_pane_click(app: &AppState, col: u16, row: u16) -> PaneClickSnapshot {
    let renderer = app.ui.renderer.borrow();
    let hits = renderer.presented_hits();
    let file_details_popover_visible = hits.panes[..hits.pane_count]
        .iter()
        .any(|p| p.pane.kind == ViewKind::Diff && p.file_details_popover_visible);
    let mut painted_diff_row = None;
    let pane_hit = hits.pane_at(col, row).map(|ph| {
        let local_y = usize::from(row.saturating_sub(ph.pane.y));
        let presented_row = if local_y >= 1 {
            if ph.pane.kind == ViewKind::Diff {
                painted_diff_row = ph.diff_rows.get(local_y - 1).copied();
            }
            ph.row_keys
                .get(local_y - 1)
                .copied()
                .unwrap_or(RowIdentity::Inert)
        } else {
            RowIdentity::Inert
        };
        (ph.pane, ph.pane_identity, ph.scroll_offset, presented_row)
    });
    PaneClickSnapshot {
        valid: hits.valid,
        width: hits.width,
        height: hits.height,
        revision: hits.revision,
        modal_tag: hits.modal_tag,
        layout: hits.layout,
        file_details_popover_visible,
        pane_hit,
        painted_diff_row,
    }
}

/// Returns `(first_doc_row, last_doc_row)` visible in the painted `DiffView` pane matching `is_fallback`.
fn presented_diff_visible_doc_bounds(
    app: &AppState,
    expected_fallback: bool,
) -> (Option<usize>, Option<usize>) {
    let renderer = app.ui.renderer.borrow();
    let hits = renderer.presented_hits();
    if !hits.valid {
        return (None, None);
    }
    let Some(pane) = hits.panes[..hits.pane_count]
        .iter()
        .find(|p| p.pane.kind == ViewKind::Diff)
    else {
        return (None, None);
    };
    let mut first = None;
    let mut last = None;
    for r in &pane.diff_rows {
        if let PaintedDiffRow::Document {
            row, is_fallback, ..
        } = *r
            && is_fallback == expected_fallback
        {
            if first.is_none() {
                first = Some(row);
            }
            last = Some(row);
        }
    }
    (first, last)
}

/// Snaps an absolute pointer axis coordinate into a valid [`SplitSize`], preserving
/// the starting unit (`Percent` vs `Cells`), returning `(candidate_size, guide_pos, secondary_cells)`.
pub(crate) fn snap_split_size(
    avail: u16,
    pointer_axis: u16,
    min_pane: u16,
    initial_size: SplitSize,
) -> Option<(SplitSize, u16, u16)> {
    if avail < min_pane.saturating_mul(2) {
        return None;
    }
    let max_secondary = avail.saturating_sub(min_pane);
    let target_sec = avail
        .saturating_sub(pointer_axis)
        .clamp(min_pane, max_secondary);

    let candidate = match initial_size {
        SplitSize::Cells(_) => SplitSize::Cells(target_sec),
        SplitSize::Percent(old_pct) => {
            let old_sec = compute_split_secondary(avail, SplitSize::Percent(old_pct), min_pane);
            if target_sec == old_sec {
                SplitSize::Percent(old_pct)
            } else {
                let mut best_pct = old_pct;
                let mut best_dist = old_sec.abs_diff(target_sec);
                let mut best_ratio_err = usize::MAX;
                let mut best_delta = 0u8;
                let target_scaled = usize::from(target_sec).saturating_mul(100);
                for pct in 1u8..=100u8 {
                    let sec = compute_split_secondary(avail, SplitSize::Percent(pct), min_pane);
                    let dist = sec.abs_diff(target_sec);
                    let ratio_err = usize::from(avail)
                        .saturating_mul(usize::from(pct))
                        .abs_diff(target_scaled);
                    let delta = pct.abs_diff(old_pct);
                    if (dist, ratio_err, delta) < (best_dist, best_ratio_err, best_delta) {
                        best_pct = pct;
                        best_dist = dist;
                        best_ratio_err = ratio_err;
                        best_delta = delta;
                    }
                }
                let best_sec =
                    compute_split_secondary(avail, SplitSize::Percent(best_pct), min_pane);
                if best_sec == old_sec {
                    SplitSize::Percent(old_pct)
                } else {
                    SplitSize::Percent(best_pct)
                }
            }
        }
    };

    let actual_sec = compute_split_secondary(avail, candidate, min_pane);
    let guide_pos = avail.saturating_sub(actual_sec);
    Some((candidate, guide_pos, actual_sec))
}

/// Validates that the live split layout still matches an active [`DividerDragState`].
fn live_split_matches_drag(
    app: &AppState,
    drag: DividerDragState,
    width: u16,
    height: u16,
) -> Option<(PaneLayout, PaneLayout)> {
    if drag.term_width != width || drag.term_height != height {
        return None;
    }
    let Some(ViewLayout::Split {
        primary,
        secondary,
        vertical,
    }) = app.view_layout(width, height)
    else {
        return None;
    };
    let expected_vertical = drag.axis == SplitDragAxis::Vertical;
    if vertical != expected_vertical
        || primary.kind != drag.primary_kind
        || secondary.kind != drag.secondary_kind
    {
        return None;
    }
    Some((primary, secondary))
}

/// Central mouse event router invoked by [`super::handle_event_outcome_impl`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn handle_mouse_event(
    mouse: MouseEvent,
    observed_at: Instant,
    count: u8,
    drag_bounds: Option<DragRunBounds>,
    expected_epoch: Option<u64>,
    hit_revision: Option<u64>,
    app: &mut AppState,
    visible_height: usize,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    if !app.config.options.mouse {
        return EventOutcome::IGNORED;
    }
    if let Some(pkt_epoch) = expected_epoch
        && pkt_epoch != app.ui.mouse.capture_epoch
    {
        return EventOutcome::IGNORED;
    }
    if let Some((w, h)) = dimensions
        && (w == 0 || h == 0 || mouse.column >= w || mouse.row >= h)
    {
        return EventOutcome::IGNORED;
    }
    if app.modal.is_some() {
        app.ui.mouse.divider_drag = None;
        if app
            .ui
            .mouse
            .diff_selection_drag
            .take()
            .is_some_and(|d| d.moved)
            && let Some(dv) = app.views.diff_mut()
        {
            dv.clear_code_selection();
        }
        return handle_modal_mouse_event(
            mouse,
            observed_at,
            count,
            hit_revision,
            app,
            visible_height,
            dimensions,
        );
    }

    match mouse.kind {
        MouseEventKind::ScrollUp
        | MouseEventKind::ScrollDown
        | MouseEventKind::ScrollLeft
        | MouseEventKind::ScrollRight => {
            handle_wheel_event(mouse, count, app, visible_height, dimensions)
        }
        MouseEventKind::Down(MouseButton::Left) => {
            let had_guide = app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis);
            let had_sel_drag = app.ui.mouse.diff_selection_drag.is_some_and(|d| d.moved);
            app.ui.mouse.divider_drag = None;
            app.ui.mouse.diff_selection_drag = None;
            if !mouse.modifiers.is_empty() && mouse.modifiers != KeyModifiers::SHIFT {
                let cleared_sel = had_sel_drag
                    && app
                        .views
                        .diff_mut()
                        .is_some_and(crate::view::DiffView::clear_code_selection);
                return if had_guide || cleared_sel {
                    EventOutcome::immediate(Flow::Continue)
                } else {
                    EventOutcome::IGNORED
                };
            }
            let outcome = handle_left_down(mouse, observed_at, hit_revision, app, dimensions);
            if outcome.repaint == Repaint::None && (had_guide || had_sel_drag) {
                if had_sel_drag && let Some(dv) = app.views.diff_mut() {
                    dv.clear_code_selection();
                }
                EventOutcome::immediate(outcome.flow)
            } else {
                outcome
            }
        }
        MouseEventKind::Down(MouseButton::Right) => {
            if let Some(drag) = app.ui.mouse.divider_drag.take() {
                app.ui.mouse.last_left_click = None;
                return if drag.moved_axis {
                    EventOutcome::immediate(Flow::Continue)
                } else {
                    EventOutcome::IGNORED
                };
            }
            if let Some(drag) = app.ui.mouse.diff_selection_drag.take() {
                app.ui.mouse.last_left_click = None;
                let cleared = drag.moved
                    && app
                        .views
                        .diff_mut()
                        .is_some_and(crate::view::DiffView::clear_code_selection);
                return if cleared {
                    EventOutcome::immediate(Flow::Continue)
                } else {
                    EventOutcome::IGNORED
                };
            }
            if !mouse.modifiers.is_empty() {
                return EventOutcome::IGNORED;
            }
            handle_right_down(mouse, hit_revision, app, dimensions)
        }
        MouseEventKind::Drag(MouseButton::Left) => {
            handle_left_drag(mouse, drag_bounds, app, dimensions)
        }
        MouseEventKind::Up(MouseButton::Left) => handle_left_up(mouse, app, dimensions),
        MouseEventKind::Drag(_) => {
            app.ui.mouse.last_left_click = None;
            EventOutcome::IGNORED
        }
        _ => EventOutcome::IGNORED,
    }
}

/// Resolves a pointer coordinate `(col, row)` inside `drag.pane` against the presented `DiffView`
/// painted rows, returning `Some(point)` when a valid document endpoint can be computed.
fn resolve_diff_drag_point_in_body(
    app: &AppState,
    drag: &DiffSelectionDrag,
    col: u16,
    row: u16,
) -> Option<DiffSelectionPoint> {
    let body_top = drag.pane.y.saturating_add(1);
    let body_bottom_excl = drag
        .pane
        .y
        .saturating_add(drag.pane.height.saturating_sub(1));
    if row < body_top || row >= body_bottom_excl {
        return None;
    }
    let dv = app.views.diff()?;
    let doc_len = dv.selection_doc_len(drag.selection.is_fallback);
    let max_row = doc_len.saturating_sub(1);
    let body_idx = usize::from(row - body_top);
    let local_x = if col < drag.pane.x {
        0
    } else {
        col.saturating_sub(drag.pane.x).min(drag.pane.width)
    };
    let presented_row = {
        let renderer = app.ui.renderer.borrow();
        let hits = renderer.presented_hits();
        if !hits.valid {
            return None;
        }
        let pane_hit = hits.panes[..hits.pane_count]
            .iter()
            .find(|p| p.pane.kind == ViewKind::Diff)?;
        // If wheel-scroll or edge auto-scroll mutated the DiffView viewport since the last
        // presented frame, do NOT resolve against stale pre-scroll painted rows (which would
        // snap `drag.selection.active` back to the pre-scroll row before paced repaint).
        if pane_hit.scroll_offset != dv.scroll_offset() || pane_hit.col_offset != dv.col_offset() {
            return None;
        }
        pane_hit.diff_rows.get(body_idx).copied()
    };
    match presented_row {
        Some(p @ PaintedDiffRow::Document { is_fallback, .. })
            if is_fallback == drag.selection.is_fallback =>
        {
            dv.resolve_selection_point_from_painted(
                p,
                local_x,
                Some(drag.selection.side),
                &app.config.options,
            )
            .map(|(_, _, _, pt)| pt)
        }
        Some(PaintedDiffRow::Empty) => Some(DiffSelectionPoint {
            row: max_row,
            char_start: 0,
            char_end: 0,
            past_eol: true,
        }),
        Some(PaintedDiffRow::Sticky { .. }) => {
            let (first_vis, _) = presented_diff_visible_doc_bounds(app, drag.selection.is_fallback);
            first_vis.map(|r| DiffSelectionPoint {
                row: r.saturating_sub(1),
                char_start: 0,
                char_end: 0,
                past_eol: false,
            })
        }
        _ => None,
    }
}

/// Constructs a synthetic drag endpoint for wheel-scroll or edge auto-scroll so reversing
/// scroll direction without crossing `anchor.row` never excludes `target_row` or flips direction,
/// while preserving caller-specific semantics when `target_row == anchor.row`.
#[inline]
const fn synthetic_scroll_selection_point(
    anchor: DiffSelectionPoint,
    target_row: usize,
    on_anchor_row: DiffSelectionPoint,
) -> DiffSelectionPoint {
    if target_row > anchor.row {
        DiffSelectionPoint {
            row: target_row,
            char_start: 0,
            char_end: 0,
            past_eol: true,
        }
    } else if target_row < anchor.row {
        DiffSelectionPoint {
            row: target_row,
            char_start: 0,
            char_end: 0,
            past_eol: false,
        }
    } else {
        on_anchor_row
    }
}

/// Handles a Left Drag packet while a `DiffView` code-selection drag is armed.
fn handle_diff_selection_drag(
    mouse: MouseEvent,
    drag_bounds: Option<DragRunBounds>,
    mut drag: DiffSelectionDrag,
    app: &mut AppState,
) -> EventOutcome {
    let Some(doc_len) = app.views.diff().and_then(|dv| {
        (dv.document_identity_hash() == drag.selection.doc_identity)
            .then_some(dv.selection_doc_len(drag.selection.is_fallback))
    }) else {
        let was_moved = drag.moved;
        app.ui.mouse.diff_selection_drag = None;
        return if was_moved {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    };

    let excursed = mouse.column != drag.start_col
        || mouse.row != drag.start_row
        || drag_bounds.is_some_and(|b| b.left_cell(drag.start_col, drag.start_row));
    if !drag.moved && !excursed {
        return EventOutcome::IGNORED;
    }

    let body_top = drag.pane.y.saturating_add(1);
    let body_bottom_excl = drag
        .pane
        .y
        .saturating_add(drag.pane.height.saturating_sub(1));
    let pane_vis = drag.pane.visible_height();
    let max_row = doc_len.saturating_sub(1);
    let mut scrolled = false;

    let new_active = if mouse.row < body_top {
        let (first_vis, _) = presented_diff_visible_doc_bounds(app, drag.selection.is_fallback);
        let before_scroll = app.views.diff().map(crate::view::DiffView::scroll_offset);
        scroll_view_up(app, ViewKind::Diff, 1, pane_vis);
        let after_scroll = app.views.diff().map(crate::view::DiffView::scroll_offset);
        scrolled = before_scroll != after_scroll;
        let target_row = first_vis
            .unwrap_or(drag.selection.active.row)
            .min(drag.selection.active.row)
            .saturating_sub(usize::from(scrolled));
        synthetic_scroll_selection_point(
            drag.selection.anchor,
            target_row,
            DiffSelectionPoint {
                row: target_row,
                char_start: 0,
                char_end: 0,
                past_eol: false,
            },
        )
    } else if mouse.row >= body_bottom_excl {
        let (_, last_vis) = presented_diff_visible_doc_bounds(app, drag.selection.is_fallback);
        let before_scroll = app.views.diff().map(crate::view::DiffView::scroll_offset);
        scroll_view_down(app, ViewKind::Diff, 1, pane_vis);
        let after_scroll = app.views.diff().map(crate::view::DiffView::scroll_offset);
        scrolled = before_scroll != after_scroll;
        let base_row = last_vis
            .unwrap_or(drag.selection.active.row)
            .max(drag.selection.active.row);
        let target_row = base_row.saturating_add(usize::from(scrolled)).min(max_row);
        synthetic_scroll_selection_point(
            drag.selection.anchor,
            target_row,
            DiffSelectionPoint {
                row: target_row,
                char_start: 0,
                char_end: 0,
                past_eol: true,
            },
        )
    } else {
        resolve_diff_drag_point_in_body(app, &drag, mouse.column, mouse.row)
            .unwrap_or(drag.selection.active)
    };

    let changed = !drag.moved || scrolled || new_active != drag.selection.active;
    drag.moved = true;
    drag.selection.active = new_active;
    let selection = drag.selection;
    app.ui.mouse.diff_selection_drag = Some(drag);
    app.ui.mouse.last_left_click = None;
    if let Some(dv) = app.views.diff_mut() {
        dv.set_code_selection(Some(selection));
    }

    if changed {
        EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Paced,
            counts_as_navigation: false,
        }
    } else {
        EventOutcome::IGNORED
    }
}

/// Handles a Left Drag packet while a split-divider or diff code-selection drag is armed.
fn handle_left_drag(
    mouse: MouseEvent,
    drag_bounds: Option<DragRunBounds>,
    app: &mut AppState,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    let Some(mut drag) = app.ui.mouse.divider_drag else {
        if let Some(sel_drag) = app.ui.mouse.diff_selection_drag {
            return handle_diff_selection_drag(mouse, drag_bounds, sel_drag, app);
        }
        app.ui.mouse.last_left_click = None;
        return EventOutcome::IGNORED;
    };
    let Some((w, h)) = dimensions else {
        let had_guide = drag.moved_axis;
        app.ui.mouse.divider_drag = None;
        return if had_guide {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    };
    if live_split_matches_drag(app, drag, w, h).is_none() {
        let had_guide = drag.moved_axis;
        app.ui.mouse.divider_drag = None;
        return if had_guide {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    }

    let (avail, pointer_axis, min_pane, excursed) = match drag.axis {
        SplitDragAxis::Vertical => {
            let excursed = mouse.column != drag.origin_divider_pos
                || drag_bounds.is_some_and(|b| {
                    b.min_col != drag.origin_divider_pos || b.max_col != drag.origin_divider_pos
                });
            (
                w.saturating_sub(1),
                mouse.column,
                VSPLIT_MIN_PANE_WIDTH,
                excursed,
            )
        }
        SplitDragAxis::Horizontal => {
            let excursed = mouse.row != drag.origin_divider_pos
                || drag_bounds.is_some_and(|b| {
                    b.min_row != drag.origin_divider_pos || b.max_row != drag.origin_divider_pos
                });
            (h, mouse.row, HSPLIT_MIN_PANE_HEIGHT, excursed)
        }
    };

    if !excursed && !drag.moved_axis {
        // Sideways horizontal drag along the stacked lower title bar still cancels any
        // pending title double-click pair so a slip never triggers maximize on release.
        if drag.axis == SplitDragAxis::Horizontal
            && (mouse.column.abs_diff(drag.start_col) > 1
                || drag_bounds.is_some_and(|b| {
                    b.min_col.abs_diff(drag.start_col) > 1 || b.max_col.abs_diff(drag.start_col) > 1
                }))
        {
            app.ui.mouse.last_left_click = None;
        }
        return EventOutcome::IGNORED;
    }

    let Some((candidate_size, guide_pos, guide_secondary_cells)) =
        snap_split_size(avail, pointer_axis, min_pane, drag.initial_size)
    else {
        let had_guide = drag.moved_axis;
        app.ui.mouse.divider_drag = None;
        return if had_guide {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    };

    let changed = !drag.moved_axis
        || drag.guide_pos != guide_pos
        || drag.candidate_size != candidate_size
        || drag.guide_secondary_cells != guide_secondary_cells;

    drag.moved_axis = true;
    drag.candidate_size = candidate_size;
    drag.guide_pos = guide_pos;
    drag.guide_secondary_cells = guide_secondary_cells;
    app.ui.mouse.divider_drag = Some(drag);
    // An actual drag breaks any pending title double-click pair.
    app.ui.mouse.last_left_click = None;

    if changed {
        EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Paced,
            counts_as_navigation: false,
        }
    } else {
        EventOutcome::IGNORED
    }
}

/// Handles Left Up: finishes an active split-divider drag (or unmoved stacked title click)
/// or marks a pending body/title left click as released.
fn handle_left_up(
    mouse: MouseEvent,
    app: &mut AppState,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    if let Some(drag) = app.ui.mouse.divider_drag.take() {
        let Some((w, h)) = dimensions else {
            return if drag.moved_axis {
                EventOutcome::immediate(Flow::Continue)
            } else {
                EventOutcome::IGNORED
            };
        };
        let Some((_primary, secondary)) = live_split_matches_drag(app, drag, w, h) else {
            return if drag.moved_axis {
                EventOutcome::immediate(Flow::Continue)
            } else {
                EventOutcome::IGNORED
            };
        };

        let (avail, pointer_axis, min_pane) = match drag.axis {
            SplitDragAxis::Vertical => (w.saturating_sub(1), mouse.column, VSPLIT_MIN_PANE_WIDTH),
            SplitDragAxis::Horizontal => (h, mouse.row, HSPLIT_MIN_PANE_HEIGHT),
        };

        let moved_on_release = drag.moved_axis || pointer_axis != drag.origin_divider_pos;
        if !moved_on_release {
            // Unmoved stacked lower title-bar press/release acts as a normal title click/double-click
            // only if the pointer did not drag sideways across the bar.
            if drag.axis == SplitDragAxis::Horizontal
                && mouse.row == drag.start_row
                && mouse.column.abs_diff(drag.start_col) <= 1
            {
                let pane_kind = secondary.kind;
                let pane_height = secondary.visible_height();
                let focus_changed = focus_split_pane_if_other(app, pane_kind);
                let target = ClickTarget::TitleBar;
                let is_dbl = app.ui.mouse.last_left_click.as_ref().is_some_and(|prev| {
                    matches_double_click(
                        app,
                        prev,
                        pane_kind,
                        target,
                        drag.start_col,
                        drag.start_row,
                        drag.pressed_at,
                    )
                });
                if is_dbl && app.split_views().is_some() {
                    app.ui.mouse.last_left_click = None;
                    let flow = execute_action(app, &Action::Maximize, pane_height);
                    return EventOutcome::immediate(flow);
                }
                app.ui.mouse.last_left_click = Some(LastLeftClick {
                    pane_kind,
                    target,
                    col: drag.start_col,
                    row: drag.start_row,
                    pressed_at: drag.pressed_at,
                    released: true,
                });
                return if focus_changed {
                    EventOutcome::immediate(Flow::Continue)
                } else {
                    EventOutcome::IGNORED
                };
            }
            return EventOutcome::IGNORED;
        }

        // Actual drag (including out-and-back): suppress title click/double-click.
        app.ui.mouse.last_left_click = None;
        let Some((final_size, final_guide_pos, _)) =
            snap_split_size(avail, pointer_axis, min_pane, drag.initial_size)
        else {
            return EventOutcome::immediate(Flow::Continue);
        };

        // Apply only if the final snapped divider actually lands on a different position
        // or effective size; returning to the origin suppresses layout mutation and rebuilds.
        if final_guide_pos != drag.origin_divider_pos && final_size != drag.initial_size {
            match drag.axis {
                SplitDragAxis::Vertical => {
                    app.ui.mouse.session_split_width = Some(final_size);
                }
                SplitDragAxis::Horizontal => {
                    app.ui.mouse.session_split_height = Some(final_size);
                }
            }
            app.reconcile_split_viewports();
        }
        return EventOutcome::immediate(Flow::Continue);
    }

    if let Some(mut drag) = app.ui.mouse.diff_selection_drag.take() {
        let fast_flick = !drag.moved
            && (mouse.row != drag.start_row || mouse.column.abs_diff(drag.start_col) > 1);
        if drag.moved || fast_flick {
            app.ui.mouse.last_left_click = None;
            let matches_live = app
                .views
                .diff()
                .is_some_and(|dv| dv.document_identity_hash() == drag.selection.doc_identity);
            if !matches_live {
                return EventOutcome::immediate(Flow::Continue);
            }
            if let Some(end_pt) =
                resolve_diff_drag_point_in_body(app, &drag, mouse.column, mouse.row)
            {
                drag.selection.active = end_pt;
            } else if fast_flick {
                let body_top = drag.pane.y.saturating_add(1);
                let body_bottom_excl = drag
                    .pane
                    .y
                    .saturating_add(drag.pane.height.saturating_sub(1));
                let (first_vis, last_vis) =
                    presented_diff_visible_doc_bounds(app, drag.selection.is_fallback);
                if mouse.row < body_top {
                    if let Some(first) = first_vis {
                        drag.selection.active = DiffSelectionPoint {
                            row: first,
                            char_start: 0,
                            char_end: 0,
                            past_eol: false,
                        };
                    }
                } else if mouse.row >= body_bottom_excl
                    && let Some(last) = last_vis
                {
                    drag.selection.active = DiffSelectionPoint {
                        row: last,
                        char_start: 0,
                        char_end: 0,
                        past_eol: true,
                    };
                }
            }
            let selection = drag.selection;
            if let Some(dv) = app.views.diff_mut() {
                dv.set_code_selection(Some(selection));
            }
            if !copy_diff_selection_to_clipboard(app)
                && let Some(dv) = app.views.diff_mut()
            {
                dv.clear_code_selection();
            }
            return EventOutcome::immediate(Flow::Continue);
        }
    }

    if let Some(ref mut prev) = app.ui.mouse.last_left_click {
        prev.released = true;
    }
    EventOutcome::IGNORED
}

/// Routes mouse events while a modal overlay (`OptionMenu`, `Prompt`, `Confirm`, `ContextMenu`) is active.
#[allow(clippy::too_many_lines)]
fn handle_modal_mouse_event(
    mouse: MouseEvent,
    observed_at: Instant,
    count: u8,
    hit_revision: Option<u64>,
    app: &mut AppState,
    visible_height: usize,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    let Some((w, h)) = dimensions else {
        return EventOutcome::IGNORED;
    };

    let expected_modal = PresentedModalKind::from_modal(app.modal.as_ref());

    // Zero-allocation fast path for high-frequency hover motion events (`?1003h`).
    if mouse.kind == MouseEventKind::Moved {
        if expected_modal != PresentedModalKind::ContextMenu {
            return EventOutcome::IGNORED;
        }
        let hover_check = {
            let renderer = app.ui.renderer.borrow();
            let hits = renderer.presented_hits();
            if !hits.valid
                || hits.width != w
                || hits.height != h
                || hits.modal_tag != PresentedModalKind::ContextMenu
            {
                None
            } else {
                hits.context_menu_layout.as_ref().and_then(|layout| {
                    if layout.phase_tag != 0 {
                        return None;
                    }
                    let new_hover = if layout.rect.contains(mouse.column, mouse.row) {
                        layout
                            .rows
                            .iter()
                            .find(|r| r.y == mouse.row && r.enabled)
                            .map(|r| r.item_index)
                    } else {
                        None
                    };
                    Some((
                        layout.menu_id,
                        layout.first_visible,
                        layout.max_visible_rows,
                        new_hover,
                    ))
                })
            }
        };
        let Some((layout_menu_id, layout_first_visible, layout_max_visible, new_hover)) =
            hover_check
        else {
            return EventOutcome::IGNORED;
        };
        let Some(ModalState::ContextMenu(ref mut menu)) = app.modal else {
            return EventOutcome::IGNORED;
        };
        if menu.menu_id != layout_menu_id
            || menu.phase_tag() != 0
            || menu.effective_first_visible(layout_max_visible) != layout_first_visible
            || !menu.update_hover(new_hover)
        {
            return EventOutcome::IGNORED;
        }
        return EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Paced,
            counts_as_navigation: false,
        };
    }

    let (hits_valid, hits_w, hits_h, hits_rev, hits_modal, hits_prompt_fp) = {
        let renderer = app.ui.renderer.borrow();
        let hits = renderer.presented_hits();
        (
            hits.valid,
            hits.width,
            hits.height,
            hits.revision,
            hits.modal_tag,
            hits.prompt_fingerprint,
        )
    };
    if !hits_valid || hits_w != w || hits_h != h || hits_modal != expected_modal {
        app.ui.mouse.drawer_scrollbar_drag = None;
        app.ui.mouse.last_option_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }

    let is_coord_press = matches!(
        mouse.kind,
        MouseEventKind::Down(MouseButton::Left | MouseButton::Right)
    );
    if is_coord_press
        && let Some(pkt_rev) = hit_revision
        && (pkt_rev == 0 || pkt_rev != hits_rev)
    {
        app.ui.mouse.drawer_scrollbar_drag = None;
        app.ui.mouse.last_option_click = None;
        return EventOutcome::IGNORED;
    }

    match expected_modal {
        PresentedModalKind::OptionMenu => {
            let drawer_opt = app
                .ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .clone();
            let Some(ref drawer) = drawer_opt else {
                return EventOutcome::immediate(Flow::Continue);
            };
            handle_option_menu_mouse(mouse, observed_at, count, drawer, app, visible_height)
        }
        PresentedModalKind::Prompt => {
            let prompt_row = h.saturating_sub(1);
            match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) if mouse.modifiers.is_empty() => {
                    if mouse.row == prompt_row {
                        if let Some(ModalState::Prompt(ref mut prompt)) = app.modal {
                            if hits_prompt_fp != Some(prompt.hit_fingerprint(usize::from(w))) {
                                return EventOutcome::immediate(Flow::Continue);
                            }
                            if prompt
                                .set_cursor_from_column(usize::from(mouse.column), usize::from(w))
                            {
                                return EventOutcome::immediate(Flow::Continue);
                            }
                        }
                        EventOutcome::IGNORED
                    } else {
                        app.ui.history.reset_navigation();
                        let flow = apply_modal_result(app, PromptResult::Cancel, visible_height);
                        EventOutcome::immediate(flow)
                    }
                }
                MouseEventKind::Down(MouseButton::Right) if mouse.modifiers.is_empty() => {
                    if mouse.row == prompt_row {
                        EventOutcome::IGNORED
                    } else {
                        app.ui.history.reset_navigation();
                        let flow = apply_modal_result(app, PromptResult::Cancel, visible_height);
                        EventOutcome::immediate(flow)
                    }
                }
                _ => EventOutcome::IGNORED,
            }
        }
        PresentedModalKind::Confirm => {
            let confirm_row = h.saturating_sub(1);
            match mouse.kind {
                MouseEventKind::Down(MouseButton::Left | MouseButton::Right)
                    if mouse.modifiers.is_empty() =>
                {
                    if mouse.row == confirm_row {
                        // Never infer Yes from clicking confirmation text.
                        EventOutcome::IGNORED
                    } else {
                        let flow =
                            apply_modal_result(app, PromptResult::Confirm(false), visible_height);
                        EventOutcome::immediate(flow)
                    }
                }
                _ => EventOutcome::IGNORED,
            }
        }
        PresentedModalKind::ContextMenu => {
            let cm_opt = app
                .ui
                .renderer
                .borrow()
                .presented_hits()
                .context_menu_layout
                .clone();
            let Some(ref cm_layout) = cm_opt else {
                return EventOutcome::immediate(Flow::Continue);
            };
            handle_context_menu_mouse(
                mouse,
                observed_at,
                count,
                hits_rev,
                cm_layout,
                app,
                visible_height,
            )
        }
        PresentedModalKind::None => EventOutcome::IGNORED,
    }
}

/// Closes any open context menu and invalidates its in-flight worker requests.
fn close_context_menu(app: &mut AppState) {
    app.tasks.context_menu_task.cancel_and_invalidate();
    if matches!(app.modal, Some(ModalState::ContextMenu(_))) {
        app.modal = None;
    }
}

/// Opens a right-click context menu on a presented pane chrome or valid body row.
///
/// Right-down on a valid body row selects the row first (without activating it), syncs an
/// existing split preview if selection changed, and builds the typed menu once.
#[allow(clippy::too_many_lines)]
fn handle_right_down(
    mouse: MouseEvent,
    hit_revision: Option<u64>,
    app: &mut AppState,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    let Some((w, h)) = dimensions else {
        return EventOutcome::IGNORED;
    };

    let snap = snapshot_pane_click(app, mouse.column, mouse.row);
    if !snap.valid
        || snap.width != w
        || snap.height != h
        || snap.modal_tag != PresentedModalKind::None
    {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }
    if let Some(pkt_rev) = hit_revision
        && (pkt_rev == 0 || pkt_rev != snap.revision)
    {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::IGNORED;
    }

    // Dismiss visible DiffView File Details popover without opening a context menu underneath.
    if snap.file_details_popover_visible {
        app.ui.mouse.last_left_click = None;
        if let Some(dv) = app.views.diff_mut()
            && dv.close_file_details()
        {
            return EventOutcome::immediate(Flow::Continue);
        }
        return EventOutcome::IGNORED;
    }

    if app.view_layout(w, h) != snap.layout {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }

    let Some((pane, pane_identity, scroll_offset, presented_row)) = snap.pane_hit else {
        return EventOutcome::IGNORED;
    };

    let pane_kind = pane.kind;
    let pane_height = pane.visible_height();
    if pane_identity_for_view(app, pane_kind) != pane_identity {
        return EventOutcome::immediate(Flow::Continue);
    }

    if w < crate::context_menu::MIN_CONTEXT_MENU_WIDTH
        || h < crate::context_menu::MIN_CONTEXT_MENU_HEIGHT
    {
        let cm = &crate::i18n::catalog(app.config.options.locale()).context_menu;
        app.ui.status_message = Some(cm.too_small_menu.to_string());
        return EventOutcome::immediate(Flow::Continue);
    }

    let local_y = usize::from(mouse.row.saturating_sub(pane.y));
    let pane_h = usize::from(pane.height);
    let is_chrome = local_y == 0 || (pane_h >= 2 && local_y >= pane_h - 1);

    let mut is_fallback_diff = false;
    let mut preserve_diff_selection = false;
    let target_logical_row = if is_chrome {
        None
    } else {
        let body_idx = local_y - 1;
        if presented_row == RowIdentity::Inert || child_preview_is_stale(app, pane_kind) {
            return EventOutcome::IGNORED;
        }
        let resolved = match presented_row {
            RowIdentity::DiffSticky {
                file_idx,
                is_fallback,
            } => {
                is_fallback_diff = is_fallback;
                let Some(header_row) = app.views.diff().and_then(|dv| dv.file_header_row(file_idx))
                else {
                    return EventOutcome::immediate(Flow::Continue);
                };
                header_row
            }
            RowIdentity::DiffRow {
                row: painted_row,
                is_fallback,
                anchor_hash,
            } => {
                is_fallback_diff = is_fallback;
                let Some(dv) = app.views.diff() else {
                    return EventOutcome::immediate(Flow::Continue);
                };
                if dv.row_anchor_hash(painted_row, is_fallback) != Some(anchor_hash) {
                    return EventOutcome::immediate(Flow::Continue);
                }
                if dv.is_row_in_code_selection(painted_row, is_fallback) {
                    preserve_diff_selection = true;
                }
                if is_fallback {
                    if dv.is_in_fallback_mode() {
                        painted_row
                    } else {
                        let Some(mapped) = dv.resolve_fallback_row_strict(painted_row) else {
                            return EventOutcome::immediate(Flow::Continue);
                        };
                        mapped
                    }
                } else if dv.is_in_fallback_mode() {
                    return EventOutcome::immediate(Flow::Continue);
                } else {
                    painted_row
                }
            }
            _ => {
                let logical = scroll_offset.saturating_add(body_idx);
                if live_row_identity(app, pane_kind, logical) != presented_row {
                    return EventOutcome::immediate(Flow::Continue);
                }
                logical
            }
        };
        Some(resolved)
    };

    app.ui.mouse.last_left_click = None;
    app.ui.clear_pending_keymap();
    if !preserve_diff_selection && let Some(dv) = app.views.diff_mut() {
        dv.clear_code_selection();
    }
    let _ = focus_split_pane_if_other(app, pane_kind);

    let row_identity = if let Some(target_logical_row) = target_logical_row {
        let old_cur = app.view_ref(pane_kind).map(View::cursor);
        let old_sel_id = old_cur.map(|c| live_row_identity(app, pane_kind, c));
        dispatch_nav_motion_for_view(
            app,
            pane_kind,
            NavMotion::SetCursor(target_logical_row),
            pane_height,
        );
        let new_cur = app.view_ref(pane_kind).map(View::cursor);
        let new_sel_id = new_cur.map(|c| live_row_identity(app, pane_kind, c));
        if old_sel_id != new_sel_id {
            if pane_kind == ViewKind::Status
                && matches!(presented_row, RowIdentity::StatusHeader(_))
            {
                sync_split_status_section_header_click(app);
            } else {
                sync_split_views_after_scroll(app, pane_kind);
            }
        }
        Some(presented_row)
    } else {
        None
    };

    app.ui.mouse.next_context_menu_id = app.ui.mouse.next_context_menu_id.wrapping_add(1).max(1);
    let menu_id = app.ui.mouse.next_context_menu_id;
    let live_pane_id = pane_identity_for_view(app, pane_kind);

    let Some(mut menu) = crate::context_menu::build_context_menu(
        app,
        pane_kind,
        (mouse.column, mouse.row),
        row_identity,
        is_chrome,
        is_fallback_diff,
        live_pane_id,
        menu_id,
    ) else {
        return EventOutcome::IGNORED;
    };

    // Status-row or unhashed DiffView menu with eligible mutation: establish bounded open-time
    // worktree/index baseline.
    let needs_status_baseline = crate::context_menu::needs_open_time_baseline(
        pane_kind,
        menu.target.status_item.as_ref(),
        menu.target.reviewed_diff.as_ref(),
    ) && !is_chrome
        && menu.target.status_item.is_some()
        && menu.items.iter().any(|it| match it {
            crate::context_menu::ContextMenuItem::Action {
                enabled: true,
                payload,
                ..
            } => matches!(
                payload.as_ref(),
                crate::context_menu::ContextMenuPayload::CheckedMutation(_)
                    | crate::context_menu::ContextMenuPayload::CheckedDiscard(_)
            ),
            _ => false,
        });
    if needs_status_baseline
        && let Some(status_item) = menu.target.status_item.clone()
        && let Some(engine) = app.engine.clone()
    {
        let locale = app.config.options.locale();
        if let Some((req_id, token, wake_tx, slot)) = app.tasks.context_menu_task.begin_async() {
            menu.status_baseline =
                crate::context_menu::StatusBaselineState::Pending { request_id: req_id };
            tigrs_core::global_compute_pool().spawn(move || {
                struct Guard {
                    slot: crate::app::tasks::LatestContextMenuSlot,
                    wake_tx: crossbeam_channel::Sender<()>,
                    menu_id: u64,
                    request_id: u64,
                    sent: bool,
                }
                impl Drop for Guard {
                    fn drop(&mut self) {
                        if !self.sent {
                            crate::app::tasks::ContextMenuTaskSlot::publish_response(
                                &self.slot,
                                &self.wake_tx,
                                crate::app::tasks::ContextMenuTaskResponse {
                                    menu_id: self.menu_id,
                                    request_id: self.request_id,
                                    outcome: None,
                                },
                            );
                        }
                    }
                }
                let mut guard = Guard {
                    slot,
                    wake_tx,
                    menu_id,
                    request_id: req_id,
                    sent: false,
                };
                if token.is_cancelled() {
                    return;
                }
                let res = crate::context_menu::prepare_status_baseline_with_engine(
                    &engine,
                    &status_item,
                    locale,
                    &token,
                )
                .map(Box::new);
                crate::app::tasks::ContextMenuTaskSlot::publish_response(
                    &guard.slot,
                    &guard.wake_tx,
                    crate::app::tasks::ContextMenuTaskResponse {
                        menu_id,
                        request_id: req_id,
                        outcome: Some(crate::app::tasks::ContextMenuTaskOutcome::StatusBaseline(
                            res,
                        )),
                    },
                );
                guard.sent = true;
            });
        } else {
            let (_src, tok) = tigrs_core::cancel::CancellationToken::new();
            menu.status_baseline = match crate::context_menu::prepare_status_baseline_with_engine(
                &engine,
                &status_item,
                locale,
                &tok,
            ) {
                Ok(snap) => crate::context_menu::StatusBaselineState::Ready(Box::new(snap)),
                Err(err) => crate::context_menu::StatusBaselineState::Failed(err),
            };
        }
    }

    app.modal = Some(ModalState::ContextMenu(Box::new(menu)));
    EventOutcome::immediate(Flow::Continue)
}

/// Handles mouse interactions while [`ModalState::ContextMenu`] is open.
#[allow(clippy::too_many_lines)]
fn handle_context_menu_mouse(
    mouse: MouseEvent,
    observed_at: Instant,
    count: u8,
    presented_rev: u64,
    layout: &crate::context_menu::ContextMenuLayout,
    app: &mut AppState,
    visible_height: usize,
) -> EventOutcome {
    let Some((menu_id, live_phase_tag, live_first_visible)) = app
        .modal
        .as_ref()
        .and_then(ModalState::as_context_menu)
        .map(|m| {
            (
                m.menu_id,
                m.phase_tag(),
                m.effective_first_visible(layout.max_visible_rows),
            )
        })
    else {
        return EventOutcome::immediate(Flow::Continue);
    };
    if menu_id != layout.menu_id {
        return EventOutcome::immediate(Flow::Continue);
    }
    let layout_stale = live_phase_tag != layout.phase_tag
        || (layout.phase_tag == 0 && live_first_visible != layout.first_visible);

    if live_phase_tag == 2 && layout.phase_tag == 2 && layout.confirm_overflowed {
        close_context_menu(app);
        let cm = &crate::i18n::catalog(app.config.options.locale()).context_menu;
        app.ui.status_message = Some(cm.too_small_confirm.to_string());
        return EventOutcome::immediate(Flow::Continue);
    }

    let inside = layout.rect.contains(mouse.column, mouse.row);

    match mouse.kind {
        // Any outside press (left OR right) strictly dismisses without changing selection,
        // focus, or opening another menu!
        MouseEventKind::Down(MouseButton::Left | MouseButton::Right) if !inside => {
            if !mouse.modifiers.is_empty() {
                return EventOutcome::IGNORED;
            }
            close_context_menu(app);
            EventOutcome::immediate(Flow::Continue)
        }
        MouseEventKind::Moved => {
            if layout_stale || layout.phase_tag != 0 {
                return EventOutcome::IGNORED;
            }
            let new_hover = if inside {
                layout
                    .rows
                    .iter()
                    .find(|r| r.y == mouse.row && r.enabled)
                    .map(|r| r.item_index)
            } else {
                None
            };
            let Some(ModalState::ContextMenu(ref mut menu)) = app.modal else {
                return EventOutcome::IGNORED;
            };
            if !menu.update_hover(new_hover) {
                return EventOutcome::IGNORED;
            }
            EventOutcome {
                flow: Flow::Continue,
                repaint: Repaint::Paced,
                counts_as_navigation: false,
            }
        }
        MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
            if live_phase_tag != 0 || layout.phase_tag != 0 || !inside {
                return EventOutcome::IGNORED;
            }
            let Some(ModalState::ContextMenu(ref mut menu)) = app.modal else {
                return EventOutcome::IGNORED;
            };
            let delta = isize::try_from(usize::from(count.max(1))).unwrap_or(1);
            let signed = if mouse.kind == MouseEventKind::ScrollUp {
                -delta
            } else {
                delta
            };
            if menu.scroll_by(signed, layout.max_visible_rows) {
                menu.pressed_item_id = None;
                EventOutcome {
                    flow: Flow::Continue,
                    repaint: Repaint::Paced,
                    counts_as_navigation: false,
                }
            } else {
                EventOutcome::IGNORED
            }
        }
        MouseEventKind::Down(MouseButton::Left) if mouse.modifiers.is_empty() => {
            if layout_stale {
                if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                    menu.pressed_item_id = None;
                    if let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) =
                        menu.phase
                    {
                        cfg.pressed_button = None;
                    }
                }
                return EventOutcome::immediate(Flow::Continue);
            }
            match layout.phase_tag {
                0 => {
                    let row_hit = layout
                        .rows
                        .iter()
                        .find(|r| r.y == mouse.row && r.enabled)
                        .copied();
                    let Some(ModalState::ContextMenu(ref mut menu)) = app.modal else {
                        return EventOutcome::IGNORED;
                    };
                    if let Some(hit) = row_hit
                        && menu.is_item_effectively_enabled(hit.item_index)
                    {
                        let changed = menu.selected != Some(hit.item_index);
                        menu.selected = Some(hit.item_index);
                        menu.hovered = Some(hit.item_index);
                        menu.pressed_item_id = Some(hit.action_id);
                        if changed {
                            return EventOutcome::immediate(Flow::Continue);
                        }
                    } else {
                        menu.pressed_item_id = None;
                    }
                    EventOutcome::IGNORED
                }
                2 => {
                    // ConfirmDiscard: require fresh post-presentation press on explicit button.
                    let on_cancel = layout
                        .confirm_cancel_rect
                        .is_some_and(|r| r.contains(mouse.column, mouse.row));
                    let on_confirm = layout
                        .confirm_discard_rect
                        .is_some_and(|r| r.contains(mouse.column, mouse.row));
                    let Some(ModalState::ContextMenu(ref mut menu)) = app.modal else {
                        return EventOutcome::IGNORED;
                    };
                    let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) =
                        menu.phase
                    else {
                        return EventOutcome::IGNORED;
                    };
                    cfg.presented_at_rev = Some(presented_rev);
                    if on_cancel {
                        cfg.focused_confirm = false;
                        cfg.pressed_button = Some(crate::context_menu::ConfirmButton::Cancel);
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    if on_confirm {
                        // Guard against a stray second click at the original Discard row within 400 ms.
                        if cfg.browse_discard_row == Some(mouse.row)
                            && observed_at.saturating_duration_since(cfg.initiating_click_at)
                                <= DOUBLE_CLICK_INTERVAL
                        {
                            cfg.pressed_button = None;
                            return EventOutcome::IGNORED;
                        }
                        cfg.focused_confirm = true;
                        cfg.pressed_button = Some(crate::context_menu::ConfirmButton::Confirm);
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    cfg.pressed_button = None;
                    EventOutcome::IGNORED
                }
                _ => EventOutcome::IGNORED,
            }
        }
        MouseEventKind::Up(MouseButton::Left) => {
            if layout_stale {
                if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                    menu.pressed_item_id = None;
                    if let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) =
                        menu.phase
                    {
                        cfg.pressed_button = None;
                    }
                }
                return EventOutcome::immediate(Flow::Continue);
            }
            match layout.phase_tag {
                0 => {
                    let pressed = app
                        .modal
                        .as_mut()
                        .and_then(ModalState::as_context_menu_mut)
                        .and_then(|m| m.pressed_item_id.take());
                    let Some(pressed_id) = pressed else {
                        return EventOutcome::IGNORED;
                    };
                    if !inside {
                        return EventOutcome::IGNORED;
                    }
                    let Some(hit) = layout
                        .rows
                        .iter()
                        .find(|r| r.y == mouse.row && r.enabled && r.action_id == pressed_id)
                        .copied()
                    else {
                        return EventOutcome::IGNORED;
                    };
                    activate_context_menu_item(
                        app,
                        hit.item_index,
                        Some(hit.y),
                        observed_at,
                        visible_height,
                    )
                }
                2 => {
                    let btn = app
                        .modal
                        .as_mut()
                        .and_then(ModalState::as_context_menu_mut)
                        .and_then(|m| match m.phase {
                            crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) => {
                                cfg.pressed_button.take()
                            }
                            _ => None,
                        });
                    let Some(btn) = btn else {
                        return EventOutcome::IGNORED;
                    };
                    match btn {
                        crate::context_menu::ConfirmButton::Cancel => {
                            if layout
                                .confirm_cancel_rect
                                .is_some_and(|r| r.contains(mouse.column, mouse.row))
                            {
                                close_context_menu(app);
                                return EventOutcome::immediate(Flow::Continue);
                            }
                            EventOutcome::IGNORED
                        }
                        crate::context_menu::ConfirmButton::Confirm => {
                            if layout
                                .confirm_discard_rect
                                .is_some_and(|r| r.contains(mouse.column, mouse.row))
                            {
                                return authorize_confirm_discard(app, visible_height);
                            }
                            EventOutcome::IGNORED
                        }
                    }
                }
                _ => EventOutcome::IGNORED,
            }
        }
        _ => EventOutcome::IGNORED,
    }
}

/// Dispatches keyboard navigation, cancellation, and deliberate activation inside `ContextMenu`.
pub(crate) fn handle_context_menu_key_event(
    app: &mut AppState,
    key: &crossterm::event::KeyEvent,
    visible_height: usize,
) -> Flow {
    use crossterm::event::{KeyCode, KeyEventKind};

    if key.code == KeyCode::Esc
        || key.code == KeyCode::Char('q')
        || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
    {
        close_context_menu(app);
        return Flow::Continue;
    }

    let phase_kind = app
        .modal
        .as_ref()
        .and_then(ModalState::as_context_menu)
        .map(|m| match m.phase {
            crate::context_menu::ContextMenuPhase::Browse => 0u8,
            crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref cfg) => {
                if cfg.focused_confirm { 2 } else { 1 }
            }
            _ => 3,
        });

    match phase_kind {
        Some(0) => {
            let Some((cur_menu_id, item_count)) = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .map(|m| (m.menu_id, m.items.len()))
            else {
                return Flow::Continue;
            };
            let presented_max_vis = {
                let renderer = app.ui.renderer.borrow();
                let hits = renderer.presented_hits();
                hits.valid
                    .then_some(hits.context_menu_layout.as_ref())
                    .flatten()
                    .filter(|l| {
                        l.menu_id == cur_menu_id && l.phase_tag == 0 && l.max_visible_rows > 0
                    })
                    .map(|l| l.max_visible_rows)
            };
            let max_vis = presented_max_vis.unwrap_or_else(|| {
                let term_h = app
                    .ui
                    .last_terminal_size
                    .map_or(visible_height.saturating_add(2), |(_, h)| usize::from(h));
                crate::context_menu::max_visible_items_for_height(term_h, item_count)
            });
            match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                        menu.select_next(max_vis);
                    }
                    Flow::Continue
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                        menu.select_prev(max_vis);
                    }
                    Flow::Continue
                }
                KeyCode::Enter => {
                    let sel = app
                        .modal
                        .as_ref()
                        .and_then(ModalState::as_context_menu)
                        .and_then(crate::context_menu::ContextMenuState::active_highlight);
                    if let Some(idx) = sel {
                        return activate_context_menu_item(
                            app,
                            idx,
                            None,
                            Instant::now(),
                            visible_height,
                        )
                        .flow;
                    }
                    Flow::Continue
                }
                _ => Flow::Continue,
            }
        }
        Some(1 | 2) => {
            match key.code {
                KeyCode::Left
                | KeyCode::Right
                | KeyCode::Tab
                | KeyCode::BackTab
                | KeyCode::Char('h' | 'l') => {
                    if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal
                        && let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref mut cfg) =
                            menu.phase
                    {
                        cfg.focused_confirm = !cfg.focused_confirm;
                    }
                    Flow::Continue
                }
                KeyCode::Enter => {
                    // Held/repeated Enter or Enter on default Cancel can never authorize a write.
                    if phase_kind == Some(1) || key.kind == KeyEventKind::Repeat {
                        close_context_menu(app);
                        return Flow::Continue;
                    }
                    // Require ConfirmDiscard to have been presented without overflow before approving.
                    let (presented_ok, overflowed) = {
                        let hits = app.ui.renderer.borrow();
                        let h = hits.presented_hits();
                        let cur_menu_id = app
                            .modal
                            .as_ref()
                            .and_then(ModalState::as_context_menu)
                            .map(|m| m.menu_id);
                        let matching = h
                            .context_menu_layout
                            .as_ref()
                            .filter(|l| l.phase_tag == 2 && Some(l.menu_id) == cur_menu_id);
                        let ok = h.valid
                            && h.modal_tag == PresentedModalKind::ContextMenu
                            && matching.is_some_and(|l| !l.confirm_overflowed);
                        let ovf = matching.is_some_and(|l| l.confirm_overflowed);
                        (ok, ovf)
                    };
                    if !presented_ok {
                        close_context_menu(app);
                        if overflowed {
                            let cm =
                                &crate::i18n::catalog(app.config.options.locale()).context_menu;
                            app.ui.status_message = Some(cm.too_small_confirm.to_string());
                        }
                        return Flow::Continue;
                    }
                    authorize_confirm_discard(app, visible_height).flow
                }
                _ => Flow::Continue,
            }
        }
        _ => Flow::Continue,
    }
}

/// Activates an enabled Browse-phase context-menu item by index.
#[allow(clippy::too_many_lines)]
fn activate_context_menu_item(
    app: &mut AppState,
    item_index: usize,
    browse_item_row: Option<u16>,
    observed_at: Instant,
    visible_height: usize,
) -> EventOutcome {
    let extracted = {
        let Some(ModalState::ContextMenu(ref menu)) = app.modal else {
            return EventOutcome::IGNORED;
        };
        if !matches!(menu.phase, crate::context_menu::ContextMenuPhase::Browse)
            || !menu.is_item_effectively_enabled(item_index)
        {
            return EventOutcome::IGNORED;
        }
        let Some(crate::context_menu::ContextMenuItem::Action { id, payload, .. }) =
            menu.items.get(item_index)
        else {
            return EventOutcome::IGNORED;
        };
        (
            menu.menu_id,
            *id,
            payload.as_ref().clone(),
            menu.target.clone(),
            menu.status_baseline.clone(),
        )
    };
    let (menu_id, action_id, payload, target, status_baseline) = extracted;

    // Revalidate live UI target first before executing anything.
    let locale = app.config.options.locale();
    let stale_msg = crate::i18n::catalog(locale).context_menu.stale_selection;
    if !crate::context_menu::revalidate_live_ui_target(app, &target) {
        close_context_menu(app);
        app.ui.status_message = Some(stale_msg.to_string());
        return EventOutcome::immediate(Flow::Continue);
    }

    match payload {
        crate::context_menu::ContextMenuPayload::CopyText { text, notice } => {
            close_context_menu(app);
            *app.ui.pending_clipboard_yank.borrow_mut() = Some(text);
            app.ui.status_message = Some(notice);
            EventOutcome::immediate(Flow::Continue)
        }
        crate::context_menu::ContextMenuPayload::AppAction(action) => {
            // Re-check Edit eligibility & [RO] right before closing/dispatching.
            if action == Action::Edit {
                if app.check_read_only_blocked("edit") {
                    close_context_menu(app);
                    return EventOutcome::immediate(Flow::Continue);
                }
                if crate::editor::resolve_edit_target(app).is_err() {
                    close_context_menu(app);
                    app.ui.status_message = Some(stale_msg.to_string());
                    return EventOutcome::immediate(Flow::Continue);
                }
            }
            // Close menu BEFORE dispatching so newly opened Options drawer or Prompt survives!
            close_context_menu(app);
            let flow = execute_action(app, &action, visible_height);
            EventOutcome::immediate_nav(flow)
        }
        crate::context_menu::ContextMenuPayload::CheckedMutation(op) => {
            if app.check_read_only_blocked("status-update") {
                close_context_menu(app);
                return EventOutcome::immediate(Flow::Continue);
            }
            let Some(engine) = app.engine.clone() else {
                close_context_menu(app);
                return EventOutcome::immediate(Flow::Continue);
            };
            if let Some((req_id, token, wake_tx, slot)) = app.tasks.context_menu_task.begin_async()
            {
                if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                    menu.phase = crate::context_menu::ContextMenuPhase::Validating {
                        request_id: req_id,
                        op: Box::new(op.clone()),
                    };
                }
                spawn_validate_mutation_worker(
                    slot,
                    wake_tx,
                    menu_id,
                    req_id,
                    token,
                    engine,
                    target,
                    op,
                    status_baseline,
                    None,
                    locale,
                );
                return EventOutcome::immediate(Flow::Continue);
            }
            let (_src, tok) = tigrs_core::cancel::CancellationToken::new();
            match crate::context_menu::validate_mutation_with_engine(
                &engine,
                &target,
                &op,
                &status_baseline,
                None,
                locale,
                &tok,
            ) {
                Ok(()) => {
                    close_context_menu(app);
                    let flow = crate::app::actions::staging::execute_checked_mutation(
                        app,
                        &op,
                        visible_height,
                    );
                    EventOutcome::immediate_nav(flow)
                }
                Err(msg) => {
                    close_context_menu(app);
                    app.ui.status_message = Some(msg);
                    EventOutcome::immediate(Flow::Continue)
                }
            }
        }
        crate::context_menu::ContextMenuPayload::CheckedDiscard(op) => {
            if app.check_read_only_blocked("status-revert") {
                close_context_menu(app);
                return EventOutcome::immediate(Flow::Continue);
            }
            let Some(engine) = app.engine.clone() else {
                close_context_menu(app);
                return EventOutcome::immediate(Flow::Continue);
            };
            if let Some((req_id, token, wake_tx, slot)) = app.tasks.context_menu_task.begin_async()
            {
                if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
                    menu.phase = crate::context_menu::ContextMenuPhase::Preparing {
                        request_id: req_id,
                        action_id,
                        is_destructive: true,
                        initiating_click_at: observed_at,
                        browse_item_row,
                    };
                }
                tigrs_core::global_compute_pool().spawn(move || {
                    struct Guard {
                        slot: crate::app::tasks::LatestContextMenuSlot,
                        wake_tx: crossbeam_channel::Sender<()>,
                        menu_id: u64,
                        request_id: u64,
                        sent: bool,
                    }
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            if !self.sent {
                                crate::app::tasks::ContextMenuTaskSlot::publish_response(
                                    &self.slot,
                                    &self.wake_tx,
                                    crate::app::tasks::ContextMenuTaskResponse {
                                        menu_id: self.menu_id,
                                        request_id: self.request_id,
                                        outcome: None,
                                    },
                                );
                            }
                        }
                    }
                    let mut guard = Guard {
                        slot,
                        wake_tx,
                        menu_id,
                        request_id: req_id,
                        sent: false,
                    };
                    if token.is_cancelled() {
                        return;
                    }
                    let res = crate::context_menu::prepare_confirm_discard_with_engine(
                        &engine,
                        &target,
                        &op,
                        &status_baseline,
                        locale,
                        &token,
                    )
                    .map(Box::new);
                    crate::app::tasks::ContextMenuTaskSlot::publish_response(
                        &guard.slot,
                        &guard.wake_tx,
                        crate::app::tasks::ContextMenuTaskResponse {
                            menu_id,
                            request_id: req_id,
                            outcome: Some(
                                crate::app::tasks::ContextMenuTaskOutcome::PreparedDiscard(res),
                            ),
                        },
                    );
                    guard.sent = true;
                });
                return EventOutcome::immediate(Flow::Continue);
            }
            let (_src, tok) = tigrs_core::cancel::CancellationToken::new();
            match crate::context_menu::prepare_confirm_discard_with_engine(
                &engine,
                &target,
                &op,
                &status_baseline,
                locale,
                &tok,
            ) {
                Ok(prepared) => {
                    enter_confirm_discard_phase(app, prepared, observed_at, browse_item_row);
                    EventOutcome::immediate(Flow::Continue)
                }
                Err(msg) => {
                    close_context_menu(app);
                    app.ui.status_message = Some(msg);
                    EventOutcome::immediate(Flow::Continue)
                }
            }
        }
    }
}

fn enter_confirm_discard_phase(
    app: &mut AppState,
    prepared: crate::context_menu::PreparedConfirmDiscard,
    initiating_click_at: Instant,
    browse_discard_row: Option<u16>,
) {
    let cm = &crate::i18n::catalog(app.config.options.locale()).context_menu;
    let cancel_label = cm.btn_cancel.to_string();
    let too_small_msg = cm.too_small_confirm.to_string();

    let anchor_opt = app
        .modal
        .as_ref()
        .and_then(ModalState::as_context_menu)
        .map(|m| m.anchor);
    let presented_dims = {
        let renderer = app.ui.renderer.borrow();
        let hits = renderer.presented_hits();
        hits.valid.then_some((hits.width, hits.height))
    };
    if let (Some(anchor), Some((w, h))) = (anchor_opt, presented_dims)
        && !prepared.fits_terminal(w, h, anchor, &cancel_label, browse_discard_row)
    {
        close_context_menu(app);
        app.ui.status_message = Some(too_small_msg);
        return;
    }

    if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
        menu.pressed_item_id = None;
        menu.hovered = None;
        menu.phase = crate::context_menu::ContextMenuPhase::ConfirmDiscard(Box::new(
            crate::context_menu::ConfirmDiscardState {
                op: prepared.op,
                scope_title: prepared.scope_title,
                display_path: prepared.display_path,
                hunk_range: prepared.hunk_range,
                confirm_label: prepared.confirm_label,
                cancel_label,
                focused_confirm: false,
                snapshot: prepared.snapshot,
                status_item: prepared.status_item,
                browse_discard_row,
                presented_at_rev: None,
                initiating_click_at,
                pressed_button: None,
            },
        ));
    }
}

/// Revalidates an armed `ConfirmDiscard` confirmation and executes the destructive write once.
fn authorize_confirm_discard(app: &mut AppState, visible_height: usize) -> EventOutcome {
    if app.check_read_only_blocked("status-revert") {
        close_context_menu(app);
        return EventOutcome::immediate(Flow::Continue);
    }
    let extracted = {
        let Some(ModalState::ContextMenu(ref menu)) = app.modal else {
            return EventOutcome::IGNORED;
        };
        let crate::context_menu::ContextMenuPhase::ConfirmDiscard(ref cfg) = menu.phase else {
            return EventOutcome::IGNORED;
        };
        (
            menu.menu_id,
            menu.target.clone(),
            menu.status_baseline.clone(),
            cfg.op.clone(),
            cfg.snapshot.clone(),
        )
    };
    let (menu_id, target, status_baseline, op, confirm_snapshot) = extracted;
    let locale = app.config.options.locale();
    let stale_msg = crate::i18n::catalog(locale).context_menu.stale_selection;

    if !crate::context_menu::revalidate_live_ui_target(app, &target) {
        close_context_menu(app);
        app.ui.status_message = Some(stale_msg.to_string());
        return EventOutcome::immediate(Flow::Continue);
    }

    let Some(engine) = app.engine.clone() else {
        close_context_menu(app);
        return EventOutcome::immediate(Flow::Continue);
    };

    if let Some((req_id, token, wake_tx, slot)) = app.tasks.context_menu_task.begin_async() {
        if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
            menu.phase = crate::context_menu::ContextMenuPhase::Validating {
                request_id: req_id,
                op: Box::new(op.clone()),
            };
        }
        spawn_validate_mutation_worker(
            slot,
            wake_tx,
            menu_id,
            req_id,
            token,
            engine,
            target,
            op,
            status_baseline,
            Some(confirm_snapshot),
            locale,
        );
        return EventOutcome::immediate(Flow::Continue);
    }

    let (_src, tok) = tigrs_core::cancel::CancellationToken::new();
    match crate::context_menu::validate_mutation_with_engine(
        &engine,
        &target,
        &op,
        &status_baseline,
        Some(&confirm_snapshot),
        locale,
        &tok,
    ) {
        Ok(()) => {
            close_context_menu(app);
            let flow =
                crate::app::actions::staging::execute_checked_mutation(app, &op, visible_height);
            EventOutcome::immediate_nav(flow)
        }
        Err(msg) => {
            close_context_menu(app);
            app.ui.status_message = Some(msg);
            EventOutcome::immediate(Flow::Continue)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_validate_mutation_worker(
    slot: crate::app::tasks::LatestContextMenuSlot,
    wake_tx: crossbeam_channel::Sender<()>,
    menu_id: u64,
    request_id: u64,
    token: tigrs_core::cancel::CancellationToken,
    engine: tigrs_git::GitEngine,
    target: crate::context_menu::ContextMenuTargetSnapshot,
    op: crate::app::actions::staging::CheckedMutationOp,
    status_baseline: crate::context_menu::StatusBaselineState,
    confirm_snapshot: Option<tigrs_git::WorktreeTargetFingerprint>,
    locale: tigrs_core::Locale,
) {
    tigrs_core::global_compute_pool().spawn(move || {
        struct Guard {
            slot: crate::app::tasks::LatestContextMenuSlot,
            wake_tx: crossbeam_channel::Sender<()>,
            menu_id: u64,
            request_id: u64,
            sent: bool,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                if !self.sent {
                    crate::app::tasks::ContextMenuTaskSlot::publish_response(
                        &self.slot,
                        &self.wake_tx,
                        crate::app::tasks::ContextMenuTaskResponse {
                            menu_id: self.menu_id,
                            request_id: self.request_id,
                            outcome: None,
                        },
                    );
                }
            }
        }
        let mut guard = Guard {
            slot,
            wake_tx,
            menu_id,
            request_id,
            sent: false,
        };
        if token.is_cancelled() {
            return;
        }
        let res = crate::context_menu::validate_mutation_with_engine(
            &engine,
            &target,
            &op,
            &status_baseline,
            confirm_snapshot.as_ref(),
            locale,
            &token,
        );
        crate::app::tasks::ContextMenuTaskSlot::publish_response(
            &guard.slot,
            &guard.wake_tx,
            crate::app::tasks::ContextMenuTaskResponse {
                menu_id,
                request_id,
                outcome: Some(
                    crate::app::tasks::ContextMenuTaskOutcome::ValidatedMutation {
                        op: Box::new(op),
                        result: res,
                    },
                ),
            },
        );
        guard.sent = true;
    });
}

/// Processes a background context-menu preparation/validation worker reply on the UI thread,
/// strictly discarding late replies after close, phase change, resize, handover, or reopen.
///
/// Returns `(flow, changed)` so stale/discarded worker replies do not schedule redundant renders.
pub(crate) fn on_context_menu_task_response(
    app: &mut AppState,
    resp: crate::app::tasks::ContextMenuTaskResponse,
    visible_height: usize,
) -> (Flow, bool) {
    app.tasks.context_menu_task.mark_completed(resp.request_id);
    if !app.tasks.context_menu_task.task.is_current(resp.request_id) {
        return (Flow::Continue, false);
    }

    let matches_menu = app
        .modal
        .as_ref()
        .and_then(ModalState::as_context_menu)
        .is_some_and(|m| m.menu_id == resp.menu_id);
    if !matches_menu {
        return (Flow::Continue, false);
    }

    let Some(outcome) = resp.outcome else {
        let abort_msg = crate::i18n::catalog(app.config.options.locale())
            .context_menu
            .stale_selection
            .to_string();
        let mut handled = false;
        let mut should_close = false;
        if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal {
            if matches!(
                menu.status_baseline,
                crate::context_menu::StatusBaselineState::Pending { request_id }
                    if request_id == resp.request_id
            ) {
                menu.status_baseline =
                    crate::context_menu::StatusBaselineState::Failed(abort_msg.clone());
                handled = true;
            }
            if matches!(
                menu.phase,
                crate::context_menu::ContextMenuPhase::Preparing { request_id, .. }
                    | crate::context_menu::ContextMenuPhase::Validating { request_id, .. }
                    if request_id == resp.request_id
            ) {
                should_close = true;
                handled = true;
            }
        }
        if should_close {
            close_context_menu(app);
        }
        if handled {
            app.ui.status_message = Some(abort_msg);
        }
        return (Flow::Continue, handled);
    };

    match outcome {
        crate::app::tasks::ContextMenuTaskOutcome::StatusBaseline(res) => {
            let mut updated = false;
            let mut err_notice = None;
            if let Some(ModalState::ContextMenu(ref mut menu)) = app.modal
                && matches!(
                    menu.status_baseline,
                    crate::context_menu::StatusBaselineState::Pending { request_id }
                        if request_id == resp.request_id
                )
            {
                menu.status_baseline = match res {
                    Ok(snap) => crate::context_menu::StatusBaselineState::Ready(snap),
                    Err(err) => {
                        err_notice = Some(err.clone());
                        crate::context_menu::StatusBaselineState::Failed(err)
                    }
                };
                updated = true;
            }
            if let Some(msg) = err_notice {
                app.ui.status_message = Some(msg);
            }
            (Flow::Continue, updated)
        }
        crate::app::tasks::ContextMenuTaskOutcome::PreparedDiscard(res) => {
            let prep_meta = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .and_then(|m| match m.phase {
                    crate::context_menu::ContextMenuPhase::Preparing {
                        request_id,
                        is_destructive: true,
                        initiating_click_at,
                        browse_item_row,
                        ..
                    } if request_id == resp.request_id => {
                        Some((m.target.clone(), initiating_click_at, browse_item_row))
                    }
                    _ => None,
                });
            let Some((target, initiating_click_at, browse_item_row)) = prep_meta else {
                return (Flow::Continue, false);
            };
            if !crate::context_menu::revalidate_live_ui_target(app, &target) {
                close_context_menu(app);
                let cm = &crate::i18n::catalog(app.config.options.locale()).context_menu;
                app.ui.status_message = Some(cm.stale_selection.to_string());
                return (Flow::Continue, true);
            }
            match res {
                Ok(prepared) => {
                    enter_confirm_discard_phase(
                        app,
                        *prepared,
                        initiating_click_at,
                        browse_item_row,
                    );
                }
                Err(msg) => {
                    close_context_menu(app);
                    app.ui.status_message = Some(msg);
                }
            }
            (Flow::Continue, true)
        }
        crate::app::tasks::ContextMenuTaskOutcome::ValidatedMutation { op, result } => {
            let armed_target = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .and_then(|m| match m.phase {
                    crate::context_menu::ContextMenuPhase::Validating {
                        request_id,
                        op: ref armed_op,
                    } if request_id == resp.request_id && armed_op.as_ref() == op.as_ref() => {
                        Some(m.target.clone())
                    }
                    _ => None,
                });
            let Some(target) = armed_target else {
                return (Flow::Continue, false);
            };
            if !crate::context_menu::revalidate_live_ui_target(app, &target) {
                close_context_menu(app);
                let cm = &crate::i18n::catalog(app.config.options.locale()).context_menu;
                app.ui.status_message = Some(cm.stale_selection.to_string());
                return (Flow::Continue, true);
            }
            match result {
                Ok(()) => {
                    close_context_menu(app);
                    let flow = crate::app::actions::staging::execute_checked_mutation(
                        app,
                        op.as_ref(),
                        visible_height,
                    );
                    (flow, true)
                }
                Err(msg) => {
                    close_context_menu(app);
                    app.ui.status_message = Some(msg);
                    (Flow::Continue, true)
                }
            }
        }
    }
}

/// Handles mouse interactions inside or outside the interactive Options & Config drawer.
#[allow(clippy::too_many_lines)]
fn handle_option_menu_mouse(
    mouse: MouseEvent,
    observed_at: Instant,
    count: u8,
    drawer: &DrawerLayout,
    app: &mut AppState,
    visible_height: usize,
) -> EventOutcome {
    // Revalidate live OptionMenuState against the presented DrawerLayout so a keyboard mutation
    // earlier in the same drained batch (e.g. cancelling ConfirmResetAll, toggling search,
    // switching category, or scrolling) cannot let a queued click hit stale drawer coordinates.
    let live_stale = match app.modal.as_ref().and_then(ModalState::as_option_menu) {
        None => true,
        Some(live) => {
            let notice_changed_for_event = live.notice.is_some() != drawer.has_notice
                && (drawer.is_compact_fallback
                    || matches!(
                        mouse.kind,
                        MouseEventKind::Down(MouseButton::Left | MouseButton::Right)
                    ));
            let mode_or_filter_changed = live.mode != drawer.mode
                || notice_changed_for_event
                || live.filter_query.trim().is_empty() == drawer.has_filter
                || (!drawer.is_compact_fallback && live.category != drawer.category);
            let scroll_changed_for_press = !drawer.is_compact_fallback
                && matches!(
                    mouse.kind,
                    MouseEventKind::Down(MouseButton::Left | MouseButton::Right)
                )
                && live.effective_scroll_top(
                    usize::from(drawer.list_rows),
                    app.config.options.locale(),
                ) != drawer.scroll_top;
            mode_or_filter_changed || scroll_changed_for_press
        }
    };
    if live_stale {
        app.ui.mouse.drawer_scrollbar_drag = None;
        app.ui.mouse.last_option_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }

    let in_drawer = mouse.row >= drawer.start_y
        && mouse.row < drawer.start_y.saturating_add(drawer.height)
        && mouse.column < drawer.width;

    match mouse.kind {
        MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
            if mouse
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
            {
                return EventOutcome::IGNORED;
            }
            if !in_drawer || drawer.mode == OptionMenuMode::ConfirmResetAll {
                return EventOutcome::IGNORED;
            }
            let Some(ModalState::OptionMenu(ref mut menu)) = app.modal else {
                return EventOutcome::IGNORED;
            };
            let notches = usize::from(count.max(1));
            if drawer.is_compact_fallback {
                if drawer.mode != OptionMenuMode::Browse || drawer.has_notice {
                    return EventOutcome::IGNORED;
                }
                let before = menu.selected;
                for _ in 0..notches {
                    if mouse.kind == MouseEventKind::ScrollUp {
                        menu.prev();
                    } else {
                        menu.next();
                    }
                }
                return if menu.selected == before {
                    EventOutcome::IGNORED
                } else {
                    EventOutcome {
                        flow: Flow::Continue,
                        repaint: Repaint::Paced,
                        counts_as_navigation: false,
                    }
                };
            }
            let wheel_step = usize::from(app.config.options.mouse_scroll).max(1);
            let step = wheel_step.saturating_mul(notches);
            let step_isize = isize::try_from(step).unwrap_or(isize::MAX);
            let delta = if mouse.kind == MouseEventKind::ScrollUp {
                -step_isize
            } else {
                step_isize
            };
            if menu.scroll_clamped(delta, usize::from(drawer.list_rows)) {
                menu.notice = None;
                EventOutcome {
                    flow: Flow::Continue,
                    repaint: Repaint::Paced,
                    counts_as_navigation: false,
                }
            } else {
                EventOutcome::IGNORED
            }
        }
        MouseEventKind::Up(MouseButton::Left) => {
            app.ui.mouse.drawer_scrollbar_drag = None;
            if let Some(ref mut prev) = app.ui.mouse.last_option_click {
                prev.released = true;
            }
            EventOutcome::IGNORED
        }
        MouseEventKind::Drag(MouseButton::Left) => {
            let Some(sb_drag) = app.ui.mouse.drawer_scrollbar_drag else {
                app.ui.mouse.last_option_click = None;
                return EventOutcome::IGNORED;
            };
            let travel = sb_drag.track_height.saturating_sub(sb_drag.thumb_size);
            if travel == 0 || sb_drag.total_items <= usize::from(sb_drag.track_height) {
                return EventOutcome::IGNORED;
            }
            let desired_thumb = (i32::from(mouse.row)
                - i32::from(sb_drag.track_start_y)
                - i32::from(sb_drag.grab_offset))
            .clamp(0, i32::from(travel));
            let desired_thumb_u = usize::try_from(desired_thumb).unwrap_or(0);
            let travel_u = usize::from(travel);
            let max_scroll = sb_drag
                .total_items
                .saturating_sub(usize::from(sb_drag.track_height));
            let scroll_top = (desired_thumb_u.saturating_mul(max_scroll) + travel_u / 2) / travel_u;
            let Some(ModalState::OptionMenu(ref mut menu)) = app.modal else {
                return EventOutcome::IGNORED;
            };
            if menu.set_scroll_top(scroll_top, usize::from(sb_drag.track_height)) {
                menu.notice = None;
                EventOutcome {
                    flow: Flow::Continue,
                    repaint: Repaint::Paced,
                    counts_as_navigation: false,
                }
            } else {
                EventOutcome::IGNORED
            }
        }
        MouseEventKind::Down(MouseButton::Right) => {
            if !mouse.modifiers.is_empty() {
                return EventOutcome::IGNORED;
            }
            app.ui.mouse.drawer_scrollbar_drag = None;
            app.ui.mouse.last_option_click = None;
            if in_drawer {
                // Right-click inside the Options drawer (including option rows) is a strict no-op.
                return EventOutcome::IGNORED;
            }
            if drawer.mode == OptionMenuMode::ConfirmResetAll {
                if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                    menu.mode = OptionMenuMode::Browse;
                }
                return EventOutcome::immediate(Flow::Continue);
            }
            let flow = apply_modal_result(app, PromptResult::Cancel, visible_height);
            EventOutcome::immediate(flow)
        }
        MouseEventKind::Down(MouseButton::Left) => {
            if !mouse.modifiers.is_empty() {
                return EventOutcome::IGNORED;
            }
            app.ui.mouse.drawer_scrollbar_drag = None;
            if !in_drawer {
                app.ui.mouse.last_option_click = None;
                if drawer.mode == OptionMenuMode::ConfirmResetAll {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                        menu.mode = OptionMenuMode::Browse;
                    }
                    return EventOutcome::immediate(Flow::Continue);
                }
                let flow = apply_modal_result(app, PromptResult::Cancel, visible_height);
                return EventOutcome::immediate(flow);
            }

            if drawer.mode == OptionMenuMode::ConfirmResetAll {
                app.ui.mouse.last_option_click = None;
                if mouse.row == drawer.footer_y
                    && let Some(hit) = drawer
                        .footer_controls
                        .iter()
                        .find(|c| c.span.contains(mouse.column))
                {
                    match hit.control {
                        DrawerFooterControl::ConfirmResetYes => {
                            if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                                menu.mode = OptionMenuMode::Browse;
                            }
                            let flow = apply_modal_result(
                                app,
                                PromptResult::OptionChanged(crate::options::MenuAction::ResetAll),
                                visible_height,
                            );
                            return EventOutcome::immediate(flow);
                        }
                        DrawerFooterControl::ConfirmResetNo => {
                            if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                                menu.mode = OptionMenuMode::Browse;
                            }
                            return EventOutcome::immediate(Flow::Continue);
                        }
                        _ => {}
                    }
                }
                return EventOutcome::IGNORED;
            }

            if drawer.is_compact_fallback {
                if drawer.has_notice {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                        menu.notice = None;
                    }
                    return EventOutcome::immediate(Flow::Continue);
                }
                if drawer.mode == OptionMenuMode::Browse
                    && let (Some(item_idx), Some(val_span)) =
                        (drawer.compact_item_idx, drawer.compact_value_span)
                    && val_span.contains(mouse.column)
                {
                    let matches_live = app
                        .modal
                        .as_ref()
                        .and_then(ModalState::as_option_menu)
                        .is_some_and(|m| m.selected == item_idx);
                    if !matches_live {
                        return EventOutcome::IGNORED;
                    }
                    if suppress_option_second_click(app, item_idx, observed_at) {
                        return EventOutcome::IGNORED;
                    }
                    app.ui.mouse.last_option_click = Some(LastOptionClick {
                        item_idx,
                        pressed_at: observed_at,
                        released: false,
                        activated: true,
                    });
                    let flow = apply_modal_result(
                        app,
                        PromptResult::OptionChanged(TOGGLE_MENU_ITEMS[item_idx].action),
                        visible_height,
                    );
                    return EventOutcome::immediate(flow);
                }
                return EventOutcome::IGNORED;
            }

            // Full drawer: footer controls (or dismiss notice).
            if mouse.row == drawer.footer_y {
                app.ui.mouse.last_option_click = None;
                if drawer.has_notice {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                        menu.notice = None;
                    }
                    return EventOutcome::immediate(Flow::Continue);
                }
                let Some(hit) = drawer
                    .footer_controls
                    .iter()
                    .find(|c| c.span.contains(mouse.column))
                else {
                    return EventOutcome::IGNORED;
                };
                match hit.control {
                    DrawerFooterControl::Search => {
                        if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                            menu.notice = None;
                            menu.mode = OptionMenuMode::Search;
                        }
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    DrawerFooterControl::Save => {
                        if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                            menu.notice = None;
                        }
                        let flow = apply_modal_result(
                            app,
                            PromptResult::SaveConfig {
                                path: None,
                                minimal: true,
                            },
                            visible_height,
                        );
                        return EventOutcome::immediate(flow);
                    }
                    DrawerFooterControl::Reset => {
                        let reset_act =
                            if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                                menu.notice = None;
                                menu.sync_selection_to_visible();
                                if menu.visible_indices().is_empty() {
                                    None
                                } else {
                                    menu.current_reset_action()
                                }
                            } else {
                                None
                            };
                        if let Some(act) = reset_act {
                            let flow = apply_modal_result(
                                app,
                                PromptResult::OptionChanged(act),
                                visible_height,
                            );
                            return EventOutcome::immediate(flow);
                        }
                        return EventOutcome::IGNORED;
                    }
                    DrawerFooterControl::Close => {
                        let flow = apply_modal_result(app, PromptResult::Cancel, visible_height);
                        return EventOutcome::immediate(flow);
                    }
                    DrawerFooterControl::Done => {
                        if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                            menu.notice = None;
                            if menu.filter_query.trim().is_empty() {
                                menu.filter_query.clear();
                            }
                            menu.mode = OptionMenuMode::Browse;
                        }
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    DrawerFooterControl::Clear => {
                        if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                            menu.notice = None;
                            menu.filter_query.clear();
                            menu.mode = OptionMenuMode::Browse;
                            menu.sync_selection_to_visible();
                        }
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    DrawerFooterControl::ConfirmResetYes | DrawerFooterControl::ConfirmResetNo => {
                        return EventOutcome::IGNORED;
                    }
                }
            }

            // Full drawer: tab bar or search bar.
            if Some(mouse.row) == drawer.tab_row_y {
                app.ui.mouse.last_option_click = None;
                if let Some(span) = drawer.search_bar_span
                    && span.contains(mouse.column)
                {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                        menu.notice = None;
                        menu.mode = OptionMenuMode::Search;
                    }
                    return EventOutcome::immediate(Flow::Continue);
                }
                if let Some(tab_hit) = drawer.tabs.iter().find(|t| t.span.contains(mouse.column)) {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                        menu.notice = None;
                        menu.set_category_tab(tab_hit.tab);
                    }
                    return EventOutcome::immediate(Flow::Continue);
                }
                return EventOutcome::IGNORED;
            }

            // Full drawer: scrollbar column (track paging or thumb grab).
            if let Some(sb) = drawer.scrollbar
                && mouse.column == sb.col
                && mouse.row >= sb.start_y
                && mouse.row < sb.start_y.saturating_add(sb.height)
            {
                app.ui.mouse.last_option_click = None;
                let rel_y = mouse.row - sb.start_y;
                if rel_y < sb.thumb_start {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal
                        && menu.scroll_clamped(
                            -(isize::try_from(sb.height.max(1)).unwrap_or(1)),
                            usize::from(sb.height),
                        )
                    {
                        menu.notice = None;
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    return EventOutcome::IGNORED;
                }
                if rel_y >= sb.thumb_start.saturating_add(sb.thumb_size) {
                    if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal
                        && menu.scroll_clamped(
                            isize::try_from(sb.height.max(1)).unwrap_or(1),
                            usize::from(sb.height),
                        )
                    {
                        menu.notice = None;
                        return EventOutcome::immediate(Flow::Continue);
                    }
                    return EventOutcome::IGNORED;
                }
                if sb.height > sb.thumb_size && sb.total_items > usize::from(sb.height) {
                    app.ui.mouse.drawer_scrollbar_drag = Some(DrawerScrollbarDrag {
                        grab_offset: rel_y - sb.thumb_start,
                        track_start_y: sb.start_y,
                        track_height: sb.height,
                        thumb_size: sb.thumb_size,
                        total_items: sb.total_items,
                    });
                }
                return EventOutcome::IGNORED;
            }

            // Full drawer: visible option row.
            let Some(row_hit) = drawer.rows.iter().find(|r| r.y == mouse.row) else {
                return EventOutcome::IGNORED;
            };
            let is_live_visible = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .is_some_and(|m| m.visible_indices().contains(&row_hit.item_idx));
            if !is_live_visible {
                return EventOutcome::IGNORED;
            }

            let on_left_arrow = row_hit.left_arrow.is_some_and(|s| s.contains(mouse.column));
            let on_right_arrow = row_hit
                .right_arrow
                .is_some_and(|s| s.contains(mouse.column));
            let on_value = row_hit.value_span.is_some_and(|s| s.contains(mouse.column));
            let on_label = row_hit.label_span.contains(mouse.column);

            if drawer.mode == OptionMenuMode::Search {
                if !(on_label || on_value || on_left_arrow || on_right_arrow) {
                    return EventOutcome::IGNORED;
                }
                if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                    menu.notice = None;
                    if menu.filter_query.trim().is_empty() {
                        menu.filter_query.clear();
                    }
                    menu.mode = OptionMenuMode::Browse;
                    menu.set_viewport_rows(usize::from(drawer.list_rows.max(1)));
                    let _ = menu.select_visible_item(row_hit.item_idx);
                }
                app.ui.mouse.last_option_click = Some(LastOptionClick {
                    item_idx: row_hit.item_idx,
                    pressed_at: observed_at,
                    released: false,
                    activated: false,
                });
                return EventOutcome::immediate(Flow::Continue);
            }

            // Padding outside label, value, and arrows never adjusts values.
            if !(on_label || on_value || on_left_arrow || on_right_arrow) {
                return EventOutcome::IGNORED;
            }

            let was_selected = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .is_some_and(|m| m.selected == row_hit.item_idx);

            if !was_selected && on_label {
                if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                    menu.notice = None;
                    menu.set_viewport_rows(usize::from(drawer.list_rows.max(1)));
                    let _ = menu.select_visible_item(row_hit.item_idx);
                }
                app.ui.mouse.last_option_click = Some(LastOptionClick {
                    item_idx: row_hit.item_idx,
                    pressed_at: observed_at,
                    released: false,
                    activated: false,
                });
                return EventOutcome::immediate(Flow::Continue);
            }

            if suppress_option_second_click(app, row_hit.item_idx, observed_at) {
                return EventOutcome::IGNORED;
            }

            let action = if let Some(ModalState::OptionMenu(ref mut menu)) = app.modal {
                menu.notice = None;
                menu.set_viewport_rows(usize::from(drawer.list_rows.max(1)));
                let _ = menu.select_visible_item(row_hit.item_idx);
                if on_left_arrow {
                    menu.current_prev_action()
                } else {
                    menu.current_item().action
                }
            } else {
                return EventOutcome::IGNORED;
            };

            app.ui.mouse.last_option_click = Some(LastOptionClick {
                item_idx: row_hit.item_idx,
                pressed_at: observed_at,
                released: false,
                activated: true,
            });
            let flow = apply_modal_result(app, PromptResult::OptionChanged(action), visible_height);
            EventOutcome::immediate(flow)
        }
        _ => EventOutcome::IGNORED,
    }
}

/// Returns `true` (and consumes the pair) if this click is the suppressed second click
/// within 400 ms of a prior activation on the same option.
fn suppress_option_second_click(app: &mut AppState, item_idx: usize, observed_at: Instant) -> bool {
    let suppress = app.ui.mouse.last_option_click.is_some_and(|prev| {
        prev.activated
            && prev.released
            && prev.item_idx == item_idx
            && observed_at.saturating_duration_since(prev.pressed_at) <= DOUBLE_CLICK_INTERVAL
    });
    if suppress {
        app.ui.mouse.last_option_click = None;
    }
    suppress
}

/// Dispatches vertical and horizontal (native or Shift+vertical) wheel bursts.
fn handle_wheel_event(
    mouse: MouseEvent,
    count: u8,
    app: &mut AppState,
    visible_height: usize,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    // Reject unsupported Ctrl/Alt modifiers on wheel events.
    if mouse
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
    {
        return EventOutcome::IGNORED;
    }
    app.ui.mouse.last_left_click = None;

    // Reject stale pre-repaint wheel events when the live layout changed mid-batch
    // (e.g., `O` maximize or view switch followed by trackpad momentum scroll), while
    // preserving geometry-free / unrendered headless wheel tests where `!hits.valid`.
    let layout_opt = if let Some((w, h)) = dimensions {
        let live_layout = app.view_layout(w, h);
        let stale_presented = {
            let presented = app.ui.renderer.borrow();
            let hits = presented.presented_hits();
            hits.valid
                && (hits.width != w
                    || hits.height != h
                    || hits.modal_tag != PresentedModalKind::None
                    || hits.layout != live_layout)
        };
        if stale_presented {
            return EventOutcome::immediate(Flow::Continue);
        }
        live_layout
    } else {
        None
    };
    let pointed = layout_opt.and_then(|layout| layout.pane_at(mouse.column, mouse.row));
    let (target, pane_height) = match pointed {
        Some(pane) => (Some(pane.kind), pane.visible_height()),
        None => (app.active_view(), visible_height),
    };
    let Some(target) = target else {
        return EventOutcome::IGNORED;
    };

    let notches = usize::from(count.max(1));
    let shift = mouse.modifiers.contains(KeyModifiers::SHIFT);

    // Horizontal wheel: native Left/Right (never remapped twice) or Shift+Up/Down.
    let dir = match mouse.kind {
        MouseEventKind::ScrollLeft => WheelDir::Left,
        MouseEventKind::ScrollRight => WheelDir::Right,
        MouseEventKind::ScrollUp if shift => WheelDir::Left,
        MouseEventKind::ScrollDown if shift => WheelDir::Right,
        MouseEventKind::ScrollUp => WheelDir::Up,
        MouseEventKind::ScrollDown => WheelDir::Down,
        _ => return EventOutcome::IGNORED,
    };

    let before = app.view_ref(target).map(|v| {
        (
            v.cursor(),
            v.scroll_offset(),
            v.col_offset(),
            v.supports_horizontal_scroll(),
        )
    });
    let Some((before_cur, before_scroll, before_col, supports_horiz)) = before else {
        return EventOutcome::IGNORED;
    };

    match dir {
        WheelDir::Left => {
            if !supports_horiz {
                return EventOutcome::IGNORED;
            }
            let step = app.horizontal_scroll_step(target);
            for _ in 0..notches {
                scroll_view_left_with_height(app, target, step, pane_height);
            }
        }
        WheelDir::Right => {
            if !supports_horiz {
                return EventOutcome::IGNORED;
            }
            let step = app.horizontal_scroll_step(target);
            for _ in 0..notches {
                scroll_view_right_with_height(app, target, step, pane_height);
            }
        }
        WheelDir::Down => {
            let wheel_step = usize::from(app.config.options.mouse_scroll).max(1);
            for _ in 0..notches {
                scroll_view_down(app, target, wheel_step, pane_height);
            }
        }
        WheelDir::Up => {
            let wheel_step = usize::from(app.config.options.mouse_scroll).max(1);
            for _ in 0..notches {
                scroll_view_up(app, target, wheel_step, pane_height);
            }
        }
    }

    let after = app
        .view_ref(target)
        .map(|v| (v.cursor(), v.scroll_offset(), v.col_offset()));
    let Some((after_cur, after_scroll, after_col)) = after else {
        return EventOutcome::IGNORED;
    };

    if (before_cur, before_scroll, before_col) == (after_cur, after_scroll, after_col) {
        return EventOutcome::IGNORED;
    }

    if matches!(dir, WheelDir::Up | WheelDir::Down) {
        sync_split_views_after_scroll(app, target);
        // If user scrolls the wheel while holding Left button during a DiffView code selection drag,
        // extend the active selection endpoint along with the scrolled viewport.
        if target == ViewKind::Diff
            && let Some(mut drag) = app.ui.mouse.diff_selection_drag
            && let Some(doc_len) = app.views.diff().and_then(|dv| {
                (dv.document_identity_hash() == drag.selection.doc_identity)
                    .then_some(dv.selection_doc_len(drag.selection.is_fallback))
            })
        {
            let actual_delta = after_scroll.abs_diff(before_scroll);
            if actual_delta > 0 {
                let max_row = doc_len.saturating_sub(1);
                let new_row = if dir == WheelDir::Down {
                    drag.selection
                        .active
                        .row
                        .saturating_add(actual_delta)
                        .min(max_row)
                } else {
                    drag.selection.active.row.saturating_sub(actual_delta)
                };
                drag.moved = true;
                drag.selection.active = synthetic_scroll_selection_point(
                    drag.selection.anchor,
                    new_row,
                    drag.selection.anchor,
                );
                let selection = drag.selection;
                app.ui.mouse.diff_selection_drag = Some(drag);
                if let Some(dv) = app.views.diff_mut() {
                    dv.set_code_selection(Some(selection));
                }
            }
        }
    }

    EventOutcome {
        flow: Flow::Continue,
        repaint: Repaint::Paced,
        counts_as_navigation: true,
    }
}

/// Dispatches a plain (or `Shift`-extended) left-button press against the last-presented hit map.
#[allow(clippy::too_many_lines)]
fn handle_left_down(
    mouse: MouseEvent,
    observed_at: Instant,
    hit_revision: Option<u64>,
    app: &mut AppState,
    dimensions: Option<(u16, u16)>,
) -> EventOutcome {
    let Some((w, h)) = dimensions else {
        // Coordinate clicks require reliable geometry; never guess in geometry-free `handle_event`.
        return EventOutcome::IGNORED;
    };
    let is_shift = mouse.modifiers == KeyModifiers::SHIFT;

    let snap = snapshot_pane_click(app, mouse.column, mouse.row);
    if !snap.valid
        || snap.width != w
        || snap.height != h
        || snap.modal_tag != PresentedModalKind::None
    {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }
    if let Some(pkt_rev) = hit_revision
        && (pkt_rev == 0 || pkt_rev != snap.revision)
    {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::IGNORED;
    }

    // Visible DiffView File Details popover owns input above dividers and panes:
    // first click anywhere dismisses it without click-through.
    if snap.file_details_popover_visible {
        app.ui.mouse.last_left_click = None;
        if let Some(dv) = app.views.diff_mut()
            && dv.close_file_details()
        {
            return EventOutcome::immediate(Flow::Continue);
        }
        return EventOutcome::IGNORED;
    }

    // Check split divider hit (vertical separator `x == primary.width` or stacked lower title bar
    // `y == secondary.y`) before pane chrome/body dispatch.
    if !is_shift
        && let Some(ViewLayout::Split {
            primary,
            secondary,
            vertical,
        }) = snap.layout
    {
        let vertical_hit = vertical && mouse.column == primary.width && primary.width < w;
        let horizontal_hit = !vertical && mouse.row == secondary.y && secondary.y < h;
        if vertical_hit || horizontal_hit {
            let live_matches = matches!(
                app.view_layout(w, h),
                Some(ViewLayout::Split {
                    primary: lp,
                    secondary: ls,
                    vertical: lv,
                }) if lv == vertical
                    && lp.kind == primary.kind
                    && ls.kind == secondary.kind
                    && ((vertical && lp.width == primary.width)
                        || (!vertical && ls.y == secondary.y))
            );
            if !live_matches {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            }
            let cleared_diff_sel = app
                .views
                .diff_mut()
                .is_some_and(crate::view::DiffView::clear_code_selection);
            let (axis, origin_pos, initial_size, secondary_cells) = if vertical {
                app.ui.mouse.last_left_click = None;
                (
                    SplitDragAxis::Vertical,
                    primary.width,
                    app.ui
                        .mouse
                        .session_split_width
                        .unwrap_or(app.config.options.split_view_width),
                    secondary.width,
                )
            } else {
                // Keep `last_left_click` intact until movement happens so an unmoved
                // second click on the stacked lower title bar can double-click maximize.
                (
                    SplitDragAxis::Horizontal,
                    secondary.y,
                    app.ui
                        .mouse
                        .session_split_height
                        .unwrap_or(app.config.options.split_view_height),
                    secondary.height,
                )
            };
            app.ui.mouse.divider_drag = Some(DividerDragState {
                axis,
                primary_kind: primary.kind,
                secondary_kind: secondary.kind,
                term_width: w,
                term_height: h,
                start_col: mouse.column,
                start_row: mouse.row,
                pressed_at: observed_at,
                origin_divider_pos: origin_pos,
                initial_size,
                candidate_size: initial_size,
                guide_pos: origin_pos,
                guide_secondary_cells: secondary_cells,
                moved_axis: false,
            });
            return if cleared_diff_sel {
                EventOutcome::immediate(Flow::Continue)
            } else {
                EventOutcome::IGNORED
            };
        }
    }

    // Reject stale pane clicks if the live layout changed in the same drained batch
    // (e.g. a prior keypress switched views, closed/opened split, or toggled maximize).
    if app.view_layout(w, h) != snap.layout {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }

    let Some((pane, pane_identity, scroll_offset, presented_row)) = snap.pane_hit else {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::IGNORED;
    };

    let pane_kind = pane.kind;
    let pane_height = pane.visible_height();

    // Verify the live pane still matches the painted pane identity.
    if pane_identity_for_view(app, pane_kind) != pane_identity {
        app.ui.mouse.last_left_click = None;
        return EventOutcome::immediate(Flow::Continue);
    }

    let local_y = usize::from(mouse.row.saturating_sub(pane.y));
    let pane_h = usize::from(pane.height);

    // Shift+Left-Click extends (or creates from cursor) a multi-line code selection inside DiffView.
    if is_shift {
        if pane_kind != ViewKind::Diff
            || local_y == 0
            || (pane_h >= 2 && local_y >= pane_h - 1)
            || presented_row == RowIdentity::Inert
            || child_preview_is_stale(app, pane_kind)
        {
            return EventOutcome::IGNORED;
        }
        let Some(painted @ PaintedDiffRow::Document { is_fallback, .. }) = snap.painted_diff_row
        else {
            return EventOutcome::IGNORED;
        };
        let RowIdentity::DiffRow {
            row: painted_row,
            is_fallback: id_fallback,
            anchor_hash,
        } = presented_row
        else {
            return EventOutcome::IGNORED;
        };
        if id_fallback != is_fallback {
            return EventOutcome::IGNORED;
        }
        let local_x = mouse.column.saturating_sub(pane.x);
        let built = app.views.diff().and_then(|dv| {
            if dv.row_anchor_hash(painted_row, is_fallback) != Some(anchor_hash) {
                return None;
            }
            let doc_identity = dv.document_identity_hash();
            let existing = dv.code_selection().filter(|s| s.is_fallback == is_fallback);
            let locked = existing.map(|s| s.side);
            let (side, code_only, in_gutter, active_pt) = dv.resolve_selection_point_from_painted(
                painted,
                local_x,
                locked,
                &app.config.options,
            )?;
            let (effective_side, anchor, effective_code_only, line_mode) = if let Some(prev) =
                existing
            {
                (side, prev.anchor, prev.code_only, prev.line_mode)
            } else {
                let anchor_row = dv.cursor_in_selection_doc(is_fallback);
                let anchor_is_sbs = !is_fallback
                    && dv.is_side_by_side_document()
                    && dv
                        .document()
                        .rows
                        .get(anchor_row)
                        .is_some_and(crate::diff::paint::is_sbs_dual_pane_row);
                let (eff_side, eff_code_only) =
                    if side == crate::diff::paint::DiffSelectionSide::Unified && anchor_is_sbs {
                        let inferred = if local_x < pane.width / 2 {
                            crate::diff::paint::DiffSelectionSide::Left
                        } else {
                            crate::diff::paint::DiffSelectionSide::Right
                        };
                        (inferred, true)
                    } else {
                        (side, code_only)
                    };
                (
                    eff_side,
                    DiffSelectionPoint {
                        row: anchor_row,
                        char_start: 0,
                        char_end: 0,
                        past_eol: false,
                    },
                    eff_code_only,
                    in_gutter || anchor_row != active_pt.row,
                )
            };
            Some(DiffCodeSelection {
                doc_identity,
                is_fallback,
                side: effective_side,
                code_only: effective_code_only,
                line_mode,
                anchor,
                active: active_pt,
            })
        });
        let Some(sel) = built else {
            return EventOutcome::IGNORED;
        };
        let _ = focus_split_pane_if_other(app, pane_kind);
        app.ui.mouse.last_left_click = None;
        app.ui.clear_pending_keymap();
        if let Some(dv) = app.views.diff_mut() {
            dv.set_code_selection(Some(sel));
        }
        if !copy_diff_selection_to_clipboard(app)
            && let Some(dv) = app.views.diff_mut()
        {
            dv.clear_code_selection();
        }
        return EventOutcome::immediate(Flow::Continue);
    }

    let cleared_diff_sel = app
        .views
        .diff_mut()
        .is_some_and(crate::view::DiffView::clear_code_selection);
    let focus_changed = focus_split_pane_if_other(app, pane_kind);

    // Title bar (row 0): focus; double-click toggles maximize/restore only for an owned split.
    if local_y == 0 {
        let target = ClickTarget::TitleBar;
        let is_dbl = app.ui.mouse.last_left_click.as_ref().is_some_and(|prev| {
            matches_double_click(
                app,
                prev,
                pane_kind,
                target,
                mouse.column,
                mouse.row,
                observed_at,
            )
        });
        if is_dbl && app.split_views().is_some() {
            app.ui.mouse.last_left_click = None;
            let flow = execute_action(app, &Action::Maximize, pane_height);
            return EventOutcome::immediate(flow);
        }
        app.ui.mouse.last_left_click = Some(LastLeftClick {
            pane_kind,
            target,
            col: mouse.column,
            row: mouse.row,
            pressed_at: observed_at,
            released: false,
        });
        return if focus_changed || cleared_diff_sel {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    }

    // Status bar (bottom row of pane): focus only, never implicit row selection.
    if pane_h >= 2 && local_y >= pane_h - 1 {
        app.ui.mouse.last_left_click = None;
        return if focus_changed || cleared_diff_sel {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    }

    // Body row (`1 .. pane_h - 1`).
    let body_idx = local_y - 1;
    if presented_row == RowIdentity::Inert {
        app.ui.mouse.last_left_click = None;
        return if focus_changed || cleared_diff_sel {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    }

    // Reject row actions on an out-of-date split child preview until owner and child agree.
    if child_preview_is_stale(app, pane_kind) {
        app.ui.mouse.last_left_click = None;
        return if focus_changed || cleared_diff_sel {
            EventOutcome::immediate(Flow::Continue)
        } else {
            EventOutcome::IGNORED
        };
    }

    // Resolve and revalidate the live logical row against the presented row identity.
    let target_logical_row = match presented_row {
        RowIdentity::DiffSticky { file_idx, .. } => {
            let Some(header_row) = app.views.diff().and_then(|dv| dv.file_header_row(file_idx))
            else {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            };
            header_row
        }
        RowIdentity::DiffRow {
            row: painted_row,
            is_fallback,
            anchor_hash,
        } => {
            let Some(dv) = app.views.diff() else {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            };
            if dv.row_anchor_hash(painted_row, is_fallback) != Some(anchor_hash) {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            }
            if is_fallback {
                if dv.is_in_fallback_mode() {
                    painted_row
                } else {
                    let Some(mapped) = dv.resolve_fallback_row_strict(painted_row) else {
                        // Ambiguous/missing fallback match: align and repaint first, require another click.
                        app.ui.mouse.last_left_click = None;
                        return EventOutcome::immediate(Flow::Continue);
                    };
                    mapped
                }
            } else if dv.is_in_fallback_mode() {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            } else {
                painted_row
            }
        }
        _ => {
            let logical = scroll_offset.saturating_add(body_idx);
            let live_id = live_row_identity(app, pane_kind, logical);
            if live_id != presented_row {
                app.ui.mouse.last_left_click = None;
                return EventOutcome::immediate(Flow::Continue);
            }
            logical
        }
    };

    // Snapshot old selection before moving cursor via `dispatch_nav_motion_for_view`.
    let old_cur = app.view_ref(pane_kind).map(View::cursor);
    let old_scroll = app.view_ref(pane_kind).map(View::scroll_offset);
    let old_sel_id = old_cur.map(|c| live_row_identity(app, pane_kind, c));

    app.ui.clear_pending_keymap();
    dispatch_nav_motion_for_view(
        app,
        pane_kind,
        NavMotion::SetCursor(target_logical_row),
        pane_height,
    );

    let new_cur = app.view_ref(pane_kind).map(View::cursor);
    let new_scroll = app.view_ref(pane_kind).map(View::scroll_offset);
    let new_sel_id = new_cur.map(|c| live_row_identity(app, pane_kind, c));
    let selection_changed = old_sel_id != new_sel_id;
    let moved_or_scrolled = old_cur != new_cur || old_scroll != new_scroll;

    // Sync an already-open split preview ONCE when the semantic target changed.
    if selection_changed {
        if pane_kind == ViewKind::Status && matches!(presented_row, RowIdentity::StatusHeader(_)) {
            sync_split_status_section_header_click(app);
        } else {
            sync_split_views_after_scroll(app, pane_kind);
        }
    }

    // Check for double-click activation (requires prior release, <=400ms, same target/cell).
    let click_target = ClickTarget::Body(presented_row);
    let is_double_click = supports_body_double_click_enter(pane_kind)
        && app.ui.mouse.last_left_click.as_ref().is_some_and(|prev| {
            matches_double_click(
                app,
                prev,
                pane_kind,
                click_target,
                mouse.column,
                mouse.row,
                observed_at,
            )
        });

    if is_double_click {
        // Clear pair immediately so a triple click cannot activate twice.
        app.ui.mouse.last_left_click = None;
        if matches!(pane_kind, ViewKind::Tree | ViewKind::Grep) {
            app.tasks.blob_preview.cancel_and_clear(false);
        }
        let flow = execute_action(app, &Action::Enter, pane_height);
        return EventOutcome::immediate_nav(flow);
    }

    app.ui.mouse.last_left_click = Some(LastLeftClick {
        pane_kind,
        target: click_target,
        col: mouse.column,
        row: mouse.row,
        pressed_at: observed_at,
        released: false,
    });

    // Arm a potential multi-line code selection drag inside DiffView body rows.
    if pane_kind == ViewKind::Diff
        && let Some(painted @ PaintedDiffRow::Document { is_fallback, .. }) = snap.painted_diff_row
        && let Some(dv) = app.views.diff()
    {
        let local_x = mouse.column.saturating_sub(pane.x);
        if let Some((side, code_only, in_gutter, anchor)) =
            dv.resolve_selection_point_from_painted(painted, local_x, None, &app.config.options)
        {
            app.ui.mouse.diff_selection_drag = Some(DiffSelectionDrag {
                pane,
                selection: DiffCodeSelection {
                    doc_identity: dv.document_identity_hash(),
                    is_fallback,
                    side,
                    code_only,
                    line_mode: in_gutter,
                    anchor,
                    active: anchor,
                },
                start_col: mouse.column,
                start_row: mouse.row,
                moved: false,
            });
        }
    }

    if focus_changed || moved_or_scrolled || selection_changed || cleared_diff_sel {
        EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Immediate,
            counts_as_navigation: moved_or_scrolled || selection_changed,
        }
    } else {
        EventOutcome::IGNORED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        handle_event_outcome_with_dimensions, handle_packet_with_dimensions, render_active,
    };
    use crate::headless::HeadlessTerminal;
    use crate::tty::input::InputPacket;
    use crate::view::{
        BlameView, BlobView, DiffView, GrepMatch, GrepView, HelpView, LogView, MainView, PagerView,
        ReflogView, RefsView, StashView, StatusView, TreeView,
    };
    use crossterm::event::{Event, KeyCode, KeyEvent};
    use std::io;
    use std::sync::Arc;
    use tigrs_git::{
        BlameLine, BlameResult, BlobContent, CommitDiff, CommitSummary, DiffHunk, DiffLineKind,
        DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine, RefEntry, RefKind, ReflogEntry,
        StashEntry, StatusItem, StatusReport, TreeEntry, TreeEntryKind, TreeListing,
    };

    fn oid(byte: u8) -> ObjectId {
        let mut bytes = [0u8; 20];
        bytes[0] = byte;
        bytes[19] = byte.wrapping_add(1);
        ObjectId::from_bytes_or_panic(&bytes)
    }

    fn make_commit(n: u8, subject: &str) -> CommitSummary {
        CommitSummary {
            id: oid(n),
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000 + i64::from(n) * 60,
            summary: Box::from(subject),
        }
    }

    fn make_diff(commit_byte: u8, line_count: usize) -> CommitDiff {
        let lines: Vec<HunkLine> = (0..line_count)
            .map(|i| HunkLine {
                kind: if i % 3 == 0 {
                    DiffLineKind::Add
                } else {
                    DiffLineKind::Context
                },
                content: format!("diff line {i} with enough text to test wrap and scroll"),
                no_newline_at_eof: false,
            })
            .collect();
        CommitDiff {
            commit_id: oid(commit_byte),
            parent_ids: vec![],
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
            title: Arc::from(format!("Commit {commit_byte}")),
            body: None,
            files: vec![FileDiff {
                path: "src/lib.rs".to_string(),
                status: FileChangeStatus::Modified,
                old_mode: Some(0o100_644),
                new_mode: Some(0o100_644),
                hunks: vec![DiffHunk {
                    old_start: 1,
                    old_len: line_count as u32,
                    new_start: 1,
                    new_len: line_count as u32,
                    func_context: Some("fn sample()".to_string()),
                    lines,
                    raw_lines: Vec::new(),
                }],
                additions: line_count / 3,
                deletions: 0,
                ..FileDiff::default()
            }],
            stats: DiffSummaryStats {
                files_changed: 1,
                insertions: line_count / 3,
                deletions: 0,
            },
            synthetic_kind: None,
            is_shallow: false,
        }
    }

    fn left_down(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn left_up(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Up(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn render_and_rev(app: &AppState, w: u16, h: u16) -> (HeadlessTerminal, u64) {
        let mut term = HeadlessTerminal::new(w, h);
        render_active(app, &mut term, w, h).expect("render");
        let rev = app.ui.renderer.borrow().presented_hits().revision;
        (term, rev)
    }

    #[test]
    fn test_mouse_step2_click_selection_and_hit_revision_race_guards() {
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.ui.mouse.capture_epoch = 1;
        let mut main = MainView::new("main".to_string());
        let mut initial = vec![
            make_commit(1, "Alpha commit"),
            make_commit(2, "Beta commit"),
            make_commit(3, "Gamma commit"),
        ];
        for i in 4..=12u8 {
            initial.push(make_commit(i, &format!("Visible filler {i}")));
        }
        main.append_commits(initial);
        main.set_finished();
        app.views.set_main(main);
        app.push_view(ViewKind::Main);

        let (term, rev1) = render_and_rev(&app, 80, 12);
        assert!(rev1 > 0);
        term.assert_line_contains(2, "Beta commit");

        let t0 = Instant::now();
        // Click row 2 (Beta commit, logical index 1) with matching revision.
        let pkt = InputPacket::single(left_down(10, 2), t0, 1, rev1);
        let out = handle_packet_with_dimensions(&pkt, &mut app, 80, 12, true);
        assert_eq!(out.repaint, Repaint::Immediate);
        assert!(out.counts_as_navigation);
        assert_eq!(app.views.main().unwrap().cursor_index(), 1);

        // Cosmetic-only repaint (cursor highlight moved from 0 -> 1) must NOT churn revision.
        let (_, rev_cosmetic) = render_and_rev(&app, 80, 12);
        assert_eq!(
            rev_cosmetic, rev1,
            "cosmetic cursor-only repaint must preserve structural hit revision"
        );

        // Appending commits strictly below the 10-row visible viewport must NOT churn revision.
        let mut extra = Vec::new();
        for i in 13..=30u8 {
            extra.push(make_commit(i, &format!("Below viewport {i}")));
        }
        app.views.main_mut().unwrap().append_commits(extra);
        let (_, rev_below) = render_and_rev(&app, 80, 12);
        assert_eq!(
            rev_below, rev1,
            "commits appended below visible viewport must preserve hit revision"
        );

        // Now replace row 1 with a DIFFERENT OID having the IDENTICAL display text ("Beta commit").
        let mut replaced = MainView::new("main".to_string());
        replaced.append_commits(vec![
            make_commit(1, "Alpha commit"),
            make_commit(99, "Beta commit"),
            make_commit(3, "Gamma commit"),
        ]);
        replaced.set_finished();
        app.views.set_main(replaced);

        // A queued click read BEFORE the replacement (using old `rev1`) MUST be rejected even
        // before flushing (live identity mismatch) AND after flushing (revision mismatch).
        let stale_before_flush =
            InputPacket::single(left_down(10, 2), t0 + Duration::from_millis(50), 1, rev1);
        let _ = handle_packet_with_dimensions(&stale_before_flush, &mut app, 80, 12, true);
        assert_eq!(
            app.views.main().unwrap().cursor_index(),
            0,
            "queued click on replaced OID (identical text) must not select new row before flush"
        );

        let (_, rev2) = render_and_rev(&app, 80, 12);
        assert_ne!(
            rev2, rev1,
            "replacing OID at same row must bump structural hit revision"
        );
        let stale_after_flush =
            InputPacket::single(left_down(10, 2), t0 + Duration::from_millis(60), 1, rev1);
        let out_stale = handle_packet_with_dimensions(&stale_after_flush, &mut app, 80, 12, true);
        assert_eq!(out_stale, EventOutcome::IGNORED);
        assert_eq!(app.views.main().unwrap().cursor_index(), 0);

        // Fresh click with `rev2` selects the newly presented row.
        let fresh = InputPacket::single(left_down(10, 2), t0 + Duration::from_millis(70), 1, rev2);
        let _ = handle_packet_with_dimensions(&fresh, &mut app, 80, 12, true);
        assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    }

    #[test]
    fn test_mouse_step2_failed_write_and_zero_size_invalidate_hits() {
        struct FailWriter;
        impl io::Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut app = AppState::default();
        app.config.options.mouse = true;
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "One"), make_commit(2, "Two")]);
        main.set_finished();
        app.views.set_main(main);
        app.push_view(ViewKind::Main);

        let (_, rev) = render_and_rev(&app, 80, 10);
        assert!(rev > 0);

        // Zero-sized frame invalidates hits.
        let mut sink = Vec::new();
        render_active(&app, &mut sink, 0, 10).expect("zero render ok");
        assert!(!app.ui.renderer.borrow().presented_hits().valid);
        assert_eq!(app.ui.renderer.borrow().presented_hits().revision, 0);

        // Re-present validly, then fail write_all -> hits must be invalidated.
        let (_, rev2) = render_and_rev(&app, 80, 10);
        assert!(rev2 > 0);
        app.invalidate_screen();
        let mut fail = FailWriter;
        assert!(render_active(&app, &mut fail, 80, 10).is_err());
        assert!(!app.ui.renderer.borrow().presented_hits().valid);
        assert_eq!(app.ui.renderer.borrow().presented_hits().revision, 0);
    }

    #[test]
    fn test_mouse_step2_double_click_timing_boundaries_triple_click_and_intervening_key() {
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.ui.mouse.capture_epoch = 1;
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "One"), make_commit(2, "Two")]);
        main.set_finished();
        app.views.set_main(main);
        app.views.set_diff(DiffView::new(make_diff(1, 20)));
        app.push_view(ViewKind::Main);
        app.push_view(ViewKind::Diff);
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
        assert!(!app.views.is_maximized());

        let (_, rev) = render_and_rev(&app, 100, 20);
        let t0 = Instant::now();

        // Title bar double-click at 401 ms must NOT toggle maximize.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 0),
            t0,
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 0),
            t0 + Duration::from_millis(50),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 0),
            t0 + Duration::from_millis(401),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        assert!(
            !app.views.is_maximized(),
            "401ms elapsed must not double-click"
        );

        // Intervening keypress clears pending click pair so a subsequent click at 100ms does not double-click.
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 0),
            t0 + Duration::from_millis(420),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
            t0 + Duration::from_millis(430),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 0),
            t0 + Duration::from_millis(500),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        assert!(
            !app.views.is_maximized(),
            "intervening key must clear click pair"
        );

        // Exact 400 ms boundary with release in between MUST trigger maximize; 3rd click must NOT toggle back.
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 0),
            t0 + Duration::from_millis(510),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_down(11, 0),
            t0 + Duration::from_millis(900),
            1,
            None,
            Some(1),
            Some(rev),
            &mut app,
            100,
            20,
        );
        assert!(
            app.views.is_maximized(),
            "400ms (+-1 col) title double-click must maximize split"
        );

        // Re-render maximized and send immediate 3rd click -> must stay maximized (triple click clears pair).
        let (_, rev_max) = render_and_rev(&app, 100, 20);
        let _ = handle_event_outcome_with_dimensions(
            &left_up(11, 0),
            t0 + Duration::from_millis(910),
            1,
            None,
            Some(1),
            Some(rev_max),
            &mut app,
            100,
            20,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_down(11, 0),
            t0 + Duration::from_millis(950),
            1,
            None,
            Some(1),
            Some(rev_max),
            &mut app,
            100,
            20,
        );
        assert!(
            app.views.is_maximized(),
            "triple click must not activate twice"
        );
    }

    #[test]
    fn test_mouse_step2_all_13_views_targeting_and_inert_rejection() {
        let mut app = AppState::default();
        app.config.options.mouse = true;

        // 1. Main
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "C1"), make_commit(2, "C2")]);
        main.set_finished();
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.main().unwrap().cursor_index(), 1);
        // Past-EOF filler `~` at row 5 must not move cursor.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 5),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.main().unwrap().cursor_index(), 1);

        // 2. Status (Header selectable, Item selectable, Empty spacer inert)
        let report = StatusReport {
            branch: "main".to_string(),
            head_commit: Some(oid(1)),
            staged: vec![StatusItem::new('M', StatusSection::Staged, "a.rs", None)],
            unstaged: vec![StatusItem::new('M', StatusSection::Unstaged, "b.rs", None)],
            untracked: vec![],
            unmerged: vec![],
        };
        app.views.set_status(StatusView::new(report));
        app.views.focus_only(ViewKind::Status);
        let (_, rev) = render_and_rev(&app, 80, 10);
        // Row 0 = title; body rows: 0=Staged header (y=1), 1=a.rs (y=2), 2=Empty (y=3), 3=Unstaged header (y=4), 4=b.rs (y=5)
        let _ = handle_event_outcome_with_dimensions(
            &left_down(4, 5),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.status().unwrap().cursor_index(), 4);
        // Clicking Empty spacer (y=3) is inert -> cursor stays at 4.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(4, 3),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.status().unwrap().cursor_index(), 4);
        // Clicking Staged Header (y=1) selects header row 0.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(4, 1),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.status().unwrap().cursor_index(), 0);

        // 3. Diff (including popover click-through blocking & horizontal Shift+wheel)
        let mut dv = DiffView::new(make_diff(1, 30));
        dv.toggle_file_details();
        app.views.set_diff(dv);
        app.views.focus_only(ViewKind::Diff);
        let (_, rev) = render_and_rev(&app, 80, 14);
        // First click dismisses file-details popover without moving cursor.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 4),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            14,
        );
        assert!(!app.views.diff().unwrap().is_showing_file_details());
        assert_eq!(app.views.diff().unwrap().cursor(), 0);
        // Next render & click moves cursor.
        let (_, rev) = render_and_rev(&app, 80, 14);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 4),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            14,
        );
        assert_eq!(app.views.diff().unwrap().cursor(), 3);

        // 4. Tree
        let listing = TreeListing {
            commit_oid: oid(1),
            path: String::new(),
            parent_path: None,
            entries: vec![
                TreeEntry {
                    name: "a.rs".to_string(),
                    path: "a.rs".to_string(),
                    raw_path: None,
                    kind: TreeEntryKind::Blob,
                    mode: 0o100_644,
                    oid: oid(10),
                    size: Some(12),
                },
                TreeEntry {
                    name: "b.rs".to_string(),
                    path: "b.rs".to_string(),
                    raw_path: None,
                    kind: TreeEntryKind::Blob,
                    mode: 0o100_644,
                    oid: oid(11),
                    size: Some(24),
                },
            ],
        };
        app.views.set_tree(TreeView::new(listing));
        app.views.focus_only(ViewKind::Tree);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.tree().unwrap().cursor(), 1);

        // 5. Blob (including Shift+wheel horizontal scroll)
        let blob = BlobContent {
            oid: oid(10),
            path: "a.rs".to_string(),
            size: 100,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec![
                "fn first_very_long_line_for_horizontal_scroll() {}".to_string(),
                "fn second() {}".to_string(),
            ]),
        };
        app.views.set_blob(BlobView::new(oid(1), blob));
        app.views.focus_only(ViewKind::Blob);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.blob().unwrap().cursor(), 1);
        let shift_down = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 5,
            row: 2,
            modifiers: KeyModifiers::SHIFT,
        });
        let _ = handle_event_outcome_with_dimensions(
            &shift_down,
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert!(app.views.blob().unwrap().col_offset() > 0);
        let native_left = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollLeft,
            column: 5,
            row: 2,
            modifiers: KeyModifiers::NONE,
        });
        let _ = handle_event_outcome_with_dimensions(
            &native_left,
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.blob().unwrap().col_offset(), 0);

        // 6. Blame
        let blame = BlameResult {
            commit_id: oid(1),
            path: "a.rs".to_string(),
            is_binary: false,
            lines: vec![
                BlameLine {
                    line_number: 1,
                    commit_id: oid(1),
                    short_commit_id: Arc::from("0100000"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-01-01"),
                    summary: Arc::from("init"),
                    content: "line 1".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: None,
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 1,
                },
                BlameLine {
                    line_number: 2,
                    commit_id: oid(2),
                    short_commit_id: Arc::from("0200000"),
                    author: Arc::from("Alice"),
                    author_date: Arc::from("2026-01-02"),
                    summary: Arc::from("edit"),
                    content: "line 2".to_string(),
                    is_hunk_start: true,
                    parent_commit_id: Some(oid(1)),
                    source_path: None,
                    raw_source_path: None,
                    source_line_number: 2,
                },
            ],
        };
        app.views.set_blame(BlameView::from_result(blame));
        app.views.focus_only(ViewKind::Blame);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.blame().unwrap().cursor(), 1);

        // 7. Refs
        app.views.set_refs(RefsView::new(vec![
            RefEntry {
                name: "main".to_string(),
                full_name: "refs/heads/main".to_string(),
                kind: RefKind::LocalBranch,
                commit_id: oid(1),
                author_time_secs: 1_700_000_000,
                author_name: "Alice".to_string(),
                summary: "c1".to_string(),
            },
            RefEntry {
                name: "v1".to_string(),
                full_name: "refs/tags/v1".to_string(),
                kind: RefKind::Tag,
                commit_id: oid(2),
                author_time_secs: 1_700_000_060,
                author_name: "Alice".to_string(),
                summary: "c2".to_string(),
            },
        ]));
        app.views.focus_only(ViewKind::Refs);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.refs().unwrap().cursor(), 1);

        // 8. Stash
        app.views.set_stash(StashView::new(vec![
            StashEntry {
                index: 0,
                commit_id: oid(1),
                time_secs: 1_700_000_000,
                summary: "WIP 0".to_string(),
            },
            StashEntry {
                index: 1,
                commit_id: oid(2),
                time_secs: 1_700_000_060,
                summary: "WIP 1".to_string(),
            },
        ]));
        app.views.focus_only(ViewKind::Stash);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.stash().unwrap().cursor(), 1);

        // 9. Reflog
        app.views.set_reflog(ReflogView::new(
            "HEAD".to_string(),
            vec![
                ReflogEntry {
                    index: 0,
                    old_id: oid(0),
                    new_id: oid(1),
                    committer_name: "Alice".to_string(),
                    time_secs: 1_700_000_000,
                    message: "commit: one".to_string(),
                },
                ReflogEntry {
                    index: 1,
                    old_id: oid(1),
                    new_id: oid(2),
                    committer_name: "Alice".to_string(),
                    time_secs: 1_700_000_060,
                    message: "commit: two".to_string(),
                },
            ],
        ));
        app.views.focus_only(ViewKind::Reflog);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.reflog().unwrap().cursor(), 1);

        // 10. Grep
        app.views.set_grep(GrepView::new(
            "fn".to_string(),
            vec![
                GrepMatch {
                    path: "a.rs".to_string(),
                    raw_path: None,
                    line_num: 1,
                    content: "fn a()".to_string(),
                },
                GrepMatch {
                    path: "b.rs".to_string(),
                    raw_path: None,
                    line_num: 4,
                    content: "fn b()".to_string(),
                },
            ],
        ));
        app.views.focus_only(ViewKind::Grep);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.grep().unwrap().cursor(), 1);

        // 11. Log (Empty spacer lines are inert; non-empty lines are selectable)
        let mut log = LogView::new("main");
        log.append_commit_diff(&make_diff(1, 2), None);
        app.views.set_log(log);
        app.views.focus_only(ViewKind::Log);
        let (_, rev) = render_and_rev(&app, 80, 14);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            14,
        );
        assert_eq!(app.views.log().unwrap().cursor(), 1);

        // 12. Pager
        app.views.set_pager(PagerView::new(
            "stdin".to_string(),
            vec!["row 0".to_string(), "row 1".to_string()],
        ));
        app.views.focus_only(ViewKind::Pager);
        let (_, rev) = render_and_rev(&app, 80, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            10,
        );
        assert_eq!(app.views.pager().unwrap().cursor(), 1);

        // 13. Help (Blank rows inert; double-clicking never executes listed command)
        app.views.set_help(HelpView::new());
        app.views.focus_only(ViewKind::Help);
        let (_, rev) = render_and_rev(&app, 80, 20);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, 2),
            Instant::now(),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(app.views.help().unwrap().cursor(), 1);
    }

    #[test]
    fn test_mouse_step2_blob_preview_slot_single_in_flight_coalescing_and_stale_release() {
        use crate::app::tasks::{BlobPreviewIntent, BlobPreviewResponse, BlobPreviewSlot};

        let (tx, _rx) = crossbeam_channel::bounded::<BlobPreviewResponse>(1);
        let mut slot = BlobPreviewSlot::default();
        slot.task.tx = Some(tx);

        let intent_a = BlobPreviewIntent::Tree {
            commit_id: oid(1),
            entry_kind: TreeEntryKind::Blob,
            entry_oid: oid(10),
            path: "a.rs".to_string(),
            owner_epoch: 0,
        };
        let intent_b = BlobPreviewIntent::Tree {
            commit_id: oid(1),
            entry_kind: TreeEntryKind::Blob,
            entry_oid: oid(11),
            path: "b.rs".to_string(),
            owner_epoch: 0,
        };
        let intent_c = BlobPreviewIntent::Tree {
            commit_id: oid(1),
            entry_kind: TreeEntryKind::Blob,
            entry_oid: oid(12),
            path: "c.rs".to_string(),
            owner_epoch: 0,
        };

        // Start A: slot is idle, launches A immediately.
        let (req_a, tok_a, _, _) = slot.schedule_or_queue(intent_a).expect("A starts");
        assert_eq!(slot.running_request_id, Some(req_a));

        // While A is running, select B then C: neither spawns a new job; A is cancelled; C replaces B.
        assert!(slot.schedule_or_queue(intent_b).is_none());
        assert!(tok_a.is_cancelled());
        assert!(slot.schedule_or_queue(intent_c.clone()).is_none());
        assert_eq!(slot.running_request_id, Some(req_a));
        assert_eq!(slot.pending_intent, Some(intent_c.clone()));
        assert!(!slot.task.is_current(req_a));

        // When A finally finishes (even as a stale/cancelled response), it releases `running_request_id`
        // WITHOUT clearing `pending_intent` (C), allowing C to launch next.
        slot.mark_completed(req_a);
        assert_eq!(slot.running_request_id, None);
        let next = slot.pending_intent.take().expect("C preserved");
        assert_eq!(next, intent_c);
        let (req_c, _, _, _) = slot.schedule_or_queue(next).expect("C starts");
        assert_eq!(slot.running_request_id, Some(req_c));
        assert!(slot.task.is_current(req_c));
    }

    fn left_drag(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Drag(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn right_down(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Right),
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn wheel_down(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn wheel_up(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: col,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    #[test]
    fn test_mouse_step3_split_divider_drag_guide_zero_rebuild_and_ephemeral_isolation() {
        use crate::options::{DiffLayout, VerticalSplitMode};
        use crate::prompt::ParsedCommand;

        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.vertical_split = VerticalSplitMode::Vertical;
        app.config.options.split_view_width = SplitSize::Cells(80);
        app.config.options.diff_layout = DiffLayout::SideBySide;
        app.config.options.side_by_side_min_width = 80;
        app.config.saved_options_baseline = app.effective_disk_options();

        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "init"), make_commit(2, "feat")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        app.ui.last_terminal_size = Some((160, 24));

        // Open a SideBySide diff child at width 160 -> primary=79, sep=79, secondary=80 cols.
        let diff = make_diff(2, 5);
        let dv = app.create_diff_view(diff);
        app.views.open_diff(dv);
        app.sync_diff_layout_for_viewport(160, 24);

        let initial_doc_id = app.views.diff().unwrap().document_identity_hash();
        assert!(
            app.views.diff().unwrap().is_side_by_side_document(),
            "80-col child must start in side-by-side layout"
        );

        let (_, rev) = render_and_rev(&app, 160, 24);
        assert_eq!(
            app.view_layout(160, 24),
            Some(ViewLayout::Split {
                primary: PaneLayout {
                    kind: ViewKind::Main,
                    x: 0,
                    y: 0,
                    width: 79,
                    height: 24,
                },
                secondary: PaneLayout {
                    kind: ViewKind::Diff,
                    x: 80,
                    y: 0,
                    width: 80,
                    height: 24,
                },
                vertical: true,
            })
        );

        // Press separator at x=79: arms drag without changing dimensions or rebuilding diff.
        let t0 = Instant::now();
        let out_down = handle_event_outcome_with_dimensions(
            &left_down(79, 5),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            160,
            24,
        );
        assert_eq!(out_down.repaint, Repaint::None);
        assert!(app.ui.mouse.divider_drag.is_some());
        assert_eq!(
            app.views.diff().unwrap().document_identity_hash(),
            initial_doc_id
        );

        // Oscillate across the 80-col threshold (x=80 <-> x=79): guide/readout paints,
        // ZERO pane layout changes, ZERO diff rebuilds!
        for x in [80u16, 79, 80, 79, 80] {
            let out_drag = handle_event_outcome_with_dimensions(
                &left_drag(x, 5),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                160,
                24,
            );
            assert_eq!(out_drag.repaint, Repaint::Paced);
            assert!(!out_drag.counts_as_navigation);
            assert_eq!(
                app.views.diff().unwrap().document_identity_hash(),
                initial_doc_id,
                "oscillating drag must never rebuild diff document"
            );
            assert!(app.views.diff().unwrap().is_side_by_side_document());
            assert_eq!(app.ui.mouse.session_split_width, None);
        }

        // Verify the preview guide and size readout actually paint onto the terminal screen.
        let (term_guide, rev_during_guide) = render_and_rev(&app, 160, 24);
        assert_eq!(
            rev_during_guide, rev,
            "moving the drag guide must not churn hit revision"
        );
        let mid_line = term_guide.line_text(12);
        assert!(
            mid_line.contains("79 cols"),
            "guide readout must display snapped cell count, got: {mid_line:?}"
        );

        // Release at x=80: ONE layout change (secondary=79 cols), ONE diff rebuild to Unified!
        let out_up = handle_event_outcome_with_dimensions(
            &left_up(80, 5),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            160,
            24,
        );
        assert_eq!(out_up.repaint, Repaint::Immediate);
        assert!(app.ui.mouse.divider_drag.is_none());
        assert_eq!(app.ui.mouse.session_split_width, Some(SplitSize::Cells(79)));
        assert_eq!(
            app.config.options.split_view_width,
            SplitSize::Cells(80),
            "dragged split size must be strictly session-only"
        );
        assert_eq!(
            app.effective_disk_options()
                .count_modified_from(&app.config.saved_options_baseline),
            0,
            "session-only drag must never dirty modified count or config.toml"
        );
        assert!(
            !app.views.diff().unwrap().is_side_by_side_document(),
            "releasing at 79 cols must rebuild diff once to unified"
        );
        let unified_doc_id = app.views.diff().unwrap().document_identity_hash();
        assert_ne!(unified_doc_id, initial_doc_id);

        // Drag out and release back on original side (x=80 -> 82 -> 80): ZERO rebuilds!
        let (_, rev2) = render_and_rev(&app, 160, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(80, 5),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            160,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(82, 5),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            160,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(80, 5),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            160,
            24,
        );
        assert_eq!(app.ui.mouse.session_split_width, Some(SplitSize::Cells(79)));
        assert_eq!(
            app.views.diff().unwrap().document_identity_hash(),
            unified_doc_id,
            "releasing on original side must not rebuild diff"
        );

        // Terminal resize 159 <-> 160 in Auto cancels active drag and recomputes orientation.
        app.config.options.vertical_split = VerticalSplitMode::Auto;
        let (_, rev3) = render_and_rev(&app, 160, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(80, 5),
            t0,
            1,
            None,
            None,
            Some(rev3),
            &mut app,
            160,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(70, 5),
            t0,
            1,
            None,
            None,
            Some(rev3),
            &mut app,
            160,
            24,
        );
        assert!(app.ui.mouse.divider_drag.is_some());
        let _ = handle_event_outcome_with_dimensions(
            &Event::Resize(159, 24),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            160,
            24,
        );
        assert!(app.ui.mouse.divider_drag.is_none());
        assert!(matches!(
            app.view_layout(159, 24),
            Some(ViewLayout::Split {
                vertical: false,
                ..
            })
        ));
        assert!(matches!(
            app.view_layout(160, 24),
            Some(ViewLayout::Split { vertical: true, .. })
        ));

        // Ephemeral session override lifecycle:
        // Failed `:set` preserves override; setting height clears only height; setting width
        // (case-insensitive underscore spelling, even to existing disk value) clears width!
        app.ui.mouse.session_split_height = Some(SplitSize::Percent(40));
        let _ = crate::app::commands::execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "split-view-width".to_string(),
                value: "not-a-size".to_string(),
            },
            22,
        );
        assert_eq!(app.ui.mouse.session_split_width, Some(SplitSize::Cells(79)));

        let _ = crate::app::commands::execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "SPLIT_VIEW_WIDTH".to_string(),
                value: "80".to_string(),
            },
            22,
        );
        assert_eq!(app.ui.mouse.session_split_width, None);
        assert_eq!(
            app.ui.mouse.session_split_height,
            Some(SplitSize::Percent(40))
        );

        let _ = crate::app::commands::execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "split-view-height".to_string(),
                value: "67%".to_string(),
            },
            22,
        );
        assert_eq!(app.ui.mouse.session_split_height, None);

        // ResetAll clears both session overrides.
        app.ui.mouse.session_split_width = Some(SplitSize::Cells(50));
        app.ui.mouse.session_split_height = Some(SplitSize::Percent(45));
        app.apply_menu_action(crate::options::MenuAction::ResetAll);
        assert_eq!(app.ui.mouse.session_split_width, None);
        assert_eq!(app.ui.mouse.session_split_height, None);
    }

    #[test]
    fn test_mouse_step3_percentage_snapping_and_stacked_title_drag_out_and_back() {
        use crate::options::VerticalSplitMode;

        // Percentage snapping: width=100 (avail=99), pointer x=59 -> 40 cols -> Percent(40).
        let snapped = snap_split_size(99, 59, VSPLIT_MIN_PANE_WIDTH, SplitSize::Percent(50))
            .expect("valid snap");
        assert_eq!(snapped, (SplitSize::Percent(40), 59, 40));

        // Retaining old percentage on tie/no movement (avail=99, x=49 -> 50 cols == old 50%).
        let unchanged = snap_split_size(99, 49, VSPLIT_MIN_PANE_WIDTH, SplitSize::Percent(50))
            .expect("valid snap");
        assert_eq!(unchanged, (SplitSize::Percent(50), 49, 50));

        // Stacked horizontal split: lower title bar at y = secondary.y.
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.vertical_split = VerticalSplitMode::Horizontal;
        app.config.options.split_view_height = SplitSize::Percent(50);

        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "init")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        app.views.open_diff(app.create_diff_view(make_diff(1, 3)));
        // Focus back on Main (primary) so we can verify focus stability during drag vs click.
        assert!(app.views.cycle_next());
        assert_eq!(app.active_view(), Some(ViewKind::Main));

        let (_, rev) = render_and_rev(&app, 80, 24);
        let sec_y = match app.view_layout(80, 24) {
            Some(ViewLayout::Split {
                secondary,
                vertical: false,
                ..
            }) => secondary.y,
            other => panic!("expected horizontal split, got {other:?}"),
        };
        assert_eq!(sec_y, 12);

        // Coalesced drag out-and-back (min_row=8, max_row=12, final row=12):
        // must suppress BOTH resize AND title click/focus!
        let t0 = Instant::now();
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, sec_y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let bounds = DragRunBounds {
            min_col: 10,
            max_col: 10,
            min_row: 8,
            max_row: sec_y,
        };
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(10, sec_y),
            t0,
            1,
            Some(bounds),
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, sec_y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.active_view(),
            Some(ViewKind::Main),
            "drag out-and-back must not focus lower pane"
        );
        assert_eq!(app.ui.mouse.session_split_height, None);

        // Actual drag to row 8: resizes bottom pane to 16 rows (67%), keeps focus on Main!
        let (_, rev2) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, sec_y),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(10, 8),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 8),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            80,
            24,
        );
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        assert_eq!(
            app.ui.mouse.session_split_height,
            Some(SplitSize::Percent(67))
        );

        // Unmoved click on lower title bar focuses secondary; second unmoved click maximizes!
        let (_, rev3) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 8),
            t0,
            1,
            None,
            None,
            Some(rev3),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 8),
            t0,
            1,
            None,
            None,
            Some(rev3),
            &mut app,
            80,
            24,
        );
        assert_eq!(app.active_view(), Some(ViewKind::Diff));
        assert!(!app.views.is_maximized());

        let (_, rev4) = render_and_rev(&app, 80, 24);
        let t1 = t0 + Duration::from_millis(150);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 8),
            t1,
            1,
            None,
            None,
            Some(rev4),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, 8),
            t1,
            1,
            None,
            None,
            Some(rev4),
            &mut app,
            80,
            24,
        );
        assert!(
            app.views.is_maximized(),
            "double-clicking unmoved lower title bar must maximize"
        );
    }

    #[test]
    fn test_mouse_step3_divider_drag_cancel_paths_and_lost_up_recovery() {
        use crate::options::VerticalSplitMode;

        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.vertical_split = VerticalSplitMode::Vertical;
        app.config.options.split_view_width = SplitSize::Cells(40);

        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "c1"), make_commit(2, "c2")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);
        app.views.open_diff(app.create_diff_view(make_diff(1, 2)));
        let _ = app.views.cycle_next(); // focus Main

        let t0 = Instant::now();
        let start_drag = |app: &mut AppState| {
            let (_, rev) = render_and_rev(app, 100, 24);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(59, 4),
                t0,
                1,
                None,
                None,
                Some(rev),
                app,
                100,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(45, 4),
                t0,
                1,
                None,
                None,
                Some(rev),
                app,
                100,
                24,
            );
            assert!(app.ui.mouse.divider_drag.is_some_and(|d| d.moved_axis));
            rev
        };

        // 1. Esc cancels and consumes key.
        let _ = start_drag(&mut app);
        let out = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            100,
            24,
        );
        assert_eq!(out.repaint, Repaint::Immediate);
        assert!(app.ui.mouse.divider_drag.is_none());
        assert_eq!(app.ui.mouse.session_split_width, None);

        // 2. Right-click cancels and consumes event.
        let rev = start_drag(&mut app);
        let out = handle_event_outcome_with_dimensions(
            &right_down(45, 4),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            100,
            24,
        );
        assert_eq!(out.repaint, Repaint::Immediate);
        assert!(app.ui.mouse.divider_drag.is_none());
        assert_eq!(app.ui.mouse.session_split_width, None);

        // 3. FocusLost cancels and requests immediate repaint to remove guide.
        let _ = start_drag(&mut app);
        let out = handle_event_outcome_with_dimensions(
            &Event::FocusLost,
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            100,
            24,
        );
        assert_eq!(out.repaint, Repaint::Immediate);
        assert!(app.ui.mouse.divider_drag.is_none());

        // 4. Lost Up followed by an unrelated key cancels drag and still processes the key!
        let _ = start_drag(&mut app);
        assert_eq!(app.views.main().unwrap().cursor(), 0);
        let _ = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            100,
            24,
        );
        assert!(app.ui.mouse.divider_drag.is_none());
        assert_eq!(app.views.main().unwrap().cursor(), 1);
    }

    #[test]
    fn test_mouse_step3_options_drawer_interactions_scrollbar_compact_and_mouse_off_notice() {
        use crate::options::{OptionCategory, OptionId, OptionMenuState};

        let mut app = AppState::default();
        app.config.options.mouse = true;
        let mut main = MainView::new("main".to_string());
        main.append_commits((1..=20).map(|i| make_commit(i, &format!("c{i}"))).collect());
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);

        // Open Options drawer on All tab (45 items -> overflowing scrollbar).
        app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .expect("drawer layout recorded");
        assert!(!drawer.is_compact_fallback);
        assert_eq!(drawer.tabs.len(), 5);
        assert!(drawer.scrollbar.is_some());

        let t0 = Instant::now();

        // Outside wheel is consumed without scrolling underlying MainView!
        let out_wheel_out = handle_event_outcome_with_dimensions(
            &wheel_down(10, 0),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(out_wheel_out.repaint, Repaint::None);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

        // Wheel up at top is clamped without wrapping!
        let inside_y = drawer.list_start_y + 1;
        let out_wheel_top = handle_event_outcome_with_dimensions(
            &wheel_up(10, inside_y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(out_wheel_top.repaint, Repaint::None);
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            0
        );

        // Inside wheel scrolls filtered list clamped without wrapping.
        let out_wheel_in = handle_event_outcome_with_dimensions(
            &wheel_down(10, inside_y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(out_wheel_in.repaint, Repaint::Paced);
        let after_scroll = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .unwrap()
            .selected;
        assert!(after_scroll > 0);

        // Scrollbar thumb drag maps to clamped scroll offset and never mutates options.
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let sb = drawer.scrollbar.expect("scrollbar present");
        let _ = handle_event_outcome_with_dimensions(
            &left_down(sb.col, sb.start_y + sb.thumb_start),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(sb.col, sb.start_y + sb.height - 1),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(sb.col, sb.start_y + sb.height - 1),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected
                >= 30,
            "dragging scrollbar thumb to bottom must scroll near end"
        );

        // Click tab 1 (Theme & UI).
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let tab1 = drawer.tabs.iter().find(|t| t.tab == 1).unwrap();
        let _ = handle_event_outcome_with_dimensions(
            &left_down(tab1.span.start + 1, drawer.tab_row_y.unwrap()),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .category,
            Some(OptionCategory::Appearance)
        );

        // First click on unselected label (ReadOnly) selects ONLY without mutating.
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let ro_row = drawer
            .rows
            .iter()
            .find(|r| {
                TOGGLE_MENU_ITEMS[r.item_idx].action
                    == crate::options::MenuAction::Toggle(OptionId::ReadOnly)
            })
            .copied()
            .expect("ReadOnly row visible");
        assert!(!app.config.options.read_only);

        // Right-click on option row is a strict no-op (never mutates, never closes).
        let _ = handle_event_outcome_with_dimensions(
            &right_down(ro_row.label_span.start + 2, ro_row.y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(!app.config.options.read_only);
        assert!(app.modal.is_some());

        // First left-click on unselected label: selects only!
        let _ = handle_event_outcome_with_dimensions(
            &left_down(ro_row.label_span.start + 2, ro_row.y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(ro_row.label_span.start + 2, ro_row.y),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(!app.config.options.read_only);
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            ro_row.item_idx
        );

        // Second click on now-selected label activates ONCE (initial select-only permits activation).
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let ro_row_sel = drawer
            .rows
            .iter()
            .find(|r| r.item_idx == ro_row.item_idx)
            .copied()
            .unwrap();
        assert!(ro_row_sel.left_arrow.is_some());
        assert!(ro_row_sel.right_arrow.is_some());
        let t1 = t0 + Duration::from_millis(120);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(ro_row_sel.label_span.start + 2, ro_row_sel.y),
            t1,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(ro_row_sel.label_span.start + 2, ro_row_sel.y),
            t1,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(app.config.options.read_only);

        // Rapid third click within 400ms of activation is SUPPRESSED!
        let (_, rev) = render_and_rev(&app, 80, 24);
        let t2 = t1 + Duration::from_millis(100);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(ro_row_sel.label_span.start + 2, ro_row_sel.y),
            t2,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(
            app.config.options.read_only,
            "second rapid click after activation must be suppressed"
        );

        // Clicking trailing padding on row never mutates value.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(75, ro_row_sel.y),
            t2 + Duration::from_secs(1),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(app.config.options.read_only);

        // Clicking left arrow cycles backward (turns ReadOnly back off).
        let la = ro_row_sel.left_arrow.unwrap();
        let _ = handle_event_outcome_with_dimensions(
            &left_down(la.start, ro_row_sel.y),
            t2 + Duration::from_secs(2),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(!app.config.options.read_only);

        // ConfirmResetAll explicit separate 'y' / 'n' hit spans; outside click cancels to Browse.
        app.config.options.read_only = true;
        if let Some(ModalState::OptionMenu(ref mut m)) = app.modal {
            m.mode = OptionMenuMode::ConfirmResetAll;
        }
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let yes_hit = drawer
            .footer_controls
            .iter()
            .find(|c| c.control == DrawerFooterControl::ConfirmResetYes)
            .copied()
            .expect("explicit ConfirmResetYes hit span");
        let no_hit = drawer
            .footer_controls
            .iter()
            .find(|c| c.control == DrawerFooterControl::ConfirmResetNo)
            .copied()
            .expect("explicit ConfirmResetNo hit span");
        assert_ne!(yes_hit.span, no_hit.span);
        // Click 'n' cancels confirmation without resetting.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(no_hit.span.start, drawer.footer_y),
            t2 + Duration::from_secs(3),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(app.config.options.read_only);
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Browse
        );

        // Toggling Mouse OFF keeps drawer open, sets keyboard recovery notice, and ignores queued click.
        let (_, rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let mouse_row = drawer
            .rows
            .iter()
            .find(|r| {
                TOGGLE_MENU_ITEMS[r.item_idx].action
                    == crate::options::MenuAction::Toggle(OptionId::Mouse)
            })
            .copied()
            .expect("Mouse row visible");
        let val_span = mouse_row.value_span.expect("Mouse value span");
        let t_off = t2 + Duration::from_secs(4);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(val_span.start, mouse_row.y),
            t_off,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            24,
        );
        assert!(!app.config.options.mouse);
        assert!(app.modal.is_some());
        let notice = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .and_then(|m| m.notice.as_deref())
            .expect("keyboard recovery notice must be shown");
        assert!(notice.contains("Space") && notice.contains('p') && notice.contains('q'));
        // With mouse disabled, hit-map recording is bypassed for zero --no-mouse overhead.
        let (_, _) = render_and_rev(&app, 80, 24);
        assert!(!app.ui.renderer.borrow().presented_hits().valid);
        assert!(
            app.ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .is_none()
        );

        // Re-enable mouse while notice is still shown: notice hides footer controls on render!
        app.config.options.mouse = true;
        let (_, _) = render_and_rev(&app, 80, 24);
        assert!(
            app.ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .as_ref()
                .unwrap()
                .footer_controls
                .is_empty()
        );

        // Clear notice to verify compact fallback boundary (29 cols / 7 rows).
        if let Some(ModalState::OptionMenu(ref mut m)) = app.modal {
            m.notice = None;
        }
        let (_, rev_compact) = render_and_rev(&app, 29, 24);
        let compact = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        assert!(compact.is_compact_fallback);
        let before_sel = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .unwrap()
            .selected;
        let _ = handle_event_outcome_with_dimensions(
            &wheel_down(5, 23),
            t_off,
            1,
            None,
            None,
            Some(rev_compact),
            &mut app,
            29,
            24,
        );
        assert_ne!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            before_sel
        );

        // Boundary 30x8 uses full drawer, 80x7 uses compact fallback.
        let _ = render_and_rev(&app, 30, 8);
        assert!(
            !app.ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .as_ref()
                .unwrap()
                .is_compact_fallback
        );
        let _ = render_and_rev(&app, 80, 7);
        assert!(
            app.ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .as_ref()
                .unwrap()
                .is_compact_fallback
        );

        // Outside right-click dismisses Options drawer without click-through to MainView!
        let (_, rev_out) = render_and_rev(&app, 80, 24);
        let main_cursor_before = app.views.main().unwrap().cursor();
        let _ = handle_event_outcome_with_dimensions(
            &right_down(10, 2),
            t_off,
            1,
            None,
            None,
            Some(rev_out),
            &mut app,
            80,
            24,
        );
        assert!(app.modal.is_none());
        assert_eq!(app.views.main().unwrap().cursor(), main_cursor_before);
    }

    #[test]
    fn test_mouse_step3_prompt_cursor_placement_and_confirm_mouse_safety() {
        use crate::keymap::{RunCommand, RunFlags};
        use crate::prompt::{PromptKind, PromptState};

        let mut app = AppState::default();
        app.config.options.mouse = true;
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "init")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);

        // Prompt cursor placement across ASCII, CJK double-width, combining marks, and horizontal scroll.
        let mut prompt = PromptState::with_initial_text(PromptKind::Command, "a中e\u{0301}b");
        // Prefix ":" is col 0; 'a' is col 1; '中' is cols 2..4; "e\u{0301}" is col 4; 'b' is col 5.
        assert_eq!(prompt.cursor_index_for_col(0, 20), Some(0)); // prefix -> start
        assert_eq!(prompt.cursor_index_for_col(1, 20), Some(0)); // 'a'
        assert_eq!(prompt.cursor_index_for_col(2, 20), Some(1)); // left half of '中' -> before '中'
        assert_eq!(prompt.cursor_index_for_col(3, 20), Some(2)); // right half of '中' -> after '中'
        assert_eq!(prompt.cursor_index_for_col(4, 20), Some(2)); // combining grapheme starts at 'e'
        assert_eq!(prompt.cursor_index_for_col(5, 20), Some(4)); // 'b' (past 'e' + '\u{0301}')
        assert_eq!(prompt.cursor_index_for_col(15, 20), Some(5)); // trailing padding -> visible end

        // Horizontal scroll: long input exceeding narrow width=10.
        prompt.buffer = "0123456789abcdef".to_string();
        prompt.cursor = 16;
        let (_rendered, cur_x) = prompt.render_line(10);
        assert_eq!(cur_x, 9);
        assert_eq!(prompt.cursor_index_for_col(0, 10), Some(0)); // prefix -> start
        assert_eq!(prompt.cursor_index_for_col(1, 10), Some(8)); // first visible char after scroll

        // Stripped control characters must not place cursor at an ambiguous middle offset.
        let ctrl_prompt = PromptState::with_initial_text(PromptKind::Command, "ab\x1b[31mcd");
        assert_eq!(ctrl_prompt.cursor_index_for_col(3, 20), None);
        assert_eq!(ctrl_prompt.cursor_index_for_col(0, 20), Some(0));

        // Interactive click in prompt bar moves cursor; outside click cancels + resets history.
        app.ui.history.add("set mouse on");
        let _ = app.ui.history.prev("");
        app.modal = Some(ModalState::Prompt(PromptState::with_initial_text(
            PromptKind::Command,
            "a中b",
        )));
        let (_, rev) = render_and_rev(&app, 40, 10);
        let t0 = Instant::now();
        let _ = handle_event_outcome_with_dimensions(
            &left_down(2, 9),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            40,
            10,
        );
        assert_eq!(app.modal.as_ref().unwrap().as_prompt().unwrap().cursor, 1);

        // Outside click cancels prompt and resets history navigation.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(2, 2),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            40,
            10,
        );
        assert!(app.modal.is_none());

        // Confirm modal: inside click NEVER confirms Yes; outside click cancels!
        let run_cmd = Arc::new(RunCommand {
            flags: RunFlags::CONFIRM,
            command: "echo should-not-run".to_string(),
        });
        app.modal = Some(ModalState::confirm(
            "Run: echo should-not-run? [y/N]".to_string(),
            "echo should-not-run".to_string(),
            run_cmd,
        ));
        let (_, rev) = render_and_rev(&app, 60, 10);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(28, 9),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            60,
            10,
        );
        assert!(
            app.modal.is_some(),
            "inside click on Confirm bar must be ignored (never infer Yes)"
        );
        assert!(app.ui.pending_handover.is_none());

        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, 3),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            60,
            10,
        );
        assert!(app.modal.is_none(), "outside click must cancel Confirm");
        assert!(app.ui.pending_handover.is_none());
    }

    #[test]
    fn test_mouse_step4_hover_mode_transition_and_late_worker_reply_rejection() {
        use crate::app::tasks::{ContextMenuTaskOutcome, ContextMenuTaskResponse};
        use crate::context_menu::{ContextMenuPhase, StatusBaselineState};

        let mut app = AppState::default();
        app.config.options.mouse = true;
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "init"), make_commit(2, "second")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);

        // Normal browsing uses ButtonsAndDrag (never idle WithHover).
        assert_eq!(
            crate::app::desired_mouse_capture_mode(&app, true),
            crate::tty::MouseCaptureMode::ButtonsAndDrag
        );

        // Right-click opens context menu in Browse -> enables WithHover (?1003h).
        let (_, rev) = render_and_rev(&app, 80, 20);
        let t0 = Instant::now();
        let _ = handle_event_outcome_with_dimensions(
            &right_down(5, 1),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            20,
        );
        assert!(matches!(app.modal, Some(ModalState::ContextMenu(_))));
        assert_eq!(
            crate::app::desired_mouse_capture_mode(&app, true),
            crate::tty::MouseCaptureMode::WithHover
        );

        let first_menu_id = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .menu_id;

        // Hover over same item produces Repaint::Paced once, then Repaint::None (zero extra frames).
        let (_, menu_rev) = render_and_rev(&app, 80, 20);
        let row0_y = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .as_ref()
            .unwrap()
            .rows[0]
            .y;
        let box_x = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .as_ref()
            .unwrap()
            .rect
            .x;
        let move_ev = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: box_x + 2,
            row: row0_y,
            modifiers: KeyModifiers::NONE,
        });
        let first_hover = handle_event_outcome_with_dimensions(
            &move_ev,
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(first_hover.repaint, Repaint::Paced);
        assert!(!first_hover.counts_as_navigation);
        let second_hover = handle_event_outcome_with_dimensions(
            &move_ev,
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(
            second_hover.repaint,
            Repaint::None,
            "hovering the same item again must not schedule another dirty frame"
        );

        // Hover a later enabled row, then move onto a border / outside the menu:
        // selection must stay on the last hovered item instead of jumping back to item 0!
        let last_enabled_row = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .rev()
            .find(|r| r.enabled && r.item_index != 0)
            .copied()
            .expect("second enabled menu row");
        let move_last = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: box_x + 2,
            row: last_enabled_row.y,
            modifiers: KeyModifiers::NONE,
        });
        let hover_last = handle_event_outcome_with_dimensions(
            &move_last,
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(hover_last.repaint, Repaint::Paced);
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .active_highlight(),
            Some(last_enabled_row.item_index)
        );

        // Move cursor outside the menu: highlight must remain on `last_enabled_row` with no repaint.
        let move_outside = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: 79,
            row: 19,
            modifiers: KeyModifiers::NONE,
        });
        let leave_outcome = handle_event_outcome_with_dimensions(
            &move_outside,
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(
            leave_outcome.repaint,
            Repaint::None,
            "leaving menu must keep highlight unchanged without a redundant repaint"
        );
        let cm_after_leave = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap();
        assert_eq!(cm_after_leave.hovered, None);
        assert_eq!(
            cm_after_leave.active_highlight(),
            Some(last_enabled_row.item_index),
            "moving pointer outside menu must keep last hovered selection instead of jumping to first item"
        );

        // Move onto the menu's top border (inside rect, not on an item): still preserves selection.
        let box_y = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .as_ref()
            .unwrap()
            .rect
            .y;
        let move_border = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: box_x + 2,
            row: box_y,
            modifiers: KeyModifiers::NONE,
        });
        let border_outcome = handle_event_outcome_with_dimensions(
            &move_border,
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        assert_eq!(border_outcome.repaint, Repaint::None);
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .active_highlight(),
            Some(last_enabled_row.item_index)
        );

        // Keyboard Up after leaving must step back from `last_enabled_row`, not wrap from item 0!
        let _ = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            Some(menu_rev),
            &mut app,
            80,
            20,
        );
        let after_up = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .active_highlight();
        assert_ne!(after_up, Some(last_enabled_row.item_index));
        assert!(
            after_up.is_some_and(|idx| idx < last_enabled_row.item_index),
            "Up after leaving menu must step backward from last hovered item ({}), got {after_up:?}",
            last_enabled_row.item_index
        );

        // Close menu while validation/baseline could be in-flight, reopen a new menu, and deliver
        // a late worker response belonging to `first_menu_id` -> must be discarded cleanly!
        let (req_id, _, _) = app.tasks.context_menu_task.task.begin_request();
        close_context_menu(&mut app);
        assert_eq!(
            crate::app::desired_mouse_capture_mode(&app, true),
            crate::tty::MouseCaptureMode::ButtonsAndDrag
        );

        let (_, rev2) = render_and_rev(&app, 80, 20);
        let _ = handle_event_outcome_with_dimensions(
            &right_down(5, 1),
            t0,
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            80,
            20,
        );
        let second_menu_id = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .menu_id;
        assert_ne!(first_menu_id, second_menu_id);

        let late_resp = ContextMenuTaskResponse {
            menu_id: first_menu_id,
            request_id: req_id,
            outcome: Some(ContextMenuTaskOutcome::StatusBaseline(Err(
                "stale error".to_string()
            ))),
        };
        assert_eq!(
            on_context_menu_task_response(&mut app, late_resp, 18),
            (Flow::Continue, false)
        );
        assert!(matches!(
            app.modal.as_ref().and_then(ModalState::as_context_menu),
            Some(m) if m.menu_id == second_menu_id
                && matches!(m.phase, ContextMenuPhase::Browse)
                && matches!(m.status_baseline, StatusBaselineState::NotNeeded)
        ));
    }

    #[test]
    fn test_mouse_production_audit_regressions_slots_stale_races_focus_lost_and_binary_views() {
        use crate::app::tasks::{
            ContextMenuTaskOutcome, ContextMenuTaskResponse, ContextMenuTaskSlot,
        };
        use crate::context_menu::{
            ConfirmButton, ConfirmDiscardState, ContextMenuPhase, PreparedConfirmDiscard,
            StatusBaselineState,
        };

        // 1. ContextMenuTaskSlot latest-request-wins: stale req 1 cannot overwrite fresher req 2.
        let mut slot_host = ContextMenuTaskSlot::default();
        let rx = slot_host.init_channel();
        let (req1, _, wake1, shared1) = slot_host.begin_async().expect("req1");
        let (req2, _, wake2, shared2) = slot_host.begin_async().expect("req2");
        assert!(req2 > req1);
        ContextMenuTaskSlot::publish_response(
            &shared2,
            &wake2,
            ContextMenuTaskResponse {
                menu_id: 2,
                request_id: req2,
                outcome: Some(ContextMenuTaskOutcome::StatusBaseline(Err("r2".into()))),
            },
        );
        ContextMenuTaskSlot::publish_response(
            &shared1,
            &wake1,
            ContextMenuTaskResponse {
                menu_id: 1,
                request_id: req1,
                outcome: None,
            },
        );
        assert!(rx.try_recv().is_ok());
        let taken = slot_host.take_latest().expect("latest response");
        assert_eq!(taken.request_id, req2);
        assert_eq!(taken.menu_id, 2);

        // 2. Worker panic/cancel `outcome: None` for the CURRENT request unblocks Pending/Preparing.
        let mut app = AppState::default();
        app.config.options.mouse = true;
        let _cm_rx = app.tasks.context_menu_task.init_channel();
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "C1"), make_commit(2, "C2")]);
        main.set_finished();
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);

        let (_, rev) = render_and_rev(&app, 80, 20);
        let t0 = Instant::now();
        let _ = handle_event_outcome_with_dimensions(
            &right_down(5, 1),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            80,
            20,
        );
        let menu_id = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .menu_id;
        let (cur_req, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        if let Some(ModalState::ContextMenu(ref mut m)) = app.modal {
            m.status_baseline = StatusBaselineState::Pending {
                request_id: cur_req,
            };
        }
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id,
                    request_id: cur_req,
                    outcome: None,
                },
                18,
            ),
            (Flow::Continue, true)
        );
        assert!(matches!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .map(|m| &m.status_baseline),
            Some(StatusBaselineState::Failed(_))
        ));

        // `outcome: None` while in `Preparing` closes the menu and sets a status message.
        let (prep_req, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        if let Some(ModalState::ContextMenu(ref mut m)) = app.modal {
            m.phase = ContextMenuPhase::Preparing {
                request_id: prep_req,
                action_id: crate::context_menu::ContextMenuActionId::DiscardMutation,
                is_destructive: true,
                initiating_click_at: t0,
                browse_item_row: Some(3),
            };
        }
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id,
                    request_id: prep_req,
                    outcome: None,
                },
                18,
            ),
            (Flow::Continue, true)
        );
        assert!(
            app.modal.is_none(),
            "aborted Preparing worker must close menu cleanly"
        );
        assert!(app.ui.status_message.is_some());

        // 3. Stale ConfirmResetAll click after keyboard cancel in same hit_revision must NOT reset.
        app.config.options.read_only = true;
        app.modal = Some(ModalState::option_menu());
        if let Some(ModalState::OptionMenu(ref mut m)) = app.modal {
            m.mode = OptionMenuMode::ConfirmResetAll;
        }
        let (_, opt_rev) = render_and_rev(&app, 80, 24);
        let drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        let yes_hit = drawer
            .footer_controls
            .iter()
            .find(|c| c.control == DrawerFooterControl::ConfirmResetYes)
            .copied()
            .expect("ConfirmResetYes span");
        // Keyboard cancels ConfirmResetAll before a queued mouse click at `yes_hit` is processed.
        let _ = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            Some(opt_rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Browse
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_down(yes_hit.span.start, drawer.footer_y),
            t0 + Duration::from_millis(10),
            1,
            None,
            None,
            Some(opt_rev),
            &mut app,
            80,
            24,
        );
        assert!(
            app.config.options.read_only,
            "stale ConfirmResetYes click after keyboard cancel must NOT execute ResetAll"
        );
        app.modal = None;
        app.config.options.read_only = false;

        // 4. Stale Prompt click after buffer edit in same hit_revision must NOT misplace cursor.
        app.modal = Some(ModalState::prompt_with_initial_text(
            crate::prompt::PromptKind::Command,
            "set mouse",
        ));
        let (_, prompt_rev) = render_and_rev(&app, 80, 24);
        if let Some(ModalState::Prompt(ref mut p)) = app.modal {
            p.insert_char('!');
        }
        let cur_before = app
            .modal
            .as_ref()
            .and_then(ModalState::as_prompt)
            .unwrap()
            .cursor;
        let _ = handle_event_outcome_with_dimensions(
            &left_down(2, 23),
            t0,
            1,
            None,
            None,
            Some(prompt_rev),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_prompt)
                .unwrap()
                .cursor,
            cur_before,
            "queued click on mutated prompt before repaint must not move cursor"
        );
        app.modal = None;

        // 5. Stale pane click after Maximize must NOT mutate buried split child or rotate focus.
        app.views.set_diff(DiffView::new(make_diff(1, 20)));
        app.views.focus_only(ViewKind::Main);
        app.push_view(ViewKind::Diff);
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
        assert!(!app.views.is_maximized());
        let (_, split_rev) = render_and_rev(&app, 100, 20);
        // Focus Main and maximize it without re-rendering yet (same-batch keyboard maximize).
        let _ = app.views.cycle_next();
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        let _ = execute_action(&mut app, &Action::Maximize, 18);
        assert!(app.views.is_maximized());
        let diff_cur_before = app.views.diff().unwrap().cursor();
        // Queued click aimed at the now-buried right half (Diff pane) with old `split_rev`.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(80, 5),
            t0,
            1,
            None,
            None,
            Some(split_rev),
            &mut app,
            100,
            20,
        );
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        assert!(app.views.is_maximized());
        assert_eq!(app.views.diff().unwrap().cursor(), diff_cur_before);

        // 6. Sideways drag along stacked horizontal split lower title bar must NOT trigger maximize.
        let _ = execute_action(&mut app, &Action::Maximize, 18);
        assert!(!app.views.is_maximized());
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        let (_, hsplit_rev) = render_and_rev(&app, 80, 24);
        let lower_y = match app.view_layout(80, 24) {
            Some(ViewLayout::Split { secondary, .. }) => secondary.y,
            other => panic!("expected horizontal split, got {other:?}"),
        };
        let t_drag = t0 + Duration::from_secs(2);
        // First click + release arms title-bar click pair.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, lower_y),
            t_drag,
            1,
            None,
            None,
            Some(hsplit_rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(10, lower_y),
            t_drag + Duration::from_millis(20),
            1,
            None,
            None,
            Some(hsplit_rev),
            &mut app,
            80,
            24,
        );
        // Second press on same row followed by sideways drag (col 10 -> 25) and release at col 25.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(10, lower_y),
            t_drag + Duration::from_millis(80),
            1,
            None,
            None,
            Some(hsplit_rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &Event::Mouse(MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                column: 25,
                row: lower_y,
                modifiers: KeyModifiers::NONE,
            }),
            t_drag + Duration::from_millis(90),
            1,
            None,
            None,
            Some(hsplit_rev),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(25, lower_y),
            t_drag + Duration::from_millis(100),
            1,
            None,
            None,
            Some(hsplit_rev),
            &mut app,
            80,
            24,
        );
        assert!(
            !app.views.is_maximized(),
            "sideways drag along stacked lower title bar must not double-click maximize"
        );

        // 7. FocusLost clears ConfirmDiscard pressed_button and Browse pressed_item_id/hovered.
        app.views.focus_only(ViewKind::Main);
        let (_, mrev) = render_and_rev(&app, 80, 20);
        let _ = handle_event_outcome_with_dimensions(
            &right_down(5, 1),
            t0,
            1,
            None,
            None,
            Some(mrev),
            &mut app,
            80,
            20,
        );
        if let Some(ModalState::ContextMenu(ref mut m)) = app.modal {
            m.hovered = Some(0);
            m.pressed_item_id = Some(crate::context_menu::ContextMenuActionId::CopySha);
            m.phase = ContextMenuPhase::ConfirmDiscard(Box::new(ConfirmDiscardState {
                op: crate::app::actions::staging::CheckedMutationOp::DiscardFile {
                    status_item: StatusItem::new('M', StatusSection::Unstaged, "a.rs", None),
                    from_diff: false,
                },
                scope_title: "Discard file".to_string(),
                display_path: "a.rs".to_string(),
                hunk_range: None,
                confirm_label: "Discard".to_string(),
                cancel_label: "Cancel".to_string(),
                focused_confirm: true,
                snapshot: tigrs_git::WorktreeTargetFingerprint {
                    primary: tigrs_git::WorktreeEntryFingerprint {
                        worktree: tigrs_git::WorktreeFileState::Missing,
                        index_entries: Vec::new(),
                    },
                    old: None,
                },
                status_item: StatusItem::new('M', StatusSection::Unstaged, "a.rs", None),
                browse_discard_row: Some(3),
                presented_at_rev: Some(1),
                initiating_click_at: t0,
                pressed_button: Some(ConfirmButton::Confirm),
            }));
        }
        let _ = handle_event_outcome_with_dimensions(
            &Event::FocusLost,
            t0,
            1,
            None,
            None,
            Some(mrev),
            &mut app,
            80,
            20,
        );
        let cm_after_blur = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("menu still open after FocusLost");
        assert!(cm_after_blur.hovered.is_none());
        assert!(cm_after_blur.pressed_item_id.is_none());
        assert!(matches!(
            cm_after_blur.phase,
            ContextMenuPhase::ConfirmDiscard(ref cfg) if cfg.pressed_button.is_none()
        ));

        // 8. Narrow ConfirmDiscard overflow closes immediately in enter_confirm_discard_phase.
        let (_, _) = render_and_rev(&app, 20, 10);
        enter_confirm_discard_phase(
            &mut app,
            PreparedConfirmDiscard {
                op: crate::app::actions::staging::CheckedMutationOp::DiscardFile {
                    status_item: StatusItem::new(
                        'M',
                        StatusSection::Unstaged,
                        "very/long/path/that/cannot/fit.rs",
                        None,
                    ),
                    from_diff: false,
                },
                scope_title: "Discard file".to_string(),
                display_path: "very/long/path/that/cannot/fit.rs".to_string(),
                hunk_range: None,
                confirm_label: "Discard".to_string(),
                snapshot: tigrs_git::WorktreeTargetFingerprint {
                    primary: tigrs_git::WorktreeEntryFingerprint {
                        worktree: tigrs_git::WorktreeFileState::Missing,
                        index_entries: Vec::new(),
                    },
                    old: None,
                },
                status_item: StatusItem::new(
                    'M',
                    StatusSection::Unstaged,
                    "very/long/path/that/cannot/fit.rs",
                    None,
                ),
            },
            t0,
            Some(3),
        );
        assert!(
            app.modal.is_none(),
            "overflowing ConfirmDiscard must close immediately instead of trapping keys"
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(
                crate::i18n::catalog(tigrs_core::Locale::En)
                    .context_menu
                    .too_small_confirm
            )
        );

        // 9. Binary BlobView and BlameView rows are non-selectable and Inert in hit-map.
        let bin_blob = BlobContent {
            oid: oid(42),
            path: "bin.dat".to_string(),
            size: 4,
            is_binary: true,
            lines: tigrs_core::LineBuffer::default(),
        };
        app.views
            .set_blob(BlobView::new(oid(1), Arc::new(bin_blob)));
        assert!(!app.views.blob().unwrap().is_row_selectable(0));
        assert_eq!(
            live_row_identity(&app, ViewKind::Blob, 0),
            RowIdentity::Inert
        );

        let bin_blame = BlameResult {
            commit_id: oid(1),
            path: "bin.dat".to_string(),
            is_binary: true,
            lines: Vec::new(),
        };
        app.views.set_blame(BlameView::from_result(bin_blame));
        assert!(!app.views.blame().unwrap().is_row_selectable(0));
        assert_eq!(
            live_row_identity(&app, ViewKind::Blame, 0),
            RowIdentity::Inert
        );

        // 10. French ConfirmDiscard labels distinguish Discard from Cancel.
        let fr_cm = &crate::i18n::catalog(tigrs_core::Locale::Fr).context_menu;
        assert_ne!(
            fr_cm.btn_discard, fr_cm.btn_cancel,
            "French ConfirmDiscard Discard and Cancel buttons must have distinct labels"
        );
    }

    fn shift_left_down(col: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row,
            modifiers: KeyModifiers::SHIFT,
        })
    }

    /// Finds the screen coordinates `(screen_y, painted_row)` for the first painted `DiffView`
    /// body row whose underlying text on `side` contains `needle`.
    fn find_painted_diff_row(
        app: &AppState,
        needle: &str,
        side: crate::diff::paint::DiffSelectionSide,
    ) -> (u16, PaintedDiffRow) {
        let renderer = app.ui.renderer.borrow();
        let hits = renderer.presented_hits();
        let pane_hit = hits.panes[..hits.pane_count]
            .iter()
            .find(|p| p.pane.kind == ViewKind::Diff)
            .expect("DiffView pane must be presented");
        let dv = app.views.diff().expect("DiffView must exist");
        for (idx, painted) in pane_hit.diff_rows.iter().copied().enumerate() {
            if let PaintedDiffRow::Document {
                row, is_fallback, ..
            } = painted
            {
                let doc = dv
                    .selection_doc(is_fallback)
                    .expect("selection doc must be populated");
                let rp = &doc.rows[row];
                let cell = match side {
                    crate::diff::paint::DiffSelectionSide::Unified => {
                        rp.left.as_ref().or(rp.right.as_ref())
                    }
                    crate::diff::paint::DiffSelectionSide::Left => rp.left.as_ref(),
                    crate::diff::paint::DiffSelectionSide::Right => rp.right.as_ref(),
                };
                if let Some(c) = cell
                    && c.text.contains(needle)
                {
                    let screen_y = pane_hit.pane.y + 1 + u16::try_from(idx).unwrap();
                    return (screen_y, painted);
                }
            }
        }
        panic!("could not find painted diff row containing {needle:?}");
    }

    fn make_rich_selection_diff() -> CommitDiff {
        CommitDiff {
            commit_id: oid(77),
            parent_ids: vec![oid(76)],
            author_name: Arc::from("Alice Developer"),
            author_email: Arc::from("alice@example.com"),
            author_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
            committer_name: Arc::from("Alice Developer"),
            committer_email: Arc::from("alice@example.com"),
            committer_date: "Tue Nov 14 22:13:20 2023 +0000".to_string(),
            title: Arc::from("Rich diff for code selection"),
            body: None,
            files: vec![FileDiff {
                path: "src/demo.rs".to_string(),
                status: FileChangeStatus::Modified,
                old_mode: Some(0o100_644),
                new_mode: Some(0o100_644),
                hunks: vec![
                    DiffHunk {
                        old_start: 1,
                        old_len: 5,
                        new_start: 1,
                        new_len: 6,
                        func_context: Some("fn compute()".to_string()),
                        lines: vec![
                            HunkLine {
                                kind: DiffLineKind::Context,
                                content: "fn compute() {".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Remove,
                                content: "    let old_val = 10;".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Remove,
                                content: "    let removed_only = 99;".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Add,
                                content: "    let new_val = 20;".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Add,
                                content: String::new(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Add,
                                content: "    let 漢字 = 42;".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Context,
                                content: "}".to_string(),
                                no_newline_at_eof: false,
                            },
                        ],
                        raw_lines: Vec::new(),
                    },
                    DiffHunk {
                        old_start: 20,
                        old_len: 2,
                        new_start: 21,
                        new_len: 2,
                        func_context: Some("fn tail()".to_string()),
                        lines: vec![
                            HunkLine {
                                kind: DiffLineKind::Context,
                                content: "fn tail() {".to_string(),
                                no_newline_at_eof: false,
                            },
                            HunkLine {
                                kind: DiffLineKind::Add,
                                content: "    return true;".to_string(),
                                no_newline_at_eof: false,
                            },
                        ],
                        raw_lines: Vec::new(),
                    },
                ],
                additions: 4,
                deletions: 2,
                ..FileDiff::default()
            }],
            stats: DiffSummaryStats {
                files_changed: 1,
                insertions: 4,
                deletions: 2,
            },
            synthetic_kind: None,
            is_shallow: false,
        }
    }

    #[test]
    fn test_diff_code_selection_unified_multiline_partial_backward_gutter_and_osc52_copy() {
        use crate::diff::paint::DiffSelectionSide;

        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.line_number = true;
        app.config.options.diff_layout = crate::options::DiffLayout::Unified;
        app.config.options.diff_sticky_header = false;
        let diff = make_rich_selection_diff();
        let dv = DiffView::new_with_options(diff, &app.config.options, None);
        app.views.set_diff(dv);
        app.push_view(ViewKind::Diff);

        // Scroll slightly so all lines of both hunks are visible inside 80x24.
        let (_, _) = render_and_rev(&app, 80, 24);
        if let Some(dv) = app.views.diff_mut() {
            dv.scroll_line_down(4, 22);
        }
        let (_, rev1) = render_and_rev(&app, 80, 24);

        let (y_new, p_new) =
            find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
        let (y_tail, p_tail) =
            find_painted_diff_row(&app, "return true;", DiffSelectionSide::Unified);
        let span_new = match p_new {
            PaintedDiffRow::Document {
                left_span: Some(s), ..
            } => s,
            other => panic!("expected left_span, got {other:?}"),
        };
        let span_tail = match p_tail {
            PaintedDiffRow::Document {
                left_span: Some(s), ..
            } => s,
            other => panic!("expected left_span, got {other:?}"),
        };
        assert!(
            span_new.text_start_x >= 6,
            "line_number + sign gutter must precede text_start_x"
        );

        let t0 = Instant::now();
        // A. Forward partial multi-line drag: starts at "let new_val" (col offset +4) and ends
        //    on "return" in hunk 2 (crossing blank added line, CJK line, `}`, and HunkHeader!).
        let start_col = span_new.text_start_x + 4; // 'l' in "    let new_val = 20;"
        let end_col = span_tail.text_start_x + 9; // 'n' in "    return true;"
        let _ = handle_event_outcome_with_dimensions(
            &left_down(start_col, y_new),
            t0,
            1,
            None,
            None,
            Some(rev1),
            &mut app,
            80,
            24,
        );
        let drag_out = handle_event_outcome_with_dimensions(
            &left_drag(end_col, y_tail),
            t0 + Duration::from_millis(20),
            1,
            None,
            None,
            Some(rev1),
            &mut app,
            80,
            24,
        );
        assert_eq!(drag_out.repaint, Repaint::Paced);
        assert!(app.views.diff().unwrap().has_code_selection());

        // Verify live visual highlight: gutter/sign cells must NOT carry selection bg,
        // while selected code cells DO carry selection_style().
        let (drag_term, _) = render_and_rev(&app, 80, 24);
        let diff_theme = app.config.options.diff_theme(&app.config.caps);
        let palette = app.config.options.ui_palette();
        let ctx = crate::canvas::RenderContext {
            options: &app.config.options,
            palette: &palette,
            diff_theme: &diff_theme,
            caps: &app.config.caps,
            is_active_pane: true,
        };
        let expected_sel_bg = ctx.selection_style().bg;
        assert_ne!(
            drag_term.cell(0, usize::from(y_new)).and_then(|c| c.bg),
            expected_sel_bg,
            "line-number gutter must not be highlighted as selected code"
        );
        assert_ne!(
            drag_term
                .cell(usize::from(span_new.text_start_x - 1), usize::from(y_new))
                .and_then(|c| c.bg),
            expected_sel_bg,
            "diff +/- sign column must not be highlighted as selected code"
        );
        assert_eq!(
            drag_term
                .cell(usize::from(start_col), usize::from(y_new))
                .and_then(|c| c.bg),
            expected_sel_bg,
            "selected code character must carry selection_style background"
        );

        // Release Left button -> auto-copies clean multi-line code via OSC 52 and keeps highlight.
        let up_out = handle_event_outcome_with_dimensions(
            &left_up(end_col, y_tail),
            t0 + Duration::from_millis(40),
            1,
            None,
            None,
            Some(rev1),
            &mut app,
            80,
            24,
        );
        assert_eq!(up_out.repaint, Repaint::Immediate);
        let expected_text = "let new_val = 20;\n\n    let 漢字 = 42;\n}\nfn tail() {\n    return";
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some(expected_text),
            "multi-line drag must strip line numbers, +/- signs, and skipped HunkHeader while preserving blank & CJK lines"
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("Copied 6 lines to clipboard")
        );
        assert!(
            app.views.diff().unwrap().has_code_selection(),
            "selection highlight must remain visible after mouse release"
        );

        // Right-click inside selection preserves selection and puts "Copy selection" (`y`) first.
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        let (_, rev_sel) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &right_down(start_col, y_new),
            t0 + Duration::from_millis(60),
            1,
            None,
            None,
            Some(rev_sel),
            &mut app,
            80,
            24,
        );
        assert!(app.views.diff().unwrap().has_code_selection());
        let menu = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("context menu must open");
        match &menu.items[0] {
            crate::context_menu::ContextMenuItem::Action { id, label, .. } => {
                assert_eq!(*id, crate::context_menu::ContextMenuActionId::CopyLine);
                assert_eq!(label, "Copy selection");
            }
            other @ crate::context_menu::ContextMenuItem::Separator => {
                panic!("expected Copy selection first, got {other:?}")
            }
        }
        // Close menu via Esc, then press `y` to re-copy the multi-line selection.
        let _ = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            t0 + Duration::from_millis(80),
            1,
            None,
            None,
            Some(rev_sel),
            &mut app,
            80,
            24,
        );
        assert!(app.modal.is_none());
        let _ = execute_action(&mut app, &Action::YankDiffText, 22);
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some(expected_text)
        );

        // Plain Esc clears code selection WITHOUT closing DiffView!
        let esc_out = handle_event_outcome_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            t0 + Duration::from_millis(100),
            1,
            None,
            None,
            Some(rev_sel),
            &mut app,
            80,
            24,
        );
        assert_eq!(esc_out.flow, Flow::Continue);
        assert_eq!(app.active_view(), Some(ViewKind::Diff));
        assert!(!app.views.diff().unwrap().has_code_selection());

        // B. Backward (bottom-to-top, right-to-left) drag produces the identical substring!
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        let (_, rev_b) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(end_col, y_tail),
            t0 + Duration::from_millis(500),
            1,
            None,
            None,
            Some(rev_b),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(start_col, y_new),
            t0 + Duration::from_millis(520),
            1,
            None,
            None,
            Some(rev_b),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(start_col, y_new),
            t0 + Duration::from_millis(540),
            1,
            None,
            None,
            Some(rev_b),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some(expected_text),
            "backward drag must extract the exact same multi-line substring as forward drag"
        );

        // C. Gutter drag (`col = 1 < text_start_x`) selects full lines cleanly.
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        let (_, rev_g) = render_and_rev(&app, 80, 24);
        let (y_cjk, _) = find_painted_diff_row(&app, "let 漢字 = 42;", DiffSelectionSide::Unified);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(1, y_new),
            t0 + Duration::from_secs(1),
            1,
            None,
            None,
            Some(rev_g),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(1, y_cjk),
            t0 + Duration::from_millis(1020),
            1,
            None,
            None,
            Some(rev_g),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(1, y_cjk),
            t0 + Duration::from_millis(1040),
            1,
            None,
            None,
            Some(rev_g),
            &mut app,
            80,
            24,
        );
        assert_eq!(
            app.ui.pending_clipboard_yank.borrow().as_deref(),
            Some("    let new_val = 20;\n\n    let 漢字 = 42;"),
            "dragging in the line-number gutter must select complete lines"
        );

        // D. Plain single click clears previous selection without copying; double-click on FileHeader still folds.
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        let (_, rev_c) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(start_col, y_new),
            t0 + Duration::from_millis(1600),
            1,
            None,
            None,
            Some(rev_c),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(start_col, y_new),
            t0 + Duration::from_millis(1620),
            1,
            None,
            None,
            Some(rev_c),
            &mut app,
            80,
            24,
        );
        assert!(!app.views.diff().unwrap().has_code_selection());
        assert!(app.ui.pending_clipboard_yank.borrow().is_none());

        // FocusLost mid-drag clears incomplete highlight without copying.
        let (_, rev_fl) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(start_col, y_new),
            t0 + Duration::from_millis(2200),
            1,
            None,
            None,
            Some(rev_fl),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(end_col, y_tail),
            t0 + Duration::from_millis(2220),
            1,
            None,
            None,
            Some(rev_fl),
            &mut app,
            80,
            24,
        );
        assert!(app.views.diff().unwrap().has_code_selection());
        let fl_out = handle_event_outcome_with_dimensions(
            &Event::FocusLost,
            t0 + Duration::from_millis(2240),
            1,
            None,
            None,
            Some(rev_fl),
            &mut app,
            80,
            24,
        );
        assert_eq!(fl_out.repaint, Repaint::Immediate);
        assert!(!app.views.diff().unwrap().has_code_selection());
        assert!(app.ui.pending_clipboard_yank.borrow().is_none());

        // Double-click on FileHeader still folds the file cleanly.
        let (y_hdr, _) =
            find_painted_diff_row(&app, "─ 1/1 ─ M ─ src/demo.rs", DiffSelectionSide::Unified);
        let (_, rev_fold) = render_and_rev(&app, 80, 24);
        let t_fh = t0 + Duration::from_millis(2800);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, y_hdr),
            t_fh,
            1,
            None,
            None,
            Some(rev_fold),
            &mut app,
            80,
            24,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(5, y_hdr),
            t_fh + Duration::from_millis(20),
            1,
            None,
            None,
            Some(rev_fold),
            &mut app,
            80,
            24,
        );
        let (_, rev_fold2) = render_and_rev(&app, 80, 24);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(5, y_hdr),
            t_fh + Duration::from_millis(80),
            1,
            None,
            None,
            Some(rev_fold2),
            &mut app,
            80,
            24,
        );
        assert!(
            app.views.diff().unwrap().is_file_folded(0),
            "double-click on FileHeader must still toggle file folding"
        );
    }

    #[test]
    fn test_diff_code_selection_side_by_side_pane_locking_and_filler_skipping() {
        use crate::diff::paint::DiffSelectionSide;

        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.line_number = true;
        app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
        app.config.options.side_by_side_min_width = 80;
        app.config.options.diff_sticky_header = false;
        let diff = make_rich_selection_diff();
        let dv = DiffView::new_with_options(diff, &app.config.options, None);
        assert!(dv.is_side_by_side_document());
        app.views.set_diff(dv);
        app.push_view(ViewKind::Diff);

        let (_, _) = render_and_rev(&app, 120, 26);
        if let Some(dv) = app.views.diff_mut() {
            dv.scroll_line_down(4, 24);
        }
        let (_, rev) = render_and_rev(&app, 120, 26);

        let (y_fn, p_fn) = find_painted_diff_row(&app, "fn compute() {", DiffSelectionSide::Right);
        let (y_tail, p_tail) =
            find_painted_diff_row(&app, "return true;", DiffSelectionSide::Right);
        let (sep_x, r_start, r_end, l_start) = match (p_fn, p_tail) {
            (
                PaintedDiffRow::Document {
                    is_sbs: true,
                    sbs_sep_x,
                    left_span: Some(ls),
                    right_span: Some(rs),
                    ..
                },
                PaintedDiffRow::Document {
                    is_sbs: true,
                    right_span: Some(re),
                    ..
                },
            ) => (sbs_sep_x, rs, re, ls),
            other => panic!("expected dual-pane SBS spans, got {other:?}"),
        };
        assert!(r_start.text_start_x > sep_x);
        assert!(l_start.text_start_x < sep_x);

        let t0 = Instant::now();
        // A. Drag in Right (New) pane from "fn compute() {" through "return true;":
        //    must skip Left-only deletions ("let removed_only = 99;") and HunkHeader,
        //    and NEVER include `│` separators, Left code, or line numbers.
        let _ = handle_event_outcome_with_dimensions(
            &left_down(r_start.text_start_x, y_fn),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(r_end.text_start_x + r_end.text_cols + 2, y_tail),
            t0 + Duration::from_millis(20),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(r_end.text_start_x + r_end.text_cols + 2, y_tail),
            t0 + Duration::from_millis(40),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            120,
            26,
        );
        let right_copied = app
            .ui
            .pending_clipboard_yank
            .borrow()
            .clone()
            .expect("Right pane drag must copy");
        assert_eq!(
            right_copied,
            "fn compute() {\n    let new_val = 20;\n\n    let 漢字 = 42;\n}\nfn tail() {\n    return true;"
        );
        assert!(!right_copied.contains("old_val"));
        assert!(!right_copied.contains("removed_only"));
        assert!(!right_copied.contains('│'));

        // B. Drag in Left (Old) pane across the same rows: must copy ONLY Left (Old) code!
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        let (_, rev_l) = render_and_rev(&app, 120, 26);
        let (y_close, _) = find_painted_diff_row(&app, "}", DiffSelectionSide::Left);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(l_start.text_start_x, y_fn),
            t0 + Duration::from_millis(500),
            1,
            None,
            None,
            Some(rev_l),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(sep_x - 1, y_close),
            t0 + Duration::from_millis(520),
            1,
            None,
            None,
            Some(rev_l),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(sep_x - 1, y_close),
            t0 + Duration::from_millis(540),
            1,
            None,
            None,
            Some(rev_l),
            &mut app,
            120,
            26,
        );
        let left_copied = app
            .ui
            .pending_clipboard_yank
            .borrow()
            .clone()
            .expect("Left pane drag must copy");
        assert_eq!(
            left_copied,
            "fn compute() {\n    let old_val = 10;\n    let removed_only = 99;\n}"
        );
        assert!(!left_copied.contains("new_val"));
        assert!(!left_copied.contains('│'));

        // C. WYSIWYG parity: starting a drag on unified MessageTitle in SBS mode and dragging
        //    into dual-pane code rows must NEVER silently extract unhighlighted Left-pane code.
        *app.ui.pending_clipboard_yank.borrow_mut() = None;
        if let Some(dv) = app.views.diff_mut() {
            dv.home();
        }
        let (_, rev_m) = render_and_rev(&app, 120, 26);
        let (y_msg, p_msg) = find_painted_diff_row(
            &app,
            "Rich diff for code selection",
            DiffSelectionSide::Unified,
        );
        let msg_start_x = match p_msg {
            PaintedDiffRow::Document {
                left_span: Some(s), ..
            } => s.text_start_x,
            other => panic!("expected message span, got {other:?}"),
        };
        let (y_code, _) = find_painted_diff_row(&app, "fn compute() {", DiffSelectionSide::Left);
        let _ = handle_event_outcome_with_dimensions(
            &left_down(msg_start_x + 4, y_msg),
            t0 + Duration::from_secs(1),
            1,
            None,
            None,
            Some(rev_m),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_drag(20, y_code),
            t0 + Duration::from_millis(1020),
            1,
            None,
            None,
            Some(rev_m),
            &mut app,
            120,
            26,
        );
        let _ = handle_event_outcome_with_dimensions(
            &left_up(20, y_code),
            t0 + Duration::from_millis(1040),
            1,
            None,
            None,
            Some(rev_m),
            &mut app,
            120,
            26,
        );
        let msg_copied = app
            .ui
            .pending_clipboard_yank
            .borrow()
            .clone()
            .expect("header drag must copy unified header/message rows");
        assert!(msg_copied.contains("Rich diff for code selection"));
        assert!(
            !msg_copied.contains("fn compute() {") && !msg_copied.contains("old_val"),
            "unified header drag in SBS mode must not leak unhighlighted dual-pane code: {msg_copied:?}"
        );
    }

    #[test]
    fn test_diff_code_selection_soft_wrap_horizontal_scroll_auto_scroll_shift_click_fallback_and_split()
     {
        use crate::diff::paint::DiffSelectionSide;

        let t0 = Instant::now();

        // A. Soft wrap (`wrap_lines = true`): dragging across wrapped chunks copies a SINGLE
        //    unwrapped line with NO fake newline and NO `↪` marker.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = true;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let long_line = "const LONG_WRAP_SAMPLE: &str = \"alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa\";";
            let mut diff = make_rich_selection_diff();
            diff.files[0].hunks[0].lines = vec![HunkLine {
                kind: DiffLineKind::Add,
                content: long_line.to_string(),
                no_newline_at_eof: false,
            }];
            diff.files[0].hunks.truncate(1);
            let dv = DiffView::new_with_options(diff, &app.config.options, None);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev) = render_and_rev(&app, 48, 22);
            // Collect all physical screen rows belonging to the wrapped `long_line`.
            let wrap_rows: Vec<(u16, crate::diff::paint::PaintedTextSpan)> = {
                let renderer = app.ui.renderer.borrow();
                let hits = renderer.presented_hits();
                let ph = hits.panes[..hits.pane_count]
                    .iter()
                    .find(|p| p.pane.kind == ViewKind::Diff)
                    .unwrap();
                let doc = app.views.diff().unwrap().document();
                ph.diff_rows
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, p)| match *p {
                        PaintedDiffRow::Document {
                            row,
                            left_span: Some(sp),
                            ..
                        } if doc.rows[row]
                            .left
                            .as_ref()
                            .is_some_and(|c| c.text.as_ref() == long_line) =>
                        {
                            Some((ph.pane.y + 1 + u16::try_from(idx).unwrap(), sp))
                        }
                        _ => None,
                    })
                    .collect()
            };
            assert!(
                wrap_rows.len() >= 2,
                "long_line must wrap across at least 2 screen rows at width 48"
            );
            let (y0, sp0) = wrap_rows[0];
            let (y_last, sp_last) = *wrap_rows.last().unwrap();
            let _ = handle_event_outcome_with_dimensions(
                &left_down(sp0.text_start_x, y0),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                48,
                22,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(sp_last.text_start_x + sp_last.text_cols + 2, y_last),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                48,
                22,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(sp_last.text_start_x + sp_last.text_cols + 2, y_last),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                48,
                22,
            );
            let copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("wrapped drag must copy");
            assert_eq!(copied, long_line);
            assert!(!copied.contains('\n'));
            assert!(!copied.contains('↪'));
        }

        // B. Horizontal scroll (`col_offset = 6`) + C. Edge auto-scroll + wheel-while-dragging + D. Shift+Left-Click.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let diff = make_diff(88, 25);
            let mut dv = DiffView::new_with_options(diff, &app.config.options, None);
            dv.scroll_line_down(10, 10);
            dv.scroll_right(6);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_h) = render_and_rev(&app, 80, 12);
            let (y0, p0) = find_painted_diff_row(&app, "diff line 0", DiffSelectionSide::Unified);
            let (y2, p2) = find_painted_diff_row(&app, "diff line 2", DiffSelectionSide::Unified);
            let (sp0, sp2) = match (p0, p2) {
                (
                    PaintedDiffRow::Document {
                        left_span: Some(s0),
                        ..
                    },
                    PaintedDiffRow::Document {
                        left_span: Some(s2),
                        ..
                    },
                ) => (s0, s2),
                other => panic!("expected spans, got {other:?}"),
            };
            // `diff line 0 ...` scrolled right by 6 -> first visible char at `sp0.text_start_x` is 'i' (index 6 in "diff line 0...").
            assert_eq!(sp0.char_start, 6);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(sp0.text_start_x, y0),
                t0,
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(sp2.text_start_x + 3, y2),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(sp2.text_start_x + 3, y2),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                12,
            );
            let h_copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("horizontal scroll drag must copy");
            let h_lines: Vec<&str> = h_copied.lines().collect();
            assert_eq!(h_lines.len(), 3);
            assert!(h_lines[0].starts_with("ine 0"));
            assert_eq!(
                h_lines[1], "diff line 1 with enough text to test wrap and scroll",
                "intermediate horizontally scrolled line must be copied in full (including off-screen left prefix)"
            );
            assert_eq!(h_lines[2], "diff line ");

            // Reset horizontal scroll and verify bottom-edge auto-scroll + wheel-while-dragging.
            if let Some(dv) = app.views.diff_mut() {
                dv.scroll_first_col();
                dv.clear_code_selection();
            }
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
            let (_, rev_as) = render_and_rev(&app, 80, 12);
            let (y_start, p_start) =
                find_painted_diff_row(&app, "diff line 0", DiffSelectionSide::Unified);
            let start_x = match p_start {
                PaintedDiffRow::Document {
                    left_span: Some(s), ..
                } => s.text_start_x,
                other => panic!("expected span, got {other:?}"),
            };
            let scroll_before = app.views.diff().unwrap().scroll_offset();
            let _ = handle_event_outcome_with_dimensions(
                &left_down(start_x, y_start),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_as),
                &mut app,
                80,
                12,
            );
            // Drag onto bottom status bar (`row = 11 >= body_bottom_excl`) -> auto-scrolls down!
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(start_x, 11),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_as),
                &mut app,
                80,
                12,
            );
            assert!(
                app.views.diff().unwrap().scroll_offset() > scroll_before,
                "dragging below bottom pane border must auto-scroll DiffView downward"
            );
            let active_after_edge = app
                .views
                .diff()
                .unwrap()
                .code_selection()
                .unwrap()
                .active
                .row;
            // Wheel down mid-drag extends selection even further!
            let _ = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: start_x,
                    row: y_start,
                    modifiers: KeyModifiers::NONE,
                }),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_as),
                &mut app,
                80,
                12,
            );
            let active_after_wheel = app
                .views
                .diff()
                .unwrap()
                .code_selection()
                .unwrap()
                .active
                .row;
            assert!(
                active_after_wheel > active_after_edge,
                "wheel scrolling while holding left button must extend active selection"
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(start_x, 11),
                t0 + Duration::from_millis(560),
                1,
                None,
                None,
                Some(rev_as),
                &mut app,
                80,
                12,
            );
            let scrolled_copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("auto-scrolled drag must copy");
            assert!(
                scrolled_copied.lines().count() >= 10,
                "auto-scroll + wheel drag must select beyond initial 10-row viewport, got {} lines",
                scrolled_copied.lines().count()
            );

            // Shift+Left-Click from clicked row to another row selects and copies range.
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
            let (_, rev_shift) = render_and_rev(&app, 80, 12);
            let (y_l5, p_l5) =
                find_painted_diff_row(&app, "diff line 5", DiffSelectionSide::Unified);
            let (y_l7, p_l7) =
                find_painted_diff_row(&app, "diff line 7", DiffSelectionSide::Unified);
            let x_l5 = match p_l5 {
                PaintedDiffRow::Document {
                    left_span: Some(s), ..
                } => s.text_start_x,
                other => panic!("expected span, got {other:?}"),
            };
            let x_l7 = match p_l7 {
                PaintedDiffRow::Document {
                    left_span: Some(s), ..
                } => s.text_start_x + 5,
                other => panic!("expected span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(x_l5, y_l5),
                t0 + Duration::from_secs(1),
                1,
                None,
                None,
                Some(rev_shift),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(x_l5, y_l5),
                t0 + Duration::from_millis(1020),
                1,
                None,
                None,
                Some(rev_shift),
                &mut app,
                80,
                12,
            );
            let (_, rev_shift2) = render_and_rev(&app, 80, 12);
            let _ = handle_event_outcome_with_dimensions(
                &shift_left_down(x_l7, y_l7),
                t0 + Duration::from_millis(1050),
                1,
                None,
                None,
                Some(rev_shift2),
                &mut app,
                80,
                12,
            );
            let shift_copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("Shift+Left-Click must copy selected range");
            assert_eq!(shift_copied.lines().count(), 3);
            assert!(shift_copied.contains("diff line 5"));
            assert!(shift_copied.contains("diff line 6"));
            assert!(shift_copied.contains("diff line 7"));
        }

        // E. Narrow unified fallback (SideBySide at width 44 < 80) + resize invalidation.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.side_by_side_min_width = 80;
            app.config.options.diff_sticky_header = false;
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            // E1. Transient narrow fallback (`is_fallback == true`, before viewport layout rebuild).
            let (_, rev_fb) = render_and_rev(&app, 44, 24);
            let (y_old, p_old) =
                find_painted_diff_row(&app, "let old_val = 10;", DiffSelectionSide::Unified);
            let (y_new, p_new) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let (x_old, x_new) = match (p_old, p_new) {
                (
                    PaintedDiffRow::Document {
                        is_fallback: true,
                        left_span: Some(so),
                        ..
                    },
                    PaintedDiffRow::Document {
                        is_fallback: true,
                        left_span: Some(sn),
                        ..
                    },
                ) => (so.text_start_x, sn.text_start_x + sn.text_cols + 2),
                other => panic!("expected narrow fallback unified spans, got {other:?}"),
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: x_old,
                    row: y_old,
                    modifiers: KeyModifiers::NONE,
                },
                t0,
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                22,
                Some((44, 24)),
            );
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Drag(MouseButton::Left),
                    column: x_new,
                    row: y_new,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                22,
                Some((44, 24)),
            );
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Up(MouseButton::Left),
                    column: x_new,
                    row: y_new,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                22,
                Some((44, 24)),
            );
            let fb_copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("narrow fallback drag must copy");
            assert_eq!(
                fb_copied,
                "    let old_val = 10;\n    let removed_only = 99;\n    let new_val = 20;"
            );
            assert!(app.views.diff().unwrap().has_code_selection());

            // Resizing wide (120 cols) switches out of fallback -> stale fallback selection
            // must become inactive so `y` does not copy invisible fallback text.
            let (_, _) = render_and_rev(&app, 120, 24);
            assert!(
                !app.views.diff().unwrap().has_code_selection(),
                "fallback selection must become inactive after widening out of fallback mode"
            );

            // E2. Viewport-synced narrow SideBySide (`sync_diff_layout_for_viewport(44, 24)`).
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
            app.sync_diff_layout_for_viewport(44, 24);
            let (_, rev_sync) = render_and_rev(&app, 44, 24);
            let (sync_row_old, sync_painted_old) =
                find_painted_diff_row(&app, "let old_val = 10;", DiffSelectionSide::Unified);
            let (sync_row_new, sync_painted_new) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let (sync_col_old, sync_col_new) = match (sync_painted_old, sync_painted_new) {
                (
                    PaintedDiffRow::Document {
                        is_fallback: false,
                        left_span: Some(so),
                        ..
                    },
                    PaintedDiffRow::Document {
                        is_fallback: false,
                        left_span: Some(sn),
                        ..
                    },
                ) => (so.text_start_x, sn.text_start_x + sn.text_cols + 2),
                other => panic!("expected synced narrow unified spans, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(sync_col_old, sync_row_old),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_sync),
                &mut app,
                44,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(sync_col_new, sync_row_new),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_sync),
                &mut app,
                44,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(sync_col_new, sync_row_new),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_sync),
                &mut app,
                44,
                24,
            );
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("    let old_val = 10;\n    let removed_only = 99;\n    let new_val = 20;")
            );
        }

        // F. External formatter (`is_external_formatter = true`): SGR codes stripped cleanly.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_sticky_header = false;
            let ext_doc = crate::diff::DiffDocument::new(
                vec![
                    crate::diff::RowPair::unified(
                        crate::diff::RowCell::new_sgr_sanitized(
                            crate::diff::LineMarker::None,
                            "\x1b[32mlet ext_a = 1;\x1b[0m",
                            None,
                        ),
                        None,
                        crate::diff::DiffLineType::DiffAdd,
                    ),
                    crate::diff::RowPair::unified(
                        crate::diff::RowCell::new_sgr_sanitized(
                            crate::diff::LineMarker::None,
                            "\x1b[31mlet ext_b = 2;\x1b[0m",
                            None,
                        ),
                        None,
                        crate::diff::DiffLineType::DiffDel,
                    ),
                ],
                Vec::new(),
                Vec::new(),
                vec![None, None],
                vec![None, None],
            );
            let dv = DiffView::from_arc_and_document(
                Arc::new(make_rich_selection_diff()),
                Arc::new(ext_doc),
                None,
                true,
                &app.config.options,
            );
            assert!(dv.is_external_formatter());
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_ext) = render_and_rev(&app, 80, 12);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(0, 1),
                t0,
                1,
                None,
                None,
                Some(rev_ext),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(20, 2),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_ext),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(20, 2),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_ext),
                &mut app,
                80,
                12,
            );
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("let ext_a = 1;\nlet ext_b = 2;"),
                "external formatter selection must strip SGR escape sequences"
            );
        }

        // G. Split view (`Main | Diff`): dragging in DiffView selects code without moving MainView,
        //    while dragging the vertical separator still resizes the split.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut main = MainView::new("main".to_string());
            main.append_commits(vec![make_commit(77, "Alpha"), make_commit(2, "Beta")]);
            main.set_finished();
            app.views.set_main(main);
            app.push_view(ViewKind::Main);
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_sp) = render_and_rev(&app, 120, 24);
            let (diff_x, sep_x) = match app.view_layout(120, 24) {
                Some(ViewLayout::Split {
                    primary,
                    secondary,
                    vertical: true,
                }) => (secondary.x, primary.width),
                other => panic!("expected vertical split, got {other:?}"),
            };
            let (y_fn, p_fn) =
                find_painted_diff_row(&app, "fn compute() {", DiffSelectionSide::Unified);
            let (y_old, p_old) =
                find_painted_diff_row(&app, "let old_val = 10;", DiffSelectionSide::Unified);
            let (sp_fn, sp_old) = match (p_fn, p_old) {
                (
                    PaintedDiffRow::Document {
                        left_span: Some(s1),
                        ..
                    },
                    PaintedDiffRow::Document {
                        left_span: Some(s2),
                        ..
                    },
                ) => (s1, s2),
                other => panic!("expected spans, got {other:?}"),
            };
            let main_cur_before = app.views.main().unwrap().cursor_index();
            let _ = handle_event_outcome_with_dimensions(
                &left_down(diff_x + sp_fn.text_start_x, y_fn),
                t0,
                1,
                None,
                None,
                Some(rev_sp),
                &mut app,
                120,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(diff_x + sp_old.text_start_x + sp_old.text_cols + 2, y_old),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_sp),
                &mut app,
                120,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(diff_x + sp_old.text_start_x + sp_old.text_cols + 2, y_old),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_sp),
                &mut app,
                120,
                24,
            );
            assert_eq!(app.views.main().unwrap().cursor_index(), main_cur_before);
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("fn compute() {\n    let old_val = 10;")
            );

            // Dragging the vertical split separator clears code selection and resizes the split.
            let (_, rev_sp2) = render_and_rev(&app, 120, 24);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(sep_x, 5),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_sp2),
                &mut app,
                120,
                24,
            );
            assert!(!app.views.diff().unwrap().has_code_selection());
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(sep_x - 10, 5),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_sp2),
                &mut app,
                120,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(sep_x - 10, 5),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_sp2),
                &mut app,
                120,
                24,
            );
            assert!(
                app.ui.mouse.session_split_width.is_some(),
                "vertical split divider drag must still resize split cleanly"
            );
        }
    }

    #[test]
    fn test_diff_code_selection_audit_regressions() {
        use crate::diff::paint::DiffSelectionSide;

        let t0 = Instant::now();

        // 1. External formatter + CJK + horizontal scroll (`col_offset = 2` and `col_offset = 3` straddle).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_sticky_header = false;
            let ext_doc = crate::diff::DiffDocument::new(
                vec![crate::diff::RowPair::unified(
                    crate::diff::RowCell::new_sgr_sanitized(
                        crate::diff::LineMarker::None,
                        "\x1b[32m漢字abc\x1b[0m",
                        None,
                    ),
                    None,
                    crate::diff::DiffLineType::DiffAdd,
                )],
                Vec::new(),
                Vec::new(),
                vec![None],
                vec![None],
            );
            let mut dv = DiffView::from_arc_and_document(
                Arc::new(make_rich_selection_diff()),
                Arc::new(ext_doc),
                None,
                true,
                &app.config.options,
            );
            dv.scroll_right(2);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let diff_theme = app.config.options.diff_theme(&app.config.caps);
            let palette = app.config.options.ui_palette();
            let ctx = crate::canvas::RenderContext {
                options: &app.config.options,
                palette: &palette,
                diff_theme: &diff_theme,
                caps: &app.config.caps,
                is_active_pane: true,
            };
            let expected_sel_bg = ctx.selection_style().bg;

            // `col_offset = 2`: skips '漢' (width 2), '字' starts at screen col 0, char_start == 1.
            let (_, rev_col2) = render_and_rev(&app, 80, 12);
            let (row_col2, painted_col2) =
                find_painted_diff_row(&app, "漢字abc", DiffSelectionSide::Unified);
            let span_col2 = match painted_col2 {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp,
                other => panic!("expected left_span at col_offset=2, got {other:?}"),
            };
            assert_eq!(span_col2.text_start_x, 0);
            assert_eq!(span_col2.char_start, 1);

            let _ = handle_event_outcome_with_dimensions(
                &left_down(0, row_col2),
                t0,
                1,
                None,
                None,
                Some(rev_col2),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(2, row_col2),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_col2),
                &mut app,
                80,
                12,
            );
            let (term_col2, _) = render_and_rev(&app, 80, 12);
            assert_eq!(
                term_col2.cell(0, usize::from(row_col2)).and_then(|c| c.bg),
                expected_sel_bg
            );
            assert_eq!(
                term_col2.cell(2, usize::from(row_col2)).and_then(|c| c.bg),
                expected_sel_bg
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(2, row_col2),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_col2),
                &mut app,
                80,
                12,
            );
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("字a"),
                "external formatter CJK col_offset=2 drag must copy \"字a\""
            );

            // `col_offset = 3`: straddles '字' (cols 2..4), emits 1-col pad at col 0, 'a' starts at col 1 (char_start == 2).
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
            if let Some(dv_mut) = app.views.diff_mut() {
                dv_mut.clear_code_selection();
                dv_mut.scroll_right(1);
            }
            let (_, rev_straddle) = render_and_rev(&app, 80, 12);
            let (row_straddle, painted_straddle) =
                find_painted_diff_row(&app, "漢字abc", DiffSelectionSide::Unified);
            let span_straddle = match painted_straddle {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp,
                other => panic!("expected left_span at col_offset=3, got {other:?}"),
            };
            assert_eq!(span_straddle.text_start_x, 1);
            assert_eq!(span_straddle.char_start, 2);

            let _ = handle_event_outcome_with_dimensions(
                &left_down(1, row_straddle),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_straddle),
                &mut app,
                80,
                12,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(2, row_straddle),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_straddle),
                &mut app,
                80,
                12,
            );
            let (term_straddle, _) = render_and_rev(&app, 80, 12);
            assert_ne!(
                term_straddle
                    .cell(0, usize::from(row_straddle))
                    .and_then(|c| c.bg),
                expected_sel_bg,
                "straddle lead pad column must not carry selection highlight"
            );
            assert_eq!(
                term_straddle
                    .cell(1, usize::from(row_straddle))
                    .and_then(|c| c.bg),
                expected_sel_bg
            );
            assert_eq!(
                term_straddle
                    .cell(2, usize::from(row_straddle))
                    .and_then(|c| c.bg),
                expected_sel_bg
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(2, row_straddle),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_straddle),
                &mut app,
                80,
                12,
            );
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("ab"),
                "external formatter CJK straddle col_offset=3 drag must copy \"ab\""
            );
        }

        // 2. Empty start-row WYSIWYG highlight.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_empty) = render_and_rev(&app, 80, 24);
            let (row_cjk, painted_cjk) =
                find_painted_diff_row(&app, "let 漢字 = 42;", DiffSelectionSide::Unified);
            let span_cjk = match painted_cjk {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp,
                other => panic!("expected left_span for CJK row, got {other:?}"),
            };
            let row_empty = row_cjk - 1;
            let end_col = span_cjk.text_start_x + 10; // "    let 漢字" (4 spaces + "let " + '漢' at 8..10 + '字' at 10..12)
            let diff_theme = app.config.options.diff_theme(&app.config.caps);
            let palette = app.config.options.ui_palette();
            let ctx = crate::canvas::RenderContext {
                options: &app.config.options,
                palette: &palette,
                diff_theme: &diff_theme,
                caps: &app.config.caps,
                is_active_pane: true,
            };
            let expected_sel_bg = ctx.selection_style().bg;

            let _ = handle_event_outcome_with_dimensions(
                &left_down(span_cjk.text_start_x, row_empty),
                t0,
                1,
                None,
                None,
                Some(rev_empty),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(end_col, row_cjk),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_empty),
                &mut app,
                80,
                24,
            );
            let (term_empty, _) = render_and_rev(&app, 80, 24);
            assert_eq!(
                term_empty
                    .cell(usize::from(span_cjk.text_start_x), usize::from(row_empty))
                    .and_then(|c| c.bg),
                expected_sel_bg,
                "starting a multi-line drag on an empty code line must highlight that row"
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(end_col, row_cjk),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_empty),
                &mut app,
                80,
                24,
            );
            assert_eq!(
                app.ui.pending_clipboard_yank.borrow().as_deref(),
                Some("\n    let 漢字"),
                "empty start-row drag must copy leading newline plus trailing partial line"
            );
        }

        // 3. Unmoved lost-Up Esc does not swallow view close; active drag + Ctrl+Left-Down or F9 clears partial selection.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut main = MainView::new("main".to_string());
            main.append_commits(vec![make_commit(77, "Alpha")]);
            main.set_finished();
            app.views.set_main(main);
            app.push_view(ViewKind::Main);
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);
            app.views.toggle_maximized();
            assert_eq!(app.active_view(), Some(ViewKind::Diff));

            let (_, rev_esc) = render_and_rev(&app, 80, 24);
            let (row_code, painted_code) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let col_code = match painted_code {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            // Press without release (moved == false).
            let _ = handle_event_outcome_with_dimensions(
                &left_down(col_code, row_code),
                t0,
                1,
                None,
                None,
                Some(rev_esc),
                &mut app,
                80,
                24,
            );
            assert!(app.ui.mouse.diff_selection_drag.is_some());
            let _ = handle_event_outcome_with_dimensions(
                &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_esc),
                &mut app,
                80,
                24,
            );
            assert_eq!(
                app.active_view(),
                Some(ViewKind::Main),
                "unmoved lost-Up diff_selection_drag must not swallow Esc closing DiffView"
            );

            // Re-open DiffView, start drag (moved == true), send Ctrl+Left-Down -> clears partial selection.
            let mut dv2 =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv2.scroll_line_down(4, 22);
            app.views.set_diff(dv2);
            app.push_view(ViewKind::Diff);
            if !app.views.is_maximized() {
                app.views.toggle_maximized();
            }
            let (_, rev_ctrl) = render_and_rev(&app, 80, 24);
            let (row_start, painted_start) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let (row_end, _) =
                find_painted_diff_row(&app, "return true;", DiffSelectionSide::Unified);
            let col_start = match painted_start {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(col_start, row_start),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_ctrl),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(col_start + 5, row_end),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_ctrl),
                &mut app,
                80,
                24,
            );
            assert!(app.views.diff().unwrap().has_code_selection());
            let ctrl_out = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: col_start,
                    row: row_start,
                    modifiers: KeyModifiers::CONTROL,
                }),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_ctrl),
                &mut app,
                80,
                24,
            );
            assert_eq!(ctrl_out.repaint, Repaint::Immediate);
            assert!(!app.views.diff().unwrap().has_code_selection());
            assert!(app.ui.pending_clipboard_yank.borrow().is_none());

            // Start drag (moved == true), send unbound key F9 -> clears partial selection and cancels drag.
            let (_, rev_fkey) = render_and_rev(&app, 80, 24);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(col_start, row_start),
                t0 + Duration::from_secs(1),
                1,
                None,
                None,
                Some(rev_fkey),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(col_start + 5, row_end),
                t0 + Duration::from_millis(1020),
                1,
                None,
                None,
                Some(rev_fkey),
                &mut app,
                80,
                24,
            );
            assert!(app.views.diff().unwrap().has_code_selection());
            let _ = handle_event_outcome_with_dimensions(
                &Event::Key(KeyEvent::new(KeyCode::F(9), KeyModifiers::NONE)),
                t0 + Duration::from_millis(1040),
                1,
                None,
                None,
                Some(rev_fkey),
                &mut app,
                80,
                24,
            );
            assert!(app.ui.mouse.diff_selection_drag.is_none());
            assert!(!app.views.diff().unwrap().has_code_selection());
        }

        // 4. Fast flick release directly on bottom status bar row (no Drag packet).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(91, 25), &app.config.options, None);
            dv.scroll_line_down(10, 10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_flick) = render_and_rev(&app, 80, 12);
            let (row_anchor, painted_anchor) =
                find_painted_diff_row(&app, "diff line 0", DiffSelectionSide::Unified);
            let col_anchor = match painted_anchor {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(col_anchor, row_anchor),
                t0,
                1,
                None,
                None,
                Some(rev_flick),
                &mut app,
                80,
                12,
            );
            // Release directly on bottom status bar (`row = 11`) without any Drag packet.
            let _ = handle_event_outcome_with_dimensions(
                &left_up(col_anchor, 11),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_flick),
                &mut app,
                80,
                12,
            );
            let flick_copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("fast flick release on status bar must copy");
            let (_, last_vis_opt) = presented_diff_visible_doc_bounds(&app, false);
            let last_vis = last_vis_opt.expect("visible doc bounds must exist");
            let anchor_row = match painted_anchor {
                PaintedDiffRow::Document { row, .. } => row,
                other => panic!("expected Document row, got {other:?}"),
            };
            assert!(
                flick_copied.lines().count() > last_vis.saturating_sub(anchor_row)
                    && flick_copied.lines().count() > 1,
                "fast flick release on status bar must copy through bottom visible row, got {flick_copied:?}"
            );
        }

        // 5. Wheel-while-dragging near EOF uses actual scroll delta (1, not mouse_scroll=3).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(92, 20), &app.config.options, None);
            let doc_len = dv.document().len();
            let vis_rows = 10usize;
            // Position viewport so exactly 1 row remains below the bottom edge.
            let target_scroll = doc_len.saturating_sub(vis_rows + 1);
            dv.scroll_line_down(target_scroll, vis_rows);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_eof) = render_and_rev(&app, 80, 12);
            let scroll_start = app.views.diff().unwrap().scroll_offset();
            assert_eq!(doc_len.saturating_sub(scroll_start + vis_rows), 1);
            let row_pick = 5u16;
            let _ = handle_event_outcome_with_dimensions(
                &left_down(8, row_pick),
                t0,
                1,
                None,
                None,
                Some(rev_eof),
                &mut app,
                80,
                12,
            );
            let anchor_doc_row = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("drag must be armed")
                .selection
                .anchor
                .row;
            let _ = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: 8,
                    row: row_pick,
                    modifiers: KeyModifiers::NONE,
                }),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_eof),
                &mut app,
                80,
                12,
            );
            let active_doc_row = app
                .views
                .diff()
                .and_then(crate::view::DiffView::code_selection)
                .expect("wheel mid-drag must set code selection")
                .active
                .row;
            assert_eq!(
                active_doc_row,
                anchor_doc_row + 1,
                "wheel-while-dragging near EOF must advance active row by actual scroll delta (1), not mouse_scroll (3)"
            );
        }
    }

    #[test]
    fn test_round1_c1_c4_c5_c6_c7_c8_mouse_and_selection_regressions() {
        use crate::diff::paint::DiffSelectionSide;
        let t0 = Instant::now();

        // C1: Full OptionMenu drawer scrollbar drag and wheel bursts must NOT abort when a
        // one-shot footer `notice` clears under `Repaint::Paced` before the next render.
        {
            use crate::options::OptionMenuState;

            let mut app = AppState::default();
            app.config.options.mouse = true;
            let mut main = MainView::new("main".to_string());
            main.append_commits(vec![make_commit(1, "init")]);
            app.views.set_main(main);
            app.views.focus_only(ViewKind::Main);

            let mut menu = OptionMenuState::new();
            menu.notice = Some("Saved config".to_string());
            app.modal = Some(ModalState::OptionMenu(menu));
            let (_, rev) = render_and_rev(&app, 80, 24);
            let drawer = app
                .ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .clone()
                .expect("drawer layout");
            assert!(drawer.has_notice);
            assert!(drawer.scrollbar.is_some());

            // Wheel down clears notice on first tick; second wheel down with same `rev` (before
            // paced repaint) must still scroll further instead of dropping as stale.
            let inside_y = drawer.list_start_y + 1;
            let _ = handle_event_outcome_with_dimensions(
                &wheel_down(10, inside_y),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                24,
            );
            let sel_after_1 = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected;
            assert!(
                app.modal
                    .as_ref()
                    .and_then(ModalState::as_option_menu)
                    .unwrap()
                    .notice
                    .is_none()
            );
            let _ = handle_event_outcome_with_dimensions(
                &wheel_down(10, inside_y),
                t0 + Duration::from_millis(5),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                24,
            );
            let sel_after_2 = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected;
            assert!(
                sel_after_2 > sel_after_1,
                "second wheel tick after notice cleared before repaint must still scroll: {sel_after_1} -> {sel_after_2}"
            );

            // Re-arm notice, render, press scrollbar thumb (which clears notice), then Drag with
            // same `rev` before repaint -> drag must succeed, NOT abort.
            app.modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap()
                .notice = Some("Another notice".to_string());
            let (_, rev2) = render_and_rev(&app, 80, 24);
            let sb2 = app
                .ui
                .renderer
                .borrow()
                .presented_hits()
                .drawer_layout
                .as_ref()
                .and_then(|d| d.scrollbar)
                .expect("scrollbar after rev2");
            let _ = handle_event_outcome_with_dimensions(
                &left_down(sb2.col, sb2.start_y + sb2.thumb_start),
                t0 + Duration::from_millis(100),
                1,
                None,
                None,
                Some(rev2),
                &mut app,
                80,
                24,
            );
            assert!(app.ui.mouse.drawer_scrollbar_drag.is_some());
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(sb2.col, sb2.start_y + sb2.height.saturating_sub(1)),
                t0 + Duration::from_millis(110),
                1,
                None,
                None,
                Some(rev2),
                &mut app,
                80,
                24,
            );
            assert!(
                app.ui.mouse.drawer_scrollbar_drag.is_some(),
                "scrollbar drag must survive notice clearing before paced repaint"
            );
            assert!(
                app.modal
                    .as_ref()
                    .and_then(ModalState::as_option_menu)
                    .unwrap()
                    .selected
                    > 0
            );
        }

        // C4 & C5 end-to-end: Horizontally scrolled downward drag into gutter excludes hidden
        // prefix, and downward drag starting past EOL on non-empty line omits spurious leading `\n`.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            dv.scroll_right(4);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_h) = render_and_rev(&app, 80, 24);
            let (row_a, painted_a) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let (row_b, _) =
                find_painted_diff_row(&app, "let 漢字 = 42;", DiffSelectionSide::Unified);
            let col_a = match painted_a {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            // Drag from row_a down into gutter (col 0) of row_b -> row_b must be excluded!
            let _ = handle_event_outcome_with_dimensions(
                &left_down(col_a, row_a),
                t0,
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(0, row_b),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(0, row_b),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev_h),
                &mut app,
                80,
                24,
            );
            let copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("copied hscroll gutter drag");
            assert_eq!(
                copied, "let new_val = 20;\n",
                "dragging into gutter of horizontally scrolled trailing row must exclude row_b completely (zero hidden [0..col_offset) prefix)"
            );

            // C5: Reset horizontal scroll, start drag past EOL on adjacent non-empty line
            // (`let 漢字 = 42;`), drag down to the immediately following line (`}`).
            app.views.diff_mut().unwrap().scroll_first_col();
            *app.ui.pending_clipboard_yank.borrow_mut() = None;
            let (_, rev_eol) = render_and_rev(&app, 80, 24);
            let (eol_start_row, _) =
                find_painted_diff_row(&app, "let 漢字 = 42;", DiffSelectionSide::Unified);
            let (eol_end_row, painted_end) =
                find_painted_diff_row(&app, "}", DiffSelectionSide::Unified);
            let col_end = match painted_end {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(75, eol_start_row),
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_eol),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(col_end, eol_end_row),
                t0 + Duration::from_millis(520),
                1,
                None,
                None,
                Some(rev_eol),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_up(col_end, eol_end_row),
                t0 + Duration::from_millis(540),
                1,
                None,
                None,
                Some(rev_eol),
                &mut app,
                80,
                24,
            );
            let copied_eol = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("copied past-EOL downward drag");
            assert!(
                !copied_eol.starts_with('\n'),
                "downward drag starting past EOL on non-empty line must not emit leading newline: {copied_eol:?}"
            );
        }

        // C6: Wheel scroll mid-drag followed immediately by `Up(Left)` BEFORE repaint must NOT
        // revert `active.row` back to pre-scroll painted row, and boundary wheel (delta=0) must
        // not shift `active.row`.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(95, 30), &app.config.options, None);
            dv.scroll_line_down(4, 10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_w) = render_and_rev(&app, 80, 12);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(8, 3),
                t0,
                1,
                None,
                None,
                Some(rev_w),
                &mut app,
                80,
                12,
            );
            let anchor_row = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("armed")
                .selection
                .anchor
                .row;
            let _ = handle_event_outcome_with_dimensions(
                &wheel_down(8, 3),
                t0 + Duration::from_millis(10),
                1,
                None,
                None,
                Some(rev_w),
                &mut app,
                80,
                12,
            );
            // Release immediately at the SAME screen coords WITHOUT re-rendering first!
            let _ = handle_event_outcome_with_dimensions(
                &left_up(8, 3),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_w),
                &mut app,
                80,
                12,
            );
            let sel = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("selection preserved on pre-repaint Up");
            assert_eq!(
                sel.active.row,
                anchor_row + 3,
                "pre-repaint Up after wheel scroll must keep scrolled endpoint, not revert to pre-scroll row"
            );
            assert!(
                app.ui.pending_clipboard_yank.borrow().is_some(),
                "pre-repaint Up after wheel scroll must copy multi-line selection"
            );
        }

        // C7: `cancel_pointer_gestures` / `cancel_pointer_gestures_for_capture_change` clears
        // partial active `DiffView::code_selection`.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            dv.scroll_line_down(4, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_c7) = render_and_rev(&app, 80, 24);
            let (r1, p1) =
                find_painted_diff_row(&app, "let new_val = 20;", DiffSelectionSide::Unified);
            let (r2, _) = find_painted_diff_row(&app, "return true;", DiffSelectionSide::Unified);
            let c1 = match p1 {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(c1, r1),
                t0,
                1,
                None,
                None,
                Some(rev_c7),
                &mut app,
                80,
                24,
            );
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(c1 + 4, r2),
                t0 + Duration::from_millis(10),
                1,
                None,
                None,
                Some(rev_c7),
                &mut app,
                80,
                24,
            );
            assert!(app.views.diff().unwrap().has_code_selection());
            assert!(crate::app::cancel_pointer_gestures(&mut app));
            assert!(!app.views.diff().unwrap().has_code_selection());
            assert!(app.ui.mouse.diff_selection_drag.is_none());
        }

        // C8: Shift+Click in SBS DiffView from a dual-pane code cursor onto a HunkHeader row
        // infers Left/Right side from the clicked half and selects intervening code lines.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.diff_sticky_header = false;
            let mut dv =
                DiffView::new_with_options(make_rich_selection_diff(), &app.config.options, None);
            // Put cursor on a dual-pane code row below the hunk header.
            let code_idx = dv
                .document()
                .rows
                .iter()
                .position(|r| {
                    r.right
                        .as_ref()
                        .is_some_and(|c| c.text.contains("let 漢字 = 42;"))
                })
                .expect("sbs code row");
            dv.set_cursor(code_idx, 22);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev_sbs) = render_and_rev(&app, 120, 24);
            let hunk_screen_y = {
                let renderer = app.ui.renderer.borrow();
                let hits = renderer.presented_hits();
                let pane = &hits.panes[0];
                let doc = app.views.diff().unwrap().document();
                pane.diff_rows
                    .iter()
                    .enumerate()
                    .find_map(|(i, row)| match row {
                        PaintedDiffRow::Document { row: doc_row, .. }
                            if doc.rows.get(*doc_row).is_some_and(|r| {
                                r.row_type == crate::view::DiffLineType::HunkHeader
                            }) =>
                        {
                            Some(pane.pane.y + 1 + i as u16)
                        }
                        _ => None,
                    })
                    .expect("hunk header screen row")
            };
            // Shift+Click on the right half (`col = 80`) of the HunkHeader row.
            let _ = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: 80,
                    row: hunk_screen_y,
                    modifiers: KeyModifiers::SHIFT,
                }),
                t0,
                1,
                None,
                None,
                Some(rev_sbs),
                &mut app,
                120,
                24,
            );
            let sel =
                app.views.diff().and_then(DiffView::code_selection).expect(
                    "Shift+Click on SBS hunk header must produce right-side code selection",
                );
            assert_eq!(sel.side, DiffSelectionSide::Right);
            assert!(sel.code_only);
            let copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("Shift+Click on SBS header must copy intervening right-side code");
            assert!(copied.contains("let 漢字 = 42;"), "got: {copied:?}");
        }
    }

    #[test]
    fn test_round2_b1_scroll_reversal_and_fallback_pre_repaint_up() {
        let t0 = Instant::now();

        // 1. Downward drag + wheel down 2 notches + wheel UP 1 notch (still below anchor):
        //    must keep `past_eol = true` so the active row is NOT dropped, and wheeling back
        //    to `anchor.row` restores `anchor` without flipping backwards.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(97, 30), &app.config.options, None);
            dv.scroll_line_down(4, 10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev) = render_and_rev(&app, 80, 12);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(12, 3),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let anchor = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("armed")
                .selection
                .anchor;
            // Wheel down twice (+6 rows)
            for i in 1..=2u64 {
                let _ = handle_event_outcome_with_dimensions(
                    &wheel_down(12, 3),
                    t0 + Duration::from_millis(i * 10),
                    1,
                    None,
                    None,
                    Some(rev),
                    &mut app,
                    80,
                    12,
                );
            }
            // Reverse wheel UP once (-3 rows -> anchor.row + 3, still > anchor.row)
            let _ = handle_event_outcome_with_dimensions(
                &wheel_up(12, 3),
                t0 + Duration::from_millis(30),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let sel_rev = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("selection active after reversal");
            assert_eq!(sel_rev.active.row, anchor.row + 3);
            assert!(
                sel_rev.active.past_eol,
                "reversing wheel UP while active.row > anchor.row must keep past_eol=true so endpoint row is not dropped"
            );
            // Reverse wheel UP again back to `anchor.row` -> must restore exact `anchor` (no backward flip)
            let _ = handle_event_outcome_with_dimensions(
                &wheel_up(12, 3),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let sel_anchor = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("selection at anchor");
            assert_eq!(sel_anchor.active, anchor);
        }

        // 2. Upward drag + wheel UP 2 notches + wheel DOWN 1 notch (still above anchor):
        //    must keep `past_eol = false` so the reversed top row is NOT excluded on non-empty lines.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(98, 30), &app.config.options, None);
            dv.scroll_line_down(15, 10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev) = render_and_rev(&app, 80, 12);
            let _ = handle_event_outcome_with_dimensions(
                &left_down(12, 5),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let anchor = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("armed")
                .selection
                .anchor;
            for i in 1..=2u64 {
                let _ = handle_event_outcome_with_dimensions(
                    &wheel_up(12, 5),
                    t0 + Duration::from_millis(i * 10),
                    1,
                    None,
                    None,
                    Some(rev),
                    &mut app,
                    80,
                    12,
                );
            }
            let _ = handle_event_outcome_with_dimensions(
                &wheel_down(12, 5),
                t0 + Duration::from_millis(30),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let sel = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("upward selection after reversal");
            assert_eq!(sel.active.row, anchor.row - 3);
            assert!(
                !sel.active.past_eol,
                "reversing wheel DOWN while active.row < anchor.row must keep past_eol=false"
            );
        }

        // 3. Narrow unified fallback mode (`is_fallback == true`): wheel scroll mid-drag followed
        //    immediately by pre-repaint `Up(Left)` must NOT snap `active.row` back to pre-scroll row.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.line_number = true;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.side_by_side_min_width = 100;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(99, 30), &app.config.options, None);
            dv.scroll_line_down(10, 10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            // Narrow width (60 < 100) triggers `is_fallback == true`.
            let (_, rev_fb) = render_and_rev(&app, 60, 12);
            let (fb_row, fb_painted) = find_painted_diff_row(
                &app,
                "diff line 0",
                crate::diff::paint::DiffSelectionSide::Unified,
            );
            let fb_col = match fb_painted {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: fb_col,
                    row: fb_row,
                    modifiers: KeyModifiers::NONE,
                },
                t0,
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                10,
                Some((60, 12)),
            );
            let drag_start = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("fallback drag armed");
            assert!(drag_start.selection.is_fallback);
            let anchor_row = drag_start.selection.anchor.row;
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: fb_col,
                    row: fb_row,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(10),
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                10,
                Some((60, 12)),
            );
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Up(MouseButton::Left),
                    column: fb_col,
                    row: fb_row,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                10,
                Some((60, 12)),
            );
            let sel_fb = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("fallback selection preserved on pre-repaint Up");
            assert_eq!(
                sel_fb.active.row,
                anchor_row + 3,
                "pre-repaint Up in narrow fallback mode must not revert scrolled endpoint"
            );
        }
    }

    #[test]
    fn test_round3_edge_drag_on_first_and_last_row_selects_to_boundary() {
        use crate::diff::paint::DiffSelectionSide;
        use crate::view::DiffView;

        let left_drag = |col: u16, row: u16| {
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                column: col,
                row,
                modifiers: KeyModifiers::NONE,
            })
        };
        let t0 = Instant::now();

        // 1. Edge drag UP onto title bar while anchored mid-line on row 0 (`scroll_offset == 0`):
        //    must select `[0..anchor.char_end)` (not collapse to single char).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = false;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let dv = DiffView::new_with_options(make_diff(95, 25), &app.config.options, None);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);
            let (_, rev) = render_and_rev(&app, 80, 12);
            // Row 0 of document is rendered at screen row 1 (`y = 1`); start drag mid-line.
            let _ = handle_event_outcome_with_dimensions(
                &left_down(12, 1),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let anchor = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("top drag armed")
                .selection
                .anchor;
            assert_eq!(anchor.row, 0);
            assert!(
                anchor.char_start > 2,
                "anchor should be mid-line: {anchor:?}"
            );

            // Drag above diff body onto title bar (screen row 0) -> auto-scroll at scroll_offset==0.
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(12, 0),
                t0 + Duration::from_millis(80),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let sel = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("top edge selection active");
            assert_eq!(sel.active.row, 0);
            assert_eq!(
                sel.active.char_start, 0,
                "edge-dragging above top on row 0 must extend to start of line, got: {sel:?}"
            );
            assert!(!sel.active.past_eol);
        }

        // 2. Edge drag DOWN onto status bar while anchored mid-line on the last row:
        //    must select `[anchor.char_start..eol)` (`past_eol = true`, not 1 char).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.line_number = false;
            app.config.options.wrap_lines = false;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_sticky_header = false;
            let mut dv = DiffView::new_with_options(make_diff(96, 25), &app.config.options, None);
            let last_doc_row = dv.document().rows.len() - 1;
            dv.end(10);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);
            let (_, rev) = render_and_rev(&app, 80, 12);
            let (last_screen_row, last_painted) =
                find_painted_diff_row(&app, "diff line 24", DiffSelectionSide::Unified);
            let mid_col = match last_painted {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x + 5,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(mid_col, last_screen_row),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let anchor = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("bottom drag armed")
                .selection
                .anchor;
            assert_eq!(anchor.row, last_doc_row);
            assert!(anchor.char_start > 2);

            // Drag below diff body onto status bar (screen row 11) -> auto-scroll at max_scroll.
            let _ = handle_event_outcome_with_dimensions(
                &left_drag(mid_col, 11),
                t0 + Duration::from_millis(80),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                80,
                12,
            );
            let sel = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("bottom edge selection active");
            assert_eq!(sel.active.row, last_doc_row);
            assert!(
                sel.active.past_eol,
                "edge-dragging below bottom on last row must extend to end of line, got: {sel:?}"
            );
        }
    }

    #[test]
    fn test_round4_fallback_click_on_added_line_and_narrow_banner_copy_excludes_hints() {
        use crate::diff::paint::DiffSelectionSide;
        use crate::view::DiffView;

        let t0 = Instant::now();

        // 1. R4-8: Clicking a visible `+add` line in narrow SBS fallback must keep cursor on
        //    that `+add` line (not teleport back to the paired `-del` line).
        {
            let mut lines = Vec::new();
            for i in 0..8 {
                lines.push(tigrs_git::HunkLine {
                    kind: tigrs_git::DiffLineKind::Remove,
                    content: format!("old_del_{i}"),
                    no_newline_at_eof: false,
                });
            }
            for i in 0..8 {
                lines.push(tigrs_git::HunkLine {
                    kind: tigrs_git::DiffLineKind::Add,
                    content: format!("new_add_{i}"),
                    no_newline_at_eof: false,
                });
            }
            let diff = Arc::new(tigrs_git::CommitDiff {
                files: vec![tigrs_git::FileDiff {
                    path: "click.rs".to_string(),
                    status: tigrs_git::FileChangeStatus::Modified,
                    additions: 8,
                    deletions: 8,
                    hunks: vec![tigrs_git::DiffHunk {
                        old_start: 1,
                        old_len: 8,
                        new_start: 1,
                        new_len: 8,
                        func_context: None,
                        lines,
                        raw_lines: Vec::new(),
                    }],
                    ..Default::default()
                }],
                stats: tigrs_git::DiffSummaryStats {
                    files_changed: 1,
                    insertions: 8,
                    deletions: 8,
                },
                ..make_diff(92, 1)
            });
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.side_by_side_min_width = 100;
            app.config.options.diff_sticky_header = false;
            let dv = DiffView::new_with_options(diff, &app.config.options, None);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            // Render narrow (width 70 < 100, height 35 so both deletions and additions are on-screen).
            let (_, rev_fb) = render_and_rev(&app, 70, 35);
            let (add_screen_row, add_painted) =
                find_painted_diff_row(&app, "new_add_4", DiffSelectionSide::Unified);
            let add_col = match add_painted {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x + 2,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: add_col,
                    row: add_screen_row,
                    modifiers: KeyModifiers::NONE,
                },
                t0,
                1,
                None,
                None,
                Some(rev_fb),
                &mut app,
                33,
                Some((70, 35)),
            );
            let dv_after = app.views.diff().unwrap();
            let cur_text = dv_after.line_text(dv_after.cursor_index()).unwrap_or("");
            assert!(
                cur_text.contains("new_add_4"),
                "clicking +new_add_4 in narrow SBS fallback must keep cursor on new_add_4, got: {cur_text:?}"
            );
        }

        // 2. R4-12: Dragging across a `FileHeader` banner at width < 100 under default
        //    `Banner` + `Auto` mode must NOT copy hidden unrendered `banner_hints`.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::Unified;
            app.config.options.diff_presentation = crate::options::DiffPresentation::Banner;
            app.config.options.diff_hints = tigrs_core::DiffHintsMode::Auto;
            app.config.options.diff_sticky_header = false;
            let dv = DiffView::new_with_options(make_diff(91, 5), &app.config.options, None);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev) = render_and_rev(&app, 70, 20);
            let fh_screen_row = {
                let renderer = app.ui.renderer.borrow();
                let hits = renderer.presented_hits();
                let pane_hit = hits.panes[..hits.pane_count]
                    .iter()
                    .find(|p| p.pane.kind == ViewKind::Diff)
                    .expect("DiffView pane");
                pane_hit
                    .diff_rows
                    .iter()
                    .copied()
                    .enumerate()
                    .find_map(|(body_i, r)| match r {
                        PaintedDiffRow::Document { row, .. }
                            if app.views.diff().unwrap().document().rows[row].row_type
                                == crate::diff::document::DiffLineType::FileHeader =>
                        {
                            Some((body_i + 1) as u16)
                        }
                        _ => None,
                    })
                    .expect("FileHeader row on screen")
            };
            let _ = handle_event_outcome_with_dimensions(
                &left_down(0, fh_screen_row),
                t0,
                1,
                None,
                None,
                Some(rev),
                &mut app,
                70,
                20,
            );
            let _ = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::Drag(MouseButton::Left),
                    column: 68,
                    row: fh_screen_row,
                    modifiers: KeyModifiers::NONE,
                }),
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                70,
                20,
            );
            let _ = handle_event_outcome_with_dimensions(
                &Event::Mouse(MouseEvent {
                    kind: MouseEventKind::Up(MouseButton::Left),
                    column: 68,
                    row: fh_screen_row,
                    modifiers: KeyModifiers::NONE,
                }),
                t0 + Duration::from_millis(40),
                1,
                None,
                None,
                Some(rev),
                &mut app,
                70,
                20,
            );
            let copied = app
                .ui
                .pending_clipboard_yank
                .borrow()
                .clone()
                .expect("FileHeader drag must copy visible banner text");
            let hints = crate::i18n::catalog(app.config.options.locale())
                .diff
                .banner_hints;
            assert!(
                !copied.contains(hints.trim()),
                "narrow FileHeader drag must not copy hidden banner_hints, got: {copied:?}"
            );
        }
    }

    #[test]
    fn test_round5_fallback_edge_drag_wheel_clamp_sticky_dblclick_and_row_identity() {
        use crate::diff::paint::DiffSelectionSide;
        use crate::view::DiffView;

        let make_repl_diff = |n: usize| -> Arc<tigrs_git::CommitDiff> {
            let mut lines = Vec::new();
            for i in 0..n {
                lines.push(tigrs_git::HunkLine {
                    kind: tigrs_git::DiffLineKind::Remove,
                    content: format!("shared ctx row {i:02} old_del_{i:02}"),
                    no_newline_at_eof: false,
                });
            }
            for i in 0..n {
                lines.push(tigrs_git::HunkLine {
                    kind: tigrs_git::DiffLineKind::Add,
                    content: format!("shared ctx row {i:02} new_add_{i:02}"),
                    no_newline_at_eof: false,
                });
            }
            Arc::new(tigrs_git::CommitDiff {
                files: vec![tigrs_git::FileDiff {
                    path: "repl.rs".to_string(),
                    status: tigrs_git::FileChangeStatus::Modified,
                    additions: n,
                    deletions: n,
                    hunks: vec![tigrs_git::DiffHunk {
                        old_start: 1,
                        old_len: n as u32,
                        new_start: 1,
                        new_len: n as u32,
                        func_context: None,
                        lines,
                        raw_lines: Vec::new(),
                    }],
                    ..Default::default()
                }],
                stats: tigrs_git::DiffSummaryStats {
                    files_changed: 1,
                    insertions: n,
                    deletions: n,
                },
                ..make_diff(93, 1)
            })
        };

        let t0 = Instant::now();

        // R5-5 & R5-6 & R5-7: In narrow SBS fallback on a 25-del + 25-add hunk:
        // - `live_row_identity` & context-menu anchor work on rows >= primary_len (`+new_add_24`).
        // - Edge auto-scroll below bottom advances past `primary_len - 1` instead of jumping back.
        // - Mid-drag wheel scroll at 1 row from bottom advances `active.row` by 1 (not raw `step`).
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.mouse_scroll = 3;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.side_by_side_min_width = 100;
            app.config.options.diff_sticky_header = false;
            let dv = DiffView::new_with_options(make_repl_diff(25), &app.config.options, None);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, _) = render_and_rev(&app, 70, 14);
            let primary_len = app.views.diff().unwrap().document().len();
            let fb_len = app.views.diff().unwrap().line_count();
            assert!(fb_len > primary_len + 15);

            // R5-5: Jump to final fallback row (`>= primary_len`) and verify `live_row_identity`.
            app.views.diff_mut().unwrap().end(12);
            let end_cur = app.views.diff().unwrap().cursor();
            assert!(end_cur >= primary_len);
            let id = live_row_identity(&app, ViewKind::Diff, end_cur);
            assert!(
                matches!(
                    id,
                    RowIdentity::DiffRow {
                        row,
                        is_fallback: true,
                        ..
                    } if row == end_cur
                ),
                "live_row_identity in narrow fallback must hash fallback row >= primary_len, got: {id:?}"
            );

            // R5-6: Position viewport so `+new_add_05` (row > primary_len) is visible, start drag
            // on it, and edge-drag below bottom -> scroll_offset advances (does not jump backward).
            let add05_row = (0..fb_len)
                .find(|&r| {
                    app.views
                        .diff()
                        .unwrap()
                        .line_text(r)
                        .is_some_and(|t| t.contains("new_add_05"))
                })
                .expect("new_add_05 row");
            assert!(add05_row >= primary_len);
            app.views.diff_mut().unwrap().set_cursor(add05_row, 12);
            let (_, rev_mid) = render_and_rev(&app, 70, 14);
            let (srow, spainted) =
                find_painted_diff_row(&app, "new_add_05", DiffSelectionSide::Unified);
            let scol = match spainted {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x + 2,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: scol,
                    row: srow,
                    modifiers: KeyModifiers::NONE,
                },
                t0,
                1,
                None,
                None,
                Some(rev_mid),
                &mut app,
                12,
                Some((70, 14)),
            );
            let before_scroll = app.views.diff().unwrap().scroll_offset();
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Drag(MouseButton::Left),
                    column: scol,
                    row: 13,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(80),
                1,
                None,
                None,
                Some(rev_mid),
                &mut app,
                12,
                Some((70, 14)),
            );
            assert_eq!(
                app.views.diff().unwrap().scroll_offset(),
                before_scroll + 1,
                "downward edge auto-scroll past primary_len in narrow fallback must scroll down by 1"
            );
            assert!(
                app.views.diff().unwrap().cursor() >= primary_len,
                "edge auto-scroll in narrow fallback must not clamp cursor backward to primary_len - 1"
            );

            // R5-7: Scroll to 1 row from bottom (`max_scroll - 1`), start drag, wheel down (mouse_scroll=3)
            // -> `sel.active.row` must advance by 1 (actual scroll delta), NOT 3.
            let max_scroll = fb_len.saturating_sub(12);
            app.views.diff_mut().unwrap().end(12);
            app.views.diff_mut().unwrap().scroll_line_up(1, 12);
            assert_eq!(app.views.diff().unwrap().scroll_offset(), max_scroll - 1);
            let (_, rev_near) = render_and_rev(&app, 70, 14);
            let (nrow, npainted) =
                find_painted_diff_row(&app, "new_add_18", DiffSelectionSide::Unified);
            let ncol = match npainted {
                PaintedDiffRow::Document {
                    left_span: Some(sp),
                    ..
                } => sp.text_start_x + 2,
                other => panic!("expected left_span, got {other:?}"),
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: ncol,
                    row: nrow,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(200),
                1,
                None,
                None,
                Some(rev_near),
                &mut app,
                12,
                Some((70, 14)),
            );
            let anchor_row = app
                .ui
                .mouse
                .diff_selection_drag
                .expect("near-bottom drag armed")
                .selection
                .anchor
                .row;
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: ncol,
                    row: nrow,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(220),
                1,
                None,
                None,
                Some(rev_near),
                &mut app,
                12,
                Some((70, 14)),
            );
            let sel = app
                .views
                .diff()
                .and_then(DiffView::code_selection)
                .expect("wheel selection active");
            assert_eq!(
                sel.active.row,
                anchor_row + 1,
                "mid-drag wheel down at 1 row from bottom in narrow fallback must advance by actual delta 1, not raw step 3"
            );
        }

        // R5-8: Double-clicking a `DiffSticky` header in narrow SBS fallback folds the file.
        {
            let mut app = AppState::default();
            app.config.options.mouse = true;
            app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
            app.config.options.side_by_side_min_width = 100;
            app.config.options.diff_sticky_header = true;
            let mut dv = DiffView::new_with_options(make_repl_diff(25), &app.config.options, None);
            dv.end(12);
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev1) = render_and_rev(&app, 70, 14);
            // First click (Down + Up) on body row 0 (screen row 1 = Sticky header) jumps to FileHeader.
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: 5,
                    row: 1,
                    modifiers: KeyModifiers::NONE,
                },
                t0,
                1,
                None,
                None,
                Some(rev1),
                &mut app,
                12,
                Some((70, 14)),
            );
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Up(MouseButton::Left),
                    column: 5,
                    row: 1,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(20),
                1,
                None,
                None,
                Some(rev1),
                &mut app,
                12,
                Some((70, 14)),
            );
            assert!(!app.views.diff().unwrap().is_file_folded(0));
            let (_, rev2) = render_and_rev(&app, 70, 14);
            // Second click within double-click window folds file 0.
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: 5,
                    row: 1,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(120),
                1,
                None,
                None,
                Some(rev2),
                &mut app,
                12,
                Some((70, 14)),
            );
            assert!(
                app.views.diff().unwrap().is_file_folded(0),
                "double-clicking sticky header in narrow SBS fallback must fold file 0"
            );

            // R5-14: Clicking an `Empty` spacer row in narrow SBS fallback selects it directly
            // without failing on `resolve_fallback_row_strict` (which rejects Empty rows).
            app.views.diff_mut().unwrap().home();
            let (_, rev_top) = render_and_rev(&app, 70, 14);
            let empty_screen_row = {
                let renderer = app.ui.renderer.borrow();
                let pane = &renderer.presented_hits().panes[0];
                let dv = app.views.diff().unwrap();
                let fb_doc = dv.selection_doc(true).unwrap();
                pane.diff_rows
                    .iter()
                    .enumerate()
                    .find_map(|(body_idx, painted)| match painted {
                        PaintedDiffRow::Document {
                            row,
                            is_fallback: true,
                            ..
                        } if fb_doc.rows.get(*row).is_some_and(|r| {
                            r.row_type == crate::diff::document::DiffLineType::Empty
                        }) =>
                        {
                            Some((u16::try_from(body_idx + 1).unwrap(), *row))
                        }
                        _ => None,
                    })
                    .expect("visible Empty spacer row in narrow fallback")
            };
            let _ = handle_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: 5,
                    row: empty_screen_row.0,
                    modifiers: KeyModifiers::NONE,
                },
                t0 + Duration::from_millis(500),
                1,
                None,
                None,
                Some(rev_top),
                &mut app,
                12,
                Some((70, 14)),
            );
            assert_eq!(
                app.views.diff().unwrap().cursor(),
                empty_screen_row.1,
                "clicking an Empty spacer row while active in narrow SBS fallback must select it"
            );
        }
    }

    #[test]
    fn test_round6_context_menu_stale_scroll_layout_rejects_hover_and_click() {
        let mut app = AppState::default();
        app.config.options.mouse = true;
        let dv = DiffView::new_with_options(make_diff(94, 4), &app.config.options, None);
        app.views.set_diff(dv);
        app.push_view(ViewKind::Diff);

        // Use a compact 7-row terminal (`avail_for_items = 4`) so the DiffView context menu scrolls (`items > max_vis`).
        let (w, h) = (80u16, 7u16);
        let (_, rev_open) = render_and_rev(&app, w, h);
        let t0 = Instant::now();
        let _ = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Right),
                column: 10,
                row: 2,
                modifiers: KeyModifiers::NONE,
            },
            t0,
            1,
            None,
            None,
            Some(rev_open),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        let (_, rev_menu) = render_and_rev(&app, w, h);
        let (layout_rect, first_row_y, first_row_idx, max_vis) = {
            let renderer = app.ui.renderer.borrow();
            let cm = renderer
                .presented_hits()
                .context_menu_layout
                .as_ref()
                .expect("presented context menu layout");
            assert_eq!(cm.first_visible, 0);
            let first_hit = cm
                .rows
                .iter()
                .find(|r| r.enabled)
                .expect("at least one enabled menu row");
            (
                cm.rect,
                first_hit.y,
                first_hit.item_index,
                cm.max_visible_rows,
            )
        };
        let total_items = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("context menu open")
            .items
            .len();
        assert!(
            total_items > max_vis,
            "test requires scrollable context menu (items={total_items}, max_vis={max_vis})"
        );

        // Scroll down (returns Repaint::Paced) WITHOUT repainting so `layout.first_visible == 0` is stale.
        let scroll_out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: layout_rect.x + 2,
                row: first_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(10),
            2,
            None,
            None,
            Some(rev_menu),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        assert_eq!(scroll_out.repaint, Repaint::Paced);
        let scrolled_top = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .first_visible;
        assert!(scrolled_top > first_row_idx);

        // Path A: Pre-repaint `Moved` on `first_row_y` must NOT overwrite selection to scrolled-off `first_row_idx`.
        let hover_out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Moved,
                column: layout_rect.x + 2,
                row: first_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(12),
            1,
            None,
            None,
            Some(rev_menu),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        assert_eq!(hover_out, EventOutcome::IGNORED);
        let menu_after_hover = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap();
        assert_ne!(
            menu_after_hover.active_highlight(),
            Some(first_row_idx),
            "stale pre-repaint Moved must not strand highlight on scrolled-off item {first_row_idx}"
        );

        // Path B: Pre-repaint `Down(Left)` + `Up(Left)` on `first_row_y` must NOT arm/activate scrolled-off item.
        let down_out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: layout_rect.x + 2,
                row: first_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(14),
            1,
            None,
            None,
            Some(rev_menu),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        assert_eq!(down_out.repaint, Repaint::Immediate);
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .is_some_and(|m| m.pressed_item_id.is_none()),
            "stale pre-repaint Down(Left) must clear pressed_item_id instead of arming scrolled-off item"
        );
        let up_out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Up(MouseButton::Left),
                column: layout_rect.x + 2,
                row: first_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(15),
            1,
            None,
            None,
            Some(rev_menu),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        assert_eq!(up_out.repaint, Repaint::Immediate);
        assert!(
            app.modal.is_some(),
            "stale pre-repaint click must not execute scrolled-off item and close menu"
        );

        // Path C: After repainting, `layout.first_visible` matches and hover updates cleanly.
        let (_, rev_after_scroll) = render_and_rev(&app, w, h);
        let fresh_row = {
            let renderer = app.ui.renderer.borrow();
            let cm = renderer
                .presented_hits()
                .context_menu_layout
                .as_ref()
                .unwrap();
            assert_eq!(cm.first_visible, scrolled_top);
            *cm.rows
                .iter()
                .find(|r| r.enabled && r.item_index >= scrolled_top)
                .expect("visible enabled row after scroll")
        };
        let _ = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Moved,
                column: layout_rect.x + 2,
                row: fresh_row.y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(30),
            1,
            None,
            None,
            Some(rev_after_scroll),
            &mut app,
            usize::from(h.saturating_sub(2)),
            Some((w, h)),
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .and_then(|m| m.hovered),
            Some(fresh_row.item_index),
            "post-repaint hover must highlight the newly visible item"
        );
    }

    #[test]
    fn test_round8_maximized_diff_body_mouse_not_blocked_by_hidden_owner_divergence() {
        let mut app = AppState::default();
        app.config.options.mouse = true;

        // Build MainView with 2 distinct commits; select commit 2 in Main while Diff shows commit 1.
        let dv = DiffView::new_with_options(make_diff(11, 6), &app.config.options, None);
        let c1 = dv.commit_id();
        let c2 = tigrs_git::ObjectId::from_bytes_or_panic(&[22; 20]);
        let mut mv = MainView::new("main".to_string());
        let mk_commit = |id: tigrs_git::ObjectId, summary: &str| tigrs_git::CommitSummary {
            id,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Dev"),
            author_time_secs: 1_700_000_000,
            summary: Box::from(summary),
        };
        mv.append_commits(vec![mk_commit(c1, "first"), mk_commit(c2, "second")]);
        mv.set_finished();
        mv.set_cursor(0, 20);
        app.views.open_main(mv);

        app.views.open_diff(dv);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

        // Diverge hidden MainView cursor to c2 while Diff stays on c1.
        app.views.main_mut().unwrap().set_cursor(1, 20);
        assert_eq!(app.views.main().unwrap().selected_commit_id(), Some(c2));

        // When NOT maximized, split preview IS stale because Main's visible cursor points to c2.
        assert!(child_preview_is_stale(&app, ViewKind::Diff));

        // When maximized, Diff is standalone: idle body left-click & right-click must NOT be blocked.
        app.views.set_maximized(true);
        assert!(
            !child_preview_is_stale(&app, ViewKind::Diff),
            "maximized DiffView must not be marked stale by hidden owner's diverged cursor"
        );
        let (_, rev) = render_and_rev(&app, 80, 24);
        let t0 = Instant::now();
        let target_row_y = 4u16;
        let _ = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 5,
                row: target_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            22,
            Some((80, 24)),
        );
        assert!(
            app.views.diff().unwrap().cursor() > 0,
            "left-click on body row in maximized DiffView must move cursor despite diverged hidden owner"
        );
        let _ = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Up(MouseButton::Left),
                column: 5,
                row: target_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(20),
            1,
            None,
            None,
            Some(rev),
            &mut app,
            22,
            Some((80, 24)),
        );
        let (_, rev2) = render_and_rev(&app, 80, 24);
        let _ = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Right),
                column: 5,
                row: target_row_y,
                modifiers: KeyModifiers::NONE,
            },
            t0 + Duration::from_millis(50),
            1,
            None,
            None,
            Some(rev2),
            &mut app,
            22,
            Some((80, 24)),
        );
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .is_some(),
            "right-click in maximized DiffView must open context menu despite diverged hidden owner"
        );

        // Even while maximized, an actively pending/in-flight async diff load MUST remain stale.
        app.modal = None;
        app.tasks.pending_diff_target = Some((
            crate::app::tasks::DiffRequestTarget::Commit(c2),
            t0 + Duration::from_millis(100),
            1,
        ));
        assert!(
            child_preview_is_stale(&app, ViewKind::Diff),
            "pending async diff load must still mark maximized DiffView stale"
        );
    }

    #[test]
    fn test_round9_stale_wheel_after_intra_batch_maximize_does_not_scroll_hidden_main() {
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;

        let dv = DiffView::new_with_options(make_diff(11, 6), &app.config.options, None);
        let c1 = dv.commit_id();
        let mut mv = MainView::new("main".to_string());
        let mut commits = Vec::new();
        commits.push(tigrs_git::CommitSummary {
            id: c1,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Dev"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("c1"),
        });
        for i in 2u8..=10 {
            commits.push(tigrs_git::CommitSummary {
                id: tigrs_git::ObjectId::from_bytes_or_panic(&[i + 20; 20]),
                parents: tigrs_git::ParentIds::new(),
                author_name: std::sync::Arc::from("Dev"),
                author_time_secs: 1_700_000_000 - i64::from(i),
                summary: Box::from(format!("c{i}")),
            });
        }
        mv.append_commits(commits);
        mv.set_finished();
        mv.set_cursor(0, 20);
        app.views.open_main(mv);
        app.views.open_diff(dv);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

        // Present unmaximized split `Main (left) | Diff (right)` at 100x24.
        let (_, rev_split) = render_and_rev(&app, 100, 24);
        assert!(matches!(
            app.ui.renderer.borrow().presented_hits().layout,
            Some(crate::app::layout::ViewLayout::Split { .. })
        ));

        // Intra-batch event 1: maximize Diff WITHOUT repainting (`presented_hits().layout` is stale).
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(app.views.is_maximized());

        // Intra-batch event 2: trackpad wheel over left side (where hidden Main used to be).
        let out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 10,
                row: 5,
                modifiers: KeyModifiers::NONE,
            },
            Instant::now(),
            1,
            None,
            None,
            Some(rev_split),
            &mut app,
            22,
            Some((100, 24)),
        );
        assert_eq!(
            out.repaint,
            Repaint::Immediate,
            "stale pre-repaint wheel after layout change must request immediate repaint"
        );
        assert_eq!(
            app.views.main().unwrap().cursor(),
            0,
            "stale wheel over former Main pane must NOT scroll hidden MainView"
        );
        assert_eq!(
            app.views.diff().unwrap().commit_id(),
            c1,
            "stale wheel must NOT mutate maximized DiffView"
        );

        // R10-7: Intra-batch modal dismissal (`o` -> `Esc`) followed by queued wheel scroll before
        // repaint must NOT leak onto the underlying view while `hits.modal_tag != None`.
        let mut modal_app = AppState::default();
        modal_app.config.options.mouse = true;
        let mut mv2 = MainView::new("main".to_string());
        let commits2: Vec<_> = (0u8..25)
            .map(|i| tigrs_git::CommitSummary {
                id: tigrs_git::ObjectId::from_bytes_or_panic(&[i + 50; 20]),
                parents: tigrs_git::ParentIds::new(),
                author_name: std::sync::Arc::from("Dev"),
                author_time_secs: 1_700_000_000 - i64::from(i),
                summary: Box::from(format!("commit {i}")),
            })
            .collect();
        mv2.append_commits(commits2);
        mv2.set_finished();
        modal_app.views.open_main(mv2);
        let _ = execute_action(&mut modal_app, &Action::Options, 22);
        assert!(modal_app.modal.is_some());
        let (_, rev_modal) = render_and_rev(&modal_app, 100, 24);
        assert_eq!(
            modal_app.ui.renderer.borrow().presented_hits().modal_tag,
            PresentedModalKind::OptionMenu
        );
        // Intra-batch dismiss WITHOUT repainting.
        modal_app.modal = None;
        let leak_out = handle_mouse_event(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 20,
                row: 5,
                modifiers: KeyModifiers::NONE,
            },
            Instant::now(),
            1,
            None,
            None,
            Some(rev_modal),
            &mut modal_app,
            22,
            Some((100, 24)),
        );
        assert_eq!(leak_out.repaint, Repaint::Immediate);
        assert_eq!(
            modal_app.views.main().unwrap().scroll_offset(),
            0,
            "R10-7: stale wheel queued after modal dismissal must not scroll underlying MainView"
        );
    }

    /// BUG-37: Integer overflow panic / release wraparound corruption and invisible off-screen
    /// selection in context-menu keyboard navigation when `context_menu_layout` is absent.
    #[test]
    fn bug_37_context_menu_keyboard_navigation_overflow_and_offscreen_selection() {
        let right_down_evt = |col: u16, row: u16| {
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Right),
                column: col,
                row,
                modifiers: KeyModifiers::NONE,
            })
        };

        // Test A: Overflow panic/wraparound when `first_visible > 0` and presented hits are invalidated.
        // Use 80x6 (`usable_h = 5`, `max_visible_rows = 3`) so scrolling to item 3 sets
        // `first_visible = 1` with item 5 still ahead (non-wrapping Down hits `first_visible + vis`).
        let mut app_a = AppState::default();
        app_a.config.options.mouse = true;
        app_a.ui.mouse.capture_epoch = 1;
        app_a.ui.last_terminal_size = Some((80, 6));
        app_a.views.set_diff(DiffView::new_with_options(
            make_diff(71, 20),
            &app_a.config.options,
            None,
        ));
        app_a.push_view(ViewKind::Diff);

        let (_, rev_a) = render_and_rev(&app_a, 80, 6);
        let pkt_a = InputPacket::single(right_down_evt(10, 3), Instant::now(), 1, rev_a);
        let _ = handle_packet_with_dimensions(&pkt_a, &mut app_a, 80, 6, true);
        let item_count_a = app_a
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("DiffView right-click must open ContextMenu")
            .items
            .len();
        assert!(
            item_count_a > 5,
            "expected > 5 context menu items in DiffView, got {item_count_a}"
        );

        // Render menu once at 80x6 (`max_visible_rows == 3`), then step `Down` until the menu
        // viewport scrolls (`first_visible > 0`) while another enabled item still follows.
        let _ = render_and_rev(&app_a, 80, 6);
        for _ in 0..item_count_a {
            let _ = handle_context_menu_key_event(&mut app_a, &KeyEvent::from(KeyCode::Down), 4);
            if app_a
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .is_some_and(|m| m.first_visible > 0)
            {
                break;
            }
        }
        {
            let menu = app_a
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .expect("menu open");
            assert!(
                menu.first_visible > 0,
                "expected first_visible > 0 after stepping Down through {item_count_a}-item menu on 80x6, got {}",
                menu.first_visible
            );
        }

        // Invalidate presented hits so `context_menu_layout` is `None`, then press Down again.
        app_a.invalidate_presented_hits();
        let _ = handle_context_menu_key_event(&mut app_a, &KeyEvent::from(KeyCode::Down), 4);
        let menu_a = app_a
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("menu still open");
        let sel_a = menu_a.selected.expect("selected index after Down");
        assert!(
            sel_a >= menu_a.first_visible && sel_a < menu_a.first_visible + 3,
            "BUG-37 Test A: selected ({sel_a}) must lie in visible window [{}..{})",
            menu_a.first_visible,
            menu_a.first_visible + 3
        );

        // Test B: Pre-render `Up` wraps selection to the bottom item; rendering at 80x8 must
        // scroll `first_visible` so the highlighted selection is actually painted on-screen.
        let mut app_b = AppState::default();
        app_b.config.options.mouse = true;
        app_b.ui.mouse.capture_epoch = 1;
        app_b.ui.last_terminal_size = Some((80, 8));
        app_b.views.set_diff(DiffView::new_with_options(
            make_diff(72, 20),
            &app_b.config.options,
            None,
        ));
        app_b.push_view(ViewKind::Diff);

        let (_, rev_b) = render_and_rev(&app_b, 80, 8);
        let pkt_b = InputPacket::single(right_down_evt(10, 3), Instant::now(), 1, rev_b);
        let _ = handle_packet_with_dimensions(&pkt_b, &mut app_b, 80, 8, true);
        assert!(
            app_b
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .is_some()
        );

        // Press Up BEFORE rendering the context menu.
        let _ = handle_context_menu_key_event(&mut app_b, &KeyEvent::from(KeyCode::Up), 6);
        let sel_b = app_b
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .expect("menu open")
            .selected
            .expect("Up must select bottom item");
        assert!(
            sel_b >= 5,
            "expected Up to wrap selection to an item past the 5-row initial window, got {sel_b}"
        );

        let _ = render_and_rev(&app_b, 80, 8);
        let layout_b = app_b
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .clone()
            .expect("context_menu_layout populated after render");
        assert!(
            layout_b.rows.iter().any(|r| r.item_index == sel_b),
            "BUG-37 Test B: painted context menu rows {:?} must include selected item {sel_b}",
            layout_b
                .rows
                .iter()
                .map(|r| r.item_index)
                .collect::<Vec<_>>()
        );
    }

    /// BUG-38: `DiffView` context menu silently stages or permanently deletes modified untracked
    /// binary files across all three TOCTOU windows (Window 1: overwrite after right-click;
    /// Window 2a: sync `create_status_diff_view` overwrite before right-click; Window 2b: async
    /// worker `new_cancellable_with_caps_and_source` overwrite before right-click).
    #[test]
    fn bug_38_diff_view_context_menu_untracked_binary_toctou_all_windows() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
                .env("GIT_CONFIG_VALUE_0", "true")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .current_dir(&repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "--initial-branch=main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::write(repo.join("README.md"), "hello\n").expect("write README");
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "initial commit"]);

        let asset_path = repo.join("asset.bin");
        let untracked_item =
            StatusItem::new('?', tigrs_git::StatusSection::Untracked, "asset.bin", None);
        let right_down_evt = |col: u16, row: u16| {
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Right),
                column: col,
                row,
                modifiers: KeyModifiers::NONE,
            })
        };

        let assert_stage_and_delete_stale = |app: &AppState, expected_bytes: &[u8], label: &str| {
            let menu = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap_or_else(|| panic!("{label}: expected open ContextMenu"));
            let stage_op = menu
                .items
                .iter()
                .find_map(|it| match it {
                    crate::context_menu::ContextMenuItem::Action {
                        enabled: true,
                        payload,
                        ..
                    } => match payload.as_ref() {
                        crate::context_menu::ContextMenuPayload::CheckedMutation(op)
                            if matches!(
                                op,
                                crate::app::actions::staging::CheckedMutationOp::StageFile { .. }
                            ) =>
                        {
                            Some(op.clone())
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .unwrap_or_else(|| {
                    panic!("{label}: expected enabled StageFile action in DiffView context menu")
                });
            let delete_op = menu
                    .items
                    .iter()
                    .find_map(|it| match it {
                        crate::context_menu::ContextMenuItem::Action {
                            enabled: true,
                            payload,
                            ..
                        } => match payload.as_ref() {
                            crate::context_menu::ContextMenuPayload::CheckedDiscard(op)
                                if matches!(
                                    op,
                                    crate::app::actions::staging::CheckedMutationOp::DeleteUntrackedFile { .. }
                                ) =>
                            {
                                Some(op.clone())
                            }
                            _ => None,
                        },
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("{label}: expected enabled DeleteUntrackedFile action in DiffView context menu"));

            let eng = app.engine.as_ref().expect("engine");
            let locale = menu.locale;
            let expected_stale = crate::i18n::catalog(locale)
                .context_menu
                .stale_selection
                .to_string();
            let (_src, tok) = tigrs_core::cancel::CancellationToken::new();

            let stage_res = crate::context_menu::validate_mutation_with_engine(
                eng,
                &menu.target,
                &stage_op,
                &menu.status_baseline,
                None,
                locale,
                &tok,
            );
            assert_eq!(
                stage_res,
                Err(expected_stale.clone()),
                "BUG-38 {label}: Stage must fail closed with stale_selection after untracked binary modification"
            );

            let delete_res = crate::context_menu::prepare_confirm_discard_with_engine(
                eng,
                &menu.target,
                &delete_op,
                &menu.status_baseline,
                locale,
                &tok,
            );
            assert_eq!(
                delete_res.err(),
                Some(expected_stale),
                "BUG-38 {label}: Delete must fail closed with stale_selection after untracked binary modification"
            );

            // Verify `asset.bin` remains unstaged and intact with the modified bytes.
            let report = eng.load_status(&tok).expect("load status");
            assert!(
                report.staged.is_empty(),
                "BUG-38 {label}: asset.bin must remain unstaged"
            );
            assert_eq!(
                std::fs::read(&asset_path).expect("read asset.bin"),
                expected_bytes,
                "BUG-38 {label}: asset.bin contents on disk must remain intact"
            );
        };

        let eng = tigrs_git::GitEngine::open(Some(&repo)).expect("open repo");

        // Window 1: Overwrite `asset.bin` AFTER right-click opened the context menu.
        {
            std::fs::write(&asset_path, b"\x00v1-original").expect("write v1");
            let diff = eng
                .compute_status_item_diff(&untracked_item)
                .expect("untracked binary diff");
            assert!(
                diff.files.len() == 1 && diff.files[0].is_binary && diff.files[0].new_id.is_none()
            );

            let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
            app.config.options.mouse = true;
            app.ui.mouse.capture_epoch = 1;
            let dv = app.create_status_diff_view(diff, untracked_item.clone());
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            let (_, rev) = render_and_rev(&app, 80, 24);
            let pkt = InputPacket::single(right_down_evt(10, 4), Instant::now(), 1, rev);
            let _ = handle_packet_with_dimensions(&pkt, &mut app, 80, 24, true);

            std::fs::write(&asset_path, b"\x00v2-modified").expect("overwrite v2");
            assert_stage_and_delete_stale(&app, b"\x00v2-modified", "Window 1 (after right-click)");
        }

        // Window 2a: Sync `create_status_diff_view` — overwrite AFTER diff-load, BEFORE right-click.
        {
            std::fs::write(&asset_path, b"\x00v1-original").expect("write v1");
            let diff = eng
                .compute_status_item_diff(&untracked_item)
                .expect("untracked binary diff");
            let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
            app.config.options.mouse = true;
            app.ui.mouse.capture_epoch = 1;
            let dv = app.create_status_diff_view(diff, untracked_item.clone());
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            std::fs::write(&asset_path, b"\x00v2-before-menu").expect("overwrite v2 before menu");

            let (_, rev) = render_and_rev(&app, 80, 24);
            let pkt = InputPacket::single(right_down_evt(10, 4), Instant::now(), 1, rev);
            let _ = handle_packet_with_dimensions(&pkt, &mut app, 80, 24, true);

            assert_stage_and_delete_stale(
                &app,
                b"\x00v2-before-menu",
                "Window 2a (sync before right-click)",
            );
        }

        // Window 2b: Async worker path (`DiffView::new_cancellable_with_caps_and_source` +
        // `with_engine_diff_blob_source`) — overwrite AFTER diff-load, BEFORE right-click.
        {
            std::fs::write(&asset_path, b"\x00v1-original").expect("write v1");
            let diff = Arc::new(
                eng.compute_status_item_diff(&untracked_item)
                    .expect("untracked binary diff"),
            );
            let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
            app.config.options.mouse = true;
            app.ui.mouse.capture_epoch = 1;
            let opts = app.effective_diff_options();
            let caps = app.config.caps.clone();
            let (_src, tok) = tigrs_core::cancel::CancellationToken::new();
            let dv =
                crate::app::with_engine_diff_blob_source(app.engine.as_ref(), true, |source| {
                    DiffView::new_cancellable_with_caps_and_source(
                        Arc::clone(&diff),
                        Some(untracked_item.clone()),
                        &opts,
                        Some(&caps),
                        source,
                        &tok,
                    )
                })
                .expect("async worker DiffView");
            app.views.set_diff(dv);
            app.push_view(ViewKind::Diff);

            std::fs::write(&asset_path, b"\x00v2-async-worker")
                .expect("overwrite v2 after async diff build");

            let (_, rev) = render_and_rev(&app, 80, 24);
            let pkt = InputPacket::single(right_down_evt(10, 4), Instant::now(), 1, rev);
            let _ = handle_packet_with_dimensions(&pkt, &mut app, 80, 24, true);

            assert_stage_and_delete_stale(
                &app,
                b"\x00v2-async-worker",
                "Window 2b (async worker before right-click)",
            );
        }
    }

    /// BUG-47: `ViewKind::Grep` context menu must omit `CopyPath` for confusable control/BiDi
    /// paths rather than copying a spoofed sibling filename (`src/app.rs`).
    #[test]
    fn bug_47_grep_context_menu_omits_copy_path_for_confusable_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
                .env("GIT_CONFIG_VALUE_0", "true")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .current_dir(&repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "--initial-branch=main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::write(repo.join("src/app.rs"), "CLEAN_APP\n").expect("write clean");
        std::fs::write(repo.join("src/\x1b[31mapp.rs"), "NEEDLE_ANSI\n").expect("write ansi");
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "commit confusable grep files"]);

        let eng = tigrs_git::GitEngine::open(Some(&repo)).expect("open repo");
        let matches = eng.grep("NEEDLE_ANSI").expect("grep NEEDLE_ANSI");
        assert_eq!(matches.len(), 1);
        let mut app = AppState::with_engine_and_config(Some(eng), None);
        app.views.open_grep(GrepView::new("NEEDLE_ANSI", matches));

        let menu = crate::context_menu::build_context_menu(
            &app,
            ViewKind::Grep,
            (10, 2),
            None,
            false,
            false,
            1,
            1,
        )
        .expect("Grep context menu");
        let has_copy_path = menu.items.iter().any(|it| {
            matches!(
                it,
                crate::context_menu::ContextMenuItem::Action {
                    id: crate::context_menu::ContextMenuActionId::CopyPath,
                    ..
                }
            )
        });
        assert!(
            !has_copy_path,
            "BUG-47: GrepView context menu must NOT offer CopyPath for confusable path `src/\\x1b[31mapp.rs`"
        );
    }

    /// BUG-48: `ViewKind::Tree` context menu must omit `CopyPath` for confusable control/BiDi
    /// paths rather than copying a spoofed sibling filename (`src/app.rs`).
    #[test]
    fn bug_48_tree_context_menu_omits_copy_path_for_confusable_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        let run_git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
                .env("GIT_CONFIG_VALUE_0", "true")
                .env("GIT_AUTHOR_NAME", "Alice Developer")
                .env("GIT_AUTHOR_EMAIL", "alice@example.com")
                .env("GIT_COMMITTER_NAME", "Alice Developer")
                .env("GIT_COMMITTER_EMAIL", "alice@example.com")
                .current_dir(&repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&["init", "--initial-branch=main"]);
        run_git(&["config", "user.name", "Alice Developer"]);
        run_git(&["config", "user.email", "alice@example.com"]);
        std::fs::write(repo.join("src/app.rs"), "CLEAN_APP\n").expect("write clean");
        std::fs::write(repo.join("src/\x1b[31mapp.rs"), "EVIL_ANSI\n").expect("write ansi");
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "commit confusable tree files"]);

        let ansi_oid =
            ObjectId::from_hex(run_git(&["rev-parse", "HEAD:src/\x1b[31mapp.rs"]).as_bytes())
                .expect("ansi blob oid");
        let eng = tigrs_git::GitEngine::open(Some(&repo)).expect("open repo");
        let head = eng.head_commit_id().expect("head oid");
        let listing = eng.read_tree(head, "src").expect("read src tree");
        let mut tv = TreeView::new(listing);
        let ansi_idx = (0..tv.total_rows())
            .find(|&idx| {
                tv.set_cursor(idx, 24);
                matches!(tv.selected_row(), Some(crate::view::TreeRow::Entry(e)) if e.oid == ansi_oid)
            })
            .expect("locate ansi entry in TreeView");
        tv.set_cursor(ansi_idx, 24);

        let mut app = AppState::with_engine_and_config(Some(eng), None);
        app.views.open_tree(tv);

        let menu = crate::context_menu::build_context_menu(
            &app,
            ViewKind::Tree,
            (10, 2),
            None,
            false,
            false,
            1,
            1,
        )
        .expect("Tree context menu");
        let has_copy_path = menu.items.iter().any(|it| {
            matches!(
                it,
                crate::context_menu::ContextMenuItem::Action {
                    id: crate::context_menu::ContextMenuActionId::CopyPath,
                    ..
                }
            )
        });
        assert!(
            !has_copy_path,
            "BUG-48: TreeView context menu must NOT offer CopyPath for confusable path `src/\\x1b[31mapp.rs`"
        );
    }

    fn mouse_ev(kind: MouseEventKind, col: u16, row: u16, modifiers: KeyModifiers) -> MouseEvent {
        MouseEvent {
            kind,
            column: col,
            row,
            modifiers,
        }
    }

    fn mouse_run_git(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
            .env("GIT_CONFIG_VALUE_0", "true")
            .args([
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn wait_cm_response(
        app: &AppState,
        rx: &crossbeam_channel::Receiver<()>,
        expected_req_id: u64,
    ) -> crate::app::tasks::ContextMenuTaskResponse {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(resp) = app.tasks.context_menu_task.take_latest()
                && resp.request_id == expected_req_id
            {
                return resp;
            }
            let rem = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for context-menu worker response");
            rx.recv_timeout(rem).expect("context-menu worker wakeup");
        }
    }

    #[test]
    fn test_option_menu_mouse_confirm_reset_compact_footer_search_and_stale_guards() {
        use crate::options::OptionMenuState;
        use crate::options::menu::{DrawerFooterControlHit, DrawerRowHit};

        let cfg_tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = cfg_tmp.path().join("cfg.toml");
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.wrap_lines = !app.config.options.wrap_lines;
        app.config.config_file_path = Some(cfg_path.clone());
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "init")]);
        app.views.set_main(main);
        app.views.focus_only(ViewKind::Main);

        let t0 = Instant::now();
        app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
        let _ = render_and_rev(&app, 80, 24);
        let base_drawer = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .expect("drawer layout");
        assert!(!base_drawer.is_compact_fallback);
        assert!(base_drawer.start_y > 0);

        // Stale-layout guards: missing modal, mode mismatch, filter mismatch, notice mismatch.
        let saved = app.modal.take();
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    1,
                    base_drawer.start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &base_drawer,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        app.modal = saved;
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .mode = OptionMenuMode::Search;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::ScrollDown,
                    1,
                    base_drawer.start_y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &base_drawer,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        {
            let m = app
                .modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap();
            m.mode = OptionMenuMode::Browse;
            m.filter_query = "mouse".to_string();
        }
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::ScrollDown,
                    1,
                    base_drawer.start_y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &base_drawer,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        {
            let m = app
                .modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap();
            m.filter_query.clear();
            m.notice = Some("n".to_string());
        }
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    1,
                    base_drawer.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &base_drawer,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;

        // ConfirmResetAll mode: wheel/modifiers/right-in/other-button ignored; No & outside cancel; Yes resets.
        let mut d_confirm = base_drawer.clone();
        d_confirm.mode = OptionMenuMode::ConfirmResetAll;
        d_confirm.footer_controls = vec![
            DrawerFooterControlHit {
                control: DrawerFooterControl::ConfirmResetYes,
                span: ColSpan { start: 0, end: 5 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::ConfirmResetNo,
                span: ColSpan { start: 6, end: 10 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Close,
                span: ColSpan { start: 11, end: 15 },
            },
        ];
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .mode = OptionMenuMode::ConfirmResetAll;
        for ev in [
            mouse_ev(
                MouseEventKind::ScrollDown,
                2,
                d_confirm.list_start_y,
                KeyModifiers::NONE,
            ),
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                1,
                d_confirm.footer_y,
                KeyModifiers::CONTROL,
            ),
            mouse_ev(
                MouseEventKind::Down(MouseButton::Right),
                1,
                0,
                KeyModifiers::SHIFT,
            ),
            mouse_ev(
                MouseEventKind::Down(MouseButton::Right),
                1,
                d_confirm.footer_y,
                KeyModifiers::NONE,
            ),
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                12,
                d_confirm.footer_y,
                KeyModifiers::NONE,
            ),
            mouse_ev(
                MouseEventKind::Down(MouseButton::Middle),
                1,
                d_confirm.footer_y,
                KeyModifiers::NONE,
            ),
        ] {
            assert_eq!(
                handle_option_menu_mouse(ev, t0, 1, &d_confirm, &mut app, 22),
                EventOutcome::IGNORED
            );
        }
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    7,
                    d_confirm.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_confirm,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Browse
        );
        for btn in [MouseButton::Right, MouseButton::Left] {
            app.modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap()
                .mode = OptionMenuMode::ConfirmResetAll;
            assert_eq!(
                handle_option_menu_mouse(
                    mouse_ev(MouseEventKind::Down(btn), 1, 0, KeyModifiers::NONE),
                    t0,
                    1,
                    &d_confirm,
                    &mut app,
                    22
                )
                .repaint,
                Repaint::Immediate
            );
            assert_eq!(
                app.modal
                    .as_ref()
                    .and_then(ModalState::as_option_menu)
                    .unwrap()
                    .mode,
                OptionMenuMode::Browse
            );
        }
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .mode = OptionMenuMode::ConfirmResetAll;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    1,
                    d_confirm.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_confirm,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Browse
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;

        // Compact fallback: scroll, ctrl/alt, notice/search ignore, notice dismiss, value click, 400ms suppression.
        app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
        let mut d_cmp = DrawerLayout {
            start_y: 5,
            height: 1,
            width: 25,
            is_compact_fallback: true,
            mode: OptionMenuMode::Browse,
            has_notice: false,
            compact_item_idx: Some(0),
            compact_value_span: Some(ColSpan { start: 10, end: 20 }),
            ..DrawerLayout::default()
        };
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(MouseEventKind::ScrollDown, 5, 5, KeyModifiers::CONTROL),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(MouseEventKind::ScrollDown, 5, 5, KeyModifiers::NONE),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            )
            .repaint,
            Repaint::Paced
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            1
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(MouseEventKind::ScrollUp, 5, 5, KeyModifiers::NONE),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            )
            .repaint,
            Repaint::Paced
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            0
        );
        d_cmp.has_notice = true;
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = Some("note".to_string());
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(MouseEventKind::ScrollDown, 5, 5, KeyModifiers::NONE),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    2,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .notice
                .is_none()
        );
        d_cmp.has_notice = false;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    2,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        d_cmp.compact_item_idx = Some(999);
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    12,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        d_cmp.compact_item_idx = Some(0);
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    12,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Up(MouseButton::Left),
                12,
                5,
                KeyModifiers::NONE,
            ),
            t0 + Duration::from_millis(10),
            1,
            &d_cmp,
            &mut app,
            22,
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    12,
                    5,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_millis(100),
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        d_cmp.mode = OptionMenuMode::Search;
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .mode = OptionMenuMode::Search;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(MouseEventKind::ScrollDown, 5, 5, KeyModifiers::NONE),
                t0,
                1,
                &d_cmp,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );

        // Full drawer: drag edge cases, right-click in/out, footer controls, search bar, scrollbar track, rows.
        app.config.options.mouse = true;
        app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
        let _ = render_and_rev(&app, 80, 24);
        let mut d = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.drawer_scrollbar_drag = Some(DrawerScrollbarDrag {
            grab_offset: 0,
            track_start_y: d.list_start_y,
            track_height: 4,
            thumb_size: 4,
            total_items: 20,
        });
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    5,
                    d.list_start_y + 2,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.drawer_scrollbar_drag = Some(DrawerScrollbarDrag {
            grab_offset: 0,
            track_start_y: d.list_start_y,
            track_height: 6,
            thumb_size: 2,
            total_items: 30,
        });
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    5,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.drawer_scrollbar_drag = None;

        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    2,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    2,
                    0,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(app.modal.is_none());

        app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
        let _ = render_and_rev(&app, 80, 24);
        d = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .drawer_layout
            .clone()
            .unwrap();
        d.footer_controls = vec![
            DrawerFooterControlHit {
                control: DrawerFooterControl::Search,
                span: ColSpan { start: 0, end: 6 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Done,
                span: ColSpan { start: 6, end: 12 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Clear,
                span: ColSpan { start: 12, end: 18 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Reset,
                span: ColSpan { start: 18, end: 24 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Save,
                span: ColSpan { start: 24, end: 30 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::ConfirmResetYes,
                span: ColSpan { start: 30, end: 36 },
            },
            DrawerFooterControlHit {
                control: DrawerFooterControl::Close,
                span: ColSpan { start: 36, end: 42 },
            },
        ];
        // Footer notice dismiss + footer miss.
        d.has_notice = true;
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = Some("saved".to_string());
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    1,
                    d.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        d.has_notice = false;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    70,
                    d.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        // Search -> Done (clears whitespace filter).
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                1,
                d.footer_y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            &d,
            &mut app,
            22,
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Search
        );
        d.mode = OptionMenuMode::Search;
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .filter_query = "   ".to_string();
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                7,
                d.footer_y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            &d,
            &mut app,
            22,
        );
        {
            let m = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap();
            assert_eq!(m.mode, OptionMenuMode::Browse);
            assert!(m.filter_query.is_empty());
        }
        // Reset with empty visible -> IGNORED; Clear restores filter.
        d.mode = OptionMenuMode::Browse;
        d.has_filter = true;
        {
            let m = app
                .modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap();
            m.filter_query = "zzz_no_such_option_999".to_string();
            m.sync_selection_to_visible();
        }
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    19,
                    d.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                13,
                d.footer_y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            &d,
            &mut app,
            22,
        );
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .filter_query
                .is_empty()
        );
        d.has_filter = false;
        // Reset with non-empty visible, Save to temp cfg_path, ConfirmResetYes ignored, Close.
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                19,
                d.footer_y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            &d,
            &mut app,
            22,
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;
        let _ = handle_option_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                25,
                d.footer_y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            &d,
            &mut app,
            22,
        );
        assert!(cfg_path.exists());
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    31,
                    d.footer_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        // Tab bar search_bar_span + empty tab click.
        let tab_y = d.tab_row_y.expect("tab row");
        d.search_bar_span = Some(ColSpan { start: 50, end: 60 });
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    79,
                    tab_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    52,
                    tab_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Search
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .mode = OptionMenuMode::Browse;
        // Scrollbar track page-down, page-up, and unscrollable thumb.
        if let Some(mut sb) = d.scrollbar {
            sb.thumb_start = 1;
            sb.thumb_size = 2;
            sb.height = 6;
            d.scrollbar = Some(sb);
            assert_eq!(
                handle_option_menu_mouse(
                    mouse_ev(
                        MouseEventKind::Down(MouseButton::Left),
                        sb.col,
                        sb.start_y + 5,
                        KeyModifiers::NONE
                    ),
                    t0,
                    1,
                    &d,
                    &mut app,
                    22
                )
                .repaint,
                Repaint::Immediate
            );
            d.scroll_top = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .effective_scroll_top(usize::from(d.list_rows), app.config.options.locale());
            assert_eq!(
                handle_option_menu_mouse(
                    mouse_ev(
                        MouseEventKind::Down(MouseButton::Left),
                        sb.col,
                        sb.start_y,
                        KeyModifiers::NONE
                    ),
                    t0,
                    1,
                    &d,
                    &mut app,
                    22
                )
                .repaint,
                Repaint::Immediate
            );
            d.scroll_top = app
                .modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .effective_scroll_top(usize::from(d.list_rows), app.config.options.locale());
            sb.thumb_start = 0;
            sb.thumb_size = sb.height;
            d.scrollbar = Some(sb);
            assert_eq!(
                handle_option_menu_mouse(
                    mouse_ev(
                        MouseEventKind::Down(MouseButton::Left),
                        sb.col,
                        sb.start_y,
                        KeyModifiers::NONE
                    ),
                    t0,
                    1,
                    &d,
                    &mut app,
                    22
                ),
                EventOutcome::IGNORED
            );
            assert!(app.ui.mouse.drawer_scrollbar_drag.is_none());
        }
        // Row clicks: missing row, non-visible item_idx, padding, Search mode row, left_arrow on selected, unselected label.
        let sel_idx = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .unwrap()
            .selected;
        let other_idx = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .unwrap()
            .visible_indices()
            .into_iter()
            .find(|&i| i != sel_idx)
            .expect("second visible item");
        d.scrollbar = None;
        d.rows = vec![
            DrawerRowHit {
                y: d.list_start_y,
                item_idx: sel_idx,
                label_span: ColSpan { start: 2, end: 10 },
                left_arrow: Some(ColSpan { start: 10, end: 12 }),
                value_span: Some(ColSpan { start: 12, end: 18 }),
                right_arrow: Some(ColSpan { start: 18, end: 20 }),
            },
            DrawerRowHit {
                y: d.list_start_y + 1,
                item_idx: 999,
                label_span: ColSpan { start: 2, end: 10 },
                left_arrow: None,
                value_span: None,
                right_arrow: None,
            },
            DrawerRowHit {
                y: d.list_start_y + 2,
                item_idx: other_idx,
                label_span: ColSpan { start: 2, end: 10 },
                left_arrow: None,
                value_span: Some(ColSpan { start: 12, end: 18 }),
                right_arrow: None,
            },
        ];
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    2,
                    d.start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    2,
                    d.list_start_y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    30,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        d.mode = OptionMenuMode::Search;
        {
            let m = app
                .modal
                .as_mut()
                .and_then(ModalState::as_option_menu_mut)
                .unwrap();
            m.mode = OptionMenuMode::Search;
            m.filter_query = "  ".to_string();
        }
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    30,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    4,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .mode,
            OptionMenuMode::Browse
        );
        d.mode = OptionMenuMode::Browse;
        // Left arrow on already-selected item invokes current_prev_action.
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    10,
                    d.list_start_y,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(1),
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_option_menu_mut)
            .unwrap()
            .notice = None;
        // Unselected label selects without activating.
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    4,
                    d.list_start_y + 2,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(2),
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_option_menu)
                .unwrap()
                .selected,
            other_idx
        );
        assert!(!app.ui.mouse.last_option_click.unwrap().activated);
        // Close footer control.
        assert_eq!(
            handle_option_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    37,
                    d.footer_y,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(3),
                1,
                &d,
                &mut app,
                22
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(app.modal.is_none());
    }

    #[test]
    fn test_context_menu_async_workers_mouse_keyboard_and_stale_guards() {
        use crate::app::actions::staging::CheckedMutationOp;
        use crate::app::tasks::{ContextMenuTaskOutcome, ContextMenuTaskResponse};
        use crate::context_menu::{
            ConfirmButton, ContextMenuActionId, ContextMenuItem, ContextMenuPayload,
            ContextMenuPhase, StatusBaselineState,
        };
        use crossterm::event::KeyEventKind;
        use tigrs_core::cancel::CancellationToken;

        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        mouse_run_git(root, &["init", "-b", "main"]);
        std::fs::write(root.join("file.txt"), "a\nb\n").unwrap();
        mouse_run_git(root, &["add", "."]);
        mouse_run_git(root, &["commit", "-m", "init"]);
        std::fs::write(root.join("file.txt"), "a_dirty\nb\n").unwrap();

        let eng = tigrs_git::GitEngine::open(Some(root)).expect("open repo");
        let (_s, tok) = CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.config.options.mouse = true;
        app.views.open_status(StatusView::new(report));
        let wake_rx = app.tasks.context_menu_task.init_channel();

        let item_row = {
            let sv = app.views.status().unwrap();
            (0..sv.line_count())
                .find(
                    |&i| matches!(sv.row_at(i), Some(StatusRow::Item(it)) if it.path == "file.txt"),
                )
                .expect("file.txt status row")
        };
        let (_, rev) = render_and_rev(&app, 100, 30);
        let pane_y = app.ui.renderer.borrow().presented_hits().panes[0].pane.y;
        let screen_row = pane_y + 1 + item_row as u16;
        let t0 = Instant::now();

        let open_out = handle_event_outcome_with_dimensions(
            &right_down(2, screen_row),
            t0,
            1,
            None,
            None,
            Some(rev),
            &mut app,
            100,
            30,
        );
        assert_eq!(open_out.repaint, Repaint::Immediate);
        let (menu_id, base_req) = {
            let m = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .expect("menu");
            let StatusBaselineState::Pending { request_id } = m.status_baseline else {
                panic!("expected Pending status baseline");
            };
            (m.menu_id, request_id)
        };
        let base_resp = wait_cm_response(&app, &wake_rx, base_req);
        // Stale request_id and mismatched menu_id are discarded.
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id,
                    request_id: base_req.saturating_sub(1),
                    outcome: None,
                },
                28
            ),
            (Flow::Continue, false)
        );
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: menu_id + 999,
                    request_id: base_req,
                    outcome: None,
                },
                28
            ),
            (Flow::Continue, false)
        );
        assert_eq!(
            on_context_menu_task_response(&mut app, base_resp, 28),
            (Flow::Continue, true)
        );
        assert!(matches!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .status_baseline,
            StatusBaselineState::Ready(_)
        ));

        // Browse-phase mouse edge cases.
        let (_, rev_b) = render_and_rev(&app, 100, 30);
        let cm_layout = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .clone()
            .expect("cm layout");
        let mut wrong_id_layout = cm_layout.clone();
        wrong_id_layout.menu_id = menu_id + 1;
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    0,
                    0,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &wrong_id_layout,
                &mut app,
                28
            )
            .repaint,
            Repaint::Immediate
        );
        let mut stale_layout = cm_layout.clone();
        stale_layout.phase_tag = 1;
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .pressed_item_id = Some(ContextMenuActionId::Refresh);
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    cm_layout.rect.x,
                    cm_layout.rect.y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &stale_layout,
                &mut app,
                28
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .pressed_item_id
                .is_none()
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .pressed_item_id = Some(ContextMenuActionId::Refresh);
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    cm_layout.rect.x,
                    cm_layout.rect.y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &stale_layout,
                &mut app,
                28
            )
            .repaint,
            Repaint::Immediate
        );
        let out_col = 99;
        let out_row = 29;
        assert!(!cm_layout.rect.contains(out_col, out_row));
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    out_col,
                    out_row,
                    KeyModifiers::SHIFT
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::ScrollDown,
                    out_col,
                    out_row,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::ScrollDown,
                cm_layout.rect.x + 1,
                cm_layout.rect.y + 1,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            rev_b,
            &cm_layout,
            &mut app,
            28,
        );
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::ScrollUp,
                cm_layout.rect.x + 1,
                cm_layout.rect.y + 1,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            rev_b,
            &cm_layout,
            &mut app,
            28,
        );
        // Moved inside/outside/stale directly on handle_context_menu_mouse.
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Moved,
                    cm_layout.rect.x + 1,
                    cm_layout.rect.y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &stale_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Moved,
                cm_layout.rect.x + 1,
                cm_layout.rect.y + 1,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            rev_b,
            &cm_layout,
            &mut app,
            28,
        );
        let _ = handle_context_menu_mouse(
            mouse_ev(MouseEventKind::Moved, out_col, out_row, KeyModifiers::NONE),
            t0,
            1,
            rev_b,
            &cm_layout,
            &mut app,
            28,
        );
        // Border/disabled row Down, Up without press, Up outside, Up on mismatched action_id.
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    cm_layout.rect.x + 1,
                    cm_layout.rect.y,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    cm_layout.rect.x + 1,
                    cm_layout.rect.y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .pressed_item_id = Some(ContextMenuActionId::Refresh);
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    out_col,
                    out_row,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .pressed_item_id = Some(ContextMenuActionId::ToggleDiffLayout);
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    cm_layout.rect.x + 1,
                    cm_layout.rect.y + 1,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                rev_b,
                &cm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );

        // Browse keyboard nav with & without presented layout.
        for code in [
            KeyCode::Down,
            KeyCode::Char('j'),
            KeyCode::Up,
            KeyCode::Char('k'),
            KeyCode::Char('z'),
        ] {
            assert_eq!(
                handle_context_menu_key_event(
                    &mut app,
                    &KeyEvent::new(code, KeyModifiers::NONE),
                    28
                ),
                Flow::Continue
            );
        }
        app.invalidate_presented_hits();
        assert_eq!(
            handle_context_menu_key_event(
                &mut app,
                &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
                28
            ),
            Flow::Continue
        );

        let browse_menu = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .cloned()
            .unwrap();
        let file_item = StatusItem::new('M', StatusSection::Unstaged, "file.txt", None);
        let stage_op = CheckedMutationOp::StageFile {
            status_item: file_item.clone(),
            from_diff: false,
        };
        let discard_op = CheckedMutationOp::DiscardFile {
            status_item: file_item,
            from_diff: false,
        };

        // Edit / CheckedMutation / CheckedDiscard blocked when read_only = true or engine = None.
        let synthetic_items = [
            ContextMenuPayload::AppAction(Action::Edit),
            ContextMenuPayload::CheckedMutation(stage_op.clone()),
            ContextMenuPayload::CheckedDiscard(discard_op.clone()),
        ];
        for payload in synthetic_items {
            let mut m = browse_menu.clone();
            m.items.push(ContextMenuItem::Action {
                id: ContextMenuActionId::Edit,
                label: "Test".to_string(),
                shortcut: None,
                enabled: true,
                destructive: false,
                payload: Box::new(payload),
            });
            let idx = m.items.len() - 1;
            app.config.options.read_only = true;
            app.modal = Some(ModalState::ContextMenu(Box::new(m.clone())));
            let _ = activate_context_menu_item(&mut app, idx, None, t0, 28);
            assert!(app.modal.is_none());
            assert_eq!(
                app.ui.status_message.as_deref(),
                Some(crate::app::READ_ONLY_WARNING_MSG)
            );
            app.config.options.read_only = false;
            app.engine = None;
            app.modal = Some(ModalState::ContextMenu(Box::new(m)));
            let _ = activate_context_menu_item(&mut app, idx, None, t0, 28);
            assert!(app.modal.is_none());
            app.engine = Some(eng.clone());
        }

        // Async CheckedDiscard -> Preparing -> ConfirmDiscard -> Validating -> execute.
        app.modal = Some(ModalState::ContextMenu(Box::new(browse_menu.clone())));
        let _ = render_and_rev(&app, 100, 30);
        let discard_idx = browse_menu
            .items
            .iter()
            .position(|it| {
                matches!(
                    it,
                    ContextMenuItem::Action {
                        id: ContextMenuActionId::DiscardMutation,
                        enabled: true,
                        ..
                    }
                )
            })
            .expect("DiscardMutation item");
        let _ = activate_context_menu_item(&mut app, discard_idx, Some(5), t0, 28);
        let ContextMenuPhase::Preparing {
            request_id: prep_req,
            ..
        } = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .phase
        else {
            panic!("expected Preparing phase");
        };
        assert_eq!(
            handle_context_menu_key_event(
                &mut app,
                &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
                28
            ),
            Flow::Continue
        );
        let prep_resp = wait_cm_response(&app, &wake_rx, prep_req);
        assert_eq!(
            on_context_menu_task_response(&mut app, prep_resp, 28),
            (Flow::Continue, true)
        );
        assert!(matches!(
            app.modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .phase,
            ContextMenuPhase::ConfirmDiscard(_)
        ));

        let (_, rev_c) = render_and_rev(&app, 100, 30);
        let confirm_layout = app
            .ui
            .renderer
            .borrow()
            .presented_hits()
            .context_menu_layout
            .clone()
            .expect("confirm layout");
        assert_eq!(confirm_layout.phase_tag, 2);
        let cancel_rect = confirm_layout.confirm_cancel_rect.expect("cancel rect");
        let discard_rect = confirm_layout.confirm_discard_rect.expect("discard rect");
        let confirm_menu = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .cloned()
            .unwrap();
        let cm_cat = &crate::i18n::catalog(app.config.options.locale()).context_menu;

        // confirm_overflowed closes with too_small_confirm.
        let mut ovf_layout = confirm_layout.clone();
        ovf_layout.confirm_overflowed = true;
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                cancel_rect.x,
                cancel_rect.y,
                KeyModifiers::NONE,
            ),
            t0,
            1,
            rev_c,
            &ovf_layout,
            &mut app,
            28,
        );
        assert!(app.modal.is_none());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cm_cat.too_small_confirm)
        );
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));

        // Stale phase_tag on ConfirmDiscard clears pressed_button on Down & Up.
        let mut stale_c = confirm_layout.clone();
        stale_c.phase_tag = 0;
        for kind in [
            MouseEventKind::Down(MouseButton::Left),
            MouseEventKind::Up(MouseButton::Left),
        ] {
            if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
                .modal
                .as_mut()
                .and_then(ModalState::as_context_menu_mut)
                .unwrap()
                .phase
            {
                cfg.pressed_button = Some(ConfirmButton::Confirm);
            }
            let _ = handle_context_menu_mouse(
                mouse_ev(kind, discard_rect.x, discard_rect.y, KeyModifiers::NONE),
                t0,
                1,
                rev_c,
                &stale_c,
                &mut app,
                28,
            );
            if let ContextMenuPhase::ConfirmDiscard(ref cfg) = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .phase
            {
                assert!(cfg.pressed_button.is_none());
            }
        }

        // 400 ms browse_discard_row guard prevents stray second click from arming Confirm.
        if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
            .modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase
        {
            cfg.browse_discard_row = Some(discard_rect.y);
            cfg.initiating_click_at = t0;
        }
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    discard_rect.x,
                    discard_rect.y,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_millis(100),
                1,
                rev_c,
                &confirm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
            .modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase
        {
            cfg.browse_discard_row = None;
        }
        // Non-button press inside ConfirmDiscard.
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    confirm_layout.rect.x,
                    confirm_layout.rect.y,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(1),
                1,
                rev_c,
                &confirm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        // Cancel press + release outside stays open; press + release inside closes.
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                cancel_rect.x,
                cancel_rect.y,
                KeyModifiers::NONE,
            ),
            t0 + Duration::from_secs(1),
            1,
            rev_c,
            &confirm_layout,
            &mut app,
            28,
        );
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    out_col,
                    out_row,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(1),
                1,
                rev_c,
                &confirm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        assert!(app.modal.is_some());
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                cancel_rect.x,
                cancel_rect.y,
                KeyModifiers::NONE,
            ),
            t0 + Duration::from_secs(1),
            1,
            rev_c,
            &confirm_layout,
            &mut app,
            28,
        );
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Up(MouseButton::Left),
                cancel_rect.x,
                cancel_rect.y,
                KeyModifiers::NONE,
            ),
            t0 + Duration::from_secs(1),
            1,
            rev_c,
            &confirm_layout,
            &mut app,
            28,
        );
        assert!(app.modal.is_none());

        // Confirm press + release outside MUST NOT discard.
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        let _ = handle_context_menu_mouse(
            mouse_ev(
                MouseEventKind::Down(MouseButton::Left),
                discard_rect.x,
                discard_rect.y,
                KeyModifiers::NONE,
            ),
            t0 + Duration::from_secs(1),
            1,
            rev_c,
            &confirm_layout,
            &mut app,
            28,
        );
        assert_eq!(
            handle_context_menu_mouse(
                mouse_ev(
                    MouseEventKind::Up(MouseButton::Left),
                    out_col,
                    out_row,
                    KeyModifiers::NONE
                ),
                t0 + Duration::from_secs(1),
                1,
                rev_c,
                &confirm_layout,
                &mut app,
                28
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            std::fs::read_to_string(root.join("file.txt")).unwrap(),
            "a_dirty\nb\n"
        );

        // ConfirmDiscard keyboard toggles, Cancel-Enter, Repeat-Enter, unpresented-Enter, q/Ctrl-C/Esc.
        // Restore a fresh ConfirmDiscard modal (focused_confirm == false) because pressing Confirm
        // above moved focus onto Confirm and releasing outside intentionally keeps it there.
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        let mut expected_confirm = false;
        for code in [
            KeyCode::Tab,
            KeyCode::BackTab,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Char('h'),
            KeyCode::Char('l'),
        ] {
            let _ = handle_context_menu_key_event(
                &mut app,
                &KeyEvent::new(code, KeyModifiers::NONE),
                28,
            );
            expected_confirm = !expected_confirm;
            if let ContextMenuPhase::ConfirmDiscard(ref cfg) = app
                .modal
                .as_ref()
                .and_then(ModalState::as_context_menu)
                .unwrap()
                .phase
            {
                assert_eq!(cfg.focused_confirm, expected_confirm);
            }
        }
        // Enter on Cancel closes without discarding.
        let _ = handle_context_menu_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            28,
        );
        assert!(app.modal.is_none());
        // Repeat Enter on Confirm closes without discarding.
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
            .modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase
        {
            cfg.focused_confirm = true;
        }
        let mut rep_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        rep_enter.kind = KeyEventKind::Repeat;
        let _ = handle_context_menu_key_event(&mut app, &rep_enter, 28);
        assert!(app.modal.is_none());
        // Unpresented Enter on Confirm closes without discarding.
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
            .modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase
        {
            cfg.focused_confirm = true;
        }
        app.invalidate_presented_hits();
        let _ = handle_context_menu_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            28,
        );
        assert!(app.modal.is_none());
        // q, Ctrl-C, Esc dismiss.
        for key in [
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        ] {
            app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
            let _ = handle_context_menu_key_event(&mut app, &key, 28);
            assert!(app.modal.is_none());
        }
        // authorize_confirm_discard guards: read_only and engine == None.
        app.config.options.read_only = true;
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        let _ = authorize_confirm_discard(&mut app, 28);
        assert!(app.modal.is_none());
        app.config.options.read_only = false;
        app.engine = None;
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu.clone())));
        let _ = authorize_confirm_discard(&mut app, 28);
        assert!(app.modal.is_none());
        app.engine = Some(eng.clone());

        // Valid presented Enter on Confirm -> Validating -> ValidatedMutation(Ok) -> discards file.txt.
        app.modal = Some(ModalState::ContextMenu(Box::new(confirm_menu)));
        if let ContextMenuPhase::ConfirmDiscard(ref mut cfg) = app
            .modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase
        {
            cfg.focused_confirm = true;
        }
        let _ = render_and_rev(&app, 100, 30);
        let _ = handle_context_menu_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            28,
        );
        let ContextMenuPhase::Validating {
            request_id: val_req,
            ..
        } = app
            .modal
            .as_ref()
            .and_then(ModalState::as_context_menu)
            .unwrap()
            .phase
        else {
            panic!("expected Validating phase");
        };
        assert_eq!(
            handle_context_menu_key_event(
                &mut app,
                &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
                28
            ),
            Flow::Continue
        );
        let val_resp = wait_cm_response(&app, &wake_rx, val_req);
        assert_eq!(
            on_context_menu_task_response(&mut app, val_resp, 28),
            (Flow::Continue, true)
        );
        assert!(app.modal.is_none());
        assert_eq!(
            std::fs::read_to_string(root.join("file.txt")).unwrap(),
            "a\nb\n"
        );

        // Synthetic on_context_menu_task_response abort / error / mismatch / stale-target branches.
        std::fs::write(root.join("file.txt"), "a_dirty2\nb\n").unwrap();
        let rep2 = eng.load_status(&tok).unwrap();
        app.views.open_status(StatusView::new(rep2));
        app.views.status_mut().unwrap().set_cursor(item_row, 28);
        let live_pane_id = pane_identity_for_view(&app, ViewKind::Status);
        let live_row_id = live_row_identity(&app, ViewKind::Status, item_row);
        let fresh_menu = crate::context_menu::build_context_menu(
            &app,
            ViewKind::Status,
            (2, 2),
            Some(live_row_id),
            false,
            false,
            live_pane_id,
            77,
        )
        .expect("fresh status menu");

        // outcome: None with Pending baseline + Validating phase closes & marks handled.
        let (r1, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m1 = fresh_menu.clone();
        m1.status_baseline = StatusBaselineState::Pending { request_id: r1 };
        m1.phase = ContextMenuPhase::Validating {
            request_id: r1,
            op: Box::new(discard_op.clone()),
        };
        app.modal = Some(ModalState::ContextMenu(Box::new(m1)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r1,
                    outcome: None
                },
                28
            ),
            (Flow::Continue, true)
        );
        assert!(app.modal.is_none());

        // outcome: None with Browse + NotNeeded -> unhandled (false).
        let (r2, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m2 = fresh_menu.clone();
        m2.status_baseline = StatusBaselineState::NotNeeded;
        app.modal = Some(ModalState::ContextMenu(Box::new(m2)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r2,
                    outcome: None
                },
                28
            ),
            (Flow::Continue, false)
        );

        // StatusBaseline(Err)
        let (r3, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .status_baseline = StatusBaselineState::Pending { request_id: r3 };
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r3,
                    outcome: Some(ContextMenuTaskOutcome::StatusBaseline(Err(
                        "base err".to_string()
                    ))),
                },
                28
            ),
            (Flow::Continue, true)
        );
        assert_eq!(app.ui.status_message.as_deref(), Some("base err"));

        // PreparedDiscard wrong phase -> false; Err -> true & close; stale target -> stale_selection.
        let (r4, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r4,
                    outcome: Some(ContextMenuTaskOutcome::PreparedDiscard(Err(
                        "wrong".to_string()
                    ))),
                },
                28
            ),
            (Flow::Continue, false)
        );
        let (r5, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m5 = fresh_menu.clone();
        m5.phase = ContextMenuPhase::Preparing {
            request_id: r5,
            action_id: ContextMenuActionId::DiscardMutation,
            is_destructive: true,
            initiating_click_at: t0,
            browse_item_row: None,
        };
        app.modal = Some(ModalState::ContextMenu(Box::new(m5)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r5,
                    outcome: Some(ContextMenuTaskOutcome::PreparedDiscard(Err(
                        "prep err".to_string()
                    ))),
                },
                28
            ),
            (Flow::Continue, true)
        );
        assert_eq!(app.ui.status_message.as_deref(), Some("prep err"));

        // ValidatedMutation: armed_op mismatch -> false; Err -> true & close; stale target -> stale_selection.
        let (r6, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m6 = fresh_menu.clone();
        m6.phase = ContextMenuPhase::Validating {
            request_id: r6,
            op: Box::new(discard_op.clone()),
        };
        app.modal = Some(ModalState::ContextMenu(Box::new(m6)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r6,
                    outcome: Some(ContextMenuTaskOutcome::ValidatedMutation {
                        op: Box::new(stage_op),
                        result: Ok(()),
                    }),
                },
                28
            ),
            (Flow::Continue, false)
        );
        let (r7, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        app.modal
            .as_mut()
            .and_then(ModalState::as_context_menu_mut)
            .unwrap()
            .phase = ContextMenuPhase::Validating {
            request_id: r7,
            op: Box::new(discard_op.clone()),
        };
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r7,
                    outcome: Some(ContextMenuTaskOutcome::ValidatedMutation {
                        op: Box::new(discard_op.clone()),
                        result: Err("val err".to_string()),
                    }),
                },
                28
            ),
            (Flow::Continue, true)
        );
        assert_eq!(app.ui.status_message.as_deref(), Some("val err"));

        // Move cursor off file.txt so live target is stale for PreparedDiscard & ValidatedMutation.
        app.views.status_mut().unwrap().set_cursor(0, 28);
        let (r8, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m8 = fresh_menu.clone();
        m8.phase = ContextMenuPhase::Preparing {
            request_id: r8,
            action_id: ContextMenuActionId::DiscardMutation,
            is_destructive: true,
            initiating_click_at: t0,
            browse_item_row: None,
        };
        app.modal = Some(ModalState::ContextMenu(Box::new(m8)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r8,
                    outcome: Some(ContextMenuTaskOutcome::PreparedDiscard(Err(
                        "ignored".to_string()
                    ))),
                },
                28
            ),
            (Flow::Continue, true)
        );
        let (r9, _, _, _) = app.tasks.context_menu_task.begin_async().unwrap();
        let mut m9 = fresh_menu;
        m9.phase = ContextMenuPhase::Validating {
            request_id: r9,
            op: Box::new(discard_op.clone()),
        };
        app.modal = Some(ModalState::ContextMenu(Box::new(m9)));
        assert_eq!(
            on_context_menu_task_response(
                &mut app,
                ContextMenuTaskResponse {
                    menu_id: 77,
                    request_id: r9,
                    outcome: Some(ContextMenuTaskOutcome::ValidatedMutation {
                        op: Box::new(discard_op),
                        result: Ok(()),
                    }),
                },
                28
            ),
            (Flow::Continue, true)
        );
        assert!(app.modal.is_none());
    }

    #[test]
    fn test_mouse_stale_preview_fast_flick_wheel_modal_popover_and_live_row_identity() {
        use crate::app::tasks::DiffRequestTarget;
        use crate::diff::paint::DiffSelectionSide;
        use crate::keymap::{RunCommand, RunFlags};
        use crate::prompt::{ConfirmState, PromptKind, PromptState};

        let t0 = Instant::now();

        // 1. live_row_identity returns Inert on empty AppState for all 13 views.
        let empty = AppState::default();
        for kind in ViewKind::ALL {
            assert_eq!(live_row_identity(&empty, kind, 0), RowIdentity::Inert);
        }
        assert!(!child_preview_is_stale(&empty, ViewKind::Diff));

        // 2. child_preview_is_stale across Main/Status/Refs/Stash/Reflog/Blame | Diff and Tree/Grep | Blob.
        let mut s = AppState::default();
        let mut main = MainView::new("main".to_string());
        main.append_commits(vec![make_commit(1, "c1")]);
        s.views.open_main(main);
        s.open_diff_view(DiffView::new(make_diff(1, 5)), false);
        assert!(!child_preview_is_stale(&s, ViewKind::Diff));
        assert!(!child_preview_is_stale(&s, ViewKind::Main));
        s.tasks.pending_diff_target = Some((DiffRequestTarget::Commit(oid(1)), t0, 1));
        assert!(child_preview_is_stale(&s, ViewKind::Diff));
        s.tasks.pending_diff_target = None;
        let (in_flight_id, _, _) = s.tasks.diff_task.begin_request();
        s.tasks.in_flight_diff_request_id = Some(in_flight_id);
        assert!(child_preview_is_stale(&s, ViewKind::Diff));
        s.tasks.in_flight_diff_request_id = None;
        s.views.set_diff(DiffView::new(make_diff(2, 5)));
        assert!(child_preview_is_stale(&s, ViewKind::Diff));
        s.set_maximized(true);
        assert!(!child_preview_is_stale(&s, ViewKind::Diff));
        s.set_maximized(false);
        // Main synthetic unstaged/untracked staleness with excludes_unmerged / untracked_dir_prefix.
        let u_item = StatusItem::new('M', StatusSection::Unstaged, "a.rs", None);
        let q_item = StatusItem::new('?', StatusSection::Untracked, "d/x.rs", None);
        s.set_changes_report(StatusReport {
            unstaged: vec![u_item.clone()],
            untracked: vec![q_item.clone()],
            ..StatusReport::default()
        });
        let _ = s.apply_changes_rows();
        let mut u_diff = make_diff(1, 2);
        u_diff.synthetic_kind = Some(tigrs_git::SyntheticDiffKind::UnstagedSection);
        let mut dv_u = DiffView::new(u_diff);
        dv_u.set_excludes_unmerged(true);
        s.views.set_diff(dv_u);
        for idx in 0..3 {
            s.views.main_mut().unwrap().set_cursor(idx, 20);
            if main_selection(&s).0 == Some(ChangesKind::Unstaged) {
                assert!(child_preview_is_stale(&s, ViewKind::Diff));
            }
        }
        let mut q_diff = make_diff(1, 2);
        q_diff.synthetic_kind = Some(tigrs_git::SyntheticDiffKind::UntrackedSection);
        let mut dv_q = DiffView::new(q_diff);
        dv_q.set_untracked_dir_prefix(Some(b"d/".to_vec()));
        s.views.set_diff(dv_q);
        for idx in 0..3 {
            s.views.main_mut().unwrap().set_cursor(idx, 20);
            if main_selection(&s).0 == Some(ChangesKind::Untracked) {
                assert!(child_preview_is_stale(&s, ViewKind::Diff));
            }
        }

        // Status | Diff (regular item + collapsed untracked dir).
        let mut ss = AppState::default();
        ss.views.open_status(StatusView::new_with_options(
            StatusReport {
                unstaged: vec![u_item.clone()],
                untracked: vec![q_item],
                ..StatusReport::default()
            },
            true,
            false,
        ));
        ss.open_diff_view(DiffView::new_status(make_diff(1, 2), u_item), false);
        let sv_len = ss.views.status().unwrap().line_count();
        for i in 0..sv_len {
            ss.views.status_mut().unwrap().set_cursor(i, 20);
            let _ = child_preview_is_stale(&ss, ViewKind::Diff);
        }

        // Refs / Stash / Reflog / Blame | Diff with mismatched commit OID.
        let mut sr = AppState::default();
        sr.views.open_refs(RefsView::new(vec![RefEntry {
            full_name: "refs/heads/main".to_string(),
            name: "main".to_string(),
            kind: RefKind::LocalBranch,
            commit_id: oid(1),
            summary: "s".to_string(),
            author_name: "Alice Developer".to_string(),
            author_time_secs: 0,
        }]));
        sr.open_diff_view(DiffView::new(make_diff(2, 2)), false);
        assert!(child_preview_is_stale(&sr, ViewKind::Diff));

        let mut sst = AppState::default();
        sst.views.open_stash(StashView::new(vec![StashEntry {
            index: 0,
            commit_id: oid(1),
            summary: "wip".to_string(),
            time_secs: 0,
        }]));
        sst.open_diff_view(DiffView::new(make_diff(2, 2)), false);
        assert!(child_preview_is_stale(&sst, ViewKind::Diff));

        let mut srl = AppState::default();
        srl.views.open_reflog(ReflogView::new(
            "HEAD".to_string(),
            vec![ReflogEntry {
                index: 0,
                old_id: oid(0),
                new_id: oid(1),
                committer_name: "Alice Developer".to_string(),
                time_secs: 0,
                message: "commit".to_string(),
            }],
        ));
        srl.open_diff_view(DiffView::new(make_diff(2, 2)), false);
        assert!(child_preview_is_stale(&srl, ViewKind::Diff));

        let mut sbl = AppState::default();
        sbl.views.open_blame(BlameView::from_result(BlameResult {
            commit_id: oid(1),
            path: "a.rs".to_string(),
            is_binary: false,
            lines: vec![BlameLine {
                line_number: 1,
                commit_id: oid(1),
                short_commit_id: Arc::from("01000000"),
                author: Arc::from("Alice Developer"),
                author_date: Arc::from("2026-01-01"),
                summary: Arc::from("s"),
                content: "fn main() {}".to_string(),
                is_hunk_start: true,
                parent_commit_id: None,
                source_path: None,
                raw_source_path: None,
                source_line_number: 1,
            }],
        }));
        sbl.open_diff_view(DiffView::new(make_diff(2, 2)), false);
        assert!(child_preview_is_stale(&sbl, ViewKind::Diff));

        // Tree | Blob and Grep | Blob.
        let blob_a = Arc::new(BlobContent {
            oid: oid(10),
            path: "a.rs".to_string(),
            size: 3,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec!["hi".to_string()]),
        });
        let mut st = AppState::default();
        st.views.open_tree(TreeView::new(TreeListing {
            commit_oid: oid(1),
            path: String::new(),
            parent_path: None,
            entries: vec![TreeEntry {
                name: "a.rs".to_string(),
                path: "a.rs".to_string(),
                raw_path: None,
                kind: TreeEntryKind::Blob,
                mode: 0o100_644,
                oid: oid(11),
                size: Some(3),
            }],
        }));
        st.open_blob_view(BlobView::new(oid(1), Arc::clone(&blob_a)), false);
        assert!(child_preview_is_stale(&st, ViewKind::Blob));
        st.tasks.blob_preview.running_request_id = Some(42);
        assert!(child_preview_is_stale(&st, ViewKind::Blob));
        st.tasks.blob_preview.running_request_id = None;
        st.set_maximized(true);
        assert!(!child_preview_is_stale(&st, ViewKind::Blob));

        let mut sg = AppState::default();
        sg.views.open_grep(GrepView::new(
            "hi".to_string(),
            vec![GrepMatch {
                path: "b.rs".to_string(),
                raw_path: None,
                line_num: 1,
                content: "hi".to_string(),
            }],
        ));
        sg.open_blob_view(BlobView::new(oid(1), blob_a), false);
        assert!(child_preview_is_stale(&sg, ViewKind::Blob));

        // 3. Wheel events (Ctrl/Alt ignored, !supports_horizontal_scroll, ScrollRight/Shift+ScrollRight/ScrollLeft, wheel-while-dragging).
        let mut app = AppState::default();
        app.config.options.mouse = true;
        app.config.options.wrap_lines = false;
        app.views
            .open_status(StatusView::new(StatusReport::default()));
        assert_eq!(
            handle_wheel_event(
                mouse_ev(MouseEventKind::ScrollDown, 1, 1, KeyModifiers::CONTROL),
                1,
                &mut app,
                20,
                None
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_wheel_event(
                mouse_ev(MouseEventKind::ScrollUp, 1, 1, KeyModifiers::ALT),
                1,
                &mut app,
                20,
                None
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_wheel_event(
                mouse_ev(MouseEventKind::ScrollRight, 1, 1, KeyModifiers::NONE),
                1,
                &mut app,
                20,
                None
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_wheel_event(
                mouse_ev(MouseEventKind::ScrollLeft, 1, 1, KeyModifiers::NONE),
                1,
                &mut app,
                20,
                None
            ),
            EventOutcome::IGNORED
        );
        app.views.open_diff(DiffView::new(make_diff(1, 30)));
        app.set_maximized(true);
        let (_, _) = render_and_rev(&app, 40, 20);
        let r_out = handle_wheel_event(
            mouse_ev(MouseEventKind::ScrollRight, 5, 5, KeyModifiers::NONE),
            1,
            &mut app,
            18,
            None,
        );
        assert_eq!(r_out.repaint, Repaint::Paced);
        let col_after_r = app.views.diff().unwrap().col_offset();
        assert!(col_after_r > 0);
        let _ = handle_wheel_event(
            mouse_ev(MouseEventKind::ScrollRight, 5, 5, KeyModifiers::SHIFT),
            1,
            &mut app,
            18,
            None,
        );
        assert!(app.views.diff().unwrap().col_offset() >= col_after_r);
        let _ = handle_wheel_event(
            mouse_ev(MouseEventKind::ScrollLeft, 5, 5, KeyModifiers::NONE),
            1,
            &mut app,
            18,
            None,
        );
        assert!(app.views.diff().unwrap().col_offset() <= col_after_r);

        let doc_id = app.views.diff().unwrap().document_identity_hash();
        let pane = PaneLayout {
            kind: ViewKind::Diff,
            x: 0,
            y: 0,
            width: 40,
            height: 20,
        };
        let pt = DiffSelectionPoint {
            row: 3,
            char_start: 0,
            char_end: 1,
            past_eol: false,
        };
        let mk_sel_drag = |id: u64, moved: bool| DiffSelectionDrag {
            pane,
            selection: DiffCodeSelection {
                doc_identity: id,
                is_fallback: false,
                side: DiffSelectionSide::Unified,
                code_only: true,
                line_mode: false,
                anchor: pt,
                active: pt,
            },
            start_col: 10,
            start_row: 5,
            moved,
        };
        app.ui.mouse.diff_selection_drag = Some(mk_sel_drag(doc_id, false));
        let _ = handle_wheel_event(
            mouse_ev(MouseEventKind::ScrollDown, 5, 5, KeyModifiers::NONE),
            1,
            &mut app,
            18,
            None,
        );
        assert!(app.ui.mouse.diff_selection_drag.unwrap().moved);
        let _ = handle_wheel_event(
            mouse_ev(MouseEventKind::ScrollUp, 5, 5, KeyModifiers::NONE),
            1,
            &mut app,
            18,
            None,
        );
        app.ui.mouse.diff_selection_drag = None;

        // 4. handle_left_up fast_flick: doc_identity mismatch, above body_top, below body_bottom_excl, in-body.
        let _ = render_and_rev(&app, 40, 20);
        for (id, row) in [
            (doc_id.wrapping_add(1), 6),
            (doc_id, 0),
            (doc_id, 19),
            (doc_id, 6),
        ] {
            app.ui.mouse.diff_selection_drag = Some(mk_sel_drag(id, false));
            assert_eq!(
                handle_left_up(
                    mouse_ev(
                        MouseEventKind::Up(MouseButton::Left),
                        15,
                        row,
                        KeyModifiers::NONE
                    ),
                    &mut app,
                    Some((40, 20))
                )
                .repaint,
                Repaint::Immediate
            );
            assert!(app.ui.mouse.diff_selection_drag.is_none());
        }

        // 5. handle_left_drag with dimensions == None and layout mismatch.
        let mk_div_drag = |moved_axis: bool| DividerDragState {
            axis: SplitDragAxis::Vertical,
            primary_kind: ViewKind::Main,
            secondary_kind: ViewKind::Diff,
            term_width: 80,
            term_height: 24,
            start_col: 40,
            start_row: 5,
            pressed_at: t0,
            origin_divider_pos: 40,
            initial_size: SplitSize::Percent(50),
            candidate_size: SplitSize::Percent(50),
            guide_pos: 40,
            guide_secondary_cells: 39,
            moved_axis,
        };
        app.ui.mouse.divider_drag = Some(mk_div_drag(true));
        assert_eq!(
            handle_left_drag(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    42,
                    5,
                    KeyModifiers::NONE
                ),
                None,
                &mut app,
                None
            )
            .repaint,
            Repaint::Immediate
        );
        app.ui.mouse.divider_drag = Some(mk_div_drag(false));
        assert_eq!(
            handle_left_drag(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    42,
                    5,
                    KeyModifiers::NONE
                ),
                None,
                &mut app,
                None
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.divider_drag = Some(mk_div_drag(true));
        assert_eq!(
            handle_left_drag(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Left),
                    42,
                    5,
                    KeyModifiers::NONE
                ),
                None,
                &mut app,
                Some((40, 20))
            )
            .repaint,
            Repaint::Immediate
        );

        // 6. handle_mouse_event aborts (right-down, ctrl+left-down, right-drag) + handle_left_down/right_down popover & tiny terminal.
        app.ui.mouse.divider_drag = Some(mk_div_drag(true));
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        app.ui.mouse.divider_drag = Some(mk_div_drag(false));
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.diff_selection_drag = Some(mk_sel_drag(doc_id, false));
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            ),
            EventOutcome::IGNORED
        );
        let d_moved = mk_sel_drag(doc_id, true);
        app.views
            .diff_mut()
            .unwrap()
            .set_code_selection(Some(d_moved.selection));
        app.ui.mouse.diff_selection_drag = Some(d_moved);
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::SHIFT
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            ),
            EventOutcome::IGNORED
        );
        app.ui.mouse.divider_drag = Some(mk_div_drag(true));
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::CONTROL
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::CONTROL
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_mouse_event(
                mouse_ev(
                    MouseEventKind::Drag(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                None,
                None,
                None,
                &mut app,
                18,
                Some((40, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_left_down(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                None,
                &mut app,
                None
            ),
            EventOutcome::IGNORED
        );

        // File details popover dismissed on left-down and right-down without click-through.
        app.views.diff_mut().unwrap().toggle_file_details();
        let (_, rev_p1) = render_and_rev(&app, 80, 20);
        assert_eq!(
            handle_left_down(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                Some(rev_p1),
                &mut app,
                Some((80, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        app.views.diff_mut().unwrap().toggle_file_details();
        let (_, rev_p2) = render_and_rev(&app, 80, 20);
        assert_eq!(
            handle_right_down(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                Some(rev_p2),
                &mut app,
                Some((80, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(app.modal.is_none());

        // Tiny terminal right-down surfaces too_small_menu.
        let (_, rev_tiny) = render_and_rev(&app, 10, 4);
        assert_eq!(
            handle_right_down(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    2,
                    1,
                    KeyModifiers::NONE
                ),
                Some(rev_tiny),
                &mut app,
                Some((10, 4))
            )
            .repaint,
            Repaint::Immediate
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(
                crate::i18n::catalog(app.config.options.locale())
                    .context_menu
                    .too_small_menu
            )
        );
        assert!(app.modal.is_none());

        // 7. handle_modal_mouse_event: Prompt (Moved, pkt_rev 0, right-click in/out) & Confirm (in/out/invalid hits).
        app.modal = Some(ModalState::Prompt(PromptState::new(PromptKind::Command)));
        let (_, rev_prompt) = render_and_rev(&app, 80, 20);
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(MouseEventKind::Moved, 5, 5, KeyModifiers::NONE),
                t0,
                1,
                Some(rev_prompt),
                &mut app,
                18,
                Some((80, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    19,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(0),
                &mut app,
                18,
                Some((80, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    19,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_prompt),
                &mut app,
                18,
                Some((80, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_prompt),
                &mut app,
                18,
                Some((80, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(app.modal.is_none());

        app.modal = Some(ModalState::Confirm(ConfirmState::new(
            "Proceed? [y/N]".to_string(),
            "true".to_string(),
            Arc::new(RunCommand {
                flags: RunFlags::default(),
                command: "true".to_string(),
            }),
        )));
        let (_, rev_cf) = render_and_rev(&app, 80, 20);
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    19,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_cf),
                &mut app,
                18,
                Some((80, 20))
            ),
            EventOutcome::IGNORED
        );
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Right),
                    5,
                    19,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_cf),
                &mut app,
                18,
                Some((80, 20))
            ),
            EventOutcome::IGNORED
        );
        app.invalidate_presented_hits();
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_cf),
                &mut app,
                18,
                Some((80, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        let (_, rev_cf2) = render_and_rev(&app, 80, 20);
        assert_eq!(
            handle_modal_mouse_event(
                mouse_ev(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE
                ),
                t0,
                1,
                Some(rev_cf2),
                &mut app,
                18,
                Some((80, 20))
            )
            .repaint,
            Repaint::Immediate
        );
        assert!(app.modal.is_none());
    }
}
