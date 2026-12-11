// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Suite 3: Terminal Rendering Cell-by-Cell Golden Parity & Differential Damage-Tracking Invariant Tests.
//!
//! Verifies:
//! 1. Algebraic equivalence of incremental damage-tracking updates:
//!    `ApplyAnsi(Frame_1) + ApplyIncrementalAnsi(Frame_2) == ApplyFullRepaint(Frame_2)`
//!    across all `width * height` `Cell` structs (`ch`, `fg`, `bg`, `attrs`).
//! 2. Byte-volume reduction of damage tracking during single-row cursor motion.
//! 3. Wide Unicode character (CJK / Emoji) 2-cell width alignment and `\0` continuation cell invariants.
//! 4. Color profile downsampling invariants (`TrueColor`, `Ansi256`, `Ansi16`, `Monochrome`).

use std::io::Write;
use std::sync::Arc;
use tigrs_git::diff::{
    CommitDiff, DiffHunk, DiffLineKind, DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine,
};
use tigrs_git::types::{CommitSummary, ParentIds};
use tigrs_ui::app::AppState;
use tigrs_ui::app::actions::execute_action;
use tigrs_ui::app::layout::ViewKind;
use tigrs_ui::app::render::render_active;
use tigrs_ui::headless::{CellAttrs, Color, HeadlessTerminal};
use tigrs_ui::keymap::Action;
use tigrs_ui::term_cap::ColorProfile;
use tigrs_ui::view::{DiffView, MainView};

fn make_oid(idx: u32) -> gix::ObjectId {
    let mut bytes = [0u8; 20];
    bytes[0..4].copy_from_slice(&idx.to_be_bytes());
    bytes[16..20].copy_from_slice(&idx.to_le_bytes());
    gix::ObjectId::from_bytes_or_panic(&bytes)
}

fn build_unicode_commits() -> Vec<CommitSummary> {
    let mut p100 = ParentIds::new();
    p100.push(make_oid(99));

    let mut p99 = ParentIds::new();
    p99.push(make_oid(98));

    vec![
        CommitSummary {
            id: make_oid(100),
            parents: p100,
            author_name: Arc::from("Linus Torvalds <torvalds@linux-foundation.org>"),
            author_time_secs: 1_700_000_500,
            summary: Box::from("mm/page_alloc: 修复内核内存分配器性能瓶颈 🚀"),
        },
        CommitSummary {
            id: make_oid(99),
            parents: p99,
            author_name: Arc::from("Alice 张三 <alice@kernel.org>"),
            author_time_secs: 1_700_000_400,
            summary: Box::from("fs/vfs: lock-free openat/fstatat directory scanner 🦀"),
        },
        CommitSummary {
            id: make_oid(98),
            parents: ParentIds::new(),
            author_name: Arc::from("Bob 李四 <bob@kernel.org>"),
            author_time_secs: 1_700_000_300,
            summary: Box::from("Initial commit: kernel bootstrap"),
        },
    ]
}

fn build_sample_diff() -> CommitDiff {
    CommitDiff {
        is_shallow: false,
        commit_id: make_oid(100),
        parent_ids: vec![make_oid(99)],
        author_name: Arc::from("Linus Torvalds"),
        author_email: Arc::from("torvalds@linux-foundation.org"),
        author_date: "2026-09-17 12:00:00 +0000".to_string(),
        committer_name: Arc::from("Linus Torvalds"),
        committer_email: Arc::from("torvalds@linux-foundation.org"),
        committer_date: "2026-09-17 12:00:00 +0000".to_string(),
        title: Arc::from("mm/page_alloc: 修复内核内存分配器性能瓶颈 🚀"),
        body: Some("Signed-off-by: Linus Torvalds <torvalds@linux-foundation.org>\n".to_string()),
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 2,
            deletions: 1,
        },
        files: vec![FileDiff {
            path: "mm/page_alloc.c".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(make_oid(10)),
            new_id: Some(make_oid(11)),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,
            additions: 2,
            deletions: 1,
            hunks: vec![DiffHunk {
                old_start: 10,
                old_len: 4,
                new_start: 10,
                new_len: 5,
                func_context: Some("struct page *alloc_pages(gfp_t gfp)".to_string()),
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "    unsigned int order = 0;".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "    return __alloc_pages_slowpath(gfp, order);".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "    // Fast path: 零拷贝分配 🚀".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "    return __alloc_pages_fast(gfp, order);".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "}".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                raw_lines: Vec::new(),
            }],
            ..Default::default()
        }],
    }
}

#[test]
fn test_differential_damage_tracking_algebraic_equivalence_main_and_diff() {
    let width = 100u16;
    let height = 30u16;

    let mut app = AppState::default();
    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(build_unicode_commits());
    app.views.main_view = Some(main_view);
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));
    app.views.view_stack.push(ViewKind::Main);

    let mut term_incremental = HeadlessTerminal::new(width, height);

    // Frame 1: Initial full render into `term_incremental`
    let mut frame1_bytes = Vec::new();
    render_active(&app, &mut frame1_bytes, width, height).unwrap();
    term_incremental.write_all(&frame1_bytes).unwrap();
    let full_frame_size = frame1_bytes.len();

    // Verify initial cursor row (row 1, below title bar at row 0) has REVERSE video attribute
    assert!(
        term_incremental.line_has_reverse(1),
        "Selected commit row 1 must have reverse video attribute"
    );

    // Frame 2: Move cursor down (`Action::MoveDown`) -> incremental damage-tracking render
    execute_action(&mut app, &Action::MoveDown, height as usize);
    let mut frame2_inc_bytes = Vec::new();
    render_active(&app, &mut frame2_inc_bytes, width, height).unwrap();
    term_incremental.write_all(&frame2_inc_bytes).unwrap();

    // Damage tracking must emit significantly fewer bytes than a full screen repaint
    assert!(
        frame2_inc_bytes.len() < full_frame_size / 2,
        "Damage tracking emitted {} bytes vs full frame {} bytes; expected < 50%",
        frame2_inc_bytes.len(),
        full_frame_size
    );

    // Now perform a cold full repaint of Frame 2 into `term_cold_full`
    app.renderer.borrow_mut().invalidate();
    let mut term_cold_full = HeadlessTerminal::new(width, height);
    let mut frame2_cold_bytes = Vec::new();
    render_active(&app, &mut frame2_cold_bytes, width, height).unwrap();
    term_cold_full.write_all(&frame2_cold_bytes).unwrap();

    // ALGEBRAIC EQUIVALENCE INVARIANT:
    // Every single cell (ch, fg, bg, attrs) in `term_incremental` MUST equal `term_cold_full`!
    for y in 0..height as usize {
        let inc_row = term_incremental.line_cells(y).unwrap();
        let full_row = term_cold_full.line_cells(y).unwrap();
        assert_eq!(
            inc_row, full_row,
            "Cell mismatch on row {y} between incremental damage render and cold full repaint"
        );
    }
}

#[test]
fn test_wide_unicode_cjk_and_emoji_cell_continuation_invariants() {
    let width = 100u16;
    let height = 25u16;

    let mut app = AppState::default();
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));
    app.views.view_stack.push(ViewKind::Diff);

    let mut term = HeadlessTerminal::new(width, height);
    let mut buf = Vec::new();
    render_active(&app, &mut buf, width, height).unwrap();
    term.write_all(&buf).unwrap();

    // Find the line containing CJK characters "零拷贝分配"
    let (x_pos, y_pos) = term
        .find_text("零拷贝")
        .expect("Diff view must render CJK comment line");
    let row_cells = term.line_cells(y_pos).unwrap();

    // '零' is at x_pos; being a 2-column wide CJK character, x_pos + 1 MUST be the '\0' continuation cell
    assert_eq!(row_cells[x_pos].ch, '零');
    assert_eq!(
        row_cells[x_pos + 1].ch,
        '\0',
        "Wide CJK character '零' must be followed by '\\0' continuation cell at x+1"
    );
    assert_eq!(
        row_cells[x_pos + 2].ch,
        '拷',
        "Next wide CJK character '拷' must start at x+2"
    );
    assert_eq!(row_cells[x_pos + 3].ch, '\0');
}

#[test]
fn test_color_profile_downsampling_cell_invariants() {
    let width = 100u16;
    let height = 25u16;

    let mut app = AppState::default();
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));
    app.views.view_stack.push(ViewKind::Diff);

    // 1. Monochrome profile: NO cell may have `fg: Some(_)` or `bg: Some(_)`
    app.caps.color_profile = ColorProfile::Monochrome;
    app.renderer.borrow_mut().invalidate();
    let mut term_mono = HeadlessTerminal::new(width, height);
    let mut buf_mono = Vec::new();
    render_active(&app, &mut buf_mono, width, height).unwrap();
    term_mono.write_all(&buf_mono).unwrap();

    let mut found_reverse = false;
    for y in 0..height as usize {
        for cell in term_mono.line_cells(y).unwrap() {
            assert!(
                cell.fg.is_none() && cell.bg.is_none(),
                "Monochrome profile cell must have fg=None and bg=None, got: {cell:?}"
            );
            if cell.attrs.contains(CellAttrs::REVERSE) {
                found_reverse = true;
            }
        }
    }
    assert!(
        found_reverse,
        "Monochrome profile must preserve CellAttrs::REVERSE on cursor/title rows"
    );

    // 2. Ansi256 profile: NO cell may contain `Color::Rgb`
    app.caps.color_profile = ColorProfile::Ansi256;
    app.renderer.borrow_mut().invalidate();
    let mut term_256 = HeadlessTerminal::new(width, height);
    let mut buf_256 = Vec::new();
    render_active(&app, &mut buf_256, width, height).unwrap();
    term_256.write_all(&buf_256).unwrap();

    for y in 0..height as usize {
        for cell in term_256.line_cells(y).unwrap() {
            assert!(
                !matches!(cell.fg, Some(Color::Rgb(_, _, _))),
                "Ansi256 cell fg must not be Rgb: {cell:?}"
            );
            assert!(
                !matches!(cell.bg, Some(Color::Rgb(_, _, _))),
                "Ansi256 cell bg must not be Rgb: {cell:?}"
            );
        }
    }

    // 3. Ansi16 profile: NO cell may contain `Color::Rgb` or `Color::Ansi256`
    app.caps.color_profile = ColorProfile::Ansi16;
    app.renderer.borrow_mut().invalidate();
    let mut term_16 = HeadlessTerminal::new(width, height);
    let mut buf_16 = Vec::new();
    render_active(&app, &mut buf_16, width, height).unwrap();
    term_16.write_all(&buf_16).unwrap();

    for y in 0..height as usize {
        for cell in term_16.line_cells(y).unwrap() {
            assert!(
                !matches!(cell.fg, Some(Color::Rgb(_, _, _) | Color::Ansi256(_))),
                "Ansi16 cell fg must be 16-color palette: {cell:?}"
            );
            assert!(
                !matches!(cell.bg, Some(Color::Rgb(_, _, _) | Color::Ansi256(_))),
                "Ansi16 cell bg must be 16-color palette: {cell:?}"
            );
        }
    }
}

#[test]
fn test_split_view_vertical_and_horizontal_damage_equivalence() {
    let width = 140u16;
    let height = 35u16;

    let mut app = AppState::default();
    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(build_unicode_commits());
    app.views.main_view = Some(main_view);
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));
    app.views.view_stack.push(ViewKind::Main);
    app.views.view_stack.push(ViewKind::Diff);

    // Enable vertical split layout (`vertical_split = Vertical`)
    app.options.vertical_split = tigrs_ui::options::VerticalSplitMode::Vertical;

    let mut term_inc = HeadlessTerminal::new(width, height);
    let mut initial_bytes = Vec::new();
    render_active(&app, &mut initial_bytes, width, height).unwrap();
    term_inc.write_all(&initial_bytes).unwrap();

    // Perform a sequence of split-view actions and verify incremental == cold full repaint after EACH step
    let actions = [
        Action::MoveDown,
        Action::MoveDown,
        Action::ScrollRight,
        Action::ViewNext, // Switch focus to Main pane
        Action::MoveDown,
        Action::ViewNext, // Switch focus back to Diff pane
        Action::MoveUp,
    ];

    for (step_idx, act) in actions.iter().enumerate() {
        execute_action(&mut app, act, height as usize);

        let mut inc_bytes = Vec::new();
        render_active(&app, &mut inc_bytes, width, height).unwrap();
        term_inc.write_all(&inc_bytes).unwrap();

        // Force a cold full repaint on a fresh HeadlessTerminal
        app.renderer.borrow_mut().invalidate();
        let mut term_cold = HeadlessTerminal::new(width, height);
        let mut cold_bytes = Vec::new();
        render_active(&app, &mut cold_bytes, width, height).unwrap();
        term_cold.write_all(&cold_bytes).unwrap();

        for y in 0..height as usize {
            assert_eq!(
                term_inc.line_cells(y).unwrap(),
                term_cold.line_cells(y).unwrap(),
                "Split-view cell mismatch at step {step_idx} ({act:?}), row {y}"
            );
        }
    }
}

#[test]
fn test_all_14_themes_across_4_color_profiles_and_high_contrast_cursor_legibility() {
    use tigrs_core::UiThemeId;
    use tigrs_ui::ui_theme::{ThemeCategory, UiPalette};

    let width = 100u16;
    let height = 20u16;

    let mut app = AppState::default();
    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(build_unicode_commits());
    app.views.main_view = Some(main_view);
    app.views.view_stack.push(ViewKind::Main);

    for &theme_id in UiThemeId::ALL {
        app.options.ui_theme = theme_id;
        let palette = UiPalette::for_theme(theme_id);

        for profile in [
            ColorProfile::TrueColor,
            ColorProfile::Ansi256,
            ColorProfile::Ansi16,
            ColorProfile::Monochrome,
        ] {
            app.caps.color_profile = profile;
            app.renderer.borrow_mut().invalidate();
            let mut term = HeadlessTerminal::new(width, height);
            let mut bytes = Vec::new();
            render_active(&app, &mut bytes, width, height).unwrap();
            term.write_all(&bytes).unwrap();

            // In TrueColor HighContrastDark / HighContrastLight, verify cursor row (row 1)
            // enforces >= 7.0 WCAG AAA contrast ratio on all non-space text cells.
            if profile == ColorProfile::TrueColor
                && matches!(
                    palette.category,
                    ThemeCategory::HighContrastDark | ThemeCategory::HighContrastLight
                )
            {
                let cursor_cells = term.line_cells(1).unwrap();
                for (col, cell) in cursor_cells.iter().enumerate() {
                    if !cell.ch.is_whitespace()
                        && cell.ch != '\0'
                        && let (Some(fg), Some(bg)) = (cell.fg, cell.bg)
                    {
                        let ratio = UiPalette::contrast_ratio(fg, bg);
                        assert!(
                            ratio >= 7.0,
                            "Theme {:?} cursor row col {} ({:?}) fg={:?} bg={:?} contrast {:.2} < 7.0",
                            theme_id,
                            col,
                            cell.ch,
                            fg,
                            bg,
                            ratio
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn test_all_views_narrow_terminal_widths_no_panic() {
    let mut app = AppState::default();
    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(build_unicode_commits());
    app.views.main_view = Some(main_view);
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));

    for view_kind in [ViewKind::Main, ViewKind::Diff, ViewKind::Help] {
        app.views.view_stack.clear();
        app.views.view_stack.push(view_kind);
        for width in [1u16, 5, 12, 20, 40] {
            app.renderer.borrow_mut().invalidate();
            let mut term = HeadlessTerminal::new(width, 10);
            let mut bytes = Vec::new();
            render_active(&app, &mut bytes, width, 10).unwrap();
            term.write_all(&bytes).unwrap();
        }
    }
}

fn decode_base64_for_test(encoded: &str) -> Vec<u8> {
    let val = |b: u8| -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte: {b:?}"),
        }
    };
    let bytes = encoded.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 length must be multiple of 4");
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let s0 = u32::from(val(chunk[0]));
        let s1 = u32::from(val(chunk[1]));
        let s2 = if chunk[2] == b'=' {
            0
        } else {
            u32::from(val(chunk[2]))
        };
        let s3 = if chunk[3] == b'=' {
            0
        } else {
            u32::from(val(chunk[3]))
        };
        let bits = (s0 << 18) | (s1 << 12) | (s2 << 6) | s3;
        out.push(((bits >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((bits >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((bits & 0xff) as u8);
        }
    }
    out
}

fn build_all_13_views_app() -> AppState {
    use tigrs_git::{
        BlobContent, GrepMatch, RefEntry, RefKind, ReflogEntry, StashEntry, StatusReport,
        TreeEntry, TreeEntryKind, TreeListing,
    };
    use tigrs_ui::view::{
        BlameView, BlobView, GrepView, HelpView, LogView, PagerView, ReflogView, RefsView,
        StashView, StatusView, TreeView,
    };

    let mut app = AppState::default();
    let commits = build_unicode_commits();
    let head_oid = commits[0].id;

    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(commits.clone());
    app.views.main_view = Some(main_view);

    let sample_diff = build_sample_diff();
    app.views.diff_view = Some(DiffView::new(sample_diff.clone()));

    let mut log_view = LogView::new("main");
    log_view.append_commit_diff(&sample_diff, None);
    app.views.log_view = Some(log_view);

    app.views.status_view = Some(StatusView::new(StatusReport {
        staged: Vec::new(),
        unstaged: Vec::new(),
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: Some(head_oid),
    }));

    app.views.tree_view = Some(TreeView::new(TreeListing {
        commit_oid: head_oid,
        path: String::new(),
        parent_path: None,
        entries: vec![TreeEntry {
            name: "README.md".to_string(),
            path: "README.md".to_string(),
            oid: make_oid(10),
            kind: TreeEntryKind::Blob,
            mode: 0o100_644,
            size: Some(128),
        }],
    }));

    let blob = BlobContent {
        oid: make_oid(11),
        path: "src/lib.rs".to_string(),
        size: 32,
        is_binary: false,
        lines: vec!["pub fn hello() -> usize { 42 }".to_string()].into(),
    };
    app.views.blob_view = Some(BlobView::new(head_oid, blob.clone()));
    app.views.blame_view = Some(BlameView::from_blob(head_oid, blob));

    app.views.refs_view = Some(RefsView::new(vec![RefEntry {
        name: "main".to_string(),
        full_name: "refs/heads/main".to_string(),
        kind: RefKind::LocalBranch,
        commit_id: head_oid,
        summary: "Latest commit".to_string(),
        author_name: "Alice".to_string(),
        author_time_secs: 1_700_000_500,
    }]));

    app.views.stash_view = Some(StashView::new(vec![StashEntry {
        index: 0,
        commit_id: head_oid,
        summary: "WIP on main: quick save".to_string(),
        time_secs: 1_700_000_500,
    }]));

    app.views.reflog_view = Some(ReflogView::new(
        "HEAD".to_string(),
        vec![ReflogEntry {
            index: 0,
            old_id: make_oid(99),
            new_id: head_oid,
            committer_name: "Alice".to_string(),
            time_secs: 1_700_000_500,
            message: "commit: update".to_string(),
        }],
    ));

    app.views.grep_view = Some(GrepView::new(
        "hello",
        vec![GrepMatch {
            path: "src/lib.rs".to_string(),
            line_num: 1,
            content: "pub fn hello() -> usize { 42 }".to_string(),
        }],
    ));

    app.views.pager_view = Some(PagerView::new(
        "stdin".to_string(),
        vec!["\x1b[32mhello\x1b[0m pager".to_string()],
    ));

    app.views.help_view = Some(HelpView::new());
    app
}

#[test]
fn test_all_13_views_across_all_14_themes_uniform_chrome_and_read_only_badge() {
    use tigrs_core::UiThemeId;

    let mut app = build_all_13_views_app();
    let all_views = [
        (ViewKind::Main, "[main]"),
        (ViewKind::Diff, "[diff]"),
        (ViewKind::Log, "[log]"),
        (ViewKind::Status, "[status]"),
        (ViewKind::Tree, "[tree]"),
        (ViewKind::Blob, "[blob]"),
        (ViewKind::Blame, "[blame]"),
        (ViewKind::Refs, "[refs]"),
        (ViewKind::Stash, "[stash]"),
        (ViewKind::Reflog, "[reflog]"),
        (ViewKind::Grep, "[grep]"),
        (ViewKind::Pager, "[pager]"),
        (ViewKind::Help, "[help]"),
    ];

    let width = 80u16;
    let height = 14u16;
    app.options.read_only = true;

    for &theme_id in UiThemeId::ALL {
        app.options.ui_theme = theme_id;
        let expected_badge = app.options.ui_palette().read_only_badge;

        for (kind, expected_tag) in all_views {
            app.views.view_stack.clear();
            app.views.view_stack.push(kind);
            app.renderer.borrow_mut().invalidate();

            let mut term = HeadlessTerminal::new(width, height);
            let mut bytes = Vec::new();
            render_active(&app, &mut bytes, width, height).unwrap();
            term.write_all(&bytes).unwrap();

            let row0 = term.line_text(0);
            assert!(
                row0.contains(expected_tag),
                "View {kind:?} theme {theme_id:?} Row 0 missing {expected_tag:?}: {row0:?}"
            );
            assert!(
                row0.ends_with("[RO]"),
                "View {kind:?} theme {theme_id:?} Row 0 missing [RO] badge: {row0:?}"
            );

            // Verify `[RO]` cell styling matches palette.read_only_badge
            let badge_cell = term.cell(width as usize - 5, 0).unwrap();
            assert_eq!(
                badge_cell.ch, '[',
                "View {kind:?} theme {theme_id:?} badge column misaligned"
            );
            assert_eq!(badge_cell.fg, expected_badge.fg);
            assert_eq!(badge_cell.bg, expected_badge.bg);

            // Verify Row `height - 1` status bar is non-empty
            let bottom = term.line_text(height as usize - 1);
            assert!(
                !bottom.trim().is_empty(),
                "View {kind:?} theme {theme_id:?} Row {} status bar was empty",
                height - 1
            );
        }
    }

    // Verify tiny/edge dimensions across all 13 views never panic and height=1 keeps Row 0 title.
    app.options.ui_theme = UiThemeId::Default;
    app.options.read_only = false;
    for (kind, expected_tag) in all_views {
        app.views.view_stack.clear();
        app.views.view_stack.push(kind);
        for (w, h) in [(1u16, 1u16), (10, 1), (40, 1), (10, 2), (39, 5)] {
            app.renderer.borrow_mut().invalidate();
            let mut term = HeadlessTerminal::new(w, h);
            let mut bytes = Vec::new();
            render_active(&app, &mut bytes, w, h).unwrap();
            term.write_all(&bytes).unwrap();
            if w == 40 && h == 1 {
                assert!(
                    term.line_text(0).contains(expected_tag),
                    "View {kind:?} height=1 overwrote Row 0 title bar: {:?}",
                    term.line_text(0)
                );
            }
        }
    }
}

#[test]
fn test_osc52_clipboard_yank_end_to_end_and_unchanged_frame_flush() {
    let mut app = AppState::default();
    app.caps.supports_synchronized_output = true;
    app.views.diff_view = Some(DiffView::new(build_sample_diff()));
    app.views.view_stack.push(ViewKind::Diff);

    // Move cursor onto the file banner / hunk line with non-empty yank payload
    let expected = app
        .views
        .diff_view
        .as_ref()
        .unwrap()
        .yank_text_at_cursor()
        .expect("cursor row should produce yankable text");

    // 1. Initial frame before yank emits no OSC 52
    let mut term = HeadlessTerminal::new(100, 25);
    let mut frame1 = Vec::new();
    render_active(&app, &mut frame1, 100, 25).unwrap();
    assert!(!String::from_utf8_lossy(&frame1).contains("\x1b]52;c;"));
    term.write_all(&frame1).unwrap();

    // 2. Execute YankDiffText (`y`) and render: must emit OSC 52 AFTER `\x1b[?2026l`
    execute_action(&mut app, &Action::YankDiffText, 25);
    let mut frame2 = Vec::new();
    render_active(&app, &mut frame2, 100, 25).unwrap();
    let frame2_str = String::from_utf8(frame2.clone()).unwrap();
    let osc_start = frame2_str
        .find("\x1b]52;c;")
        .expect("render_active must emit OSC 52 clipboard sequence after YankDiffText");
    if let Some(sync_end) = frame2_str.find("\x1b[?2026l") {
        assert!(
            osc_start > sync_end,
            "OSC 52 should be emitted outside DEC 2026 synchronized output framing"
        );
    }
    let after_prefix = &frame2_str[osc_start + 7..];
    let bel_pos = after_prefix
        .find('\x07')
        .expect("OSC 52 must terminate with BEL");
    let decoded = decode_base64_for_test(&after_prefix[..bel_pos]);
    assert_eq!(String::from_utf8(decoded).unwrap(), expected);

    // Feeding the OSC 52 frame into HeadlessTerminal must not leak base64 onto the grid
    term.write_all(&frame2).unwrap();
    assert!(
        term.line_text(24).starts_with("Copied:"),
        "status bar should display Copied confirmation: {:?}",
        term.line_text(24)
    );
    assert!(
        !term
            .line_text(24)
            .contains(&after_prefix[..bel_pos.min(12)]),
        "OSC 52 payload must not leak onto visible terminal cells"
    );

    // 3. Pressing `y` again on the exact same line (0 changed screen cells) STILL flushes OSC 52
    //    without wrapping an empty DEC 2026 synchronized update frame!
    execute_action(&mut app, &Action::YankDiffText, 25);
    let mut frame3 = Vec::new();
    render_active(&app, &mut frame3, 100, 25).unwrap();
    let frame3_str = String::from_utf8(frame3).unwrap();
    assert!(
        frame3_str.starts_with("\x1b]52;c;") && frame3_str.ends_with('\x07'),
        "Unchanged-frame yank must emit standalone OSC 52 without empty sync framing, got: {frame3_str:?}"
    );

    // 4. Subsequent render with no pending yank emits 0 bytes
    let mut frame4 = Vec::new();
    render_active(&app, &mut frame4, 100, 25).unwrap();
    assert!(frame4.is_empty(), "Idle frame after yank must emit 0 bytes");

    // 5. Verify >64 KiB UTF-8 payload truncates safely on a char boundary and reports truncation
    let huge_line = "🚀".repeat((tigrs_ui::canvas::MAX_OSC52_BYTES / 4) + 50);
    let mut huge_diff = build_sample_diff();
    huge_diff.files[0].hunks[0].lines[2].content = huge_line;
    let mut huge_view = DiffView::new(huge_diff);
    // Find the row containing the huge rocket line
    let target_idx = (0..huge_view.line_count())
        .find(|&i| {
            huge_view.set_cursor(i, 25);
            huge_view
                .yank_text_at_cursor()
                .is_some_and(|t| t.len() > tigrs_ui::canvas::MAX_OSC52_BYTES)
        })
        .expect("locate huge line in DiffView");
    huge_view.set_cursor(target_idx, 25);
    app.views.diff_view = Some(huge_view);

    execute_action(&mut app, &Action::YankDiffText, 25);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Copied (truncated to 64 KiB):")),
        "Oversized yank must note 64 KiB truncation in status_message, got: {:?}",
        app.status_message
    );
    let mut frame5 = Vec::new();
    render_active(&app, &mut frame5, 100, 25).unwrap();
    let frame5_str = String::from_utf8(frame5).unwrap();
    let osc_start = frame5_str.find("\x1b]52;c;").expect("oversized OSC 52");
    let after = &frame5_str[osc_start + 7..];
    let bel = after.find('\x07').expect("BEL");
    let decoded = decode_base64_for_test(&after[..bel]);
    assert!(decoded.len() <= tigrs_ui::canvas::MAX_OSC52_BYTES);
    assert!(std::str::from_utf8(&decoded).is_ok());
}

#[test]
fn test_grapheme_clusters_end_to_end_main_and_diff_incremental_equivalence() {
    let width = 100u16;
    let height = 20u16;

    let mut commits = build_unicode_commits();
    commits[0].summary =
        Box::from("feat: cafe\u{0301} family 👨\u{200D}👩\u{200D}👧\u{200D}👦 love ❤\u{FE0F} END");

    let mut app = AppState::default();
    let mut main_view = MainView::new("main".to_string());
    main_view.append_commits(commits);
    app.views.main_view = Some(main_view);
    app.views.view_stack.push(ViewKind::Main);

    let mut term_inc = HeadlessTerminal::new(width, height);
    let mut f1 = Vec::new();
    render_active(&app, &mut f1, width, height).unwrap();
    term_inc.write_all(&f1).unwrap();

    // Verify Row 1 preserves combining mark, ZWJ emoji, and aligned trailing "END"
    let row1_text = term_inc.line_text(1);
    assert!(
        row1_text.contains("cafe\u{0301}") && row1_text.contains("END"),
        "Expected combining cluster and aligned trailing text on row 1, got: {row1_text:?}"
    );
    let (end_x, end_y) = term_inc
        .find_text("END")
        .expect("trailing ASCII after ZWJ/VS16 clusters must remain aligned");
    assert_eq!(end_y, 1);
    assert!(end_x > 20);

    // Move cursor down and verify incremental update equals cold full repaint cell-for-cell (including cell_text)
    execute_action(&mut app, &Action::MoveDown, height as usize);
    let mut f2 = Vec::new();
    render_active(&app, &mut f2, width, height).unwrap();
    term_inc.write_all(&f2).unwrap();

    app.renderer.borrow_mut().invalidate();
    let mut term_cold = HeadlessTerminal::new(width, height);
    let mut f2_cold = Vec::new();
    render_active(&app, &mut f2_cold, width, height).unwrap();
    term_cold.write_all(&f2_cold).unwrap();

    for y in 0..height as usize {
        for x in 0..width as usize {
            assert_eq!(
                term_inc.cell_text(x, y),
                term_cold.cell_text(x, y),
                "Grapheme text mismatch at ({x}, {y})"
            );
            let inc = term_inc.cell(x, y).unwrap();
            let cold = term_cold.cell(x, y).unwrap();
            assert_eq!(
                (inc.fg, inc.bg, inc.attrs),
                (cold.fg, cold.bg, cold.attrs),
                "Cell style mismatch at ({x}, {y})"
            );
        }
    }
}
