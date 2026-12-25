// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

use super::render::{CHANGES_AUTHOR, CHANGES_SHORT_ID, paint_subject_with_issue_tokens};
use super::*;
use crate::canvas::{Canvas, CellAttrs, Color, Style};
use gix::ObjectId;
use std::io::Write;
use std::sync::Arc;

fn make_test_commit(summary: &str) -> CommitSummary {
    CommitSummary {
        id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Author"),
        author_time_secs: 1_000_000,
        summary: Box::from(summary),
    }
}

#[test]
fn test_main_view_navigation() {
    let mut view = MainView::new("main".to_string());
    let batch: Vec<_> = (0..50)
        .map(|i| make_test_commit(&format!("commit {i}")))
        .collect();
    view.append_commits(batch);
    view.set_finished();

    assert_eq!(view.commit_count(), 50);
    assert_eq!(view.nav.cursor, 0);

    view.move_down(10, 20);
    assert_eq!(view.nav.cursor, 10);

    view.move_up(3, 20);
    assert_eq!(view.nav.cursor, 7);

    view.home();
    assert_eq!(view.nav.cursor, 0);

    view.end(20);
    assert_eq!(view.nav.cursor, 49);
}

#[test]
fn test_canvas_column_padding_and_truncation() {
    let mut grid = crate::canvas::ScreenGrid::new(10, 3);
    let mut table = crate::canvas::GraphemeTable::new();
    {
        let mut canvas = Canvas::new(&mut grid, &mut table);
        assert_eq!(canvas.put_str_padded(0, 0, "abc", 6, Style::default()), 6);
        assert_eq!(
            canvas.put_str_padded(0, 1, "overlength", 4, Style::default()),
            4
        );
        // Each full-width character is 2 visual columns, so 3 characters = 6 visual columns
        assert_eq!(
            canvas.put_str_max(0, 2, "日本語テスト", 6, Style::default()),
            6
        );
    }
    let r0: String = grid.row(0).unwrap()[..6].iter().map(|c| c.ch).collect();
    assert_eq!(r0, "abc   ");
    let r1: String = grid.row(1).unwrap()[..4].iter().map(|c| c.ch).collect();
    assert_eq!(r1, "over");
    let r2: String = grid.row(2).unwrap()[..6]
        .iter()
        .filter(|c| c.ch != '\0')
        .map(|c| c.ch)
        .collect();
    assert_eq!(r2, "日本語");
}

#[test]
fn test_render_buffer() {
    let mut view = MainView::new("main".to_string());
    let batch: Vec<_> = (0..5)
        .map(|i| make_test_commit(&format!("commit {i}")))
        .collect();
    view.append_commits(batch);
    view.set_finished();

    let mut output = Vec::new();
    view.render(&mut output, 80, 24).expect("render failed");
    assert!(!output.is_empty());
}

#[test]
fn test_main_view_commit_storage_and_shrink_to_fit() {
    let mut view = MainView::new("main".to_string());
    assert_eq!(view.commit_count(), 0);

    let batch: Vec<_> = (0..10)
        .map(|i| make_test_commit(&format!("commit {i}")))
        .collect();
    view.append_commits(batch);

    assert_eq!(view.commit_count(), 10);
    assert!(!view.commits()[0].is_merge());

    view.shrink_to_fit();
    assert_eq!(view.commit_count(), 10);
}

#[test]
fn test_main_view_graph_integration() {
    let mut view = MainView::new("main".to_string());
    let c1 = make_test_commit("root commit");
    let mut c2 = make_test_commit("child commit");
    c2.parents = smallvec::smallvec![c1.id];

    view.append_commits(vec![c2, c1]);
    assert_eq!(view.graph_rows.len(), 2);

    // Child commit (linear)
    assert_eq!(
        view.graph_rows[0].to_graph_string(crate::options::LineGraphics::Utf8),
        " ∙"
    );
    assert_eq!(
        view.graph_rows[0].to_graph_string(crate::options::LineGraphics::Ascii),
        " *"
    );

    // Root commit
    assert_eq!(
        view.graph_rows[1].to_graph_string(crate::options::LineGraphics::Utf8),
        " ◎"
    );
    assert_eq!(
        view.graph_rows[1].to_graph_string(crate::options::LineGraphics::Ascii),
        " I"
    );

    // Test rendering with UTF-8 line graphics
    let mut opts = crate::options::ViewOptions {
        line_graphics: crate::options::LineGraphics::Utf8,
        ..Default::default()
    };
    let mut out = Vec::new();
    view.render_with_options(&mut out, 80, 24, &opts)
        .expect("render");
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains(" ∙") || rendered.contains(" ◎"));

    // Test rendering with ASCII line graphics
    opts.line_graphics = crate::options::LineGraphics::Ascii;
    out.clear();
    view.render_with_options(&mut out, 80, 24, &opts)
        .expect("render");
    let rendered_ascii = String::from_utf8_lossy(&out);
    assert!(rendered_ascii.contains(" *") || rendered_ascii.contains(" I"));
}
fn changes_view(n_commits: usize, kinds: &[ChangesKind]) -> MainView {
    let mut view = MainView::new("main".to_string());
    let batch: Vec<_> = (0..n_commits)
        .map(|i| make_test_commit(&format!("commit {i}")))
        .collect();
    view.append_commits(batch);
    view.set_finished();
    view.set_changes(kinds.iter().map(|k| ChangesRow::new(*k, 1)).collect());
    view
}

#[test]
fn test_changes_rows_map_to_display_indices() {
    let view = changes_view(3, &[ChangesKind::Unstaged, ChangesKind::Staged]);

    assert_eq!(view.changes_len(), 2);
    assert_eq!(view.commit_count(), 3);
    assert_eq!(view.row_count(), 5);

    assert!(matches!(
        view.row(0),
        Some(MainRow::Changes(c)) if c.kind == ChangesKind::Unstaged
    ));
    assert!(matches!(
        view.row(1),
        Some(MainRow::Changes(c)) if c.kind == ChangesKind::Staged
    ));
    assert!(matches!(view.row(2), Some(MainRow::Commit(_))));
    assert!(matches!(view.row(4), Some(MainRow::Commit(_))));
    assert!(view.row(5).is_none());

    // Synthetic rows have no commit index; commits are offset by the prefix.
    assert_eq!(view.commit_index(0), None);
    assert_eq!(view.commit_index(1), None);
    assert_eq!(view.commit_index(2), Some(0));
    assert_eq!(view.commit_index(4), Some(2));
    assert_eq!(view.commit_index(5), None);
    assert_eq!(view.row_for_commit(0), 2);
}

#[test]
fn test_selected_commit_is_none_on_changes_row() {
    let mut view = changes_view(3, &[ChangesKind::Untracked]);

    assert_eq!(view.cursor_index(), 0);
    assert!(view.selected_commit().is_none());
    assert!(matches!(view.selected_row(), Some(MainRow::Changes(_))));

    view.move_down(1, 10);
    assert_eq!(view.cursor_index(), 1);
    let commit = view.selected_commit().expect("first commit selected");
    assert_eq!(&*commit.summary, "commit 0");
}

#[test]
fn test_navigation_spans_changes_and_commits() {
    let mut view = changes_view(3, &[ChangesKind::Unstaged, ChangesKind::Staged]);

    view.end(10);
    assert_eq!(view.cursor_index(), 4);

    view.home();
    assert_eq!(view.cursor_index(), 0);

    // Cursor must not run past the last commit.
    view.move_down(100, 10);
    assert_eq!(view.cursor_index(), 4);
}

#[test]
fn test_scroll_accounts_for_changes_rows() {
    // 4 rows total, viewport of 3 => max scroll offset of 1.
    let mut view = changes_view(3, &[ChangesKind::Staged]);
    view.scroll_line_down(10, 3);
    assert_eq!(view.scroll_offset(), 1);
}

#[test]
fn test_set_changes_preserves_commit_selection() {
    let mut view = changes_view(5, &[ChangesKind::Unstaged]);

    // Select the third commit (display row 3).
    view.set_cursor(3, 10);
    assert_eq!(
        &*view.selected_commit().expect("commit").summary,
        "commit 2"
    );

    // Staging a file adds a row above; the same commit must stay selected.
    view.set_changes(vec![
        ChangesRow::new(ChangesKind::Unstaged, 1),
        ChangesRow::new(ChangesKind::Staged, 1),
    ]);
    assert_eq!(view.cursor_index(), 4);
    assert_eq!(
        &*view.selected_commit().expect("commit").summary,
        "commit 2"
    );

    // Committing everything removes both rows; selection still follows.
    view.set_changes(Vec::new());
    assert_eq!(view.cursor_index(), 2);
    assert_eq!(
        &*view.selected_commit().expect("commit").summary,
        "commit 2"
    );
}

#[test]
fn test_set_changes_preserves_section_selection() {
    let mut view = changes_view(3, &[ChangesKind::Unstaged, ChangesKind::Staged]);

    // Select the "Staged changes" row.
    view.set_cursor(1, 10);

    // The unstaged section disappears; staged stays selected at its new index.
    view.set_changes(vec![ChangesRow::new(ChangesKind::Staged, 2)]);
    assert_eq!(view.cursor_index(), 0);
    assert!(matches!(
        view.selected_row(),
        Some(MainRow::Changes(c)) if c.kind == ChangesKind::Staged
    ));
}

#[test]
fn test_set_changes_falls_through_when_section_vanishes() {
    let mut view = changes_view(3, &[ChangesKind::Untracked, ChangesKind::Staged]);
    // Select "Staged changes" so the pinned-to-top fast path does not apply.
    view.set_cursor(1, 10);

    view.set_changes(vec![ChangesRow::new(ChangesKind::Untracked, 1)]);

    // The selected section is gone, so the cursor lands on the first commit.
    assert_eq!(view.cursor_index(), 1);
    assert_eq!(
        &*view.selected_commit().expect("commit").summary,
        "commit 0"
    );
}

#[test]
fn test_set_changes_keeps_view_pinned_to_top() {
    let mut view = changes_view(3, &[]);
    assert_eq!(view.cursor_index(), 0);
    assert_eq!(view.scroll_offset(), 0);

    view.set_changes(vec![
        ChangesRow::new(ChangesKind::Unstaged, 1),
        ChangesRow::new(ChangesKind::Staged, 1),
    ]);

    // The new rows must be visible and selected, not scrolled past.
    assert_eq!(view.scroll_offset(), 0);
    assert_eq!(view.cursor_index(), 0);
    assert!(matches!(
        view.selected_row(),
        Some(MainRow::Changes(c)) if c.kind == ChangesKind::Unstaged
    ));
}

#[test]
fn test_set_changes_shifts_viewport_when_scrolled() {
    let mut view = changes_view(20, &[]);
    view.set_cursor(10, 5);
    let scroll_before = view.scroll_offset();
    assert!(scroll_before > 0);

    view.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);

    // Both cursor and viewport shift by the prefix delta, so the same
    // commits stay on screen in the same positions.
    assert_eq!(view.cursor_index(), 11);
    assert_eq!(view.scroll_offset(), scroll_before + 1);
    assert_eq!(
        &*view.selected_commit().expect("commit").summary,
        "commit 10"
    );
}

#[test]
fn test_set_changes_clamps_when_no_commits_remain() {
    let mut view = MainView::new("main".to_string());
    view.set_finished();
    view.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);
    assert_eq!(view.cursor_index(), 0);

    view.set_changes(Vec::new());
    assert_eq!(view.row_count(), 0);
    assert_eq!(view.cursor_index(), 0);
    assert_eq!(view.scroll_offset(), 0);
    assert!(view.selected_row().is_none());
}

#[test]
fn test_set_changes_is_a_noop_when_unchanged() {
    let mut view = changes_view(5, &[ChangesKind::Unstaged]);
    view.set_cursor(4, 10);
    let before = view.cursor_index();

    view.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);
    assert_eq!(view.cursor_index(), before);
}

#[test]
fn test_changes_rows_render_with_tig_parity_fields() {
    let view = changes_view(
        2,
        &[
            ChangesKind::Untracked,
            ChangesKind::Unstaged,
            ChangesKind::Staged,
        ],
    );

    // The ID column is off by default (tig parity), so enable it explicitly
    // to assert the null-ID rendering.
    let opts = crate::options::ViewOptions {
        commit_id: true,
        ..Default::default()
    };
    let mut out = Vec::new();
    view.render_with_options(&mut out, 100, 10, &opts)
        .expect("render");
    let rendered = String::from_utf8_lossy(&out);

    assert!(rendered.contains("Untracked changes"));
    assert!(rendered.contains("Unstaged changes"));
    assert!(rendered.contains("Staged changes"));
    assert!(rendered.contains(CHANGES_SHORT_ID));
    // The author column is 15 wide, so the 17-character name is truncated
    // just like any other long author name.
    assert!(rendered.contains(tigrs_core::ansi::truncate_display_width(CHANGES_AUTHOR, 15)));

    // The header still reports only real commits...
    assert!(rendered.contains("2 commits loaded"));
    // ...while the status bar counts every reachable row.
    assert!(rendered.contains("line 1 of 5"));
}

#[test]
fn test_changes_graph_marker_respects_line_graphics() {
    let view = MainView::new("main".to_string());
    let change = ChangesRow::new(ChangesKind::Unstaged, 1);
    let palette = crate::ui_theme::UiPalette::adaptive_default();

    let paint = |lg, paint_cols| {
        let mut grid = crate::canvas::ScreenGrid::new(4, 1);
        let mut table = crate::canvas::GraphemeTable::new();
        let opts = crate::options::ViewOptions {
            line_graphics: lg,
            ..Default::default()
        };
        let w = {
            let mut canvas = Canvas::new(&mut grid, &mut table);
            view.paint_graph_column(
                &mut canvas,
                0,
                0,
                MainRow::Changes(&change),
                0,
                Style::default(),
                paint_cols,
                !paint_cols,
                &opts,
                &palette,
                4,
            )
        };
        (w, grid)
    };

    let (w_utf8, g_utf8) = paint(crate::options::LineGraphics::Utf8, true);
    assert_eq!(w_utf8, 2);
    assert_eq!(g_utf8.cell(0, 0).unwrap().ch, ' ');
    assert_eq!(g_utf8.cell(1, 0).unwrap().ch, '○');
    assert_eq!(g_utf8.cell(1, 0).unwrap().fg, Some(Color::BrightCyan));

    let (w_ascii, g_ascii) = paint(crate::options::LineGraphics::Ascii, true);
    assert_eq!(w_ascii, 2);
    assert_eq!(g_ascii.cell(1, 0).unwrap().ch, 'o');

    // Selected reverse row omits explicit foreground color
    let (w_sel, g_sel) = paint(crate::options::LineGraphics::Utf8, false);
    assert_eq!(w_sel, 2);
    assert_eq!(g_sel.cell(1, 0).unwrap().ch, '○');
    assert_eq!(g_sel.cell(1, 0).unwrap().fg, None);
}

#[test]
fn test_changes_rows_render_without_commits() {
    let mut view = MainView::new("main".to_string());
    view.set_finished();
    view.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 3)]);

    let mut out = Vec::new();
    view.render_with_options(&mut out, 100, 10, &crate::options::ViewOptions::default())
        .expect("render");
    let rendered = String::from_utf8_lossy(&out);

    // The empty-state message must not win over a real changes row.
    assert!(rendered.contains("Unstaged changes"));
    assert!(!rendered.contains("No commits found."));
}

#[test]
fn test_main_view_frame_byte_budget_guardrail() {
    let mut view = MainView::new("main".to_string());
    let commits: Vec<CommitSummary> = (0..50)
        .map(|i| {
            let mut c = make_test_commit(&format!("feat: commit {i} with message description"));
            c.author_name = Arc::from(format!("Dev {i}"));
            c.author_time_secs = 1_700_000_000 - (i64::from(i) * 3600);
            c
        })
        .collect();
    view.append_commits(commits);

    let mut buf = Vec::new();
    view.render(&mut buf, 80, 24).unwrap();
    let bytes_emitted = buf.len();
    println!("80x24 MainView frame bytes: {bytes_emitted}");

    // 80x24 terminal frame should emit well under 2,500 bytes (with EL optimization, typically ~1,400 - 1,800 bytes).
    // This acts as a guardrail against regression into byte-ballooning.
    assert!(
        bytes_emitted < 2500,
        "MainView 80x24 frame byte budget exceeded: {bytes_emitted} bytes >= 2500"
    );
}

/// Builds a loading view holding `loaded` commits out of an expected `total`.
fn loading_view(loaded: usize, total: usize) -> MainView {
    let mut view = MainView::new("main".to_string());
    view.append_commits(
        (0..loaded)
            .map(|i| make_test_commit(&format!("c{i}")))
            .collect(),
    );
    view.set_total_commits(total);
    view
}

#[test]
fn test_total_commits_handle_publishes_from_another_thread() {
    // Mirrors how the CLI hands the counter off: the view is moved into the
    // app while a background thread still holds a handle to its total.
    let mut view = MainView::new("main".to_string());
    view.append_commits(
        (0..2_500)
            .map(|i| make_test_commit(&format!("c{i}")))
            .collect(),
    );
    let handle = view.total_commits_handle();

    assert_eq!(view.load_percent(), None);

    std::thread::spawn(move || handle.store(10_000, Ordering::Relaxed))
        .join()
        .unwrap();

    assert_eq!(view.total_commits(), Some(10_000));
    assert_eq!(view.load_percent(), Some(25));
}

#[test]
fn test_load_percent_only_applies_to_a_large_streaming_history() {
    // No total counted yet: nothing to take a percentage of.
    let mut view = MainView::new("main".to_string());
    view.append_commits(
        (0..100)
            .map(|i| make_test_commit(&format!("c{i}")))
            .collect(),
    );
    assert_eq!(view.total_commits(), None);
    assert_eq!(view.load_percent(), None);

    // Total known but the history is small, so an exact count still reads well.
    let small = loading_view(100, LARGE_HISTORY_THRESHOLD - 1);
    assert_eq!(small.load_percent(), None);

    // Large history mid-stream.
    let large = loading_view(1_500, 10_000);
    assert_eq!(large.load_percent(), Some(15));

    // Streaming finished: the final count is exact and worth showing.
    let mut done = loading_view(1_500, 10_000);
    done.set_finished();
    assert_eq!(done.load_percent(), None);
}

#[test]
fn test_load_percent_is_capped_below_completion() {
    // The total is only an estimate, so it can be met or overshot while the
    // walk is still running. Progress must never claim to be complete.
    let exact = loading_view(10_000, 10_000);
    assert_eq!(exact.load_percent(), Some(99));

    let overshot = loading_view(12_000, 10_000);
    assert_eq!(overshot.load_percent(), Some(99));

    // Nothing loaded yet is a legitimate 0%.
    let empty = loading_view(0, 10_000);
    assert_eq!(empty.load_percent(), Some(0));
}

#[test]
fn test_header_reports_percentage_while_loading_large_history() {
    let view = loading_view(1_500, 10_000);
    let mut buf = Vec::new();
    view.render(&mut buf, 80, 24).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    assert!(
        rendered.contains("[main] main - 15% commits loaded"),
        "expected a percentage readout, got: {rendered}"
    );
    assert!(
        !rendered.contains("1500 commits loaded"),
        "the running commit count must not be shown alongside the percentage"
    );
}

#[test]
fn test_header_keeps_exact_count_without_a_counted_total() {
    // A counter that never reports leaves the previous behaviour intact.
    let mut view = MainView::new("main".to_string());
    view.append_commits((0..3).map(|i| make_test_commit(&format!("c{i}"))).collect());

    let mut buf = Vec::new();
    view.render(&mut buf, 80, 24).unwrap();
    let rendered = String::from_utf8_lossy(&buf);
    assert!(rendered.contains("3 commits loaded (loading...)"));

    view.set_finished();
    let mut buf = Vec::new();
    view.render(&mut buf, 80, 24).unwrap();
    let rendered = String::from_utf8_lossy(&buf);
    assert!(rendered.contains("3 commits loaded"));
    assert!(!rendered.contains("loading..."));
}

#[test]
fn test_main_view_commit_title_overflow_coloring() {
    let mut view = MainView::new("main".to_string());
    view.append_commits(vec![
        make_test_commit("First commit with short message"),
        make_test_commit("0123456789OVERFLOW_SECTION"),
    ]);
    view.set_finished();

    // Cursor is on row 0 (first commit), so row 1 (second commit) is unselected.
    let opts = crate::options::ViewOptions {
        commit_title_overflow: Some(10),
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 80, 24, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    // The overflow text should be wrapped with red ANSI escape \x1b[31m
    assert!(
        rendered.contains("\x1b[31mOVERFLOW_SECTION\x1b[0m"),
        "Expected red overflow coloring, got:\n{rendered}"
    );
}

#[test]
fn test_main_view_ref_badges_colored() {
    let mut view = MainView::new("main".to_string());
    let commit = make_test_commit("Ref badge test commit");
    let cid = commit.id;
    view.append_commits(vec![
        make_test_commit("First commit to hold cursor"),
        commit,
    ]);
    view.set_finished();

    view.set_ref_badges(&[
        RefEntry {
            full_name: "refs/heads/main".to_string(),
            name: "main".to_string(),
            commit_id: cid,
            kind: RefKind::LocalBranch,
            summary: "Summary".to_string(),
            author_name: "Author".to_string(),
            author_time_secs: 1_000_000,
        },
        RefEntry {
            full_name: "refs/tags/v1.0".to_string(),
            name: "v1.0".to_string(),
            commit_id: cid,
            kind: RefKind::Tag,
            summary: "Summary".to_string(),
            author_name: "Author".to_string(),
            author_time_secs: 1_000_000,
        },
    ]);

    let opts = crate::options::ViewOptions::default();
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 80, 24, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    // [main] should be Green (\x1b[32m) and <v1.0> should be Yellow (\x1b[33m)
    assert!(
        rendered.contains("\x1b[32m[main]\x1b[0m"),
        "Expected green badge, got:\n{rendered}"
    );
    assert!(
        rendered.contains("\x1b[33m<v1.0>\x1b[0m"),
        "Expected yellow badge, got:\n{rendered}"
    );
}

fn oid_with_prefix(b0: u8, b1: u8) -> ObjectId {
    let mut raw = [0u8; 20];
    raw[0] = b0;
    raw[1] = b1;
    ObjectId::from_bytes_or_panic(&raw)
}

#[test]
fn test_p1_author_hash_determinism_and_color_overrides() {
    // FNV-1a case-insensitive stability
    assert_eq!(
        fnv1a_author_hash("Alice Developer"),
        fnv1a_author_hash("  alice developer ")
    );

    let mut view = MainView::new("main".to_string());
    let mut c0 = make_test_commit("First commit");
    c0.author_name = Arc::from("Alice Developer");
    let mut c1 = make_test_commit("Second commit");
    c1.author_name = Arc::from("Bob Maintainer");
    view.append_commits(vec![c0, c1]);
    view.set_finished();

    assert_eq!(view.authors.len(), 2);
    assert_eq!(view.authors[0].commit_count, 1);
    assert_eq!(view.authors[1].commit_count, 1);
    assert!(view.authors[0].hue_idx < 10);
    assert!(view.authors[1].hue_idx < 10);
}

#[test]
fn test_p2_spotlight_author_and_ancestry_lineage() {
    let mut view = MainView::new("main".to_string());
    let id_root = oid_with_prefix(0x10, 0x00);
    let id_mid = oid_with_prefix(0x20, 0x00);
    let id_side = oid_with_prefix(0x30, 0x00);

    let mut c_side = make_test_commit("Side branch commit");
    c_side.id = id_side;
    c_side.author_name = Arc::from("Bob Maintainer");

    let mut c_mid = make_test_commit("Lineage head commit");
    c_mid.id = id_mid;
    c_mid.parents = smallvec::smallvec![id_root];
    c_mid.author_name = Arc::from("Alice Developer");

    let mut c_root = make_test_commit("Root ancestor commit");
    c_root.id = id_root;
    c_root.author_name = Arc::from("Alice Developer");

    view.append_commits(vec![c_mid, c_side, c_root]);
    view.set_finished();

    // 1. Author spotlight on cursor row 0 ("Alice Developer"): matches rows 0 and 2 (2 of 3)
    let mut opts = crate::options::ViewOptions {
        main_spotlight: tigrs_core::MainSpotlight::Author,
        main_spotlight_dim_others: true,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 12, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);
    assert!(
        rendered.contains("▎"),
        "Expected spotlight gutter bar ▎, got:\n{rendered}"
    );
    assert!(
        rendered.contains("Spotlight: Alice Developer (2 of 3 loaded)"),
        "Expected author spotlight count in status bar, got:\n{rendered}"
    );
    assert!(
        rendered.contains("\x1b[2m"),
        "Expected dim SGR on non-matching row when main_spotlight_dim_others is true"
    );

    // 2. Ancestry spotlight on cursor row 0 (c_mid -> parent c_root): matches rows 0 and 2
    opts.main_spotlight = tigrs_core::MainSpotlight::Ancestry;
    buf.clear();
    view.render_with_options(&mut buf, 100, 12, &opts).unwrap();
    let rendered_anc = String::from_utf8_lossy(&buf);
    assert!(
        rendered_anc.contains("Spotlight: Ancestry (2 of 3 loaded)"),
        "Expected ancestry spotlight readout, got:\n{rendered_anc}"
    );
}

#[test]
fn test_p3_current_user_me_detection_and_mode() {
    let mut view = MainView::new("main".to_string());
    let mut c0 = make_test_commit("Cursor commit");
    c0.author_name = Arc::from("Bob Maintainer");
    let mut c1 = make_test_commit("My commit");
    c1.author_name = Arc::from("Alice Developer");
    view.append_commits(vec![c0, c1]);
    view.set_finished();
    view.set_current_user("Alice Developer", "alice@example.com");

    assert!(view.authors[1].is_me);
    assert!(!view.authors[0].is_me);

    let opts = crate::options::ViewOptions {
        main_author_color: tigrs_core::MainAuthorColor::Me,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);
    assert!(
        rendered.contains("● Alice Develop"),
        "Expected ● marker prefix for current user author, got:\n{rendered}"
    );
}

#[test]
fn test_p4_colored_cursor_row_preserves_foreground_hues() {
    let mut view = MainView::new("main".to_string());
    let mut c0 = make_test_commit("Selected commit on Mocha theme");
    c0.author_name = Arc::from("Alice Developer");
    view.append_commits(vec![c0]);
    view.set_finished();

    let opts = crate::options::ViewOptions {
        ui_theme: tigrs_core::UiThemeId::CatppuccinMocha,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    // Cursor row in CatppuccinMocha uses surface1 background (48;2;69;71;90)
    // and switches foreground colors mid-row without resetting background before EOL.
    assert!(
        rendered.contains("48;2;69;71;90"),
        "Expected Mocha cursor surface1 background SGR, got:\n{rendered}"
    );
    let mut term = crate::headless::HeadlessTerminal::new(100, 10);
    term.write_all(&buf).unwrap();
    for x in 0..100 {
        assert_eq!(
            term.cell(x, 1).unwrap().bg,
            Some(Color::Rgb(69, 71, 90)),
            "Cursor row col {x} lost Mocha surface1 background"
        );
    }
}

#[test]
fn test_p5_p6_reachability_dimming_and_push_status_indicator() {
    let mut view = MainView::new("main".to_string());
    let id_head = oid_with_prefix(0xAA, 0x01);
    let id_upstream = oid_with_prefix(0xBB, 0x02);
    let id_unreachable = oid_with_prefix(0xCC, 0x03);

    let mut c_head = make_test_commit("Local unpushed commit");
    c_head.id = id_head;
    c_head.parents = smallvec::smallvec![id_upstream];

    let mut c_upstream = make_test_commit("Shared upstream commit");
    c_upstream.id = id_upstream;

    let mut c_unreach = make_test_commit("Dangling tag commit");
    c_unreach.id = id_unreachable;

    view.append_commits(vec![c_head, c_upstream, c_unreach]);
    view.set_finished();
    view.set_head_and_upstream(Some(id_head), Some(id_upstream));

    // Commit 0 (id_head) is reachable from HEAD and unpushed (not reachable from upstream)
    assert_ne!(view.highlight_meta[0].flags & FLAG_REACHABLE_FROM_HEAD, 0);
    assert_ne!(view.highlight_meta[0].flags & FLAG_UNPUSHED, 0);

    // Commit 1 (id_upstream) is reachable from both HEAD and upstream (pushed)
    assert_ne!(view.highlight_meta[1].flags & FLAG_REACHABLE_FROM_HEAD, 0);
    assert_eq!(view.highlight_meta[1].flags & FLAG_UNPUSHED, 0);

    // Commit 2 (id_unreachable) is not reachable from HEAD
    assert_eq!(view.highlight_meta[2].flags & FLAG_REACHABLE_FROM_HEAD, 0);

    // Move cursor to row 1 so row 0 (unpushed) and row 2 (unreachable) render unselected
    view.set_cursor(1, 10);
    let opts = crate::options::ViewOptions {
        commit_id: true,
        main_push_status: true,
        main_dim_unreachable: true,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    assert!(
        rendered.contains("↑aa01"),
        "Expected ↑ push-status prefix on unpushed commit SHA, got:\n{rendered}"
    );
}

#[test]
fn test_p7_relative_date_heatmap_buckets() {
    let now = 2_000_000_000;
    assert_eq!(date_heat_bucket(now - 1800, now), 0); // < 1 hour
    assert_eq!(date_heat_bucket(now - 36_000, now), 1); // < 24 hours
    assert_eq!(date_heat_bucket(now - 3 * 86_400, now), 2); // < 7 days
    assert_eq!(date_heat_bucket(now - 15 * 86_400, now), 3); // < 30 days
    assert_eq!(date_heat_bucket(now - 120 * 86_400, now), 4); // < 1 year
    assert_eq!(date_heat_bucket(now - 400 * 86_400, now), 5); // >= 1 year
}

#[test]
fn test_p8_colocated_ref_badge_deduplication() {
    let mut view = MainView::new("main".to_string());
    let c0 = make_test_commit("Cursor commit");
    let mut c1 = make_test_commit("Synced branch commit");
    c1.id = oid_with_prefix(0x42, 0x42);
    let cid = c1.id;
    view.append_commits(vec![c0, c1]);
    view.set_finished();

    view.set_ref_badges(&[
        RefEntry {
            full_name: "refs/heads/main".to_string(),
            name: "main".to_string(),
            commit_id: cid,
            kind: RefKind::LocalBranch,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
        RefEntry {
            full_name: "refs/remotes/origin/main".to_string(),
            name: "origin/main".to_string(),
            commit_id: cid,
            kind: RefKind::RemoteBranch,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
    ]);

    let opts = crate::options::ViewOptions::default();
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let rendered = String::from_utf8_lossy(&buf);

    assert!(
        rendered.contains("[main ⇄ origin]"),
        "Expected merged co-located ref badge [main ⇄ origin], got:\n{rendered}"
    );
    assert!(
        !rendered.contains("{origin/main}"),
        "Expected redundant remote badge {{origin/main}} to be deduplicated, got:\n{rendered}"
    );
}

#[test]
fn test_p9_p11_subject_semantic_rules_and_merge_dimming() {
    assert_eq!(
        classify_subject("fixup! fix parser", false),
        (SubjectRuleKind::FixupSquash, false)
    );
    assert_eq!(
        classify_subject("Revert \"feat: old\"", false),
        (SubjectRuleKind::Revert, false)
    );
    assert_eq!(
        classify_subject("WIP: half baked", false),
        (SubjectRuleKind::Wip, false)
    );
    assert_eq!(
        classify_subject("feat(api)!: breaking", false),
        (SubjectRuleKind::BreakingConventional, false)
    );

    let mut view = MainView::new("main".to_string());
    let c0 = make_test_commit("Cursor commit");
    let c_fixup = make_test_commit("fixup! address review feedback (#42)");
    let mut c_merge = make_test_commit("Merge branch 'feature' into main");
    c_merge.parents = smallvec::smallvec![oid_with_prefix(0x01, 0x01), oid_with_prefix(0x02, 0x02)];
    view.append_commits(vec![c0, c_fixup, c_merge]);
    view.set_finished();

    let opts = crate::options::ViewOptions {
        main_subject_rules: true,
        main_dim_merges: true,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let mut term = crate::headless::HeadlessTerminal::new(100, 10);
    term.write_all(&buf).unwrap();

    // Issue reference (#42) is underlined & cyan
    let (hash_x, hash_y) = term.find_text("#42").expect("find #42 token");
    for dx in 0..3 {
        let cell = term.cell(hash_x + dx, hash_y).unwrap();
        assert!(
            cell.attrs.contains(CellAttrs::UNDERLINE),
            "Expected underlined issue token #42 at col {}",
            hash_x + dx
        );
        assert_eq!(cell.fg, Some(Color::Cyan));
    }
    assert!(
        !term
            .cell(hash_x + 3, hash_y)
            .unwrap()
            .attrs
            .contains(CellAttrs::UNDERLINE),
        "Closing ')' after #42 must not stay underlined"
    );
    // Merge commit is dimmed
    let (merge_x, merge_y) = term.find_text("Merge branch").expect("find Merge branch");
    assert!(
        term.cell(merge_x, merge_y)
            .unwrap()
            .attrs
            .contains(CellAttrs::DIM),
        "Expected dimmed merge commit subject"
    );
}

#[test]
fn test_p10_unique_sha_prefix_bolding_and_monochrome_fallback() {
    let mut view = MainView::new("main".to_string());
    let mut c0 = make_test_commit("Cursor commit");
    c0.id = ObjectId::from_bytes_or_panic(&[
        0xAB, 0xCD, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    let mut c1 = make_test_commit("Colliding prefix commit");
    c1.id = ObjectId::from_bytes_or_panic(&[
        0xAB, 0xCD, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    view.append_commits(vec![c0, c1]);
    view.set_finished();

    // Both start with "abcd", differing at 5th hex digit ('1' vs '2') -> unique prefix length = 5
    assert_eq!(view.unique_prefix_len(&view.commits[1].id), 5);

    let mut opts = crate::options::ViewOptions {
        commit_id: true,
        main_unique_prefix: true,
        ..Default::default()
    };
    let mut buf = Vec::new();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let mut term = crate::headless::HeadlessTerminal::new(100, 10);
    term.write_all(&buf).unwrap();
    let (sha_x, sha_y) = term
        .find_text("abcd200")
        .expect("find colliding SHA abcd200");
    for dx in 0..5 {
        let cell = term.cell(sha_x + dx, sha_y).unwrap();
        assert!(
            cell.attrs.contains(CellAttrs::BOLD) && !cell.attrs.contains(CellAttrs::DIM),
            "Unique SHA prefix char {dx} must be BOLD and not DIM"
        );
    }
    for dx in 5..7 {
        let cell = term.cell(sha_x + dx, sha_y).unwrap();
        assert!(
            cell.attrs.contains(CellAttrs::DIM) && !cell.attrs.contains(CellAttrs::BOLD),
            "Non-unique SHA suffix char {dx} must be DIM and not BOLD"
        );
    }

    // Monochrome fallback (no_color = true): zero SGR color escapes (only reverse video \x1b[7m on cursor row)
    opts.no_color = true;
    buf.clear();
    view.render_with_options(&mut buf, 100, 10, &opts).unwrap();
    let rendered_mono = String::from_utf8_lossy(&buf);
    assert!(
        !rendered_mono.contains("\x1b[38;2;") && !rendered_mono.contains("\x1b[32m"),
        "Expected zero color SGR codes when no_color is enabled, got:\n{rendered_mono}"
    );
}

#[test]
fn test_selected_row_full_width_highlight_with_spotlight_and_current_user() {
    let mut view = MainView::new("main".to_string());
    view.set_current_user("Alice Developer", "alice@example.com");
    let mut c0 = make_test_commit("feat: selected commit with spotlight #42 and long subject");
    c0.id = oid_with_prefix(0xAA, 0x01);
    c0.author_name = Arc::from("Alice Developer");
    let mut c1 = make_test_commit("fix: second commit");
    c1.id = oid_with_prefix(0xBB, 0x02);
    c1.author_name = Arc::from("Bob Reviewer");
    c0.parents = smallvec::smallvec![c1.id];
    view.append_commits(vec![c0.clone(), c1.clone()]);
    view.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 2)]);

    // Attach ref badges and mark c0 as unpushed (upstream at c1) so all inline SGR spans
    // (ref badge, unpushed arrow, spotlight gutter, current-user marker, subject rule,
    // #42 issue token, and commit_title_overflow) are active on the selected row.
    view.set_ref_badges(&[
        RefEntry {
            name: "main".to_string(),
            full_name: "refs/heads/main".to_string(),
            commit_id: c0.id,
            kind: RefKind::LocalBranch,
            author_name: "Alice Developer".to_string(),
            author_time_secs: 1_700_000_000,
            summary: "feat".to_string(),
        },
        RefEntry {
            name: "v1.0".to_string(),
            full_name: "refs/tags/v1.0".to_string(),
            commit_id: c0.id,
            kind: RefKind::Tag,
            author_name: "Alice Developer".to_string(),
            author_time_secs: 1_700_000_000,
            summary: "feat".to_string(),
        },
    ]);
    view.set_head_and_upstream(Some(c0.id), Some(c1.id));
    view.set_finished();

    // Test both row 0 (MainRow::Changes) and row 1 (MainRow::Commit(0) with all inline spans)
    for selected_row in [0_usize, 1_usize] {
        view.set_cursor(selected_row, 10);
        let term_y = selected_row + 1;

        for spotlight in [
            tigrs_core::MainSpotlight::Author,
            tigrs_core::MainSpotlight::Ancestry,
            tigrs_core::MainSpotlight::Off,
        ] {
            // 1. Default theme (reverse-video cursor highlight): every column 0..100 must be REVERSE
            let opts = crate::options::ViewOptions {
                main_spotlight: spotlight,
                commit_id: true,
                commit_title_overflow: Some(10),
                ..Default::default()
            };
            let mut term = crate::headless::HeadlessTerminal::new(100, 10);
            view.render_with_options(&mut term, 100, 10, &opts).unwrap();
            for x in 0..100 {
                let cell = term.cell(x, term_y).expect("cell on selected row");
                assert!(
                    cell.attrs.contains(crate::headless::CellAttrs::REVERSE),
                    "Selected row {selected_row} lost REVERSE highlight at column {x} (ch={:?}) with spotlight={spotlight:?}",
                    cell.ch
                );
            }

            // 2. Named theme (background-colored cursor bar): every column 0..100 must retain cursor_row.bg
            let themed_opts = crate::options::ViewOptions {
                main_spotlight: spotlight,
                commit_id: true,
                commit_title_overflow: Some(10),
                ui_theme: tigrs_core::UiThemeId::Dracula,
                ..Default::default()
            };
            let expected_bg = themed_opts.ui_palette().cursor_row.bg;
            assert!(expected_bg.is_some());
            let mut themed_term = crate::headless::HeadlessTerminal::new(100, 10);
            view.render_with_options(&mut themed_term, 100, 10, &themed_opts)
                .unwrap();
            for x in 0..100 {
                let cell = themed_term.cell(x, term_y).expect("cell on selected row");
                assert_eq!(
                    cell.bg, expected_bg,
                    "Selected row {selected_row} lost cursor_row.bg at column {x} (ch={:?}) with spotlight={spotlight:?}",
                    cell.ch
                );
            }
        }
    }
}

#[test]
fn test_unique_prefix_len_o1_prefix16_buckets_and_collisions() {
    let mut view = MainView::new("main".to_string());
    let mut c0 = make_test_commit("first commit");
    c0.id = ObjectId::from_hex(b"abcde10123456789abcdef0123456789abcdef01").unwrap();
    let mut c1 = make_test_commit("colliding 5-char prefix commit");
    c1.id = ObjectId::from_hex(b"abcde29999999999abcdef0123456789abcdef01").unwrap();
    let mut c2 = make_test_commit("distinct bucket commit");
    c2.id = ObjectId::from_hex(b"123456789abcdef0123456789abcdef012345678").unwrap();
    view.append_commits(vec![c0.clone(), c1.clone(), c2.clone()]);

    // c0 and c1 share "abcde" (5 hex nibbles), so unique_prefix_len must expand to 6
    assert_eq!(view.unique_prefix_len(&c0.id), 6);
    assert_eq!(view.unique_prefix_len(&c1.id), 6);
    // c2 has no collision in its 16-bit bucket, so it uses the minimum 4-nibble unique prefix
    assert_eq!(view.unique_prefix_len(&c2.id), 4);

    // Appending a 3rd commit in the same 0xABCD bucket that shares 6 hex nibbles with c0
    // ("abcde1") must expand both c0 and c3 to the maximum 7-nibble display prefix.
    let mut c3 = make_test_commit("colliding 6-char prefix commit");
    c3.id = ObjectId::from_hex(b"abcde1f123456789abcdef0123456789abcdef01").unwrap();
    view.append_commits(vec![c3.clone()]);
    assert_eq!(view.unique_prefix_len(&c0.id), 7);
    assert_eq!(view.unique_prefix_len(&c3.id), 7);
    assert_eq!(view.unique_prefix_len(&c1.id), 6);
}

#[test]
fn test_revert_subject_with_multibyte_leading_unicode_whitespace_does_not_panic() {
    let mut view = MainView::new("main".to_string());
    let c1 = make_test_commit("  \u{3000}\u{3000}Revert \"something\" #42");
    let c2 = make_test_commit("\u{3000}revert: undo previous change");
    view.append_commits(vec![c1, c2]);
    view.set_finished();

    let opts = crate::options::ViewOptions {
        main_subject_rules: true,
        ..Default::default()
    };
    let mut out = Vec::new();
    view.render_with_options(&mut out, 80, 24, &opts)
        .expect("render with multibyte leading whitespace before Revert");
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("Revert \"something\""));
    assert!(rendered.contains("revert:"));
    assert!(rendered.contains("undo previous change"));
}

#[test]
fn test_subject_wide_char_clip_never_splices_issue_or_conventional_suffix() {
    let mut grid = crate::canvas::ScreenGrid::new(20, 2);
    let mut table = crate::canvas::GraphemeTable::new();
    let opts = crate::options::ViewOptions {
        main_subject_rules: true,
        ui_theme: tigrs_core::UiThemeId::Dracula,
        ..Default::default()
    };
    let palette = opts.ui_palette();
    let base_style = Style::default();
    let issue_style = Style::fg(Color::Cyan).add_attrs(CellAttrs::UNDERLINE);

    {
        let mut canvas = Canvas::new(&mut grid, &mut table);
        // 1. CJK prefix clipped at 7 cols ("修复内" = 6 cols) must NOT splice '#' from "#42"
        paint_subject_with_issue_tokens(
            &mut canvas,
            0,
            0,
            "修复内核内存分配器 #42",
            7,
            true,
            base_style,
            issue_style,
        );
        // 2. Conventional commit with CJK scope clipped at 8 cols ("feat(日" = 7 cols) must NOT splice "fix"
        let meta = CommitHighlightMeta {
            author_id: 0,
            subject_kind: SubjectRuleKind::Conventional,
            flags: 0,
        };
        MainView::paint_styled_subject(
            &mut canvas,
            0,
            1,
            "feat(日本語):fix",
            8,
            &opts,
            &palette,
            None,
            meta,
            base_style,
            false,
            true,
            false,
            false,
        );
    }

    assert_eq!(
        grid.cell(6, 0).unwrap().ch,
        ' ',
        "'#' from #42 must not splice into col 6 after wide-char clip"
    );
    assert_eq!(
        grid.cell(7, 1).unwrap().ch,
        ' ',
        "'f' from ':fix' must not splice into col 7 after wide-char clip"
    );
}

#[test]
fn test_phase5c_set_current_user_and_u32_author_id() {
    assert_eq!(std::mem::size_of::<CommitHighlightMeta>(), 8);

    let mut view = MainView::new("main".to_string());
    // Intern > u16::MAX distinct authors so author_id must exceed 65_535 without wrapping.
    let total_authors: usize = usize::from(u16::MAX) + 5;
    let mut batch = Vec::with_capacity(total_authors);
    for i in 0..total_authors {
        let mut oid_bytes = [0u8; 20];
        let b = (i as u32 + 1).to_be_bytes();
        oid_bytes[..4].copy_from_slice(&b);
        batch.push(CommitSummary {
            id: ObjectId::from_bytes_or_panic(&oid_bytes),
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from(format!("Author {i}")),
            author_time_secs: 1_700_000_000 + i as i64,
            summary: Box::from("commit"),
        });
    }
    view.append_commits(batch);

    let high_idx = usize::from(u16::MAX) + 3;
    let high_meta = view.highlight_meta(high_idx).expect("high meta");
    assert_eq!(high_meta.author_id, high_idx as u32);
    assert_eq!(
        view.author_entry(high_meta.author_id)
            .map(|e| e.name.as_ref()),
        Some(format!("Author {high_idx}").as_str())
    );
    assert_eq!(high_meta.flags & FLAG_IS_ME, 0);

    // Updating current user marks the high-ID author in O(A + C) and clears prior matches on change.
    view.set_current_user(format!("Author {high_idx}"), "high@example.com");
    assert_ne!(view.highlight_meta(high_idx).unwrap().flags & FLAG_IS_ME, 0);
    assert_eq!(view.highlight_meta(0).unwrap().flags & FLAG_IS_ME, 0);

    view.set_current_user("Author 0", "zero@example.com");
    assert_eq!(view.highlight_meta(high_idx).unwrap().flags & FLAG_IS_ME, 0);
    assert_ne!(view.highlight_meta(0).unwrap().flags & FLAG_IS_ME, 0);
}

#[test]
fn test_phase5c_ancestry_lineage_borrows_cache_without_cloning() {
    let mut view = MainView::new("main".to_string());
    let oid1 = ObjectId::from_bytes_or_panic(&[0x01; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0x02; 20]);
    let oid3 = ObjectId::from_bytes_or_panic(&[0x03; 20]);
    view.append_commits(vec![
        CommitSummary {
            id: oid3,
            parents: tigrs_git::ParentIds::from_slice(&[oid2]),
            author_name: Arc::from("Alice"),
            author_time_secs: 300,
            summary: Box::from("tip"),
        },
        CommitSummary {
            id: oid2,
            parents: tigrs_git::ParentIds::from_slice(&[oid1]),
            author_name: Arc::from("Bob"),
            author_time_secs: 200,
            summary: Box::from("mid"),
        },
        CommitSummary {
            id: oid1,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Alice"),
            author_time_secs: 100,
            summary: Box::from("root"),
        },
    ]);

    let first_ptr = {
        let first = view.ancestry_lineage_set(1);
        assert_eq!(first.len(), 3);
        std::ptr::from_ref(&*first)
    };
    let second = view.ancestry_lineage_set(1);
    let second_ptr = std::ptr::from_ref(&*second);
    assert_eq!(
        first_ptr, second_ptr,
        "repeated ancestry lookups for the same cursor must borrow the cached HashSet in place"
    );
}

#[test]
fn test_round22_custom_subject_rules_regex_attrs_and_reload_upstream_pending() {
    use crate::canvas::{Canvas, CellAttrs, Color, GraphemeTable, ScreenGrid, Style};
    use crate::options::{MainSubjectRuleConfig, ViewOptions};

    // 1. UI P0-3: `[[main.subject-rules]]` compiles real regexes (e.g. `^SECURITY:`), applies
    //    `italic` and `underline` alongside `bold`/`fg`, and skips invalid regexes safely.
    let opts = ViewOptions {
        custom_subject_rules: vec![
            MainSubjectRuleConfig {
                pattern: "[unclosed".to_string(),
                fg: "yellow".to_string(),
                bold: true,
                dim: false,
                italic: false,
                underline: false,
            },
            MainSubjectRuleConfig {
                pattern: "^SECURITY:".to_string(),
                fg: "red".to_string(),
                bold: true,
                dim: false,
                italic: true,
                underline: true,
            },
        ],
        ..Default::default()
    };
    let palette = opts.ui_palette();
    let compiled = opts.compiled_subject_rules();
    assert_eq!(
        compiled.len(),
        1,
        "invalid regex must be skipped while valid regex compiles"
    );
    let mut grid = ScreenGrid::new(40, 4);
    let mut table = GraphemeTable::new();
    let base_style = Style::default();
    let meta = CommitHighlightMeta::default();
    {
        let mut canvas = Canvas::new(&mut grid, &mut table);
        MainView::paint_styled_subject(
            &mut canvas,
            0,
            0,
            "SECURITY: patch CVE",
            40,
            &opts,
            &palette,
            Some(&compiled),
            meta,
            base_style,
            true,
            false,
            false,
            false,
        );
        MainView::paint_styled_subject(
            &mut canvas,
            0,
            1,
            "note about SECURITY: not anchored",
            40,
            &opts,
            &palette,
            Some(&compiled),
            meta,
            base_style,
            true,
            false,
            false,
            false,
        );
    }
    let matched_cell = grid.cell(0, 0).expect("row 0 col 0");
    assert_eq!(matched_cell.ch, 'S');
    assert_eq!(matched_cell.fg, Some(Color::Red));
    assert!(matched_cell.attrs.contains(CellAttrs::BOLD));
    assert!(matched_cell.attrs.contains(CellAttrs::ITALIC));
    assert!(matched_cell.attrs.contains(CellAttrs::UNDERLINE));

    let unmatched_cell = grid.cell(0, 1).expect("row 1 col 0");
    assert_eq!(unmatched_cell.ch, 'n');
    assert!(!unmatched_cell.attrs.contains(CellAttrs::ITALIC));
    assert!(!unmatched_cell.attrs.contains(CellAttrs::UNDERLINE));
    assert_ne!(unmatched_cell.fg, Some(Color::Red));

    // 2. UI P1-1: `clear_for_reload()` with a retained `upstream_commit_id` must defer
    //    `FLAG_UNPUSHED` across streaming batches until `upstream_commit_id` actually arrives.
    let oid_head = ObjectId::from_bytes_or_panic(&[0x11; 20]);
    let oid_mid = ObjectId::from_bytes_or_panic(&[0x22; 20]);
    let oid_up = ObjectId::from_bytes_or_panic(&[0x33; 20]);
    let mk_commit = |id: ObjectId, parents: &[ObjectId], msg: &str| CommitSummary {
        id,
        parents: tigrs_git::ParentIds::from_slice(parents),
        author_name: Arc::from("Alice"),
        author_time_secs: 100,
        summary: Box::from(msg),
    };
    let mut view = MainView::new("main".to_string());
    view.set_head_and_upstream(Some(oid_head), Some(oid_up));
    view.clear_for_reload();

    // Batch 1 and Batch 2 arrive before `oid_up` is in view: neither may flash `FLAG_UNPUSHED`.
    view.append_commits(vec![mk_commit(oid_head, &[oid_mid], "head")]);
    assert_eq!(
        view.highlight_meta(0).unwrap().flags & FLAG_UNPUSHED,
        0,
        "Batch 1 must not flash false FLAG_UNPUSHED before upstream commit streams in"
    );
    view.append_commits(vec![mk_commit(oid_mid, &[oid_up], "mid")]);
    assert_eq!(
        view.highlight_meta(1).unwrap().flags & FLAG_UNPUSHED,
        0,
        "Batch 2 must not flash false FLAG_UNPUSHED before upstream commit streams in"
    );

    // Batch 3 delivers `oid_up`: BFS recomputes and marks `oid_head` + `oid_mid` unpushed, NOT `oid_up`.
    view.append_commits(vec![mk_commit(oid_up, &[], "upstream")]);
    assert_ne!(view.highlight_meta(0).unwrap().flags & FLAG_UNPUSHED, 0);
    assert_ne!(view.highlight_meta(1).unwrap().flags & FLAG_UNPUSHED, 0);
    assert_eq!(view.highlight_meta(2).unwrap().flags & FLAG_UNPUSHED, 0);
}

#[test]
fn test_main_view_ref_names_other_kind_author_colors_ascii_and_off_formats() {
    use crate::options::{AuthorFormat, DateFormat, ViewOptions};
    use tigrs_git::{RefEntry, RefKind};

    let oid1 = ObjectId::from_bytes_or_panic(&[0x41; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0x42; 20]);
    let mut view = MainView::new("main".to_string());
    view.set_ref_badges(&[
        RefEntry {
            name: "main".to_string(),
            full_name: "refs/heads/main".to_string(),
            kind: RefKind::LocalBranch,
            commit_id: oid1,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
        RefEntry {
            name: "origin/main".to_string(),
            full_name: "refs/remotes/origin/main".to_string(),
            kind: RefKind::RemoteBranch,
            commit_id: oid1,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
        RefEntry {
            name: "notes/commits".to_string(),
            full_name: "refs/notes/commits".to_string(),
            kind: RefKind::Other,
            commit_id: oid2,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
    ]);
    let ref_map = view.ref_names_by_commit();
    assert!(ref_map.get(&oid1).unwrap().iter().any(|n| n == "main"));
    assert!(
        ref_map
            .get(&oid1)
            .unwrap()
            .iter()
            .any(|n| n == "origin/main")
    );
    assert!(
        ref_map
            .get(&oid2)
            .unwrap()
            .iter()
            .any(|n| n == "notes/commits")
    );

    view.set_head_and_upstream(Some(oid1), Some(oid2));
    view.append_commits(vec![
        CommitSummary {
            id: oid1,
            parents: tigrs_git::ParentIds::from_slice(&[oid2]),
            author_name: Arc::from("Alice Bot"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("feat: test custom author color and ascii"),
        },
        CommitSummary {
            id: oid2,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Bob"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("chore: initial"),
        },
    ]);
    view.set_finished();

    let mut opts = ViewOptions {
        date_format: DateFormat::Off,
        author_format: AuthorFormat::Off,
        line_graphics: tigrs_core::LineGraphics::Ascii,
        main_push_status: true,
        ..Default::default()
    };
    opts.author_colors
        .insert("alice".to_string(), "yellow bold".to_string());
    let mut term = crate::headless::HeadlessTerminal::new(100, 8);
    view.render_with_options(&mut term, 100, 8, &opts).unwrap();
    let row1 = term.line_text(1);
    assert!(
        row1.contains("feat: test custom author color"),
        "row1: {row1:?}"
    );

    // Also render with AuthorFormat::Full so resolve_author_color custom override executes
    opts.author_format = AuthorFormat::Full;
    opts.main_author_color = tigrs_core::MainAuthorColor::Hash;
    term.clear();
    view.render_with_options(&mut term, 100, 8, &opts).unwrap();
    assert!(term.line_text(1).contains("Alice Bot"));
}

#[test]
fn test_round1_d5_d22_d23_d24_relative_time_unpushed_sha_changes_scroll_and_initial_line() {
    use crate::options::{AuthorFormat, DateFormat, ViewOptions};

    let oid1 = ObjectId::from_bytes_or_panic(&[0x11; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[0x22; 20]);
    let mut view = MainView::new("main".to_string());

    // D5: `clear_for_reload()` refreshes `now_secs` so relative timestamps never stay frozen.
    view.now_secs = 100;
    view.clear_for_reload();
    assert!(
        view.now_secs > 1_000_000_000,
        "clear_for_reload must refresh now_secs"
    );

    // D22: With `show_id = true` and `main_push_status = true`, `↑` + 7-char SHA must keep a
    // trailing space before the Date column.
    view.set_head_and_upstream(Some(oid1), Some(oid2));
    view.append_commits(vec![
        CommitSummary {
            id: oid1,
            parents: tigrs_git::ParentIds::from_slice(&[oid2]),
            author_name: Arc::from("Alice"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("unpushed commit"),
        },
        CommitSummary {
            id: oid2,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Alice"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("pushed commit"),
        },
    ]);
    view.set_finished();
    let opts = ViewOptions {
        commit_id: true,
        main_push_status: true,
        date_format: DateFormat::Short,
        author_format: AuthorFormat::Off,
        ..Default::default()
    };
    let mut term = crate::headless::HeadlessTerminal::new(80, 6);
    view.render_with_options(&mut term, 80, 6, &opts).unwrap();
    let row1 = term.line_text(1);
    assert!(
        row1.contains("↑1111111 2023-"),
        "unpushed SHA must have separating space before date column, got: {row1:?}"
    );

    // D23: Vanished Changes row (`Unstaged` replaced by `Staged` + `Untracked`) must clamp scroll
    // instead of adding `new_cursor - old_cursor` and scrolling surviving changes rows off top.
    let mut mv_changes = MainView::new("main".to_string());
    mv_changes.append_commits(
        (0..10)
            .map(|i| CommitSummary {
                id: ObjectId::from_bytes_or_panic(&[i as u8 + 1; 20]),
                parents: tigrs_git::ParentIds::new(),
                author_name: Arc::from("Alice"),
                author_time_secs: 1_700_000_000,
                summary: Box::from(format!("commit {i}")),
            })
            .collect(),
    );
    mv_changes.set_finished();
    mv_changes.set_changes_preserving_selection(
        vec![ChangesRow {
            kind: ChangesKind::Unstaged,
            file_count: 1,
        }],
        false,
    );
    mv_changes.set_cursor(0, 5);
    assert_eq!(mv_changes.scroll_offset(), 0);
    // Unstaged vanishes while Staged + Untracked appear; cursor falls through to first commit (2),
    // scroll_offset must stay 0 so Staged (0) and Untracked (1) stay visible.
    mv_changes.set_changes_preserving_selection(
        vec![
            ChangesRow {
                kind: ChangesKind::Staged,
                file_count: 1,
            },
            ChangesRow {
                kind: ChangesKind::Untracked,
                file_count: 1,
            },
        ],
        false,
    );
    assert_eq!(mv_changes.cursor_index(), 2);
    assert_eq!(mv_changes.scroll_offset(), 0);

    // D24: `set_initial_target_line_with_height` scrolls viewport so target row is visible on
    // short panes (`visible_height == 5`).
    let mut mv_init = MainView::new("main".to_string());
    mv_init.set_initial_target_line_with_height(15, 5);
    mv_init.append_commits(
        (0..20)
            .map(|i| CommitSummary {
                id: ObjectId::from_bytes_or_panic(&[i as u8 + 10; 20]),
                parents: tigrs_git::ParentIds::new(),
                author_name: Arc::from("Alice"),
                author_time_secs: 1_700_000_000,
                summary: Box::from(format!("commit {i}")),
            })
            .collect(),
    );
    mv_init.set_finished();
    assert_eq!(mv_init.cursor_index(), 15);
    assert!(mv_init.cursor_index() >= mv_init.scroll_offset());
    assert!(mv_init.cursor_index() < mv_init.scroll_offset() + 5);
}

#[test]
fn test_round3_changes_row_does_not_inherit_first_commit_author_color() {
    use crate::canvas::{Canvas, GraphemeTable, RenderContext, ScreenGrid};
    use crate::options::{AuthorFormat, DateFormat, ViewOptions};

    let render_changes_author_fg =
        |first_commit_author: &str, mode: tigrs_core::MainAuthorColor| {
            let mut view = MainView::new("main".to_string());
            view.set_current_user("Alice", "alice@example.com");
            view.set_changes(vec![ChangesRow {
                kind: ChangesKind::Unstaged,
                file_count: 1,
            }]);
            view.append_commits(vec![CommitSummary {
                id: ObjectId::from_bytes_or_panic(&[0x44; 20]),
                parents: tigrs_git::ParentIds::new(),
                author_name: Arc::from(first_commit_author),
                author_time_secs: 1_700_000_000,
                summary: Box::from("first commit"),
            }]);
            view.set_finished();
            // Put cursor on row 1 (the commit) so row 0 ("Not Committed Yet") renders unfocused with its real author color.
            view.set_cursor(1, 10);

            let opts = ViewOptions {
                date_format: DateFormat::Off,
                author_format: AuthorFormat::Full,
                main_author_color: mode,
                ..Default::default()
            };
            let caps = crate::term_cap::TerminalCapabilities::default();
            let palette = opts.ui_palette();
            let theme = crate::diff::theme::DiffTheme::from_options(&opts, &caps);
            let ctx = RenderContext {
                options: &opts,
                palette: &palette,
                diff_theme: &theme,
                caps: &caps,
                is_active_pane: true,
            };
            let mut grid = ScreenGrid::new(90, 6);
            let mut graphemes = GraphemeTable::new();
            {
                let mut canvas = Canvas::new(&mut grid, &mut graphemes);
                view.render_to_canvas(&mut canvas, &ctx);
            }
            // Row 1 on screen is document row 0 ("Not Committed Yet").
            let row = grid.row(1).expect("row 1");
            let n_pos = row
                .iter()
                .position(|c| c.ch == 'N')
                .expect("find 'Not Committed Yet'");
            (row[n_pos].fg, row[n_pos].attrs, Some(palette.author_fg))
        };

    for mode in [
        tigrs_core::MainAuthorColor::Me,
        tigrs_core::MainAuthorColor::Hash,
    ] {
        let (fg_when_alice_head, attrs_alice, neutral_fg) = render_changes_author_fg("Alice", mode);
        let (fg_when_bob_head, attrs_bob, _) = render_changes_author_fg("Bob", mode);
        assert_eq!(
            fg_when_alice_head, fg_when_bob_head,
            "Not Committed Yet author color must not depend on commits[0]'s author (mode={mode:?})"
        );
        assert_eq!(
            attrs_alice, attrs_bob,
            "Not Committed Yet author attrs must not depend on commits[0]'s author (mode={mode:?})"
        );
        if mode == tigrs_core::MainAuthorColor::Me {
            assert_ne!(
                fg_when_alice_head, neutral_fg,
                "Not Committed Yet must not inherit commits[0]'s author_me highlight color"
            );
            assert!(
                !attrs_alice.contains(crate::canvas::CellAttrs::BOLD),
                "Not Committed Yet must not be bolded as current user"
            );
        }
    }
}
