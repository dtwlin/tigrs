// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Production maintenance regression tests for `tigrs-ui`
//! (`BUG-19`..`BUG-24`, `BUG-27`..`BUG-32`, `BUG-39`).

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use tempfile::TempDir;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::{LineBuffer, MacroContext};
use tigrs_git::{
    BlameLine, BlameResult, BlobContent, CommitDiff, DiffHunk, DiffLineKind, DiffSummaryStats,
    FileChangeStatus, FileDiff, GitEngine, HunkLine, ObjectId, StatusItem, StatusReport,
    StatusSection, TreeListing,
};
use tigrs_ui::diff::align::{AlignPolicy, align_runs};
use tigrs_ui::diff::layout::{
    build_diff_document, build_diff_document_cancellable, detect_moved_blocks,
};
use tigrs_ui::highlight::{DEFAULT_SYNTAX_THEME, IncrementalHighlighter};
use tigrs_ui::view::{SelectedFileTarget, View};
use tigrs_ui::{
    AppState, BlameView, BlobView, DiffLayout, DiffLineType, DiffView, EditRefusal, GraphGlyph,
    GraphRowBuilder, GrepView, HeadlessTerminal, IgnoreSpace, LineGraphics, LogView, StatusView,
    TerminalCapabilities, TreeRow, TreeView, ViewOptions, handle_event, resolve_edit_target,
};

fn oid(byte: u8) -> ObjectId {
    let mut bytes = [0u8; 20];
    bytes[0] = byte;
    bytes[19] = byte.wrapping_add(1);
    ObjectId::from_bytes_or_panic(&bytes)
}

fn empty_commit_diff(files: Vec<FileDiff>) -> CommitDiff {
    let files_changed = files.len();
    CommitDiff {
        commit_id: oid(0x42),
        parent_ids: vec![oid(0x41)],
        author_name: Arc::from("Alice Developer"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice Developer"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Test commit"),
        body: None,
        files,
        stats: DiffSummaryStats {
            files_changed,
            insertions: 0,
            deletions: 0,
        },
        is_shallow: false,
        synthetic_kind: None,
    }
}

/// BUG-19: Commit-graph DAG drops merge first-parent edges, wastes/drops lanes at the 16-lane cap,
/// and severs active vertical/horizontal lines.
#[test]
fn bug_19_graph_merge_first_parent_and_lane_saturation() {
    // Case 1: Merge whose first parent `B` is already active in lane 0 (`C -> [B]`, `M -> [B, D]`, `D -> [A]`).
    {
        let mut graph = GraphRowBuilder::new();
        let commit_c = oid(1);
        let commit_b = oid(2);
        let commit_m = oid(3);
        let commit_d = oid(4);
        let commit_a = oid(5);
        let _row_c = graph.process_commit(commit_c, &[commit_b]);
        let row_merge = graph.process_commit(commit_m, &[commit_b, commit_d]);
        let row_parent_d = graph.process_commit(commit_d, &[commit_a]);
        assert_eq!(
            row_merge.num_lanes, 2,
            "BUG-19 Case 1: merge reusing lane 1 for secondary parent D must stay at 2 lanes"
        );
        assert_eq!(
            row_merge.glyph_at(0),
            GraphGlyph::Fork,
            "BUG-19 Case 1: lane 0 must connect via Fork to pre-existing first parent B"
        );
        assert_eq!(
            row_merge.glyph_at(1),
            GraphGlyph::Merge,
            "BUG-19 Case 1: lane 1 must display Merge node"
        );
        assert_eq!(
            row_merge.to_graph_string(LineGraphics::Utf8),
            " ├ ●",
            "BUG-19 Case 1: unexpected UTF-8 graph string for merge into lane 0"
        );
        assert_eq!(
            row_parent_d.lane_idx, 1,
            "BUG-19 Case 1: secondary parent D must inherit lane 1"
        );
    }

    // Case 2a: Pre-existing lane to the right of `lane_idx` must use `CrossMerge`, not `BranchMerge`.
    {
        let mut graph = GraphRowBuilder::new();
        let tip_merge = oid(10);
        let left_node = oid(11);
        let right_node = oid(12);
        let base_node = oid(13);
        let _ = graph.process_commit(tip_merge, &[left_node, right_node]);
        let right_cross_row = graph.process_commit(left_node, &[base_node, right_node]);
        assert_eq!(
            right_cross_row.glyph_at(1),
            GraphGlyph::CrossMerge,
            "BUG-19 Case 2a: pre-existing active lane to the right must render CrossMerge (`─┼`), not BranchMerge (`─╮`)"
        );
    }

    // Case 2b: Interior pre-existing lane between `min_merge` and `lane_idx` must render `CrossMerge`.
    {
        let mut graph = GraphRowBuilder::new();
        let root_tip = oid(20);
        let dropped_lane = oid(21);
        let middle_parent = oid(22);
        let merge_node = oid(23);
        let first_parent = oid(24);
        let second_parent = oid(25);
        let _ = graph.process_commit(root_tip, &[dropped_lane, middle_parent, merge_node]);
        let _ = graph.process_commit(dropped_lane, &[]);
        let interior_cross_row =
            graph.process_commit(merge_node, &[first_parent, second_parent, middle_parent]);
        assert_eq!(
            interior_cross_row.glyph_at(1),
            GraphGlyph::CrossMerge,
            "BUG-19 Case 2b: interior pre-existing left lane must render CrossMerge (`─┼`), not Fork (` ├`)"
        );
    }

    // Case 3: 16-lane saturation — lane 0 holds `B` and lane 15 holds `M`.
    // Feeding `M -> [B, D]` must draw the merge edge to lane 0 (`Fork`) AND retain `D` in lane 15
    // (proven by freeing lane 1 via `P1 -> []` and checking `D` still stays on lane 15).
    {
        let mut graph = GraphRowBuilder::new();
        let root_oct = oid(40);
        let lane0_parent = oid(41);
        let lane15_merge = oid(56);
        let retained_parent = oid(57);
        let base_ancestor = oid(58);
        let lane1_node = oid(42);
        let mut oct_parents = vec![lane0_parent];
        for id_byte in 42u8..=55u8 {
            oct_parents.push(oid(id_byte));
        }
        oct_parents.push(lane15_merge);
        assert_eq!(oct_parents.len(), 16);
        let _ = graph.process_commit(root_oct, &oct_parents);
        let saturated_merge_row =
            graph.process_commit(lane15_merge, &[lane0_parent, retained_parent]);
        assert_eq!(
            saturated_merge_row.glyph_at(0),
            GraphGlyph::Fork,
            "BUG-19 Case 3: saturated 16-lane merge must draw Fork into pre-existing lane 0"
        );
        let _ = graph.process_commit(lane1_node, &[]);
        let retained_row = graph.process_commit(retained_parent, &[base_ancestor]);
        assert_eq!(
            retained_row.lane_idx, 15,
            "BUG-19 Case 3: secondary parent D must be retained on lane 15 instead of dropped at 16-lane cap"
        );
    }
}

/// BUG-20: Unbounded single-line syntax highlighting stalls UI/workers and retains multi-MB buffers
/// on minified/long lines.
#[test]
fn bug_20_highlight_oversized_single_line_skipped() {
    let normal_line = "const a = 1;";
    let boundary_line = "const a = 1;".repeat(1_000); // 12,000 bytes (<= 16 KiB)
    let oversized_line = "const a = 1;".repeat(2_000); // 24,000 bytes (> 16 KiB)
    let oversized_with_nl = format!("{oversized_line}\n");

    let mut hi = IncrementalHighlighter::with_theme("bundle.min.js", DEFAULT_SYNTAX_THEME);
    assert!(
        hi.highlight_line_spans(&oversized_line).is_empty(),
        "BUG-20: oversized single line (>16 KiB) must skip syntax highlighting and return empty spans"
    );
    assert!(
        hi.highlight_line_spans(&oversized_with_nl).is_empty(),
        "BUG-20: oversized single line with trailing newline must skip syntax highlighting"
    );
    assert_eq!(
        hi.highlight_next(&oversized_line),
        oversized_line,
        "BUG-20: highlight_next must return oversized line unescaped as plain text"
    );
    assert!(
        !hi.highlight_line_spans(normal_line).is_empty(),
        "normal JS lines must still produce syntax spans after skipping an oversized line"
    );
    assert!(
        !hi.highlight_line_spans(&boundary_line).is_empty(),
        "12 KiB JS line (below 16 KiB cap) must still be highlighted"
    );
}

/// BUG-21: `detect_moved_blocks` exhibits O(N^2)-O(N^3) blowup and ignores `CancellationToken`.
#[test]
fn bug_21_detect_moved_blocks_bounded_and_cancellable() {
    // Case 1: Repetitive O(N^3) blowup — 400 identical deleted lines moved to file 1.
    let rep_del: Vec<HunkLine> = (0..400)
        .map(|_| HunkLine {
            kind: DiffLineKind::Remove,
            content: "    assert_eq!(result, expected_value);".to_string(),
            no_newline_at_eof: false,
        })
        .collect();
    let rep_add: Vec<HunkLine> = (0..400)
        .map(|_| HunkLine {
            kind: DiffLineKind::Add,
            content: "    assert_eq!(result, expected_value);".to_string(),
            no_newline_at_eof: false,
        })
        .collect();
    let diff_rep = empty_commit_diff(vec![
        FileDiff {
            path: "src/old.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 400,
                new_start: 1,
                new_len: 0,
                lines: rep_del,
                ..Default::default()
            }],
            deletions: 400,
            ..Default::default()
        },
        FileDiff {
            path: "src/new.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 0,
                new_start: 1,
                new_len: 400,
                lines: rep_add,
                ..Default::default()
            }],
            additions: 400,
            ..Default::default()
        },
    ]);

    let (tx1, rx1) = mpsc::channel();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let moved = detect_moved_blocks(&diff_rep);
        let _ = tx1.send((moved.len(), t0.elapsed()));
    });
    let (moved_len1, elapsed1) = rx1
        .recv_timeout(Duration::from_secs(3))
        .expect("BUG-21 Case 1: detect_moved_blocks timed out (>3s) on 400 repetitive moved lines");
    assert_eq!(
        moved_len1, 800,
        "BUG-21 Case 1: expected all 400 del + 400 add lines marked moved"
    );
    assert!(
        elapsed1 < Duration::from_millis(500),
        "BUG-21 Case 1: 400 repetitive moved lines took {elapsed1:?} (must be < 500ms)"
    );

    // Case 2: Distinct O(N^2) blowup — 2,000 distinct lines moved from file 0 to file 1.
    let dist_del: Vec<HunkLine> = (0..2_000)
        .map(|i| HunkLine {
            kind: DiffLineKind::Remove,
            content: format!("    let unique_moved_identifier_{i} = compute_step({i});"),
            no_newline_at_eof: false,
        })
        .collect();
    let dist_add: Vec<HunkLine> = (0..2_000)
        .map(|i| HunkLine {
            kind: DiffLineKind::Add,
            content: format!("    let unique_moved_identifier_{i} = compute_step({i});"),
            no_newline_at_eof: false,
        })
        .collect();
    let diff_dist = empty_commit_diff(vec![
        FileDiff {
            path: "src/from.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 2_000,
                new_start: 1,
                new_len: 0,
                lines: dist_del,
                ..Default::default()
            }],
            deletions: 2_000,
            ..Default::default()
        },
        FileDiff {
            path: "src/to.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 0,
                new_start: 1,
                new_len: 2_000,
                lines: dist_add,
                ..Default::default()
            }],
            additions: 2_000,
            ..Default::default()
        },
    ]);

    let (tx2, rx2) = mpsc::channel();
    let diff_dist_for_cancel = diff_dist.clone();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let moved = detect_moved_blocks(&diff_dist);
        let _ = tx2.send((moved.len(), t0.elapsed()));
    });
    let (moved_len2, elapsed2) = rx2
        .recv_timeout(Duration::from_secs(3))
        .expect("BUG-21 Case 2: detect_moved_blocks timed out (>3s) on 2,000 distinct moved lines");
    assert_eq!(
        moved_len2, 4_000,
        "BUG-21 Case 2: expected all 2,000 del + 2,000 add lines marked moved"
    );
    assert!(
        elapsed2 < Duration::from_millis(500),
        "BUG-21 Case 2: 2,000 distinct moved lines took {elapsed2:?} (must be < 500ms)"
    );

    // Case 3: Cancellation token must abort `build_diff_document_cancellable`.
    let (cancel_src, cancel_tok) = CancellationToken::new();
    cancel_src.cancel();
    let opts = ViewOptions {
        color_moved: true,
        syntax_highlighting: false,
        ..Default::default()
    };
    let caps = TerminalCapabilities::default();
    assert!(
        build_diff_document_cancellable(
            &diff_dist_for_cancel,
            &opts,
            &caps,
            None,
            Some(&cancel_tok)
        )
        .is_none(),
        "BUG-21 Case 3: pre-cancelled token must abort build_diff_document_cancellable"
    );
}

/// BUG-22: `align_runs` / `token_similarity` exhibits O(N*M*L^2) blowup on long/minified lines.
#[test]
fn bug_22_align_runs_long_line_bounded_and_jaccard_multiset() {
    use std::fmt::Write as _;
    let mut old_line = String::with_capacity(60_000);
    let mut new_line = String::with_capacity(60_000);
    for i in 0..10_000usize {
        if i > 0 {
            old_line.push(' ');
            new_line.push(' ');
        }
        let _ = write!(old_line, "a{i}");
        let _ = write!(new_line, "b{i}");
    }

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let pairs = align_runs(
            &[old_line.as_str()],
            &[new_line.as_str()],
            AlignPolicy::Similarity,
        );
        let _ = tx.send((pairs.len(), t0.elapsed()));
    });
    let (pair_count, elapsed) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("BUG-22: align_runs timed out (>3s) on 10,000-token minified line");
    assert!(pair_count > 0, "align_runs must return non-empty alignment");
    assert!(
        elapsed < Duration::from_millis(250),
        "BUG-22: align_runs on 10,000-token lines took {elapsed:?} (must be < 250ms)"
    );

    // Verify multiset Jaccard pairing behavior on normal lines with duplicate tokens:
    // `"x x y"` vs `"x y y"` has multiset intersection {x, y} = 2 and union = 4 => similarity 0.5 >= 0.35.
    let pairs = align_runs(&["x x y"], &["x y y"], AlignPolicy::Similarity);
    assert_eq!(
        pairs,
        vec![(Some(0), Some(0))],
        "normal duplicate-token lines with Jaccard similarity 0.5 must pair cleanly"
    );
}

/// BUG-23: `apply_ignore_space_filter` performs O(D*A) linear lookahead causing UI freeze on `W`.
#[test]
fn bug_23_apply_ignore_space_filter_linear_complexity() {
    let mut lines = Vec::with_capacity(20_000);
    for i in 0..10_000usize {
        lines.push(HunkLine {
            kind: DiffLineKind::Remove,
            content: format!("deleted_unique_row_{i:05}"),
            no_newline_at_eof: false,
        });
    }
    for i in 0..10_000usize {
        lines.push(HunkLine {
            kind: DiffLineKind::Add,
            content: format!("added_unique_row_{i:05}"),
            no_newline_at_eof: false,
        });
    }
    let diff = empty_commit_diff(vec![FileDiff {
        path: "src/large_rewrite.rs".to_string(),
        status: FileChangeStatus::Modified,
        hunks: vec![DiffHunk {
            old_start: 1,
            old_len: 10_000,
            new_start: 1,
            new_len: 10_000,
            lines,
            ..Default::default()
        }],
        additions: 10_000,
        deletions: 10_000,
        ..Default::default()
    }]);

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let opts = ViewOptions {
            ignore_space: IgnoreSpace::All,
            word_diff: false,
            color_moved: false,
            syntax_highlighting: false,
            ..Default::default()
        };
        let caps = TerminalCapabilities::default();
        let t0 = Instant::now();
        let doc = build_diff_document(&diff, &opts, &caps, None);
        let dels = doc
            .rows
            .iter()
            .filter(|r| r.row_type == DiffLineType::DiffDel)
            .count();
        let adds = doc
            .rows
            .iter()
            .filter(|r| r.row_type == DiffLineType::DiffAdd)
            .count();
        let _ = tx.send((dels, adds, t0.elapsed()));
    });

    let (dels, adds, elapsed) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("BUG-23: apply_ignore_space_filter timed out (>3s) on 10k dels + 10k adds");
    assert_eq!((dels, adds), (10_000, 10_000));
    assert!(
        elapsed < Duration::from_millis(500),
        "BUG-23: apply_ignore_space_filter took {elapsed:?} (must be < 500ms)"
    );
}

/// BUG-24: Side-by-Side mode drains commit-wide word-diff budget on pure additions/deletions.
#[test]
fn bug_24_side_by_side_word_diff_budget_not_drained_by_pure_adds() {
    let pure_adds: Vec<HunkLine> = (0..1_000)
        .map(|i| HunkLine {
            kind: DiffLineKind::Add,
            content: format!("pub const ITEM_{i}: usize = {i};"),
            no_newline_at_eof: false,
        })
        .collect();
    let diff = empty_commit_diff(vec![
        FileDiff {
            path: "src/added_table.rs".to_string(),
            status: FileChangeStatus::Added,
            hunks: vec![DiffHunk {
                old_start: 0,
                old_len: 0,
                new_start: 1,
                new_len: 1_000,
                lines: pure_adds,
                ..Default::default()
            }],
            additions: 1_000,
            ..Default::default()
        },
        FileDiff {
            path: "src/modified.rs".to_string(),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 1,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Remove,
                        content: "let alpha = 100;".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "let alpha = 200;".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            additions: 1,
            deletions: 1,
            ..Default::default()
        },
    ]);

    let opts = ViewOptions {
        diff_layout: DiffLayout::SideBySide,
        word_diff: true,
        syntax_highlighting: false,
        color_moved: false,
        ..Default::default()
    };
    let caps = TerminalCapabilities::default();
    let doc = build_diff_document(&diff, &opts, &caps, None);
    let paired_row = doc
        .rows
        .iter()
        .enumerate()
        .find(|(idx, row)| {
            doc.line_to_file.get(*idx).copied().flatten() == Some(1)
                && row.left.as_ref().is_some_and(|l| l.text.contains("100"))
                && row.right.as_ref().is_some_and(|r| r.text.contains("200"))
        })
        .map(|(_, row)| row)
        .expect("expected paired SxS row for File 1");

    assert!(
        !paired_row
            .left
            .as_ref()
            .expect("left cell")
            .emphasis
            .is_empty(),
        "BUG-24: File 1 left cell must retain intra-line word-diff emphasis in Side-by-Side mode"
    );
    assert!(
        !paired_row
            .right
            .as_ref()
            .expect("right cell")
            .emphasis
            .is_empty(),
        "BUG-24: File 1 right cell must retain intra-line word-diff emphasis in Side-by-Side mode"
    );
}

/// BUG-27: `StatusView::refresh_with_height` collides on display `item.path`, jumping cursor
/// onto the wrong sibling file before stage/discard.
#[test]
fn bug_27_status_view_refresh_preserves_raw_path_selection() {
    // Case 1: Control-character sibling collision (`src/lib.rs` vs `src/lib\x07.rs`).
    let report1 = StatusReport {
        staged: Vec::new(),
        unstaged: vec![
            StatusItem::from_raw_bytes('M', StatusSection::Unstaged, b"src/lib.rs".to_vec(), None),
            StatusItem::from_raw_bytes(
                'M',
                StatusSection::Unstaged,
                b"src/lib\x07.rs".to_vec(),
                None,
            ),
        ],
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    };
    let mut sv1 = StatusView::new(report1.clone());
    // Move to the second item (`src/lib\x07.rs`).
    sv1.move_down_by(1, 20);
    assert_eq!(
        sv1.selected_item().expect("2nd item").raw_path.as_slice(),
        b"src/lib\x07.rs"
    );
    sv1.refresh_with_height(report1, 20);
    assert_eq!(
        sv1.selected_item()
            .expect("selected after refresh")
            .raw_path
            .as_slice(),
        b"src/lib\x07.rs",
        "BUG-27 Case 1: refresh must preserve selection on raw byte path `src/lib\\x07.rs`, not jump to `src/lib.rs`"
    );

    // Case 2: Non-UTF-8 lossy sibling collision (`note_\x80.txt` vs `note_\x81.txt`).
    let report2 = StatusReport {
        staged: Vec::new(),
        unstaged: vec![
            StatusItem::from_raw_bytes(
                'M',
                StatusSection::Unstaged,
                b"note_\x80.txt".to_vec(),
                None,
            ),
            StatusItem::from_raw_bytes(
                'M',
                StatusSection::Unstaged,
                b"note_\x81.txt".to_vec(),
                None,
            ),
        ],
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    };
    let mut sv2 = StatusView::new(report2.clone());
    sv2.move_down_by(1, 20);
    assert_eq!(
        sv2.selected_item()
            .expect("2nd raw item")
            .raw_path
            .as_slice(),
        b"note_\x81.txt"
    );
    sv2.refresh_with_height(report2, 20);
    assert_eq!(
        sv2.selected_item()
            .expect("selected raw after refresh")
            .raw_path
            .as_slice(),
        b"note_\x81.txt",
        "BUG-27 Case 2: refresh must preserve selection on raw byte path `note_\\x81.txt`"
    );
}

/// BUG-28: `StatusView::selected_file_target` & `populate_macro_context` emit stripped/lossy
/// display paths, bypassing `editor.rs` `T20` guard.
#[test]
fn bug_28_status_view_selected_file_target_and_macros_preserve_raw_path() {
    // Case 1: ANSI escape in UTF-8 path (`src/\x1b[31mapp.rs`).
    let ansi_item = StatusItem::from_raw_bytes(
        'M',
        StatusSection::Unstaged,
        b"src/\x1b[31mapp.rs".to_vec(),
        None,
    );
    let sv1 = StatusView::new(StatusReport {
        staged: Vec::new(),
        unstaged: vec![ansi_item],
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    });
    match sv1.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, "src/\x1b[31mapp.rs",
            "BUG-28 Case 1: selected_file_target must preserve raw control-char path"
        ),
        other => panic!("BUG-28 Case 1: expected File target, got {other:?}"),
    }
    let mut ctx1 = MacroContext::new();
    sv1.populate_macro_context(&mut ctx1);
    assert_eq!(
        ctx1.file, None,
        "BUG-28 Case 1: populate_macro_context must omit ctx.file for dirty path"
    );
    assert_eq!(
        ctx1.file_old, None,
        "BUG-28 Case 1: populate_macro_context must omit ctx.file_old for dirty path"
    );
    let mut app = AppState::default();
    app.views_mut().set_status(sv1);
    assert!(
        matches!(resolve_edit_target(&app), Err(EditRefusal::Unreadable(_))),
        "BUG-28 Case 1: resolve_edit_target must refuse confusable StatusView path via T20 guard"
    );

    // Case 2: Non-UTF-8 raw path (`note_\x80.txt`) must yield None for target and macro.
    let sv2 = StatusView::new(StatusReport {
        staged: Vec::new(),
        unstaged: vec![StatusItem::from_raw_bytes(
            'M',
            StatusSection::Unstaged,
            b"note_\x80.txt".to_vec(),
            None,
        )],
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    });
    assert_eq!(
        sv2.selected_file_target(),
        None,
        "BUG-28 Case 2: non-UTF-8 raw path must return None from selected_file_target"
    );
    let mut ctx2 = MacroContext::new();
    sv2.populate_macro_context(&mut ctx2);
    assert_eq!(
        ctx2.file, None,
        "BUG-28 Case 2: non-UTF-8 raw path must leave ctx.file == None"
    );

    // Case 3: Rename from dirty source `src/\x07old.rs` to clean `src/clean.rs`.
    let sv3 = StatusView::new(StatusReport {
        staged: vec![StatusItem::from_raw_bytes(
            'R',
            StatusSection::Staged,
            b"src/clean.rs".to_vec(),
            Some(b"src/\x07old.rs".to_vec()),
        )],
        unstaged: Vec::new(),
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    });
    let mut ctx3 = MacroContext::new();
    sv3.populate_macro_context(&mut ctx3);
    assert_eq!(ctx3.file.as_deref(), Some("src/clean.rs"));
    assert_eq!(
        ctx3.file_old, None,
        "BUG-28 Case 3: dirty rename source must leave ctx.file_old == None without falling back to ctx.file"
    );
}

/// BUG-29: `BlobView` strips control/BiDi characters from `self.path`, aliasing refresh, Edit
/// (`T20`), Blame, Copy Path, and macros onto lookalike files.
#[test]
fn bug_29_blob_view_preserves_raw_path_and_sanitizes_display() {
    let raw_path = "src/\x1b[31mapp.rs".to_string();
    let blob = BlobContent {
        oid: oid(0x55),
        path: raw_path.clone(),
        size: 12,
        is_binary: false,
        lines: LineBuffer::from(vec!["fn main() {}".to_string()]),
    };
    let bv = BlobView::new(oid(0x54), blob);
    assert_eq!(
        bv.path(),
        raw_path,
        "BUG-29: BlobView::path() must preserve exact raw path"
    );
    match bv.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, raw_path,
            "BUG-29: BlobView::selected_file_target must preserve raw path"
        ),
        other => panic!("BUG-29: expected File target, got {other:?}"),
    }
    let mut ctx = MacroContext::new();
    bv.populate_macro_context(&mut ctx);
    assert_eq!(
        ctx.file, None,
        "BUG-29: BlobView::populate_macro_context must omit ctx.file for dirty path"
    );

    // Terminal rendering must sanitize the title bar.
    let mut buf = Vec::new();
    bv.render(&mut buf, 80, 10).expect("render BlobView");
    let mut term = HeadlessTerminal::new(80, 10);
    term.write_all(&buf).expect("feed BlobView bytes");
    let title = term.line_text(0);
    assert!(
        title.contains("src/app.rs"),
        "rendered BlobView title must contain sanitized path `src/app.rs`, got `{title}`"
    );
    assert!(
        !String::from_utf8_lossy(&buf).contains("src/\x1b[31mapp.rs"),
        "raw ANSI escape from blob path must not leak into terminal output"
    );
}

/// BUG-30: `BlameView` strips control/BiDi characters from `self.path`, causing CLI blame,
/// refresh, parent-jump, Edit (`T20`), and result matching to target/clobber the wrong file.
#[test]
fn bug_30_blame_view_preserves_raw_path_and_rejects_mismatched_results() {
    let commit_oid = oid(0x61);
    let raw_path = "src/\x1b[31mapp.rs".to_string();
    let blob = BlobContent {
        oid: oid(0x62),
        path: raw_path.clone(),
        size: 12,
        is_binary: false,
        lines: LineBuffer::from(vec!["fn main() {}".to_string()]),
    };
    let mut bv = BlameView::from_blob(commit_oid, blob);
    assert_eq!(
        bv.path(),
        raw_path,
        "BUG-30: BlameView::path() must preserve exact raw path"
    );
    match bv.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, raw_path,
            "BUG-30: BlameView::selected_file_target must preserve exact raw path"
        ),
        other => panic!("BUG-30: expected File target, got {other:?}"),
    }

    // Wrong file result (`src/app.rs`) must be rejected without clearing `is_loading`.
    let wrong_res = BlameResult {
        commit_id: commit_oid,
        path: "src/app.rs".to_string(),
        is_binary: false,
        lines: vec![BlameLine {
            line_number: 1,
            commit_id: commit_oid,
            short_commit_id: Arc::from("6161616"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("wrong file"),
            content: "WRONG FILE".to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    bv.apply_blame_result(wrong_res);
    assert!(
        bv.is_loading(),
        "BUG-30: BlameResult for stripped lookalike `src/app.rs` must NOT clobber BlameView on raw path"
    );

    // Matching raw path result must be accepted.
    let right_res = BlameResult {
        commit_id: commit_oid,
        path: raw_path.clone(),
        is_binary: false,
        lines: vec![BlameLine {
            line_number: 1,
            commit_id: commit_oid,
            short_commit_id: Arc::from("6161616"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("right file"),
            content: "fn main() {}".to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    bv.apply_blame_result(right_res);
    assert!(
        !bv.is_loading(),
        "BUG-30: matching raw-path BlameResult must clear is_loading"
    );

    let mut ctx = MacroContext::new();
    bv.populate_macro_context(&mut ctx);
    assert_eq!(
        ctx.file, None,
        "BUG-30: BlameView::populate_macro_context must omit ctx.file for dirty path"
    );

    let mut buf = Vec::new();
    bv.render(&mut buf, 80, 10).expect("render BlameView");
    let mut term = HeadlessTerminal::new(80, 10);
    term.write_all(&buf).expect("feed BlameView bytes");
    let title = term.line_text(0);
    assert!(
        title.contains("src/app.rs"),
        "rendered BlameView title must contain sanitized path `src/app.rs`, got `{title}`"
    );
    assert!(
        !String::from_utf8_lossy(&buf).contains("src/\x1b[31mapp.rs"),
        "raw ANSI escape from blame path must not leak into terminal output"
    );
}

/// BUG-31: `LogView` discards `FileDiff::raw_path`, bypassing `editor.rs` `T20` guard and
/// targeting colliding lookalike files.
#[test]
fn bug_31_log_view_preserves_raw_path_and_omits_dirty_macros() {
    let diff = empty_commit_diff(vec![
        FileDiff {
            path: "src/app.rs".to_string(),
            raw_path: Some(Box::from(&b"src/\x1b[31mapp.rs"[..])),
            status: FileChangeStatus::Modified,
            additions: 1,
            ..Default::default()
        },
        FileDiff {
            path: "note_\u{FFFD}.txt".to_string(),
            raw_path: Some(Box::from(&b"note_\x80.txt"[..])),
            status: FileChangeStatus::Modified,
            additions: 1,
            ..Default::default()
        },
    ]);
    let mut lv = LogView::new("main");
    lv.append_commit_diff(&diff, None);

    // Find the two diffstat file rows in LogView.
    let file_rows: Vec<usize> = lv
        .iter_lines()
        .enumerate()
        .filter(|(_, line)| line.file_path.is_some())
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(
        file_rows.len(),
        2,
        "expected 2 diffstat file rows in LogView"
    );

    // Row 1: ANSI-containing UTF-8 raw_path.
    lv.set_cursor(file_rows[0], 20);
    match lv.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, "src/\x1b[31mapp.rs",
            "BUG-31 Row 1: LogView::selected_file_target must return exact raw_path"
        ),
        other => panic!("BUG-31 Row 1: expected File target, got {other:?}"),
    }
    let mut ctx1 = MacroContext::new();
    lv.populate_macro_context(&mut ctx1);
    assert_eq!(
        ctx1.file, None,
        "BUG-31 Row 1: LogView::populate_macro_context must omit ctx.file when raw_path differs"
    );

    // Row 2: Non-UTF-8 raw_path.
    lv.set_cursor(file_rows[1], 20);
    assert_eq!(
        lv.selected_file_target(),
        None,
        "BUG-31 Row 2: non-UTF-8 raw_path must return None from LogView::selected_file_target"
    );
    let mut ctx2 = MacroContext::new();
    lv.populate_macro_context(&mut ctx2);
    assert_eq!(
        ctx2.file, None,
        "BUG-31 Row 2: non-UTF-8 raw_path must leave ctx.file == None"
    );
}

/// BUG-32: `TreeView::set_listing` strips control/BiDi characters from `current_path` and
/// `parent_path`, wedging `q`/`..`/`,` navigation or jumping into the wrong directory.
#[test]
fn bug_32_tree_view_preserves_raw_current_and_parent_path() {
    // Case 1: BiDi override character in directory path.
    let listing1 = TreeListing {
        commit_oid: oid(0x71),
        path: "dir\u{202E}/sub".to_string(),
        parent_path: Some("dir\u{202E}".to_string()),
        entries: Vec::new(),
    };
    let tv1 = TreeView::new(listing1);
    assert_eq!(
        tv1.current_path(),
        "dir\u{202E}/sub",
        "BUG-32 Case 1: TreeView::current_path must preserve exact raw path"
    );
    assert_eq!(
        tv1.parent_path(),
        Some("dir\u{202E}"),
        "BUG-32 Case 1: TreeView::parent_path must preserve exact raw parent path"
    );
    let mut ctx1 = MacroContext::new();
    tv1.populate_macro_context(&mut ctx1);
    assert_eq!(
        ctx1.directory, None,
        "BUG-32 Case 1: TreeView::populate_macro_context must omit ctx.directory for dirty path"
    );
    let mut buf = Vec::new();
    tv1.render(&mut buf, 80, 10).expect("render TreeView");
    let mut term = HeadlessTerminal::new(80, 10);
    term.write_all(&buf).expect("feed TreeView bytes");
    let title = term.line_text(0);
    assert!(
        title.contains("/dir/sub"),
        "rendered TreeView title must sanitize BiDi char to `/dir/sub`, got `{title}`"
    );
    assert!(
        !title.contains('\u{202E}'),
        "rendered TreeView title must not contain raw BiDi override"
    );

    // Case 2: Directory name consisting solely of BiDi/control chars (`"\u{202E}"`) must still
    // include `TreeRow::ParentDir` so `..` / `q` navigation is never wedged.
    let listing2 = TreeListing {
        commit_oid: oid(0x71),
        path: "\u{202E}".to_string(),
        parent_path: Some(String::new()),
        entries: Vec::new(),
    };
    let tv2 = TreeView::new(listing2);
    assert_eq!(
        tv2.total_rows(),
        1,
        "BUG-32 Case 2: non-root directory named only with BiDi char must include ParentDir row"
    );
    assert_eq!(
        tv2.selected_row(),
        Some(&TreeRow::ParentDir),
        "BUG-32 Case 2: row 0 must be TreeRow::ParentDir"
    );
}

/// BUG-39: `DiffView::selected_file_target` & `populate_macro_context` emit stripped/lossy
/// `FileDiff::path` / `source_path`, bypassing `editor.rs` `T20` guard and aliasing targets.
#[test]
fn bug_39_diff_view_selected_file_target_and_macros_preserve_raw_path() {
    let diff = empty_commit_diff(vec![
        FileDiff {
            path: "src/app.rs".to_string(),
            raw_path: Some(Box::from(&b"src/\x1b[31mapp.rs"[..])),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 2,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "fn main() {".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "    println!(\"hi\");".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            additions: 1,
            ..Default::default()
        },
        FileDiff {
            path: "note_\u{FFFD}.txt".to_string(),
            raw_path: Some(Box::from(&b"note_\x80.txt"[..])),
            status: FileChangeStatus::Modified,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 1,
                lines: vec![HunkLine {
                    kind: DiffLineKind::Add,
                    content: "line".to_string(),
                    no_newline_at_eof: false,
                }],
                ..Default::default()
            }],
            additions: 1,
            ..Default::default()
        },
        FileDiff {
            path: "src/clean.rs".to_string(),
            raw_path: None,
            raw_old_path: Some(Box::from(&b"src/\x07old.rs"[..])),
            status: FileChangeStatus::Renamed {
                source_path: "src/old.rs".to_string(),
                similarity_pct: 100,
            },
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 1,
                lines: vec![HunkLine {
                    kind: DiffLineKind::Context,
                    content: "fn renamed() {}".to_string(),
                    no_newline_at_eof: false,
                }],
                ..Default::default()
            }],
            ..Default::default()
        },
    ]);

    let mut dv = DiffView::new(diff);
    let doc = dv.document().clone();

    // Helper to locate a file header row and a diff content row for `file_idx`.
    let find_rows = |file_idx: u32| -> (usize, usize) {
        let header = doc
            .rows
            .iter()
            .enumerate()
            .find(|(idx, r)| {
                doc.line_to_file[*idx] == Some(file_idx) && r.row_type == DiffLineType::FileHeader
            })
            .map(|(idx, _)| idx)
            .expect("file header row");
        let content = doc
            .rows
            .iter()
            .enumerate()
            .find(|(idx, r)| {
                doc.line_to_file[*idx] == Some(file_idx)
                    && matches!(
                        r.row_type,
                        DiffLineType::DiffAdd | DiffLineType::DiffDel | DiffLineType::DiffContext
                    )
            })
            .map(|(idx, _)| idx)
            .expect("diff content row");
        (header, content)
    };

    // File 0: ANSI escape in UTF-8 raw_path (`src/\x1b[31mapp.rs`), checked on both header & content rows.
    let (f0_hdr, f0_body) = find_rows(0);
    for (label, row_idx) in [("file header", f0_hdr), ("diff content", f0_body)] {
        dv.set_cursor(row_idx, 20);
        match dv.selected_file_target() {
            Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
                path, "src/\x1b[31mapp.rs",
                "BUG-39 File 0 ({label}): DiffView::selected_file_target must return exact raw_path"
            ),
            other => panic!("BUG-39 File 0 ({label}): expected File target, got {other:?}"),
        }
        let mut ctx = MacroContext::new();
        dv.populate_macro_context(&mut ctx);
        assert_eq!(
            ctx.file, None,
            "BUG-39 File 0 ({label}): populate_macro_context must omit ctx.file"
        );
        assert_eq!(
            ctx.file_old, None,
            "BUG-39 File 0 ({label}): populate_macro_context must omit ctx.file_old"
        );
    }

    // Verify `resolve_edit_target` refuses File 0 via `editor.rs` `T20` guard.
    dv.set_cursor(f0_body, 20);
    let mut app = AppState::default();
    app.views_mut().set_diff(dv);
    assert!(
        matches!(resolve_edit_target(&app), Err(EditRefusal::Unreadable(_))),
        "BUG-39 File 0: resolve_edit_target must refuse confusable DiffView raw_path via T20 guard"
    );

    // File 1: Non-UTF-8 raw_path (`note_\x80.txt`) must yield None for target and macro.
    let (f1_hdr, f1_body) = find_rows(1);
    for (label, row_idx) in [("file header", f1_hdr), ("diff content", f1_body)] {
        app.views_mut()
            .diff_mut()
            .expect("diff")
            .set_cursor(row_idx, 20);
        let dv_ref = app.views().diff().expect("diff");
        assert_eq!(
            dv_ref.selected_file_target(),
            None,
            "BUG-39 File 1 ({label}): non-UTF-8 raw_path must return None"
        );
        let mut ctx = MacroContext::new();
        dv_ref.populate_macro_context(&mut ctx);
        assert_eq!(
            ctx.file, None,
            "BUG-39 File 1 ({label}): non-UTF-8 raw_path must leave ctx.file == None"
        );
    }

    // File 2: Renamed from dirty source `src/\x07old.rs` to clean `src/clean.rs`.
    let (_, f2_body) = find_rows(2);
    app.views_mut()
        .diff_mut()
        .expect("diff")
        .set_cursor(f2_body, 20);
    let mut ctx2 = MacroContext::new();
    app.views()
        .diff()
        .expect("diff")
        .populate_macro_context(&mut ctx2);
    assert_eq!(ctx2.file.as_deref(), Some("src/clean.rs"));
    assert_eq!(
        ctx2.file_old, None,
        "BUG-39 File 2: dirty rename source must leave ctx.file_old == None without falling back to ctx.file"
    );
}

fn run_git_isolated(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_isolated_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    run_git_isolated(dir, &["init", "--initial-branch=main"]);
    run_git_isolated(dir, &["config", "user.name", "Alice Developer"]);
    run_git_isolated(dir, &["config", "user.email", "alice@example.com"]);
}

/// BUG-45: `--read-only` `:save-config` creates directories inside the read-only repo and `.git/`
/// via `..` traversal before escaping back out.
#[test]
fn bug_45_read_only_save_config_blocks_parent_traversal_dir_creation() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    let outside = temp.path().join("outside");
    init_isolated_repo(&repo);
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::write(repo.join("README.md"), "hello\n").expect("write README");
    run_git_isolated(&repo, &["add", "README.md"]);
    run_git_isolated(&repo, &["commit", "-m", "initial"]);

    let eng = GitEngine::open(Some(&repo)).expect("open repo");
    eng.set_read_only(true);
    let mut app = AppState::with_engine_and_config(Some(eng), None);
    app.config.options.read_only = true;
    app.sync_read_only_state();

    // Attack 1: `<repo>/evil_new_dir/../../outside/out1.toml`
    let attack_wt = repo.join("evil_new_dir/../../outside/out1.toml");
    assert!(
        app.is_path_inside_repo(&attack_wt),
        "BUG-45 Attack 1: traversal through non-existent worktree subdir must be rejected by is_path_inside_repo"
    );
    app.save_config_to_toml(Some(attack_wt.to_str().expect("utf8")), true);
    assert!(
        !repo.join("evil_new_dir").exists() && !outside.join("out1.toml").exists(),
        "BUG-45 Attack 1: save_config_to_toml must NOT create evil_new_dir inside read-only repo or out1.toml"
    );

    // Attack 2: `<repo>/.git/evil_git_dir/../../../outside/out2.toml`
    let attack_git = repo.join(".git/evil_git_dir/../../../outside/out2.toml");
    assert!(
        app.is_path_inside_repo(&attack_git),
        "BUG-45 Attack 2: traversal through non-existent .git subdir must be rejected by is_path_inside_repo"
    );
    app.save_config_to_toml(Some(attack_git.to_str().expect("utf8")), true);
    assert!(
        !repo.join(".git/evil_git_dir").exists() && !outside.join("out2.toml").exists(),
        "BUG-45 Attack 2: save_config_to_toml must NOT create .git/evil_git_dir or out2.toml"
    );

    // Attack 3 (Unix): dangling outside symlink -> `<repo>/symlink_created_dir/../../outside/final.toml`
    #[cfg(unix)]
    {
        let sneaky = outside.join("sneaky.toml");
        let target = repo.join("symlink_created_dir/../../outside/final.toml");
        std::os::unix::fs::symlink(&target, &sneaky).expect("create dangling symlink");
        assert!(
            app.is_path_inside_repo(&sneaky),
            "BUG-45 Attack 3: dangling symlink traversing non-existent repo subdir must be rejected"
        );
        app.save_config_to_toml(Some(sneaky.to_str().expect("utf8")), true);
        assert!(
            !repo.join("symlink_created_dir").exists() && !outside.join("final.toml").exists(),
            "BUG-45 Attack 3: save_config_to_toml via symlink must NOT create symlink_created_dir or final.toml"
        );
    }

    // Non-regression: legitimate paths strictly outside the repo remain allowed.
    let legit_outside = outside.join("legit_new_dir/out.toml");
    assert!(
        !app.is_path_inside_repo(&legit_outside),
        "legitimate outside path must remain allowed"
    );
    let legit_parent_escape = repo.join("../outside/legit_rel.toml");
    assert!(
        !app.is_path_inside_repo(&legit_parent_escape),
        "legitimate `<repo>/../outside/legit_rel.toml` (not creating any dir inside repo) must remain allowed"
    );
}

/// BUG-52: `--read-only` `:save-config` allows a non-existent directory + `..` preceding a
/// symlink (`outside/nonexistent/../s/../injected.toml`) to bypass `canonicalize_existing_prefix`
/// and write or create directories inside the read-only repository.
#[cfg(unix)]
#[test]
fn bug_52_read_only_save_config_blocks_nonexistent_parent_before_symlink() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    let outside = temp.path().join("outside");
    init_isolated_repo(&repo);
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::write(repo.join("README.md"), "hello\n").expect("write README");
    run_git_isolated(&repo, &["add", "README.md"]);
    run_git_isolated(&repo, &["commit", "-m", "initial"]);

    std::os::unix::fs::symlink(repo.join(".git/refs"), outside.join("s"))
        .expect("symlink outside/s -> repo/.git/refs");
    std::os::unix::fs::symlink(&repo, outside.join("link_to_repo"))
        .expect("symlink outside/link_to_repo -> repo");

    let eng = GitEngine::open(Some(&repo)).expect("open repo");
    eng.set_read_only(true);
    let mut app = AppState::with_engine_and_config(Some(eng), None);
    app.config.options.read_only = true;
    app.sync_read_only_state();

    // Vector 1: `outside/nonexistent/../s/../injected.toml` writes into `<repo>/.git/injected.toml`.
    let vec1 = outside.join("nonexistent/../s/../injected.toml");
    assert!(
        app.is_path_inside_repo(&vec1),
        "BUG-52 Vector 1: `outside/nonexistent/../s/../injected.toml` must be classified inside repo"
    );
    app.save_config_to_toml(Some(vec1.to_str().expect("utf8 vec1")), true);
    assert!(
        !repo.join(".git/injected.toml").exists(),
        "BUG-52 Vector 1: save_config_to_toml in read-only mode must NOT create `<repo>/.git/injected.toml`"
    );

    // Vector 2: `outside/nonexistent/../link_to_repo/evil_new_dir/../../outside/final.toml`
    // creates `<repo>/evil_new_dir` inside the read-only repo before escaping back out.
    let vec2 = outside.join("nonexistent/../link_to_repo/evil_new_dir/../../outside/final.toml");
    assert!(
        app.is_path_inside_repo(&vec2),
        "BUG-52 Vector 2: `outside/nonexistent/../link_to_repo/evil_new_dir/../../outside/final.toml` must be classified inside repo"
    );
    app.save_config_to_toml(Some(vec2.to_str().expect("utf8 vec2")), true);
    assert!(
        !repo.join("evil_new_dir").exists() && !outside.join("final.toml").exists(),
        "BUG-52 Vector 2: save_config_to_toml must NOT create `<repo>/evil_new_dir` or `final.toml`"
    );

    // Non-regression: legitimate outside neighbor with `nonexistent/..` remains allowed.
    let legit = outside.join("new_a/../new_b/legit.toml");
    assert!(
        !app.is_path_inside_repo(&legit),
        "legitimate outside path `outside/new_a/../new_b/legit.toml` must remain allowed"
    );
}

/// BUG-46: Trailing `\r` / `\n` flood bypasses `MAX_HIGHLIGHT_LINE_BYTES` in `IncrementalHighlighter`.
#[test]
fn bug_46_highlighter_rejects_trailing_cr_and_lf_flood_fast() {
    let cr_flood = format!("const a = 1;{}\n", "\r".repeat(50_000));
    let lf_flood = format!("const a = 1;{}", "\n".repeat(50_000));

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut hi = IncrementalHighlighter::with_theme("bundle.min.js", DEFAULT_SYNTAX_THEME);
        // Warm up syntax/theme lazy initialization outside the timed budget.
        let _ = hi.highlight_line_spans("const warm = 1;\n");

        let t0 = Instant::now();
        let spans_cr = hi.highlight_line_spans(&cr_flood);
        let next_cr = hi.highlight_next(&cr_flood);
        let spans_lf = hi.highlight_line_spans(&lf_flood);
        let next_lf = hi.highlight_next(&lf_flood);
        let elapsed = t0.elapsed();
        let _ = tx.send((
            spans_cr.len(),
            next_cr.contains("\x1b["),
            spans_lf.len(),
            next_lf.contains("\x1b["),
            elapsed,
        ));
    });

    let (cr_spans, cr_ansi, lf_spans, lf_ansi, elapsed) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("BUG-46: IncrementalHighlighter hung (>2s) on 50 KiB trailing CR/LF flood");
    assert_eq!(
        cr_spans, 0,
        "BUG-46: CR-flood line must skip syntax highlighting and return 0 spans"
    );
    assert!(
        !cr_ansi,
        "BUG-46: highlight_next on CR-flood line must return plain unhighlighted text (no ANSI SGR)"
    );
    assert_eq!(
        lf_spans, 0,
        "BUG-46: LF-flood line must skip syntax highlighting and return 0 spans"
    );
    assert!(
        !lf_ansi,
        "BUG-46: highlight_next on LF-flood line must return plain unhighlighted text (no ANSI SGR)"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "BUG-46: skipping CR/LF flood lines took {elapsed:?} (must be < 200ms)"
    );
}

/// BUG-47: `GrepMatch` / `GrepView` strip control/BiDi and non-UTF-8 paths, bypassing
/// `editor.rs` `T20` guard and aliasing Edit, Enter, and macros onto sibling files.
#[test]
fn bug_47_grep_preserves_raw_paths_for_edit_macros_and_enter() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    init_isolated_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/app.rs"), "CLEAN_APP\n").expect("write clean app");
    fs::write(repo.join("src/\x1b[31mapp.rs"), "NEEDLE_ANSI\n").expect("write ansi app");

    #[cfg(unix)]
    let has_non_utf8 = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let non_utf8_path = repo.join(OsStr::from_bytes(b"note_\x80.txt"));
        fs::write(&non_utf8_path, "NEEDLE_NONUTF8\n").is_ok()
    };

    run_git_isolated(&repo, &["add", "."]);
    run_git_isolated(&repo, &["commit", "-m", "add confusable grep targets"]);

    let eng = GitEngine::open(Some(&repo)).expect("open repo");

    // Case 1: Live `engine.grep("NEEDLE_ANSI")` on `src/\x1b[31mapp.rs`.
    let matches_ansi = eng.grep("NEEDLE_ANSI").expect("grep NEEDLE_ANSI");
    assert_eq!(
        matches_ansi.len(),
        1,
        "expected 1 grep match for NEEDLE_ANSI"
    );
    let gv = GrepView::new("NEEDLE_ANSI", matches_ansi);
    match gv.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, "src/\x1b[31mapp.rs",
            "BUG-47: GrepView::selected_file_target must preserve raw ANSI path"
        ),
        other => panic!("BUG-47: expected File target, got {other:?}"),
    }
    let mut ctx = MacroContext::new();
    gv.populate_macro_context(&mut ctx);
    assert_eq!(
        ctx.file, None,
        "BUG-47: GrepView::populate_macro_context must omit ctx.file for confusable path"
    );

    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    app.views_mut().open_grep(gv);
    assert!(
        matches!(resolve_edit_target(&app), Err(EditRefusal::Unreadable(_))),
        "BUG-47: resolve_edit_target must refuse confusable GrepView path via T20 guard (not open sibling src/app.rs)"
    );

    // Enter must open the exact raw ANSI blob (`NEEDLE_ANSI`), NOT sibling `src/app.rs` (`CLEAN_APP`).
    let _ = handle_event(
        &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        &mut app,
        24,
    );
    let bv = app
        .views()
        .blob()
        .expect("BUG-47: Enter in GrepView must open BlobView");
    assert_eq!(
        bv.path(),
        "src/\x1b[31mapp.rs",
        "BUG-47: Enter in GrepView must open exact raw path, not lookalike src/app.rs"
    );
    assert!(
        bv.raw_lines()
            .iter()
            .any(|line| line.contains("NEEDLE_ANSI")),
        "BUG-47: opened BlobView must contain NEEDLE_ANSI, not CLEAN_APP"
    );

    // Case 2: `parse_git_grep_output` direct parser -> `populate_macro_context` omits `ctx.file`.
    let parsed = tigrs_git::grep::parse_git_grep_output("src/\x1b[31mapp.rs\x001\x00NEEDLE\n");
    assert_eq!(parsed.len(), 1);
    let gv_parsed = GrepView::new("NEEDLE", parsed);
    let mut ctx_parsed = MacroContext::new();
    gv_parsed.populate_macro_context(&mut ctx_parsed);
    assert_eq!(
        ctx_parsed.file, None,
        "BUG-47: parsed confusable GrepMatch must omit ctx.file"
    );

    // Case 3 (Unix, when filesystem allows non-UTF-8 filenames): `note_\x80.txt`.
    #[cfg(unix)]
    if has_non_utf8 {
        let matches_raw = eng.grep("NEEDLE_NONUTF8").expect("grep NEEDLE_NONUTF8");
        assert_eq!(matches_raw.len(), 1);
        let gv_raw = GrepView::new("NEEDLE_NONUTF8", matches_raw);
        assert_eq!(
            gv_raw.selected_file_target(),
            None,
            "BUG-47: non-UTF-8 grep match must return None from selected_file_target"
        );
        let mut ctx_raw = MacroContext::new();
        gv_raw.populate_macro_context(&mut ctx_raw);
        assert_eq!(
            ctx_raw.file, None,
            "BUG-47: non-UTF-8 grep match must omit ctx.file"
        );
        let mut app_raw = AppState::with_engine_and_config(Some(eng), None);
        app_raw.views_mut().open_grep(gv_raw);
        assert!(
            matches!(
                resolve_edit_target(&app_raw),
                Err(EditRefusal::NothingToEdit)
            ),
            "BUG-47: resolve_edit_target on non-UTF-8 grep match must return NothingToEdit"
        );
    }
}

/// BUG-48: `TreeEntry::path` strips control/BiDi and non-UTF-8 paths, bypassing `T20` and
/// breaking `TreeView` directory/file navigation.
#[test]
fn bug_48_tree_preserves_raw_paths_for_enter_edit_and_macros() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    init_isolated_repo(&repo);
    fs::create_dir_all(repo.join("dir")).expect("mkdir dir");
    fs::write(repo.join("dir/clean.txt"), "CLEAN_DIR\n").expect("write dir/clean.txt");
    fs::create_dir_all(repo.join("dir\u{202E}/sub")).expect("mkdir bidi dir");
    fs::write(repo.join("dir\u{202E}/sub/secret.txt"), "BIDI_SECRET\n").expect("write bidi file");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/app.rs"), "CLEAN\n").expect("write src/app.rs");
    fs::write(repo.join("src/\x1b[31mapp.rs"), "EVIL_ANSI\n").expect("write ansi app");

    #[cfg(unix)]
    let non_utf8_blob_oid = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let p = repo.join("src").join(OsStr::from_bytes(b"note_\x80.txt"));
        if fs::write(&p, "NON_UTF8_TREE\n").is_ok() {
            Some(true)
        } else {
            None
        }
    };

    run_git_isolated(&repo, &["add", "."]);
    run_git_isolated(&repo, &["commit", "-m", "add confusable tree entries"]);

    let bidi_tree_hex = run_git_isolated(&repo, &["rev-parse", "HEAD:dir\u{202E}"]);
    let bidi_tree_oid = ObjectId::from_hex(bidi_tree_hex.as_bytes()).expect("bidi tree oid");
    let ansi_blob_hex = run_git_isolated(&repo, &["rev-parse", "HEAD:src/\x1b[31mapp.rs"]);
    let ansi_blob_oid = ObjectId::from_hex(ansi_blob_hex.as_bytes()).expect("ansi blob oid");
    let clean_blob_hex = run_git_isolated(&repo, &["rev-parse", "HEAD:src/app.rs"]);
    let clean_blob_oid = ObjectId::from_hex(clean_blob_hex.as_bytes()).expect("clean blob oid");
    assert_ne!(ansi_blob_oid, clean_blob_oid);

    let eng = GitEngine::open(Some(&repo)).expect("open repo");
    let head_oid = eng.head_commit_id().expect("head oid");

    // Case 1: Enter on `dir\u{202E}` in root TreeView must descend into `"dir\u{202E}"`, not `"dir"`.
    let root_listing = eng.read_tree(head_oid, "").expect("read root tree");
    let mut tv_root = TreeView::new(root_listing);
    let bidi_idx = (0..tv_root.total_rows())
        .find(|&idx| {
            tv_root.set_cursor(idx, 24);
            matches!(tv_root.selected_row(), Some(TreeRow::Entry(e)) if e.oid == bidi_tree_oid)
        })
        .expect("locate dir\\u{202E} row by tree OID");
    tv_root.set_cursor(bidi_idx, 24);
    let mut app_dir = AppState::with_engine_and_config(Some(eng.clone()), None);
    app_dir.views_mut().open_tree(tv_root);
    let _ = handle_event(
        &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        &mut app_dir,
        24,
    );
    assert_eq!(
        app_dir.views().tree().expect("tree view").current_path(),
        "dir\u{202E}",
        "BUG-48 Case 1: Enter on `dir\\u{{202E}}` must descend into `dir\\u{{202E}}`, not sibling `dir`"
    );

    // Case 2: In `src`, select `src/\x1b[31mapp.rs` by blob OID.
    let src_listing = eng.read_tree(head_oid, "src").expect("read src tree");
    let mut tv_src = TreeView::new(src_listing);
    let ansi_idx = (0..tv_src.total_rows())
        .find(|&idx| {
            tv_src.set_cursor(idx, 24);
            matches!(tv_src.selected_row(), Some(TreeRow::Entry(e)) if e.oid == ansi_blob_oid)
        })
        .expect("locate src/\\x1b[31mapp.rs row by blob OID");
    tv_src.set_cursor(ansi_idx, 24);
    match tv_src.selected_file_target() {
        Some(SelectedFileTarget::File { path, .. }) => assert_eq!(
            path, "src/\x1b[31mapp.rs",
            "BUG-48 Case 2: TreeView::selected_file_target must return raw ANSI path"
        ),
        other => panic!("BUG-48 Case 2: expected File target, got {other:?}"),
    }
    let mut ctx_ansi = MacroContext::new();
    tv_src.populate_macro_context(&mut ctx_ansi);
    assert_eq!(
        ctx_ansi.file, None,
        "BUG-48 Case 2: TreeView::populate_macro_context must omit ctx.file for confusable path"
    );

    let mut app_src = AppState::with_engine_and_config(Some(eng.clone()), None);
    app_src.views_mut().open_tree(tv_src);
    assert!(
        matches!(
            resolve_edit_target(&app_src),
            Err(EditRefusal::Unreadable(_))
        ),
        "BUG-48 Case 2: resolve_edit_target must refuse confusable TreeView path via T20 guard"
    );

    // Case 3 (Unix): select `src/note_\x80.txt` (unique non-clean, non-ansi blob OID in `src`).
    #[cfg(unix)]
    if non_utf8_blob_oid.is_some() {
        let tv_raw = app_src.views_mut().tree_mut().expect("tree view");
        let raw_idx = (0..tv_raw.total_rows())
            .find(|&idx| {
                tv_raw.set_cursor(idx, 24);
                matches!(
                    tv_raw.selected_row(),
                    Some(TreeRow::Entry(e)) if e.oid != ansi_blob_oid && e.oid != clean_blob_oid
                )
            })
            .expect("locate non-UTF-8 entry in src");
        tv_raw.set_cursor(raw_idx, 24);
        assert_eq!(
            tv_raw.selected_file_target(),
            None,
            "BUG-48 Case 3: non-UTF-8 TreeEntry must return None from selected_file_target"
        );
        let mut ctx_raw = MacroContext::new();
        tv_raw.populate_macro_context(&mut ctx_raw);
        assert_eq!(
            ctx_raw.file, None,
            "BUG-48 Case 3: non-UTF-8 TreeEntry must omit ctx.file"
        );
    }
}

/// BUG-49: `BlameLine::source_path` strips control/BiDi and non-UTF-8 paths, bypassing
/// `BUG-30` macro guards and misdirecting parent jump (`,`) onto sibling files.
#[test]
fn bug_49_blame_source_path_preserves_raw_path_for_macros_and_parent_jump() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    init_isolated_repo(&repo);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");

    // C0: create both `src/old.rs` and `src/\x1b[31mold.rs`.
    fs::write(repo.join("src/old.rs"), "WRONG_SIBLING_V0\n").expect("write old.rs v0");
    fs::write(repo.join("src/\x1b[31mold.rs"), "TRUE_ORIGIN_V0\n").expect("write ansi old v0");
    run_git_isolated(&repo, &["add", "."]);
    run_git_isolated(&repo, &["commit", "-m", "C0 base"]);
    let c0_hex = run_git_isolated(&repo, &["rev-parse", "HEAD"]);

    // C1: modify both files so `src/\x1b[31mold.rs` line 1 blames to C1 with `parent_commit_id == C0`.
    fs::write(repo.join("src/old.rs"), "WRONG_SIBLING_V1\n").expect("write old.rs v1");
    fs::write(repo.join("src/\x1b[31mold.rs"), "TRUE_ORIGIN_V1\n").expect("write ansi old v1");
    run_git_isolated(&repo, &["add", "."]);
    run_git_isolated(&repo, &["commit", "-m", "C1 edit"]);
    let c1_hex = run_git_isolated(&repo, &["rev-parse", "HEAD"]);

    // C2: rename `src/\x1b[31mold.rs` -> `src/renamed.rs`.
    run_git_isolated(&repo, &["mv", "src/\x1b[31mold.rs", "src/renamed.rs"]);
    run_git_isolated(&repo, &["commit", "-m", "C2 rename"]);
    let c2_hex = run_git_isolated(&repo, &["rev-parse", "HEAD"]);
    let c2_oid = ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");

    // Tier-1 blame via `GitEngine::blame_file`.
    let eng = GitEngine::open(Some(&repo)).expect("open repo");
    let blame_res = eng
        .blame_file(c2_oid, "src/renamed.rs")
        .expect("blame src/renamed.rs");
    let bv = BlameView::from_result(blame_res);
    let mut ctx = MacroContext::new();
    bv.populate_macro_context(&mut ctx);
    assert_eq!(
        ctx.file_old, None,
        "BUG-49 Tier-1: BlameView::populate_macro_context must omit ctx.file_old for confusable source_path (not emit lookalike src/old.rs)"
    );

    // Parent jump (`,`) must blame `src/\x1b[31mold.rs` at C0 (`TRUE_ORIGIN_V0`), NOT `src/old.rs` (`WRONG_SIBLING_V0`).
    let mut app = AppState::with_engine_and_config(Some(eng), None);
    app.views_mut().open_blame(bv);
    let _ = handle_event(
        &Event::Key(KeyEvent::new(KeyCode::Char(','), KeyModifiers::NONE)),
        &mut app,
        24,
    );
    let parent_bv = app.views().blame().expect("BlameView after parent jump");
    assert_eq!(
        parent_bv.path(),
        "src/\x1b[31mold.rs",
        "BUG-49 Tier-1: parent jump (`,`) must follow raw path `src/\\x1b[31mold.rs`, not sibling `src/old.rs`"
    );
    assert_eq!(
        parent_bv.lines().first().map(|l| l.content.as_str()),
        Some("TRUE_ORIGIN_V0"),
        "BUG-49 Tier-1: parent blame line 0 must show TRUE_ORIGIN_V0, not WRONG_SIBLING_V0"
    );

    // Tier-2 CLI porcelain parser directly with C-quoted `filename "src/\033[31mold.rs"`.
    let porcelain = format!(
        "{c1_hex} 1 1 1\n\
         author Alice Developer\n\
         author-mail <alice@example.com>\n\
         author-time 1700000000\n\
         author-tz +0000\n\
         committer Alice Developer\n\
         committer-mail <alice@example.com>\n\
         committer-time 1700000000\n\
         committer-tz +0000\n\
         summary C1 edit\n\
         previous {c0_hex} \"src/\\033[31mold.rs\"\n\
         filename \"src/\\033[31mold.rs\"\n\
         \tTRUE_ORIGIN_V1\n"
    );
    let parsed_blame = tigrs_git::blame::parse_line_porcelain_blame(
        porcelain.as_bytes(),
        c2_oid,
        "src/renamed.rs",
    )
    .expect("parse porcelain blame");
    let bv_cli = BlameView::from_result(parsed_blame);
    let mut ctx_cli = MacroContext::new();
    bv_cli.populate_macro_context(&mut ctx_cli);
    assert_eq!(
        ctx_cli.file_old, None,
        "BUG-49 Tier-2: porcelain blame with confusable filename must omit ctx.file_old"
    );
}
