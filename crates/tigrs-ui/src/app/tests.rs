// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

use super::*;
use crate::keymap::{Action, KeySequence, KeymapScope, RunCommand, RunFlags};
use crate::view::GrepMatch;
use crossterm::event::{KeyEvent, MouseEvent, MouseEventKind};
use gix::ObjectId;
use std::sync::Arc;
use tigrs_git::{
    CommitDiff, DiffHunk, DiffLineKind, DiffSummaryStats, FileChangeStatus, FileDiff, HunkLine,
    StatusSection,
};

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn ctrl_key(c: char) -> Event {
    Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

fn mouse_scroll_down_at(column: u16, row: u16) -> Event {
    Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

fn mouse_scroll_up_at(column: u16, row: u16) -> Event {
    Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollUp,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

fn mouse_scroll_down() -> Event {
    mouse_scroll_down_at(0, 0)
}

fn mouse_scroll_up() -> Event {
    mouse_scroll_up_at(0, 0)
}

fn view_with(n: usize) -> MainView {
    let mut v = MainView::new("main".to_string());
    v.append_commits(
        (0..n)
            .map(|i| CommitSummary {
                id: ObjectId::empty_tree(gix::hash::Kind::Sha1),
                parents: tigrs_git::ParentIds::new(),
                author_name: Arc::from("A"),
                author_time_secs: 0,
                summary: Box::from(format!("c{i}")),
            })
            .collect(),
    );
    v
}

fn test_diff() -> CommitDiff {
    let sha1 = ObjectId::empty_tree(gix::hash::Kind::Sha1);
    CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: sha1,
        parent_ids: vec![],
        author_name: Arc::from("Alice"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Add important feature"),
        body: Some("Detailed notes on the feature.".to_string()),
        files: vec![FileDiff {
            path: "src/main.rs".to_string(),
            status: FileChangeStatus::Modified,
            old_id: Some(sha1),
            new_id: Some(sha1),
            old_mode: Some(0o100_644),
            new_mode: Some(0o100_644),
            is_binary: false,

            additions: 1,
            deletions: 0,
            hunks: vec![DiffHunk {
                old_start: 1,
                old_len: 1,
                new_start: 1,
                new_len: 2,
                func_context: None,
                lines: vec![
                    HunkLine {
                        kind: DiffLineKind::Context,
                        content: "fn main() {".to_string(),
                        no_newline_at_eof: false,
                    },
                    HunkLine {
                        kind: DiffLineKind::Add,
                        content: "    println!();".to_string(),
                        no_newline_at_eof: false,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
        stats: DiffSummaryStats {
            files_changed: 1,
            insertions: 1,
            deletions: 0,
        },
    }
}

fn app_with(n: usize) -> AppState {
    let mut app = AppState::default();
    app.views.set_main(view_with(n));
    app
}

fn sample_status_report() -> tigrs_git::StatusReport {
    tigrs_git::StatusReport {
        staged: vec![tigrs_git::StatusItem::new(
            'M',
            tigrs_git::StatusSection::Staged,
            "src/main.rs",
            None,
        )],
        unstaged: vec![tigrs_git::StatusItem::new(
            'D',
            tigrs_git::StatusSection::Unstaged,
            "README.md",
            None,
        )],
        untracked: Vec::new(),
        unmerged: Vec::new(),
        branch: "main".to_string(),
        head_commit: None,
    }
}

#[test]
fn test_quit_keys() {
    let mut app = app_with(3);
    assert_eq!(
        handle_event(&key(KeyCode::Char('q')), &mut app, 10),
        Flow::Quit
    );
    assert_eq!(handle_event(&key(KeyCode::Esc), &mut app, 10), Flow::Quit);
    assert_eq!(handle_event(&ctrl_key('c'), &mut app, 10), Flow::Quit);
}

#[test]
fn test_navigation_keys_move_cursor() {
    let mut app = app_with(50);
    handle_event(&key(KeyCode::Char('j')), &mut app, 10);
    handle_event(&key(KeyCode::Char('j')), &mut app, 10);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);

    handle_event(&key(KeyCode::Char('k')), &mut app, 10);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);

    handle_event(&key(KeyCode::End), &mut app, 10);
    assert_eq!(app.views.main().unwrap().cursor_index(), 49);

    handle_event(&key(KeyCode::Home), &mut app, 10);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
}

#[test]
fn test_diff_view_stacked_navigation_and_pop() {
    let mut app = app_with(10);
    app.views.set_diff(DiffView::new(test_diff()));

    // In DiffView, 'j' advances diff cursor
    handle_event(&key(KeyCode::Char('j')), &mut app, 10);
    assert_eq!(app.views.diff().unwrap().cursor_index(), 1);

    // 'q' in stacked diff view returns to MainView without quitting
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.diff().is_none());
    assert!(app.views.main().is_some());

    // Now in MainView, 'q' quits
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_standalone_diff_view_quit() {
    let mut app = AppState::default();
    app.views.set_diff(DiffView::new(test_diff()));

    // 'q' in standalone diff view exits directly
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_status_view_stacked_navigation_and_pop() {
    let mut app = app_with(10);
    app.views
        .set_status(StatusView::new(sample_status_report()));

    // In StatusView, initial cursor is at 1 (first item: src/main.rs)
    assert_eq!(app.views.status().unwrap().cursor_index(), 1);

    // 'j' moves cursor down, skipping empty row
    handle_event(&key(KeyCode::Char('j')), &mut app, 10);
    assert_eq!(app.views.status().unwrap().cursor_index(), 3);

    // 's' in stacked StatusView toggles back to MainView
    let flow = handle_event(&key(KeyCode::Char('s')), &mut app, 10);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.status().is_none());
    assert!(app.views.main().is_some());

    // Re-open status view
    app.views
        .set_status(StatusView::new(sample_status_report()));

    // 'q' in stacked StatusView pops back to MainView
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.status().is_none());
    assert!(app.views.main().is_some());
}

#[test]
fn test_standalone_status_view_quit() {
    let mut app = AppState::default();
    app.views
        .set_status(StatusView::new(sample_status_report()));

    // 'q' in standalone status view exits directly
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_status_view_to_diff_view_and_pop_back() {
    let mut app = AppState::default();
    app.views
        .set_status(StatusView::new(sample_status_report()));

    // Manually push a DiffView as if 'd' / Enter was pressed
    app.views.set_diff(DiffView::new(test_diff()));

    // 'q' in DiffView returns to StatusView without quitting
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.diff().is_none());
    assert!(app.views.status().is_some());

    // Now in StatusView, 'q' quits
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 10);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_unhandled_key_is_ignored() {
    let mut app = app_with(5);
    assert_eq!(
        handle_event(&key(KeyCode::Char('z')), &mut app, 10),
        Flow::Continue
    );
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
}

#[test]
fn test_key_release_is_ignored() {
    let mut app = app_with(5);
    let release = Event::Key(KeyEvent::new_with_kind(
        KeyCode::Char('j'),
        KeyModifiers::NONE,
        KeyEventKind::Release,
    ));
    handle_event(&release, &mut app, 10);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
}

#[test]
fn test_status_view_file_staging_with_engine() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);
    std::fs::write(p.join("foo.txt"), "hello\n").unwrap();
    run(&["add", "foo.txt"]);
    run(&["commit", "-m", "initial"]);

    std::fs::write(p.join("foo.txt"), "hello modified\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    assert_eq!(report.unstaged.len(), 1);
    assert_eq!(report.staged.len(), 0);

    let mut app = AppState::default();
    app.views.set_status(StatusView::new(report));
    app.engine = Some(engine);

    // Cursor is on item 1 (foo.txt, unstaged)
    assert!(!app.is_read_only());
    // 1. When Read-Only mode is enabled, pressing 'u' is blocked and shows READ_ONLY_WARNING_MSG
    app.config.options.read_only = true;
    app.sync_read_only_state();
    handle_event(&key(KeyCode::Char('u')), &mut app, 10);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );
    let unchanged = app.views.status().unwrap().report();
    assert_eq!(unchanged.staged.len(), 0);
    assert_eq!(unchanged.unstaged.len(), 1);

    // 2. Unlock Update Mode (`:set read-only = false`) and press 'u' to stage
    app.config.options.read_only = false;
    app.sync_read_only_state();
    handle_event(&key(KeyCode::Char('u')), &mut app, 10);
    let updated = app.views.status().unwrap().report();
    assert_eq!(updated.staged.len(), 1);
    assert_eq!(updated.unstaged.len(), 0);

    // Press 'u' again to unstage
    handle_event(&key(KeyCode::Char('u')), &mut app, 10);
    let updated2 = app.views.status().unwrap().report();
    assert_eq!(updated2.staged.len(), 0);
    assert_eq!(updated2.unstaged.len(), 1);

    // Press '!' to discard changes
    handle_event(&key(KeyCode::Char('!')), &mut app, 10);
    let updated3 = app.views.status().unwrap().report();
    assert!(updated3.is_empty());
}

#[test]
fn test_diff_view_hunk_and_line_staging_with_engine() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);
    std::fs::write(
        p.join("multi.txt"),
        "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n",
    )
    .unwrap();
    run(&["add", "multi.txt"]);
    run(&["commit", "-m", "initial"]);

    std::fs::write(
        p.join("multi.txt"),
        "line1_mod\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10_mod\n",
    )
    .unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    assert_eq!(report.unstaged.len(), 1);

    let mut app = AppState::default();
    app.views.set_status(StatusView::new(report));
    app.engine = Some(engine);

    // 1. Press Enter to open DiffView for multi.txt
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert!(app.views.diff().is_some());

    // 2. Jump to first hunk
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    assert!(app.views.diff().unwrap().selected_hunk().is_some());

    // 3a. When Read-Only mode is enabled, pressing 'u' is blocked and shows READ_ONLY_WARNING_MSG
    app.config.options.read_only = true;
    app.sync_read_only_state();
    handle_event(&key(KeyCode::Char('u')), &mut app, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );

    // 3b. Unlock Update Mode and press 'u' to stage hunk 1
    app.config.options.read_only = false;
    app.sync_read_only_state();
    handle_event(&key(KeyCode::Char('u')), &mut app, 24);

    // Check git diff --cached output
    let diff_cached = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["diff", "--cached"])
        .current_dir(p)
        .output()
        .unwrap();
    let diff_str = String::from_utf8_lossy(&diff_cached.stdout);
    assert!(diff_str.contains("+line1_mod"));
    assert!(!diff_str.contains("+line10_mod"));

    // 4. In remaining unstaged diff, jump to remaining hunk (line10_mod)
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);

    // Advance cursor until we land on the addition line (+line10_mod)
    for _ in 0..10 {
        if let Some((_, hunk, l_idx)) = app.views.diff().unwrap().selected_line()
            && hunk.lines[l_idx].kind == DiffLineKind::Add
        {
            break;
        }
        handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    }
    let sel = app.views.diff().unwrap().selected_line();
    assert!(sel.is_some());
    assert_eq!(sel.unwrap().1.lines[sel.unwrap().2].kind, DiffLineKind::Add);

    // 5. Press '1' to stage single line
    handle_event(&key(KeyCode::Char('1')), &mut app, 24);

    let diff_cached2 = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["diff", "--cached"])
        .current_dir(p)
        .output()
        .unwrap();
    let diff_str2 = String::from_utf8_lossy(&diff_cached2.stdout);
    assert!(diff_str2.contains("+line1_mod"));
    assert!(diff_str2.contains("+line10_mod"));
}

#[test]
fn test_tree_and_blob_view_stacked_navigation_with_engine() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);
    std::fs::create_dir_all(p.join("src")).unwrap();
    std::fs::write(p.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(p.join("README.md"), "# Title\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "init"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.engine = Some(engine);

    // 1. Press 't' to open TreeView
    let flow = handle_event(&key(KeyCode::Char('t')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.tree().is_some());
    assert_eq!(app.views.tree().unwrap().current_path(), "");

    // 2. Cursor is on first item: directory "src". Press Enter to descend.
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.views.tree().unwrap().current_path(), "src");

    // Inside "src", rows are: [ParentDir, Entry(main.rs)]
    // Cursor is on 0 (ParentDir). Move down to main.rs
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    assert_eq!(app.views.tree().unwrap().cursor(), 1);

    // 3. Press Enter on main.rs to open BlobView
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.blob().is_some());
    assert_eq!(app.views.blob().unwrap().path(), "src/main.rs");
    assert_eq!(app.views.blob().unwrap().line_count(), 1);

    // 4. Press 'q' in BlobView to pop back to TreeView ("src")
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.blob().is_none());
    assert!(app.views.tree().is_some());
    assert_eq!(app.views.tree().unwrap().current_path(), "src");

    // 5. Press 'q' in TreeView ("src") to ascend to parent ("")
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.tree().is_some());
    assert_eq!(app.views.tree().unwrap().current_path(), "");

    // 6. Press 'q' at root TreeView to pop back to MainView
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.tree().is_none());
    assert!(app.views.main().is_some());

    // 7. Press 'q' in MainView to quit
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_standalone_blame_view_quit() {
    let oid = ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap();
    let view = BlameView::from_result(tigrs_git::BlameResult {
        commit_id: oid,
        path: "test.txt".to_string(),
        is_binary: false,
        lines: Vec::new(),
    });
    let mut app = AppState::default();
    app.views.set_blame(view);

    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_blame_view_stacked_navigation_with_engine() {
    use std::fs::File;
    use std::io::Write;
    use std::process::Command;
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let p = dir.path();

    let run = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(p)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success(), "Command failed: git {args:?}");
    };

    run(&["init"]);
    run(&["config", "user.name", "Blame Author"]);
    run(&["config", "user.email", "blame@example.com"]);

    // Commit 1: Initial
    let file_path = p.join("test.txt");
    let mut f = File::create(&file_path).unwrap();
    writeln!(f, "Line 1 - Initial").unwrap();
    writeln!(f, "Line 2 - Initial").unwrap();
    drop(f);

    run(&["add", "test.txt"]);
    run(&["commit", "-m", "Commit 1"]);

    let c1_hex = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["rev-parse", "HEAD"])
        .current_dir(p)
        .output()
        .unwrap();
    let c1_oid =
        ObjectId::from_hex(String::from_utf8_lossy(&c1_hex.stdout).trim().as_bytes()).unwrap();

    // Commit 2: Modify Line 2, add Line 3
    let mut f = File::create(&file_path).unwrap();
    writeln!(f, "Line 1 - Initial").unwrap();
    writeln!(f, "Line 2 - Modified").unwrap();
    writeln!(f, "Line 3 - New").unwrap();
    drop(f);

    run(&["add", "test.txt"]);
    run(&["commit", "-m", "Commit 2"]);

    let c2_hex = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["rev-parse", "HEAD"])
        .current_dir(p)
        .output()
        .unwrap();
    let c2_oid =
        ObjectId::from_hex(String::from_utf8_lossy(&c2_hex.stdout).trim().as_bytes()).unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.engine = Some(engine);

    // 1. Open TreeView at root
    handle_event(&key(KeyCode::Char('t')), &mut app, 24);
    assert!(app.views.tree().is_some());

    // 2. Press 'b' on test.txt
    let flow = handle_event(&key(KeyCode::Char('b')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.blame().is_some());
    let bv = app.views.blame().unwrap();
    assert_eq!(bv.path(), "test.txt");
    assert_eq!(bv.line_count(), 3);
    assert_eq!(bv.commit_oid(), c2_oid);

    // Line 0 is from Commit 1
    assert_eq!(bv.selected_line().unwrap().commit_id, c1_oid);

    // 3. Move cursor down to Line 1 (from Commit 2)
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    let bv = app.views.blame().unwrap();
    assert_eq!(bv.cursor(), 1);
    assert_eq!(bv.selected_line().unwrap().commit_id, c2_oid);

    // 4. Press Enter: opens DiffView for Commit 2!
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.diff().is_some());
    assert_eq!(app.views.diff().unwrap().commit_id(), c2_oid);

    // 5. Press 'q' in DiffView: pops back to BlameView!
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.diff().is_none());
    assert!(app.views.blame().is_some());

    // 6. Press ',' in BlameView on line from Commit 2: blames parent commit (Commit 1)!
    let flow = handle_event(&key(KeyCode::Char(',')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.views.blame().unwrap().commit_oid(), c1_oid);
    assert!(app.views.blame().unwrap().has_history());

    // 7. Press Backspace in BlameView: restores history back to Commit 2!
    let flow = handle_event(&key(KeyCode::Backspace), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.views.blame().unwrap().commit_oid(), c2_oid);

    // 8. Press 'q' in BlameView: pops back to TreeView!
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.blame().is_none());
    assert!(app.views.tree().is_some());

    // 9. Press 'q' in TreeView: pops back to MainView!
    let flow = handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.views.tree().is_none());
    assert!(app.views.main().is_some());
}

#[test]
fn test_app_multi_key_sequence_handling() {
    let mut app = app_with(50);
    // Bind vim-style 'gg' -> MoveFirstLine, 'G' -> MoveLastLine
    let generic = KeymapScope::Generic;
    app.ui
        .keymap
        .bind(generic, KeySequence::parse("g").unwrap(), Action::None);
    app.ui.keymap.bind(
        generic,
        KeySequence::parse("gg").unwrap(),
        Action::MoveFirstLine,
    );
    app.ui.keymap.bind(
        generic,
        KeySequence::parse("G").unwrap(),
        Action::MoveLastLine,
    );
    app.ui.keymap.bind(
        KeymapScope::Main,
        KeySequence::parse("G").unwrap(),
        Action::MoveLastLine,
    );

    // Move to row 10
    app.views.main_mut().unwrap().move_down(10, 20);
    assert_eq!(app.views.main().unwrap().cursor_index(), 10);

    // First 'g' is a prefix: pending keys should buffer 'g'
    let flow = handle_event(&key(KeyCode::Char('g')), &mut app, 20);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.ui.pending_keys.len(), 1);
    assert_eq!(app.pending_keys_str(), "g-");
    assert_eq!(app.views.main().unwrap().cursor_index(), 10);

    // Second 'g' completes 'gg': executes MoveFirstLine and clears pending
    let flow = handle_event(&key(KeyCode::Char('g')), &mut app, 20);
    assert_eq!(flow, Flow::Continue);
    assert!(app.ui.pending_keys.is_empty());
    assert_eq!(app.pending_keys_str(), "");
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // Test Esc cancels pending multi-key sequence without closing view
    app.views.main_mut().unwrap().move_down(5, 20);
    handle_event(&key(KeyCode::Char('g')), &mut app, 20);
    assert_eq!(app.pending_keys_str(), "g-");

    let flow = handle_event(&key(KeyCode::Esc), &mut app, 20);
    assert_eq!(flow, Flow::Continue);
    assert!(app.ui.pending_keys.is_empty());
    assert_eq!(app.pending_keys_str(), "");
    assert_eq!(app.views.main().unwrap().cursor_index(), 5);
    assert!(app.views.main().is_some());

    // Test G executes MoveLastLine immediately
    let flow = handle_event(&key(KeyCode::Char('G')), &mut app, 20);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.views.main().unwrap().cursor_index(), 49);

    // Test invalid continuation drops buffer gracefully
    handle_event(&key(KeyCode::Char('g')), &mut app, 20);
    assert_eq!(app.pending_keys_str(), "g-");
    handle_event(&key(KeyCode::Char('z')), &mut app, 20);
    assert!(app.ui.pending_keys.is_empty());
}

#[test]
fn test_app_prompt_line_jump() {
    let mut app = app_with(50);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // 1. Press ':' to open Command prompt
    let flow = handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal.as_ref().and_then(|m| m.as_prompt()).unwrap().kind,
        PromptKind::Command
    );

    // 2. Type "42"
    handle_event(&key(KeyCode::Char('4')), &mut app, 24);
    handle_event(&key(KeyCode::Char('2')), &mut app, 24);
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .buffer,
        "42"
    );

    // 3. Press Enter to submit
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    // Cursor jumps to 42 - 1 = 41
    assert_eq!(app.views.main().unwrap().cursor_index(), 41);
}

#[test]
fn test_app_prompt_quit_and_cancel() {
    let mut app = app_with(10);

    // Test cancel with Esc
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    assert!(app.modal.is_some());
    handle_event(&key(KeyCode::Char('1')), &mut app, 24);
    let flow = handle_event(&key(KeyCode::Esc), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // Test :q quits
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Quit);
}

#[test]
fn test_app_prompt_shell_command() {
    let mut app = app_with(10);
    assert!(!app.is_read_only());

    // 0. When Read-Only mode is enabled, `:!echo hello_tig` is blocked and shows READ_ONLY_WARNING_MSG
    app.config.options.read_only = true;
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "!echo hello_tig".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.ui.pending_handover.is_none());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );

    // Unlock via `:set read-only = false`
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "set read-only = false".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert!(!app.is_read_only());

    // 1. Open prompt and type "!echo hello_tig" (foreground command queues TTY handover)
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "!echo hello_tig".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert!(matches!(
        app.ui.pending_handover.take(),
        Some((ref command, _)) if command == "echo hello_tig"
    ));

    // 2. Open prompt and type "+echo hello_tig" (echo command captures output in status bar)
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "+echo hello_tig".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.ui.status_message.as_deref(), Some("hello_tig"));
}

#[test]
fn test_app_prompt_search_forward_and_backward() {
    let mut app = app_with(20);

    // 1. Press '/' to open SearchForward prompt
    let flow = handle_event(&key(KeyCode::Char('/')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal.as_ref().and_then(|m| m.as_prompt()).unwrap().kind,
        PromptKind::SearchForward
    );

    // Search for "c7"
    for c in "c7".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.views.main().unwrap().cursor_index(), 7);

    // 2. Press '?' to open SearchBackward prompt
    let flow = handle_event(&key(KeyCode::Char('?')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal.as_ref().and_then(|m| m.as_prompt()).unwrap().kind,
        PromptKind::SearchBackward
    );

    // Search backward for "c3"
    for c in "c3".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.views.main().unwrap().cursor_index(), 3);
}

#[test]
fn test_app_interactive_macro_and_confirmation() {
    let mut app = app_with(10);
    assert!(!app.is_read_only());

    // 0. When Read-Only mode is enabled, Action::Run is blocked with READ_ONLY_WARNING_MSG
    app.config.options.read_only = true;
    let run_cmd = Arc::new(RunCommand {
        flags: RunFlags::ECHO,
        command: "echo %(prompt Enter greeting)".to_string(),
    });
    let flow = execute_action(&mut app, &Action::Run(Arc::clone(&run_cmd)), 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );

    // Unlock Update Mode
    app.config.options.read_only = false;

    // 1. Action::Run with %(prompt <msg>) opens interactive prompt
    let flow = execute_action(&mut app, &Action::Run(run_cmd), 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .prompt_prefix(),
        "Enter greeting: "
    );

    for c in "hello_world".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    let flow = handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.ui.status_message.as_deref(), Some("hello_world"));

    // 2. Action::Run with confirm = true
    let run_cmd_confirm = Arc::new(RunCommand {
        flags: RunFlags::CONFIRM | RunFlags::ECHO,
        command: "echo confirmed_msg".to_string(),
    });
    let flow = execute_action(&mut app, &Action::Run(run_cmd_confirm), 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_confirm())
            .unwrap()
            .message,
        "Run: echo confirmed_msg? [y/N]"
    );

    // Confirm with 'y'
    let flow = handle_event(&key(KeyCode::Char('y')), &mut app, 24);
    assert_eq!(flow, Flow::Continue);
    assert!(app.modal.is_none());
    assert_eq!(app.ui.status_message.as_deref(), Some("confirmed_msg"));

    // Reject confirmation with 'n'
    let run_cmd_reject = Arc::new(RunCommand {
        flags: RunFlags::CONFIRM | RunFlags::ECHO,
        command: "echo rejected_msg".to_string(),
    });
    execute_action(&mut app, &Action::Run(run_cmd_reject), 24);
    assert!(app.modal.is_some());
    handle_event(&key(KeyCode::Char('n')), &mut app, 24);
    assert!(app.modal.is_none());
    assert_ne!(app.ui.status_message.as_deref(), Some("rejected_msg"));
}

#[test]
fn test_app_prompt_history_draft_restoration() {
    let mut app = app_with(10);

    // Submit first command
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "first_cmd".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);

    // Open prompt again, type a draft "my_draft"
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for c in "my_draft".chars() {
        handle_event(&key(KeyCode::Char(c)), &mut app, 24);
    }
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .buffer,
        "my_draft"
    );

    // Press Up: loads previous command "first_cmd"
    handle_event(&key(KeyCode::Up), &mut app, 24);
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .buffer,
        "first_cmd"
    );

    // Press Down: restores draft "my_draft"
    handle_event(&key(KeyCode::Down), &mut app, 24);
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .buffer,
        "my_draft"
    );
}

#[test]
fn test_app_search_repeat_and_wrap() {
    let mut app = app_with(10);

    // 1. Repeat search with 'n' before any search query is set
    handle_event(&key(KeyCode::Char('n')), &mut app, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("No previous search query")
    );

    // 2. Search for "c7"
    execute_search(&mut app, "c7", SearchDirection::Forward, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 7);
    assert_eq!(app.ui.status_message, None);

    // 3. Press 'n' (FindNext) when only 1 match exists: wraps around to top
    handle_event(&key(KeyCode::Char('n')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 7);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Search wrapped to top")
    );

    // 4. Press 'N' (FindPrev): searches backward, wraps around to bottom
    handle_event(&key(KeyCode::Char('N')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 7);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Search wrapped to bottom")
    );

    // 5. Search for "c" (matches every commit)
    app.views.main_mut().unwrap().set_cursor(0, 24);
    execute_search(&mut app, "c", SearchDirection::Forward, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);

    handle_event(&key(KeyCode::Char('n')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);

    handle_event(&key(KeyCode::Char('n')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 3);

    // Reverse with 'N'
    handle_event(&key(KeyCode::Char('N')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);
}

#[test]
fn test_app_search_not_found() {
    let mut app = app_with(10);
    execute_search(&mut app, "nonexistent", SearchDirection::Forward, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Pattern not found: 'nonexistent'")
    );
}

#[test]
fn test_app_search_in_diff_and_tree_view() {
    // Test search in DiffView
    let diff = test_diff();
    let mut app = AppState::default();
    app.views.set_diff(DiffView::new(diff));
    app.push_view(ViewKind::Diff);

    // In test_diff, file path is "src/main.rs"
    execute_search(&mut app, "main.rs", SearchDirection::Forward, 24);
    assert!(app.views.diff().unwrap().cursor_index() > 0);

    // Test search in TreeView
    let listing = tigrs_git::TreeListing {
        commit_oid: ObjectId::empty_tree(gix::hash::Kind::Sha1),
        path: String::new(),
        parent_path: None,
        entries: vec![
            tigrs_git::TreeEntry {
                oid: ObjectId::empty_tree(gix::hash::Kind::Sha1),
                name: "Cargo.toml".to_string(),
                path: "Cargo.toml".to_string(),
                raw_path: None,
                kind: tigrs_git::TreeEntryKind::Blob,
                mode: 0o100_644,
                size: Some(100),
            },
            tigrs_git::TreeEntry {
                oid: ObjectId::empty_tree(gix::hash::Kind::Sha1),
                name: "src".to_string(),
                path: "src".to_string(),
                raw_path: None,
                kind: tigrs_git::TreeEntryKind::Tree,
                mode: 0o040_000,
                size: None,
            },
        ],
    };
    let mut app_tree = AppState::default();
    app_tree.views.set_tree(TreeView::new(listing));
    app_tree.push_view(ViewKind::Tree);

    execute_search(&mut app_tree, "src", SearchDirection::Forward, 24);
    assert_eq!(app_tree.views.tree().unwrap().cursor(), 1);
}

#[test]
fn test_app_option_menu_workflow() {
    let mut app = app_with(5);

    // 1. Press 'o' in Main view -> opens context-aware on 3:History & Graph (item 0 = Revision Graph, item 4 = Date Format)
    handle_event(&key(KeyCode::Char('o')), &mut app, 24);
    assert!(app.modal.is_some());
    if let Some(ModalState::OptionMenu(menu)) = &app.modal {
        assert_eq!(menu.category, Some(crate::options::OptionCategory::History));
    } else {
        panic!("Expected OptionMenu modal");
    }

    // 2. Use inline '/' filter to jump directly to Date Format, press Enter to exit filter typing, then Enter to cycle in-place
    handle_event(&key(KeyCode::Char('/')), &mut app, 24);
    for ch in "date".chars() {
        handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24); // exit filter input mode
    handle_event(&key(KeyCode::Enter), &mut app, 24); // cycle Date Format in-place (menu stays open!)
    assert!(app.modal.is_some());
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short
    );
    assert_eq!(app.ui.status_message.as_deref(), Some(":set date = short"));

    // 3. First Esc clears the active '/' filter; second Esc closes the menu
    handle_event(&key(KeyCode::Esc), &mut app, 24);
    assert!(app.modal.is_some());
    handle_event(&key(KeyCode::Esc), &mut app, 24);
    assert!(app.modal.is_none());

    // 4. Press 'o', verify former hotkeys 'W' and '|' do nothing, then use '/' search to cycle ignore-space & vertical-split
    handle_event(&key(KeyCode::Char('o')), &mut app, 24);
    handle_event(&key(KeyCode::Char('W')), &mut app, 24);
    assert_eq!(
        app.config.options.ignore_space,
        crate::options::IgnoreSpace::No,
        "former hotkey 'W' must do nothing inside the Options drawer"
    );
    handle_event(&key(KeyCode::Char('/')), &mut app, 24);
    for ch in "ignore-space".chars() {
        handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    handle_event(&key(KeyCode::Right), &mut app, 24);
    assert!(app.modal.is_some());
    assert_eq!(
        app.config.options.ignore_space,
        crate::options::IgnoreSpace::All
    );
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set ignore-space = all")
    );
    handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert!(app.modal.is_none());

    // 5. Press 'o', search vertical-split, cycle it, then 'o' to close
    handle_event(&key(KeyCode::Char('o')), &mut app, 24);
    handle_event(&key(KeyCode::Char('|')), &mut app, 24);
    assert_eq!(
        app.config.options.vertical_split,
        crate::options::VerticalSplitMode::Auto,
        "former hotkey '|' must do nothing inside the Options drawer"
    );
    handle_event(&key(KeyCode::Char('/')), &mut app, 24);
    for ch in "vertical-split".chars() {
        handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    handle_event(&key(KeyCode::Char(' ')), &mut app, 24);
    assert!(app.modal.is_some());
    assert_eq!(
        app.config.options.vertical_split,
        crate::options::VerticalSplitMode::Horizontal
    );
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set vertical-split = horizontal")
    );
    handle_event(&key(KeyCode::Char('o')), &mut app, 24);
    assert!(app.modal.is_none());
}

#[test]
fn test_app_direct_toggle_keys() {
    let mut app = app_with(5);

    // Direct key '#' or '.' toggles line-number
    handle_event(&key(KeyCode::Char('#')), &mut app, 24);
    assert!(app.config.options.line_number);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set line-number = yes")
    );

    handle_event(&key(KeyCode::Char('.')), &mut app, 24);
    assert!(!app.config.options.line_number);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set line-number = no")
    );

    // Direct key 'D' cycles date
    handle_event(&key(KeyCode::Char('D')), &mut app, 24);
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short
    );

    // Direct key 'A' cycles author
    handle_event(&key(KeyCode::Char('A')), &mut app, 24);
    assert_eq!(
        app.config.options.author_format,
        crate::options::AuthorFormat::Abbreviated
    );

    // Direct key 'X' toggles id
    handle_event(&key(KeyCode::Char('X')), &mut app, 24);
    assert!(app.config.options.commit_id);

    // Direct key 'w' toggles word-diff (default is true)
    handle_event(&key(KeyCode::Char('w')), &mut app, 24);
    assert!(!app.config.options.word_diff);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set word-diff = no")
    );
}

#[test]
fn test_app_toggle_via_prompt_command() {
    let mut app = app_with(5);

    // Run :toggle line-number
    let parsed = ParsedCommand::parse("toggle line-number");
    execute_parsed_command(&mut app, parsed, 24);
    assert!(app.config.options.line_number);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(":set line-number = yes")
    );

    // Run :toggle date
    let parsed = ParsedCommand::parse(":toggle date");
    execute_parsed_command(&mut app, parsed, 24);
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short
    );
}

#[test]
fn test_view_rendering_with_options() {
    let mut app = app_with(3);
    let mut buf = Vec::new();

    // 1. Default render: no line number
    render_active(&app, &mut buf, 80, 24).unwrap();
    let rendered_default = String::from_utf8_lossy(&buf);
    assert!(!rendered_default.contains("   1 "));

    // 2. Enable line numbers: MainView does NOT render row numbers (only source code / diff views do)
    app.config.options.line_number = true;
    buf.clear();
    render_active(&app, &mut buf, 80, 24).unwrap();
    let rendered_lineno = String::from_utf8_lossy(&buf);
    assert!(!rendered_lineno.contains("   1 "));

    // 3. Enable commit_id: renders short SHA
    app.config.options.commit_id = true;
    buf.clear();
    render_active(&app, &mut buf, 80, 24).unwrap();
    let rendered_id = String::from_utf8_lossy(&buf);
    let short_sha = app.views.main().unwrap().commits()[0].short_id();
    assert!(rendered_id.contains(&short_sha));
}

#[test]
fn test_split_view_vertical_rendering() {
    let mut app = app_with(5);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;

    let mut term = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term, 80, 24).unwrap();

    let left_title = term.line_text_raw(0);
    assert!(left_title.contains("[main]"));
    assert!(left_title.contains('│'));
    assert!(left_title.contains("[diff]"));
}

#[test]
fn test_split_view_horizontal_rendering() {
    let mut app = app_with(5);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;

    let mut term = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term, 80, 24).unwrap();

    // Default split_view_height = 67%: secondary Diff gets 16 rows (y = 8..24), primary Main gets 8 rows (y = 0..8).
    term.assert_line_contains(0, "[main]");
    term.assert_line_contains(8, "[diff]");
}

#[test]
fn test_split_view_tab_focus_switching() {
    let mut app = app_with(5);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;

    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let (primary, secondary) = app.split_views().unwrap();
    assert_eq!(primary, ViewKind::Main);
    assert_eq!(secondary, ViewKind::Diff);

    handle_event(&key(KeyCode::Tab), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Main));

    let (primary2, secondary2) = app.split_views().unwrap();
    assert_eq!(primary2, ViewKind::Main);
    assert_eq!(secondary2, ViewKind::Diff);

    handle_event(&key(KeyCode::Tab), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
}

#[test]
fn test_split_view_maximize_toggle() {
    let mut app = app_with(5);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);

    assert!(!app.views.is_maximized());

    handle_event(&key(KeyCode::Char('O')), &mut app, 24);
    assert!(app.views.is_maximized());
    assert_eq!(app.ui.status_message.as_deref(), Some("View maximized"));

    let mut term = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term, 80, 24).unwrap();
    term.assert_line_contains(0, "[diff]");

    handle_event(&key(KeyCode::Char('O')), &mut app, 24);
    assert!(!app.views.is_maximized());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("View split restored")
    );

    term.clear();
    render_active(&app, &mut term, 80, 24).unwrap();
    term.assert_line_contains(0, "[main]");
    term.assert_line_contains(8, "[diff]");
}

#[test]
fn test_split_view_cursor_diff_sync() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);

    std::fs::write(p.join("c1.txt"), "commit 1\n").unwrap();
    run(&["add", "c1.txt"]);
    run(&["commit", "-m", "first commit"]);

    std::fs::write(p.join("c2.txt"), "commit 2\n").unwrap();
    run(&["add", "c2.txt"]);
    run(&["commit", "-m", "second commit"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let head_id = engine.head_commit_id().unwrap();

    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.engine = Some(engine);

    if let (Some(main), Some(eng)) = (app.views.main_mut(), &app.engine) {
        let (_src, token) = CancellationToken::new();
        if let Ok(iter) = eng.stream_commits(Some(head_id), Some(10), token) {
            for batch in iter.flatten() {
                main.append_commits(batch);
            }
        }
        main.set_finished();
    }

    let commits = app.views.main().unwrap().commits().to_vec();
    assert_eq!(commits.len(), 2);
    let c2_id = commits[0].id;
    let c1_id = commits[1].id;

    app.push_view(ViewKind::Main);
    // Open DiffView for c2
    let diff_data = app
        .engine
        .as_ref()
        .unwrap()
        .compute_commit_diff(c2_id)
        .unwrap();
    app.views.set_diff(DiffView::new(diff_data));
    app.push_view(ViewKind::Diff);

    // Tab focus to MainView
    handle_event(&key(KeyCode::Tab), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c2_id));

    // Move cursor down in MainView -> moves to c1
    handle_event(&key(KeyCode::Down), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    // Split diff should have automatically synchronized to c1!
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c1_id));

    // Move cursor up in MainView -> moves back to c2
    handle_event(&key(KeyCode::Up), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    // Split diff should have automatically synchronized back to c2!
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c2_id));
}

#[test]
fn test_split_view_status_staging_sync() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);

    std::fs::write(p.join("file_a.txt"), "hello a\n").unwrap();
    std::fs::write(p.join("file_b.txt"), "hello b\n").unwrap();
    run(&["add", "file_a.txt", "file_b.txt"]);
    run(&["commit", "-m", "initial"]);

    std::fs::write(p.join("file_a.txt"), "hello a modified\n").unwrap();
    std::fs::write(p.join("file_b.txt"), "hello b modified\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    assert_eq!(report.unstaged.len(), 2);

    let mut app = AppState::default();
    app.views.set_status(StatusView::new(report));
    app.engine = Some(engine);

    let initial_item = app.views.status().unwrap().selected_item().unwrap().clone();
    let initial_diff = app
        .engine
        .as_ref()
        .unwrap()
        .compute_status_item_diff(&initial_item)
        .unwrap();
    app.views
        .set_diff(DiffView::new_status(initial_diff, initial_item.clone()));

    app.push_view(ViewKind::Status);
    app.push_view(ViewKind::Diff);

    // Tab focus to StatusView
    handle_event(&key(KeyCode::Tab), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Status));

    // Move down to next file in StatusView
    handle_event(&key(KeyCode::Down), &mut app, 24);
    let next_item = app.views.status().unwrap().selected_item().unwrap().clone();
    assert_ne!(initial_item.path, next_item.path);

    // Split diff should have automatically synchronized to next_item!
    let diff_item = app.views.diff().and_then(DiffView::status_item).unwrap();
    assert_eq!(diff_item.path, next_item.path);
}

#[test]
fn test_prompt_command_line_number_and_quit() {
    let mut app = AppState::default();
    app.views.set_help(HelpView::new());
    app.push_view(ViewKind::Help);

    // Jump to line 5
    let flow = execute_parsed_command(&mut app, ParsedCommand::LineNumber(5), 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.views.help().unwrap().cursor(), 4);

    // Execute quit command :q
    let quit_cmd = ParsedCommand::parse(":q");
    let flow_quit = execute_parsed_command(&mut app, quit_cmd, 24);
    assert_eq!(flow_quit, Flow::Quit);
}

#[test]
fn test_search_in_refs_and_help_view() {
    let mut app = AppState::default();
    app.views.set_help(HelpView::new());
    app.push_view(ViewKind::Help);

    // Search for "view-diff"
    execute_search(&mut app, "view-diff", SearchDirection::Forward, 24);
    let cursor_help = app.views.help().unwrap().cursor();
    assert!(cursor_help > 0);

    // Search in RefsView
    let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
    let refs = vec![
        tigrs_git::RefEntry {
            name: "main".to_string(),
            full_name: "refs/heads/main".to_string(),
            kind: tigrs_git::RefKind::LocalBranch,
            commit_id: oid,
            summary: "Initial commit".to_string(),
            author_name: "Alice".to_string(),
            author_time_secs: 1_700_000_000,
        },
        tigrs_git::RefEntry {
            name: "release-candidate".to_string(),
            full_name: "refs/tags/release-candidate".to_string(),
            kind: tigrs_git::RefKind::Tag,
            commit_id: oid,
            summary: "RC1".to_string(),
            author_name: "Bob".to_string(),
            author_time_secs: 1_700_001_000,
        },
    ];
    let mut app_refs = AppState::default();
    app_refs.views.set_refs(RefsView::new(refs));
    app_refs.push_view(ViewKind::Refs);

    execute_search(&mut app_refs, "release", SearchDirection::Forward, 24);
    assert_eq!(app_refs.views.refs().unwrap().cursor(), 1);
}

#[test]
fn test_search_in_all_remaining_views() {
    let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();

    // 1. BlobView
    let blob = tigrs_git::BlobContent {
        oid,
        path: "file.rs".to_string(),
        size: 20,
        lines: vec![
            "first line".to_string(),
            "target needle in blob".to_string(),
        ]
        .into(),
        is_binary: false,
    };
    let mut app_blob = AppState::default();
    app_blob.views.set_blob(BlobView::new(oid, blob));
    app_blob.push_view(ViewKind::Blob);
    execute_search(&mut app_blob, "needle", SearchDirection::Forward, 24);
    assert_eq!(app_blob.views.blob().unwrap().cursor(), 1);

    // 2. BlameView
    let blame_res = tigrs_git::BlameResult {
        commit_id: oid,
        path: "test.rs".to_string(),
        is_binary: false,
        lines: vec![
            tigrs_git::BlameLine {
                line_number: 1,
                commit_id: oid,
                short_commit_id: Arc::from("11111111"),
                author: Arc::from("Alice"),
                author_date: Arc::from("2026-09-10"),
                summary: Arc::from("First"),
                content: "hello".to_string(),
                is_hunk_start: true,
                parent_commit_id: None,
                source_path: None,
                raw_source_path: None,
                source_line_number: 1,
            },
            tigrs_git::BlameLine {
                line_number: 2,
                commit_id: oid,
                short_commit_id: Arc::from("22222222"),
                author: Arc::from("BobTarget"),
                author_date: Arc::from("2026-09-12"),
                summary: Arc::from("Second"),
                content: "world".to_string(),
                is_hunk_start: true,
                parent_commit_id: None,
                source_path: None,
                raw_source_path: None,
                source_line_number: 2,
            },
        ],
    };
    let mut app_blame = AppState::default();
    app_blame.views.set_blame(BlameView::from_result(blame_res));
    app_blame.push_view(ViewKind::Blame);
    execute_search(&mut app_blame, "BobTarget", SearchDirection::Forward, 24);
    assert_eq!(app_blame.views.blame().unwrap().cursor(), 1);

    // 3. StatusView
    let status_report = tigrs_git::StatusReport {
        staged: vec![
            tigrs_git::StatusItem::new('M', tigrs_git::StatusSection::Staged, "file_a.txt", None),
            tigrs_git::StatusItem::new(
                'A',
                tigrs_git::StatusSection::Staged,
                "special_target.txt",
                None,
            ),
        ],
        ..Default::default()
    };
    let mut app_status = AppState::default();
    app_status.views.set_status(StatusView::new(status_report));
    app_status.push_view(ViewKind::Status);
    execute_search(
        &mut app_status,
        "special_target",
        SearchDirection::Forward,
        24,
    );
    assert!(app_status.views.status().unwrap().cursor_index() > 0);

    // 4. StashView
    let stashes = vec![
        tigrs_git::StashEntry {
            index: 0,
            commit_id: oid,
            summary: "first stash".to_string(),
            time_secs: 100,
        },
        tigrs_git::StashEntry {
            index: 1,
            commit_id: oid,
            summary: "my stash needle".to_string(),
            time_secs: 200,
        },
    ];
    let mut app_stash = AppState::default();
    app_stash.views.set_stash(StashView::new(stashes));
    app_stash.push_view(ViewKind::Stash);
    execute_search(&mut app_stash, "needle", SearchDirection::Forward, 24);
    assert_eq!(app_stash.views.stash().unwrap().cursor(), 1);

    // 5. GrepView
    let grep_matches = vec![
        GrepMatch {
            path: "src/a.rs".to_string(),
            raw_path: None,
            line_num: 1,
            content: "nothing".to_string(),
        },
        GrepMatch {
            path: "src/b.rs".to_string(),
            raw_path: None,
            line_num: 10,
            content: "found keyword here".to_string(),
        },
    ];
    let mut app_grep = AppState::default();
    app_grep
        .views
        .set_grep(GrepView::new("keyword".to_string(), grep_matches));
    app_grep.push_view(ViewKind::Grep);
    execute_search(&mut app_grep, "found keyword", SearchDirection::Forward, 24);
    assert_eq!(app_grep.views.grep().unwrap().cursor(), 1);

    // 6. ReflogView
    let reflog_entries = vec![
        tigrs_git::ReflogEntry {
            index: 0,
            old_id: oid,
            new_id: oid,
            committer_name: "Tester".to_string(),
            time_secs: 100,
            message: "commit 1".to_string(),
        },
        tigrs_git::ReflogEntry {
            index: 1,
            old_id: oid,
            new_id: oid,
            committer_name: "Tester".to_string(),
            time_secs: 200,
            message: "rebase target entry".to_string(),
        },
    ];
    let mut app_reflog = AppState::default();
    app_reflog
        .views
        .set_reflog(ReflogView::new("HEAD".to_string(), reflog_entries));
    app_reflog.push_view(ViewKind::Reflog);
    execute_search(
        &mut app_reflog,
        "rebase target",
        SearchDirection::Forward,
        24,
    );
    assert_eq!(app_reflog.views.reflog().unwrap().cursor(), 1);

    // 7. PagerView
    let mut app_pager = AppState::default();
    app_pager.views.set_pager(PagerView::new(
        "log".to_string(),
        vec!["line 0".to_string(), "target line in pager".to_string()],
    ));
    app_pager.push_view(ViewKind::Pager);
    execute_search(&mut app_pager, "target line", SearchDirection::Forward, 24);
    assert_eq!(app_pager.views.pager().unwrap().cursor(), 1);
}

#[test]
fn test_split_view_small_terminal_fallback() {
    let mut app = AppState::default();
    app.views.set_help(HelpView::new());
    app.views.set_pager(PagerView::new(
        "log".to_string(),
        vec!["line 1".to_string()],
    ));
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
    app.push_view(ViewKind::Help);
    app.push_view(ViewKind::Pager);

    let mut buf = Vec::new();
    // Terminal smaller than min vertical split threshold (width < 30)
    let res = render_active_direct(&app, &mut buf, 20, 5);
    assert!(res.is_ok());
    let output = String::from_utf8_lossy(&buf);
    // Vertical split border '│' should NOT be present because it fell back to single view
    assert!(!output.contains('│'));
}

#[test]
fn test_diff_view_parent_navigation() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);

    std::fs::write(p.join("file.txt"), "v1\n").unwrap();
    run(&["add", "file.txt"]);
    run(&["commit", "-m", "first"]);

    std::fs::write(p.join("file.txt"), "v2\n").unwrap();
    run(&["commit", "-a", "-m", "second"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let head_id = engine.head_commit_id().unwrap();
    let (_src, token) = CancellationToken::new();

    let mut main = MainView::new("main".to_string());
    if let Ok(iter) = engine.stream_commits(Some(head_id), Some(10), token) {
        for batch in iter.flatten() {
            main.append_commits(batch);
        }
    }
    main.set_finished();

    let commits = main.commits().to_vec();
    assert_eq!(commits.len(), 2);
    let c2_id = commits[0].id;
    let c1_id = commits[1].id;

    let diff_data = engine.compute_commit_diff(c2_id).unwrap();
    let mut app = AppState::default();
    app.views.set_main(main);
    app.views.set_diff(DiffView::new(diff_data));
    app.engine = Some(engine);
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);

    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c2_id));

    // Press ',' (Action::Parent) to go to previous/parent commit
    handle_event(&key(KeyCode::Char(',')), &mut app, 24);

    // DiffView should now show the parent commit (c1)!
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c1_id));
}

/// Builds a repo with `count` commits plus a Main->Diff stack focused on the diff.
fn diff_over_log_app(count: usize) -> (tempfile::TempDir, AppState, Vec<tigrs_git::ObjectId>) {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);

    for i in 0..count {
        std::fs::write(p.join("file.txt"), format!("v{i}\n")).unwrap();
        run(&["add", "file.txt"]);
        run(&["commit", "-m", &format!("commit {i}")]);
    }

    let engine = GitEngine::open(Some(p)).unwrap();
    let head_id = engine.head_commit_id().unwrap();
    let (_src, token) = CancellationToken::new();

    let mut main = MainView::new("main".to_string());
    if let Ok(iter) = engine.stream_commits(Some(head_id), Some(100), token) {
        for batch in iter.flatten() {
            main.append_commits(batch);
        }
    }
    main.set_finished();

    let ids: Vec<_> = main.commits().iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), count);

    let diff_data = engine.compute_commit_diff(ids[0]).unwrap();
    let mut app = AppState::default();
    app.views.set_main(main);
    app.views.set_diff(DiffView::new(diff_data));
    app.engine = Some(engine);
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);

    (tmp, app, ids)
}

/// Regression: in a commit diff view the arrow keys must scroll the diff
/// body, not jump commits. They were bound to `next`/`previous`, so `<Down>`
/// walked the log *upwards* and `<Up>` appeared dead because the diff was
/// already pinned to its first line.
#[test]
fn test_diff_view_arrow_keys_scroll_diff_not_commits() {
    let (_tmp, mut app, ids) = diff_over_log_app(3);

    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.diff().unwrap().cursor_index(), 0);

    // <Down> moves the diff cursor down and leaves the commit selection alone.
    handle_event(&key(KeyCode::Down), &mut app, 24);
    assert_eq!(
        app.views.diff().unwrap().cursor_index(),
        1,
        "<Down> must advance the diff cursor"
    );
    assert_eq!(
        app.views.main().unwrap().cursor_index(),
        0,
        "<Down> must not jump to another commit"
    );
    assert_eq!(
        app.views.diff().map(DiffView::commit_id),
        Some(ids[0]),
        "<Down> must keep showing the same commit"
    );

    // <Up> is the exact inverse and actually moves.
    handle_event(&key(KeyCode::Up), &mut app, 24);
    assert_eq!(
        app.views.diff().unwrap().cursor_index(),
        0,
        "<Up> must move the diff cursor back"
    );
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[0]));
}

/// `next`/`previous` steer the parent log view and are exact mirrors:
/// `J`/`<Ctrl-N>` step to the older commit, `K`/`<Ctrl-P>` back to the newer.
#[test]
fn test_next_previous_step_parent_view_symmetrically() {
    let (_tmp, mut app, ids) = diff_over_log_app(3);

    assert_eq!(app.parent_view(), Some(ViewKind::Main));

    handle_event(&key(KeyCode::Char('J')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[1]));

    handle_event(&key(KeyCode::Char('J')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[2]));

    handle_event(&key(KeyCode::Char('K')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[1]));

    handle_event(&key(KeyCode::Char('K')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[0]));

    // Clamped at the top: `previous` is a no-op rather than wrapping.
    handle_event(&key(KeyCode::Char('K')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(ids[0]));

    // Ctrl-N / Ctrl-P are aliases with identical directions.
    handle_event(&ctrl_key('n'), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    handle_event(&ctrl_key('p'), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
}

/// With no parent (a root view), `next`/`previous` degrade to moving the
/// focused view's own cursor, matching upstream Tig.
#[test]
fn test_next_previous_without_parent_moves_own_cursor() {
    let mut app = app_with(10);
    app.push_view(ViewKind::Main);

    assert_eq!(app.parent_view(), None);

    handle_event(&key(KeyCode::Char('J')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);

    handle_event(&key(KeyCode::Char('K')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
}

#[test]
fn test_active_view_visible_height_calculation() {
    let mut app = app_with(50);
    // Single view: terminal 80x24 -> visible height is 24 - 2 = 22
    assert_eq!(app.active_view_visible_height(80, 24), 22);

    // Add DiffView and push both to stack for horizontal split
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);

    // Terminal 80x24 with default split_view_height = 67%:
    // top pane = 8 (visible 6), bottom pane = 16 (visible 14)
    // Active view is Diff (bottom/secondary) -> 14
    assert_eq!(app.active_view_visible_height(80, 24), 14);

    // Tab focus to Main (top/primary) -> 6
    handle_event(&key(KeyCode::Tab), &mut app, 6);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert_eq!(app.active_view_visible_height(80, 24), 6);

    // Odd terminal height: 25 -> bottom_h = round(25 * 67%) = 17 (visible 15), top_h = 8 (visible 6)
    assert_eq!(app.active_view_visible_height(80, 25), 6);
    // Tab back to Diff (bottom)
    handle_event(&key(KeyCode::Tab), &mut app, 6);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert_eq!(app.active_view_visible_height(80, 25), 15);

    // Explicit 50% horizontal split restores 12/12 (and 12/13 on odd 25)
    app.config.options.split_view_height = crate::options::SplitSize::Percent(50);
    assert_eq!(app.active_view_visible_height(80, 24), 10);
    assert_eq!(app.active_view_visible_height(80, 25), 11);

    // Vertical split: full vertical height minus header/status
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
    assert_eq!(app.active_view_visible_height(80, 24), 22);
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;

    // Maximized view: full height minus header/status
    app.views.set_maximized(true);
    assert_eq!(app.active_view_visible_height(80, 24), 22);
    app.views.set_maximized(false);

    // Small terminal below split threshold: fallback to single view height
    assert_eq!(app.active_view_visible_height(15, 5), 3);
}

#[test]
fn test_split_view_cursor_scrolls_down_at_pane_boundary() {
    let mut app = app_with(50);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);

    // Switch focus to MainView in top pane
    handle_event_with_dimensions(&key(KeyCode::Tab), &mut app, 80, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Main));

    // In 80x24 terminal with default 67% horizontal split, top pane has 8 rows (6 visible content rows).
    let main = app.views.main().unwrap();
    assert_eq!(main.cursor_index(), 0);
    assert_eq!(main.scroll_offset(), 0);

    // Move down 5 times to reach the bottom visible row of the pane (index 5)
    for _ in 0..5 {
        handle_event_with_dimensions(&key(KeyCode::Down), &mut app, 80, 24);
    }
    let main = app.views.main().unwrap();
    assert_eq!(main.cursor_index(), 5);
    assert_eq!(main.scroll_offset(), 0);

    // Stepping past the bottom row (6th move) MUST roll the view down (scroll_offset = 1)
    handle_event_with_dimensions(&key(KeyCode::Down), &mut app, 80, 24);
    let main = app.views.main().unwrap();
    assert_eq!(main.cursor_index(), 6);
    assert_eq!(
        main.scroll_offset(),
        1,
        "View must roll down when cursor steps beyond visible pane height"
    );

    // Move down 5 more times
    for _ in 0..5 {
        handle_event_with_dimensions(&key(KeyCode::Down), &mut app, 80, 24);
    }
    let main = app.views.main().unwrap();
    assert_eq!(main.cursor_index(), 11);
    assert_eq!(main.scroll_offset(), 6);

    // Move back up to the top
    for _ in 0..11 {
        handle_event_with_dimensions(&key(KeyCode::Up), &mut app, 80, 24);
    }
    let main = app.views.main().unwrap();
    assert_eq!(main.cursor_index(), 0);
    assert_eq!(main.scroll_offset(), 0);
}

#[test]
fn test_scroll_actions_ctrl_e_and_ctrl_y() {
    let mut app = app_with(50);
    let visible = 10;
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // Ctrl-E (ScrollLineDown): scrolls content down by 1 line
    handle_event(&ctrl_key('e'), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 1);
    // Cursor pulled along if it fell out of the viewport
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);

    // Scroll down 4 more lines
    for _ in 0..4 {
        handle_event(&ctrl_key('e'), &mut app, visible);
    }
    assert_eq!(app.views.main().unwrap().scroll_offset(), 5);
    assert_eq!(app.views.main().unwrap().cursor_index(), 5);

    // Ctrl-Y (ScrollLineUp): scrolls content up by 1 line
    handle_event(&ctrl_key('y'), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 4);

    // Move cursor to bottom of viewport (offset 4, visible 10 -> cursor can be up to 13)
    app.views.main_mut().unwrap().set_cursor(13, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 4);
    assert_eq!(app.views.main().unwrap().cursor_index(), 13);

    // ScrollLineUp pulls cursor up when it would exceed the new viewport
    handle_event(&ctrl_key('y'), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 3);
    assert_eq!(app.views.main().unwrap().cursor_index(), 12);
}

#[test]
fn test_mouse_wheel_scrolling() {
    let mut app = app_with(50);
    app.config.options.mouse = true;
    let visible = 10;
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

    // Mouse wheel scroll down: scrolls by 3 lines
    handle_event(&mouse_scroll_down(), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 3);
    assert_eq!(app.views.main().unwrap().cursor_index(), 3);

    // Mouse wheel scroll down again
    handle_event(&mouse_scroll_down(), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 6);
    assert_eq!(app.views.main().unwrap().cursor_index(), 6);

    // Mouse wheel scroll up: scrolls back by 3 lines
    handle_event(&mouse_scroll_up(), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 3);

    // Mouse wheel scroll up to top
    handle_event(&mouse_scroll_up(), &mut app, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
}

#[test]
fn test_page_down_and_page_up_scrolling() {
    let mut app = app_with(50);
    let visible = 10;
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

    // PageDown (MovePageDown): moves down by visible - 2 = 8 lines
    handle_event(&key(KeyCode::PageDown), &mut app, visible);
    assert_eq!(app.views.main().unwrap().cursor_index(), 8);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

    // Second PageDown moves down to 16, rolling the view down (scroll_offset = 7)
    handle_event(&key(KeyCode::PageDown), &mut app, visible);
    assert_eq!(app.views.main().unwrap().cursor_index(), 16);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 7);

    // PageUp (MovePageUp): moves back up to 8
    handle_event(&key(KeyCode::PageUp), &mut app, visible);
    assert_eq!(app.views.main().unwrap().cursor_index(), 8);

    // Second PageUp moves back to 0 (scroll_offset = 0)
    handle_event(&key(KeyCode::PageUp), &mut app, visible);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

    // Action::ScrollPageDown scrolls viewport down by step (8)
    execute_action(&mut app, &Action::ScrollPageDown, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 8);
    assert_eq!(app.views.main().unwrap().cursor_index(), 8);

    // Action::ScrollPageUp scrolls viewport back up
    execute_action(&mut app, &Action::ScrollPageUp, visible);
    assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
}

/// Builds a diff with `lines` context lines so the diff pane has content to scroll.
fn tall_test_diff(lines: usize) -> CommitDiff {
    let mut diff = test_diff();
    diff.files[0].hunks[0].lines = (0..lines)
        .map(|i| HunkLine {
            kind: DiffLineKind::Context,
            content: format!("line {i}"),
            no_newline_at_eof: false,
        })
        .collect();
    diff
}

/// Builds a Main+Diff split app, focused on the Diff pane.
fn split_app(vertical: bool) -> AppState {
    let mut app = app_with(50);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(tall_test_diff(400)));
    app.push_view(ViewKind::Diff);
    app.config.options.vertical_split = if vertical {
        crate::options::VerticalSplitMode::Vertical
    } else {
        crate::options::VerticalSplitMode::Horizontal
    };
    app.config.options.mouse = true;
    app
}

fn main_offset(app: &AppState) -> usize {
    app.views.main().unwrap().scroll_offset()
}

fn diff_offset(app: &AppState) -> usize {
    app.views.diff().unwrap().scroll_offset()
}

#[test]
fn test_view_layout_vertical_split_geometry() {
    let app = split_app(true);

    let layout = app.view_layout(100, 24).expect("layout");
    let ViewLayout::Split {
        primary,
        secondary,
        vertical,
    } = layout
    else {
        panic!("expected split layout, got {layout:?}");
    };

    assert!(vertical);
    // One column is reserved for the separator between the panes.
    assert_eq!(
        primary,
        PaneLayout {
            kind: ViewKind::Main,
            x: 0,
            y: 0,
            width: 49,
            height: 24,
        }
    );
    assert_eq!(
        secondary,
        PaneLayout {
            kind: ViewKind::Diff,
            x: 50,
            y: 0,
            width: 50,
            height: 24,
        }
    );
    // Both panes span the full terminal height, so both show 22 content rows.
    assert_eq!(primary.visible_height(), 22);
    assert_eq!(secondary.visible_height(), 22);
    assert_eq!(
        primary.width + 1 + secondary.width,
        100,
        "panes plus separator must exactly fill the terminal width"
    );
}

#[test]
fn test_view_layout_horizontal_split_geometry() {
    let app = split_app(false);

    let layout = app.view_layout(80, 24).expect("layout");
    let ViewLayout::Split {
        primary,
        secondary,
        vertical,
    } = layout
    else {
        panic!("expected split layout, got {layout:?}");
    };
    assert!(!vertical);
    // Default split_view_height = 67%: primary = 8 rows, secondary = 16 rows
    assert_eq!(primary.y, 0);
    assert_eq!(primary.height, 8);
    assert_eq!(secondary.y, 8);
    assert_eq!(secondary.height, 16);
    assert_eq!(primary.width, 80);
    assert_eq!(secondary.width, 80);

    // Odd heights with 67%: round(25 * 67%) = 17 for bottom, 8 for top.
    let layout = app.view_layout(80, 25).expect("layout");
    let ViewLayout::Split {
        primary, secondary, ..
    } = layout
    else {
        panic!("expected split layout");
    };
    assert_eq!(primary.height, 8);
    assert_eq!(secondary.y, 8);
    assert_eq!(secondary.height, 17);
    assert_eq!(primary.visible_height(), 6);
    assert_eq!(secondary.visible_height(), 15);

    // Explicit 50% split_view_height gives 12/12 on 24 and 12/13 on 25.
    let mut half_app = split_app(false);
    half_app.config.options.split_view_height = crate::options::SplitSize::Percent(50);
    let ViewLayout::Split {
        primary, secondary, ..
    } = half_app.view_layout(80, 25).expect("layout")
    else {
        panic!("expected split layout");
    };
    assert_eq!(primary.height, 12);
    assert_eq!(secondary.height, 13);
}

#[test]
fn test_view_layout_single_maximized_and_below_threshold() {
    let mut app = app_with(50);
    assert_eq!(
        app.view_layout(80, 24),
        Some(ViewLayout::Single(PaneLayout {
            kind: ViewKind::Main,
            x: 0,
            y: 0,
            width: 80,
            height: 24,
        }))
    );

    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Diff);

    // A maximized view never splits.
    app.views.set_maximized(true);
    assert!(matches!(
        app.view_layout(80, 24),
        Some(ViewLayout::Single(_))
    ));
    app.views.set_maximized(false);

    // Terminals below the split thresholds fall back to a single pane.
    assert!(matches!(
        app.view_layout(19, 24),
        Some(ViewLayout::Single(_))
    ));
    assert!(matches!(
        app.view_layout(80, 5),
        Some(ViewLayout::Single(_))
    ));
    app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
    assert!(matches!(
        app.view_layout(29, 24),
        Some(ViewLayout::Single(_))
    ));
    assert!(matches!(
        app.view_layout(80, 3),
        Some(ViewLayout::Single(_))
    ));

    // No active view means no layout at all.
    let empty = AppState::default();
    assert_eq!(empty.view_layout(80, 24), None);
}

#[test]
fn test_view_layout_pane_hit_testing() {
    let app = split_app(true);
    let layout = app.view_layout(100, 24).expect("layout");

    assert_eq!(
        layout.pane_at(0, 0).map(|p| p.kind),
        Some(ViewKind::Main),
        "top-left cell belongs to the left pane"
    );
    assert_eq!(layout.pane_at(48, 23).map(|p| p.kind), Some(ViewKind::Main));
    assert_eq!(
        layout.pane_at(49, 12),
        None,
        "separator column belongs to no pane"
    );
    assert_eq!(layout.pane_at(50, 0).map(|p| p.kind), Some(ViewKind::Diff));
    assert_eq!(layout.pane_at(99, 23).map(|p| p.kind), Some(ViewKind::Diff));
    assert_eq!(layout.pane_at(100, 0), None, "column past the right edge");
    assert_eq!(layout.pane_at(0, 24), None, "row past the bottom edge");

    assert_eq!(layout.pane_for(ViewKind::Main).map(|p| p.x), Some(0));
    assert_eq!(layout.pane_for(ViewKind::Diff).map(|p| p.x), Some(50));
    assert_eq!(layout.pane_for(ViewKind::Status), None);

    // Horizontal split hit testing splits on rows instead of columns (default 67%: rows 0..8 top, 8..24 bottom).
    let app = split_app(false);
    let layout = app.view_layout(80, 24).expect("layout");
    assert_eq!(layout.pane_at(40, 7).map(|p| p.kind), Some(ViewKind::Main));
    assert_eq!(layout.pane_at(40, 8).map(|p| p.kind), Some(ViewKind::Diff));
}

#[test]
fn test_mouse_wheel_scrolls_pane_under_pointer_in_vertical_split() {
    let mut app = split_app(true);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Pointer over the unfocused left pane: the left pane must roll down,
    // the focused right pane must stay put, and focus must not move.
    handle_event_with_dimensions(&mouse_scroll_down_at(10, 12), &mut app, 100, 24);
    assert_eq!(main_offset(&app), 3, "pane under the pointer must scroll");
    assert_eq!(diff_offset(&app), 0, "focused pane must not scroll");
    assert_eq!(
        app.active_view(),
        Some(ViewKind::Diff),
        "scrolling must not steal focus"
    );

    handle_event_with_dimensions(&mouse_scroll_down_at(10, 12), &mut app, 100, 24);
    assert_eq!(main_offset(&app), 6);
    assert_eq!(diff_offset(&app), 0);

    handle_event_with_dimensions(&mouse_scroll_up_at(10, 12), &mut app, 100, 24);
    assert_eq!(main_offset(&app), 3);

    // Pointer over the focused right pane: only the diff scrolls.
    handle_event_with_dimensions(&mouse_scroll_down_at(70, 12), &mut app, 100, 24);
    assert_eq!(diff_offset(&app), 3);
    assert_eq!(main_offset(&app), 3);
}

#[test]
fn test_mouse_wheel_scrolls_pane_under_pointer_in_horizontal_split() {
    let mut app = split_app(false);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Row 3 is inside the top (Main) pane of an 80x24 terminal.
    handle_event_with_dimensions(&mouse_scroll_down_at(10, 3), &mut app, 80, 24);
    assert_eq!(main_offset(&app), 3);
    assert_eq!(diff_offset(&app), 0);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Row 20 is inside the bottom (Diff) pane.
    handle_event_with_dimensions(&mouse_scroll_down_at(10, 20), &mut app, 80, 24);
    assert_eq!(main_offset(&app), 3);
    assert_eq!(diff_offset(&app), 3);
}

#[test]
fn test_mouse_wheel_clamps_using_the_pointed_pane_height() {
    // At 80x25 with default 67% split, the top pane shows 6 content rows and the bottom pane 15,
    // so the clamp proves the pointed-at pane's own height is used.
    let mut app = split_app(false);
    for _ in 0..40 {
        handle_event_with_dimensions(&mouse_scroll_down_at(10, 3), &mut app, 80, 25);
    }
    assert_eq!(
        main_offset(&app),
        44,
        "main has 50 commits and a 6-row pane, so it clamps at 44"
    );
}

#[test]
fn test_mouse_wheel_over_separator_falls_back_to_focused_pane() {
    let mut app = split_app(true);
    // Column 49 is the separator in a 100-column vertical split.
    handle_event_with_dimensions(&mouse_scroll_down_at(49, 12), &mut app, 100, 24);
    assert_eq!(diff_offset(&app), 3, "separator routes to the focused pane");
    assert_eq!(main_offset(&app), 0);
}

#[test]
fn test_mouse_wheel_without_dimensions_uses_focused_pane() {
    // `handle_event` has no geometry, so it must keep the legacy behaviour
    // of scrolling whichever pane holds focus.
    let mut app = split_app(true);
    handle_event(&mouse_scroll_down_at(10, 12), &mut app, 22);
    assert_eq!(diff_offset(&app), 3);
    assert_eq!(main_offset(&app), 0);
}

#[test]
fn test_mouse_step1_public_reader_api_and_event_outcome_scheduling() {
    // Compile-time check preserving public `InputReader::receiver() -> &Receiver<Event>` signature.
    let _: fn(&crate::tty::InputReader) -> &crossbeam_channel::Receiver<Event> =
        crate::tty::InputReader::receiver;
    let _: fn(&Event, &mut AppState, usize) -> Flow = handle_event;
    let _: fn(&Event, &mut AppState, u16, u16) -> Flow = handle_event_with_dimensions;

    // Mouse disabled must ignore injected mouse packets with zero repaint and zero navigation.
    let mut app = split_app(true);
    app.config.options.mouse = false;
    app.ui.mouse.capture_epoch = 5;
    let pkt =
        crate::tty::input::InputPacket::single(mouse_scroll_down_at(10, 12), Instant::now(), 5, 1);
    let out = handle_packet_with_dimensions(&pkt, &mut app, 100, 24, true);
    assert_eq!(out, EventOutcome::IGNORED);
    assert_eq!(main_offset(&app), 0);

    // Stale capture epoch must be ignored even when mouse is enabled.
    app.config.options.mouse = true;
    let stale_pkt =
        crate::tty::input::InputPacket::single(mouse_scroll_down_at(10, 12), Instant::now(), 4, 1);
    assert_eq!(
        handle_packet_with_dimensions(&stale_pkt, &mut app, 100, 24, true),
        EventOutcome::IGNORED
    );
    assert_eq!(main_offset(&app), 0);

    // At-boundary ScrollUp at top must produce Repaint::None and counts_as_navigation = false.
    let up_at_top = crate::tty::input::InputPacket::single(
        Event::Mouse(crossterm::event::MouseEvent {
            kind: crossterm::event::MouseEventKind::ScrollUp,
            column: 10,
            row: 12,
            modifiers: KeyModifiers::NONE,
        }),
        Instant::now(),
        5,
        1,
    );
    assert_eq!(
        handle_packet_with_dimensions(&up_at_top, &mut app, 100, 24, true),
        EventOutcome::IGNORED
    );

    // Effective ScrollDown produces Repaint::Paced and counts_as_navigation = true.
    let valid_down =
        crate::tty::input::InputPacket::single(mouse_scroll_down_at(10, 12), Instant::now(), 5, 1);
    let down_out = handle_packet_with_dimensions(&valid_down, &mut app, 100, 24, true);
    assert_eq!(down_out.repaint, Repaint::Paced);
    assert!(down_out.counts_as_navigation);
    assert_eq!(main_offset(&app), 3);

    // Verify scheduling invariants: Repaint::None preserves existing owed deadlines;
    // Repaint::Paced never slides its deadline forward on repeat events.
    let t0 = Instant::now();
    let last_render = t0;
    let mut last_input_at = None;
    let mut needs_render = false;
    let mut pending_input_render = false;
    let mut pointer_deadline = None;

    apply_event_outcome_scheduling(
        EventOutcome::IGNORED,
        t0 + Duration::from_millis(2),
        last_render,
        &mut last_input_at,
        &mut needs_render,
        &mut pending_input_render,
        &mut pointer_deadline,
    );
    assert!(last_input_at.is_none());
    assert!(!needs_render);
    assert!(!pending_input_render);
    assert!(pointer_deadline.is_none());

    apply_event_outcome_scheduling(
        EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Paced,
            counts_as_navigation: false,
        },
        t0 + Duration::from_millis(4),
        last_render,
        &mut last_input_at,
        &mut needs_render,
        &mut pending_input_render,
        &mut pointer_deadline,
    );
    assert_eq!(pointer_deadline, Some(last_render + FRAME_INTERVAL));
    assert!(last_input_at.is_none());
    assert!(!needs_render);

    // A second Paced event must NOT slide the deadline forward.
    apply_event_outcome_scheduling(
        EventOutcome {
            flow: Flow::Continue,
            repaint: Repaint::Paced,
            counts_as_navigation: false,
        },
        t0 + Duration::from_millis(12),
        last_render,
        &mut last_input_at,
        &mut needs_render,
        &mut pending_input_render,
        &mut pointer_deadline,
    );
    assert_eq!(pointer_deadline, Some(last_render + FRAME_INTERVAL));

    // Ignored event must NOT clear existing owed worker/keyboard frame or pointer deadline.
    needs_render = true;
    apply_event_outcome_scheduling(
        EventOutcome::IGNORED,
        t0 + Duration::from_millis(14),
        last_render,
        &mut last_input_at,
        &mut needs_render,
        &mut pending_input_render,
        &mut pointer_deadline,
    );
    assert!(needs_render);
    assert_eq!(pointer_deadline, Some(last_render + FRAME_INTERVAL));
}

fn status_item(path: &str, section: StatusSection, code: char) -> tigrs_git::StatusItem {
    tigrs_git::StatusItem::new(code, section, path, None)
}

fn dirty_report() -> tigrs_git::StatusReport {
    tigrs_git::StatusReport {
        staged: vec![status_item("s.txt", StatusSection::Staged, 'M')],
        unstaged: vec![status_item("u.txt", StatusSection::Unstaged, 'M')],
        untracked: vec![status_item("n.txt", StatusSection::Untracked, '?')],
        unmerged: Vec::new(),
        ..Default::default()
    }
}

#[test]
fn test_changes_rows_follow_tig_ordering() {
    let options = ViewOptions::default();
    let rows = changes_rows_from_status(&dirty_report(), &options);

    assert_eq!(
        rows,
        vec![
            ChangesRow::new(ChangesKind::Untracked, 1),
            ChangesRow::new(ChangesKind::Unstaged, 1),
            ChangesRow::new(ChangesKind::Staged, 1),
        ]
    );
}

#[test]
fn test_changes_rows_omit_empty_sections() {
    let mut report = dirty_report();
    report.unstaged.clear();
    report.untracked.clear();

    let rows = changes_rows_from_status(&report, &ViewOptions::default());
    assert_eq!(rows, vec![ChangesRow::new(ChangesKind::Staged, 1)]);
}

#[test]
fn test_unmerged_paths_fold_into_unstaged() {
    // Upstream tig has no separate conflicts row; unmerged paths are counted
    // as part of the unstaged section.
    let mut report = dirty_report();
    report
        .unmerged
        .push(status_item("c.txt", StatusSection::Unmerged, 'U'));

    let rows = changes_rows_from_status(&report, &ViewOptions::default());
    assert!(rows.contains(&ChangesRow::new(ChangesKind::Unstaged, 2)));
}

#[test]
fn test_show_changes_and_show_untracked_gate_rows() {
    let report = dirty_report();

    let mut options = ViewOptions {
        show_untracked: false,
        ..Default::default()
    };
    let rows = changes_rows_from_status(&report, &options);
    assert_eq!(
        rows,
        vec![
            ChangesRow::new(ChangesKind::Unstaged, 1),
            ChangesRow::new(ChangesKind::Staged, 1),
        ]
    );

    // `show-changes` off hides everything, including untracked.
    options.show_untracked = true;
    options.show_changes = false;
    assert!(changes_rows_from_status(&report, &options).is_empty());
}

#[test]
fn test_toggling_show_changes_updates_main_view_rows() {
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.tasks.changes_report = Some(dirty_report());

    assert!(app.apply_changes_rows());
    assert_eq!(app.views.main().unwrap().changes_len(), 3);

    // Toggling must take effect immediately, without another worktree scan.
    app.toggle_option("show-untracked");
    assert_eq!(app.views.main().unwrap().changes_len(), 2);

    app.toggle_option("show-changes");
    assert_eq!(app.views.main().unwrap().changes_len(), 0);

    app.toggle_option("show-changes");
    app.toggle_option("show-untracked");
    assert_eq!(app.views.main().unwrap().changes_len(), 3);
}

#[test]
fn test_dispatch_nav_motion_comprehensive() {
    let mut app = AppState::default();
    app.views.open_main(view_with(50));

    let h = 10;
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // Down
    dispatch_nav_motion(&mut app, NavMotion::Down(3), h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 3);

    // Up
    dispatch_nav_motion(&mut app, NavMotion::Up(1), h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);

    let page_step = h.saturating_sub(2).max(1);

    // PageDown
    dispatch_nav_motion(&mut app, NavMotion::PageDown, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2 + page_step);

    // PageUp
    dispatch_nav_motion(&mut app, NavMotion::PageUp, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);

    // HalfPageDown
    dispatch_nav_motion(&mut app, NavMotion::HalfPageDown, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2 + h / 2);

    // HalfPageUp
    dispatch_nav_motion(&mut app, NavMotion::HalfPageUp, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);

    // LastLine
    dispatch_nav_motion(&mut app, NavMotion::LastLine, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 49);

    // FirstLine
    dispatch_nav_motion(&mut app, NavMotion::FirstLine, h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    // SetCursor
    dispatch_nav_motion(&mut app, NavMotion::SetCursor(25), h);
    assert_eq!(app.views.main().unwrap().cursor_index(), 25);

    // ScrollDown & ScrollUp
    dispatch_nav_motion(&mut app, NavMotion::ScrollDown(5), h);
    assert!(app.views.main().unwrap().scroll_offset() > 0);
    dispatch_nav_motion(&mut app, NavMotion::ScrollUp(5), h);
}

#[test]
fn test_render_active_synchronized_output() {
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));

    // Without synchronized output
    let mut buf_plain = Vec::new();
    render_active(&app, &mut buf_plain, 80, 24).unwrap();
    assert!(!buf_plain.starts_with(b"\x1b[?2026h"));
    assert!(!buf_plain.ends_with(b"\x1b[?2026l"));

    // With synchronized output enabled
    app.config.caps.supports_synchronized_output = true;
    app.invalidate_screen();
    let mut buf_sync = Vec::new();
    render_active(&app, &mut buf_sync, 80, 24).unwrap();
    assert!(buf_sync.starts_with(b"\x1b[?2026h"));
    assert!(buf_sync.ends_with(b"\x1b[?2026l"));

    // Unchanged frame with zero damage should not emit empty DEC 2026 wrappers
    let mut buf_unchanged = Vec::new();
    render_active(&app, &mut buf_unchanged, 80, 24).unwrap();
    assert!(buf_unchanged.is_empty());
}

#[test]
fn test_split_view_async_debounced_diff_sync() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);

    std::fs::write(p.join("c1.txt"), "commit 1\n").unwrap();
    run(&["add", "c1.txt"]);
    run(&["commit", "-m", "first commit"]);

    std::fs::write(p.join("c2.txt"), "commit 2\n").unwrap();
    run(&["add", "c2.txt"]);
    run(&["commit", "-m", "second commit"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let head_id = engine.head_commit_id().unwrap();

    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.engine = Some(engine.clone());

    let (diff_tx, diff_rx) = bounded::<DiffWorkerResponse>(16);
    app.tasks.diff_task.tx = Some(diff_tx);

    if let (Some(main), Some(eng)) = (app.views.main_mut(), &app.engine) {
        let (_src, token) = CancellationToken::new();
        if let Ok(iter) = eng.stream_commits(Some(head_id), Some(10), token) {
            for batch in iter.flatten() {
                main.append_commits(batch);
            }
        }
        main.set_finished();
    }

    let commits = app.views.main().unwrap().commits().to_vec();
    assert_eq!(commits.len(), 2);
    let c2_id = commits[0].id;
    let c1_id = commits[1].id;

    // Open diff view in split mode for c2 (head)
    let initial_diff = engine.compute_commit_diff(c2_id).unwrap();
    app.views.set_diff(DiffView::new(initial_diff));
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);

    // Move cursor down to c1
    app.views.main_mut().unwrap().move_down(1, 24);
    sync_split_diff_if_open(&mut app);

    // Diff for c1 is not yet in LRU cache, so pending_diff_target is scheduled
    assert!(app.tasks.pending_diff_target.is_some());
    let (pending_oid, _deadline, req_id) = app.tasks.pending_diff_target.clone().unwrap();
    assert_eq!(pending_oid, c1_id);
    assert_eq!(req_id, app.tasks.diff_task.active_request_id);

    // Simulate worker thread completing the diff
    let diff_result = engine.compute_commit_diff(c1_id);
    app.tasks
        .diff_task
        .tx
        .as_ref()
        .unwrap()
        .send(DiffWorkerResponse {
            target: DiffRequestTarget::Commit(c1_id),
            generation: engine.generation(),
            report_generation: None,
            request_id: req_id,
            is_prefetch: false,
            render_key: Some(crate::diff::DiffRenderKey::from_options(
                &app.config.options,
                app.config.caps.color_profile,
            )),
            result: diff_result,
            precomputed_view: None,
        })
        .unwrap();

    // Process response
    let resp = diff_rx.recv().unwrap();
    assert_eq!(resp.request_id, app.tasks.diff_task.active_request_id);
    app.views.set_diff(DiffView::new(resp.result.unwrap()));
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c1_id));

    // Now move cursor back up to c2: LRU cache hits immediately!
    app.views.main_mut().unwrap().move_up(1, 24);
    sync_split_diff_if_open(&mut app);
    // Instant update from cache, no pending target!
    assert_eq!(app.views.diff().map(DiffView::commit_id), Some(c2_id));
    assert!(app.tasks.pending_diff_target.is_none());
}

#[test]
fn test_changes_diff_cache_and_cumulative_highlight_budget() {
    let mut diff = tigrs_git::CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: tigrs_git::ObjectId::from_bytes_or_panic(&[0; 20]),
        parent_ids: Vec::new(),
        author_name: "Tester".into(),
        author_email: "test@example.com".into(),
        author_date: "0".to_string(),
        committer_name: "Tester".into(),
        committer_email: "test@example.com".into(),
        committer_date: "0".to_string(),
        title: "Unstaged changes".into(),
        body: None,
        stats: tigrs_git::DiffSummaryStats::default(),
        files: Vec::new(),
    };
    for f_idx in 0..10 {
        let mut lines = Vec::new();
        for l_idx in 0..300 {
            lines.push(tigrs_git::HunkLine {
                kind: tigrs_git::DiffLineKind::Add,
                content: format!("let var_{f_idx}_{l_idx} = {l_idx};"),
                no_newline_at_eof: false,
            });
        }
        diff.files.push(tigrs_git::FileDiff {
            path: format!("src/file_{f_idx}.rs"),
            status: tigrs_git::FileChangeStatus::Modified,
            additions: 300,
            deletions: 0,
            is_binary: false,
            old_id: None,
            new_id: None,
            old_mode: None,
            new_mode: None,
            hunks: vec![tigrs_git::DiffHunk {
                old_start: 1,
                old_len: 0,
                new_start: 1,
                new_len: 300,
                func_context: None,
                lines,
                ..Default::default()
            }],
            ..Default::default()
        });
    }

    let lean_opts = ViewOptions {
        syntax_highlighting: true,
        memory_profile: tigrs_core::MemoryProfile::Lean,
        ..Default::default()
    };
    let view = DiffView::new_with_options(diff.clone(), &lean_opts, None);
    let highlighted_rows = view
        .document()
        .rows
        .iter()
        .filter(|r| r.left.as_ref().is_some_and(|c| !c.syntax_spans.is_empty()))
        .count();
    assert_eq!(
        highlighted_rows,
        crate::highlight::MAX_DIFF_HIGHLIGHT_TOTAL_LINES,
        "Lean profile syntax highlight budget across files must be capped at MAX_DIFF_HIGHLIGHT_TOTAL_LINES"
    );

    let greedy_opts = ViewOptions {
        syntax_highlighting: true,
        memory_profile: tigrs_core::MemoryProfile::Greedy,
        ..Default::default()
    };
    let greedy_view = DiffView::new_with_options(diff, &greedy_opts, None);
    let greedy_highlighted = greedy_view
        .document()
        .rows
        .iter()
        .filter(|r| r.left.as_ref().is_some_and(|c| !c.syntax_spans.is_empty()))
        .count();
    assert_eq!(
        greedy_highlighted,
        crate::highlight::MAX_DIFF_HIGHLIGHT_TOTAL_LINES,
        "Greedy profile must also cap cumulative syntax highlighting at MAX_DIFF_HIGHLIGHT_TOTAL_LINES so large uncommitted diffs do not stall"
    );
}

/// After a child process (or `SIGTSTP`/`SIGCONT`) re-enters the alternate
/// screen the terminal is blank, so the very next frame has to repaint
/// everything even though the view itself did not change.
#[test]
fn test_invalidate_screen_forces_full_repaint() {
    let mut app = AppState::default();
    app.views.set_pager(PagerView::new(
        "pager".to_string(),
        vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()],
    ));

    let mut first = Vec::new();
    render_active(&app, &mut first, 40, 8).unwrap();
    assert!(!first.is_empty(), "first frame must paint");

    // Nothing changed and the screen still holds the frame: damage tracking
    // legitimately collapses this to (nearly) nothing.
    let mut second = Vec::new();
    render_active(&app, &mut second, 40, 8).unwrap();
    assert!(
        !String::from_utf8_lossy(&second).contains("alpha"),
        "unchanged content should not be repainted"
    );

    // The screen was wiped behind our back: every row must come back.
    app.invalidate_screen();
    let mut third = Vec::new();
    render_active(&app, &mut third, 40, 8).unwrap();
    let text = String::from_utf8_lossy(&third);
    assert!(
        text.contains("alpha") && text.contains("gamma"),
        "invalidated screen must be fully repainted, got: {text:?}"
    );
}

#[test]
fn test_maximize_and_layout_actions_invalidate_screen() {
    let mut app = AppState::default();
    app.views.open_main(MainView::new("main".to_string()));
    app.views.open_pager(PagerView::new(
        "pager".to_string(),
        vec!["alpha".to_string(), "beta".to_string()],
    ));
    let mut out = Vec::new();
    render_active(&app, &mut out, 40, 8).unwrap();
    assert!(app.ui.renderer.borrow().has_valid_back_grid());

    // Maximize action must invalidate screen
    execute_action(&mut app, &Action::Maximize, 8);
    assert!(!app.ui.renderer.borrow().has_valid_back_grid());

    // Re-render and test ToggleVerticalSplit
    render_active(&app, &mut out, 40, 8).unwrap();
    assert!(app.ui.renderer.borrow().has_valid_back_grid());
    execute_action(
        &mut app,
        &Action::ToggleOption(crate::options::OptionId::VerticalSplit),
        8,
    );
    assert!(!app.ui.renderer.borrow().has_valid_back_grid());

    // Re-render and test ViewNext
    render_active(&app, &mut out, 40, 8).unwrap();
    assert!(app.ui.renderer.borrow().has_valid_back_grid());
    execute_action(&mut app, &Action::ViewNext, 8);
    assert!(!app.ui.renderer.borrow().has_valid_back_grid());
}

#[test]
fn test_speculative_diff_prefetch_lifecycle() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo_path = tmp.path();
    std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "-b", "main"])
        .current_dir(repo_path)
        .output()
        .unwrap();
    std::fs::write(repo_path.join("file.txt"), "hello\n").unwrap();
    std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["add", "."])
        .current_dir(repo_path)
        .output()
        .unwrap();
    std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "first",
        ])
        .current_dir(repo_path)
        .output()
        .unwrap();

    let engine = GitEngine::open(Some(repo_path)).unwrap();
    let head_id = engine.head_commit_id().unwrap();

    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.engine = Some(engine.clone());

    // Populate commit in main view
    if let (Some(main), Some(eng)) = (app.views.main_mut(), &app.engine) {
        let (_src, token) = CancellationToken::new();
        if let Ok(iter) = eng.stream_commits(Some(head_id), Some(10), token) {
            for batch in iter.flatten() {
                main.append_commits(batch);
            }
        }
        main.set_finished();
    }

    // In single-pane mode, schedule speculative prefetch on idle
    schedule_speculative_diff_prefetch_if_idle(&mut app);
    assert!(app.tasks.pending_speculative_prefetch.is_some());
    let (oid, _deadline) = app.tasks.pending_speculative_prefetch.unwrap();
    assert_eq!(oid, head_id);

    // Pre-compute the diff into engine's LRU cache
    let _ = engine.compute_commit_diff(head_id).unwrap();

    // Now schedule again: since it's already in the cache, no prefetch should be scheduled!
    schedule_speculative_diff_prefetch_if_idle(&mut app);
    assert!(app.tasks.pending_speculative_prefetch.is_none());

    // Opening the diff view clears any pending prefetch
    app.tasks.pending_speculative_prefetch = Some((head_id, Instant::now()));
    open_diff_for_main_selection(&mut app);
    assert!(app.tasks.pending_speculative_prefetch.is_none());
    assert!(app.views.diff().is_some());
}

#[test]
fn test_render_active_debug_frame_stats() {
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.config.debug_frame_stats = true;
    let mut buf = Vec::new();
    render_active(&app, &mut buf, 80, 24).unwrap();
    assert!(!buf.is_empty());
}

#[test]
fn test_app_prompt_and_command_execution_comprehensive() {
    let mut app = app_with(10);

    // Helper to submit a command string via prompt
    let run_cmd = |cmd: &str, state: &mut AppState| {
        handle_event(&key(KeyCode::Char(':')), state, 24);
        for c in cmd.chars() {
            handle_event(&key(KeyCode::Char(c)), state, 24);
        }
        handle_event(&key(KeyCode::Enter), state, 24)
    };

    // 1. Empty command
    assert_eq!(run_cmd("", &mut app), Flow::Continue);

    // 2. Echo command
    assert_eq!(run_cmd("echo test_echo_output", &mut app), Flow::Continue);
    assert_eq!(app.ui.status_message.as_deref(), Some("test_echo_output"));

    // 3. Unknown command
    assert_eq!(
        run_cmd("unknown_command_with space", &mut app),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_ref()
            .unwrap()
            .contains("Unknown command")
    );

    // 4. Line number jump: :5 jumps to 1-based line 5 (0-indexed row 4)
    assert_eq!(run_cmd("5", &mut app), Flow::Continue);
    assert_eq!(app.views.main().unwrap().cursor_index(), 4);

    // 5. Toggle options via prompt
    assert_eq!(
        run_cmd("toggle status-show-untracked-dirs", &mut app),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_ref()
            .unwrap()
            .contains("untracked")
    );

    assert_eq!(run_cmd("toggle file-filter", &mut app), Flow::Continue);
    assert!(
        app.ui
            .status_message
            .as_ref()
            .unwrap()
            .contains("file-filter")
    );

    // 6. Default is Update Mode (`!app.is_read_only()`). Enabling Read-Only mode (`:read-only`)
    //    blocks Action::Edit with READ_ONLY_WARNING_MSG; `:update-mode` unlocks it again.
    assert!(!app.is_read_only());
    assert_eq!(run_cmd("read-only", &mut app), Flow::Continue);
    assert!(app.is_read_only());
    let flow = execute_action(&mut app, &Action::Edit, 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );
    assert_eq!(run_cmd("update-mode", &mut app), Flow::Continue);
    assert!(!app.is_read_only());
    let flow = execute_action(&mut app, &Action::Edit, 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.ui.status_message.as_deref(), Some("Nothing to edit"));

    // 7. Background command execution
    let bg_run = Arc::new(RunCommand {
        flags: RunFlags::SILENT,
        command: "echo background_done".to_string(),
    });
    let flow = execute_action(&mut app, &Action::Run(bg_run), 24);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Command started in background")
    );

    // 8. Interactive macro with different prompt label formats:
    // - No label: %(prompt)
    let macro_no_label = Arc::new(RunCommand {
        flags: RunFlags::ECHO,
        command: "echo %(prompt)".to_string(),
    });
    execute_action(&mut app, &Action::Run(macro_no_label), 24);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .prompt_prefix(),
        ": "
    );
    handle_event(&key(KeyCode::Esc), &mut app, 24);

    // - Label ending with colon: %(prompt Input:)
    let macro_colon = Arc::new(RunCommand {
        flags: RunFlags::ECHO,
        command: "echo %(prompt Input:)".to_string(),
    });
    execute_action(&mut app, &Action::Run(macro_colon), 24);
    assert!(app.modal.is_some());
    assert_eq!(
        app.modal
            .as_ref()
            .and_then(|m| m.as_prompt())
            .unwrap()
            .prompt_prefix(),
        "Input: "
    );
    handle_event(&key(KeyCode::Esc), &mut app, 24);
}

#[test]
fn test_app_actions_and_commands_exhaustive() {
    use crate::options::OptionId;

    let mut app = app_with(10);
    app.config.options.read_only = false;
    app.push_view(ViewKind::Main);
    let h = 24;

    // 1. Toggle actions
    let toggle_actions = [
        Action::ToggleOption(OptionId::FileSize),
        Action::ToggleOption(OptionId::IgnoreSpace),
        Action::ToggleOption(OptionId::WordDiff),
        Action::ToggleOption(OptionId::CommitOrder),
        Action::ToggleOption(OptionId::CommitTitleRefs),
        Action::ToggleOption(OptionId::ShowChanges),
        Action::ToggleOption(OptionId::Id),
        Action::ToggleOption(OptionId::FileFilter),
        Action::ToggleOption(OptionId::RevFilter),
        Action::ToggleOption(OptionId::CommitTitleOverflow),
        Action::ToggleOption(OptionId::StatusShowUntrackedDirs),
        Action::ToggleOption(OptionId::VerticalSplit),
        Action::ToggleDiffContext(1),
        Action::ToggleDiffContext(-1),
        Action::ToggleOption(OptionId::DiffLayout),
        Action::ToggleOption(OptionId::DiffPresentation),
        Action::ToggleOption(OptionId::Date),
        Action::ToggleOption(OptionId::Author),
        Action::ToggleOption(OptionId::Committer),
        Action::ToggleOption(OptionId::LineGraphics),
        Action::ToggleOption(OptionId::CommitTitleGraph),
        Action::ToggleOption(OptionId::FileName),
        Action::ToggleOption(OptionId::LineNumber),
    ];
    for action in toggle_actions {
        assert_eq!(execute_action(&mut app, &action, h), Flow::Continue);
        assert!(app.ui.status_message.is_some());
    }

    // 2. Navigation actions
    let nav_actions = [
        Action::MoveDown,
        Action::MoveUp,
        Action::MovePageDown,
        Action::MovePageUp,
        Action::MoveHalfPageDown,
        Action::MoveHalfPageUp,
        Action::MoveFirstLine,
        Action::MoveLastLine,
        Action::ScrollLineDown,
        Action::ScrollLineUp,
        Action::ScrollPageDown,
        Action::ScrollPageUp,
        Action::NextHunk,
        Action::PrevHunk,
        Action::NextFile,
        Action::PrevFile,
        Action::FindNext,
        Action::FindPrev,
        Action::Options,
        Action::Prompt,
        Action::Search,
        Action::SearchBack,
        Action::Maximize,
        Action::ViewNext,
        Action::Parent,
        Action::Back,
    ];
    for action in nav_actions {
        assert_eq!(execute_action(&mut app, &action, h), Flow::Continue);
    }

    // 3. Quit
    assert_eq!(execute_action(&mut app, &Action::Quit, h), Flow::Quit);

    // 4. View actions
    let view_actions = [
        Action::OpenView(ViewKind::Help),
        Action::OpenView(ViewKind::Refs),
        Action::OpenView(ViewKind::Stash),
        Action::OpenView(ViewKind::Reflog),
        Action::OpenView(ViewKind::Grep),
        Action::OpenView(ViewKind::Pager),
        Action::ViewClose,
    ];
    for action in view_actions {
        assert_eq!(execute_action(&mut app, &action, h), Flow::Continue);
    }

    // 5. execute_parsed_command
    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Search {
                query: "c1".to_string(),
                backward: false,
            },
            h
        ),
        Flow::Continue
    );
    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Search {
                query: "c1".to_string(),
                backward: true,
            },
            h
        ),
        Flow::Continue
    );
    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Goto("nonexistent_commit".to_string()),
            h
        ),
        Flow::Continue
    );
    assert_eq!(
        execute_parsed_command(&mut app, ParsedCommand::Grep("test".to_string()), h),
        Flow::Continue
    );
    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Shell {
                command: "echo test".to_string(),
                foreground: true,
            },
            h
        ),
        Flow::Continue
    );
    assert!(app.ui.pending_handover.is_some());
    app.ui.pending_handover = None;

    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Shell {
                command: "echo test_bg".to_string(),
                foreground: false,
            },
            h
        ),
        Flow::Continue
    );
    assert_eq!(app.ui.status_message.as_deref(), Some("test_bg"));
    assert_eq!(
        execute_parsed_command(
            &mut app,
            ParsedCommand::Builtin(Action::ToggleOption(OptionId::LineNumber)),
            h
        ),
        Flow::Continue
    );

    // 6. execute_run_command
    let internal_cmd = RunCommand {
        flags: RunFlags::INTERNAL,
        command: "echo internal_test".to_string(),
    };
    assert_eq!(
        execute_run_command(&mut app, &internal_cmd.command, &internal_cmd),
        Flow::Continue
    );

    let unsafe_cmd = RunCommand {
        flags: RunFlags::default(),
        command: "echo \x00bad".to_string(),
    };
    assert_eq!(
        execute_run_command(&mut app, &unsafe_cmd.command, &unsafe_cmd),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_ref()
            .unwrap()
            .contains("Invalid command")
    );

    let echo_cmd = RunCommand {
        flags: RunFlags::ECHO,
        command: "echo echo_output".to_string(),
    };
    assert_eq!(
        execute_run_command(&mut app, &echo_cmd.command, &echo_cmd),
        Flow::Continue
    );
    assert_eq!(app.ui.status_message.as_deref(), Some("echo_output"));

    let fail_cmd = RunCommand {
        flags: RunFlags::ECHO,
        command: "false".to_string(),
    };
    assert_eq!(
        execute_run_command(&mut app, &fail_cmd.command, &fail_cmd),
        Flow::Continue
    );
    assert!(app.ui.status_message.as_ref().unwrap().contains("failed"));
}

#[test]
fn test_view_diff_full_window_and_enter_split_parity() {
    let (_tmp, mut app, _ids) = diff_over_log_app(2);
    // diff_over_log_app initializes with [Main, Diff]. Reset to just Main view.
    app.views.focus_only(ViewKind::Main);
    let h = 24;
    let w = 80;

    // 1. Press Enter in Main view: opens Diff in SPLIT mode
    let flow = execute_action(&mut app, &Action::Enter, h);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(!app.views.is_maximized());
    match app.view_layout(w, h as u16).expect("view layout") {
        ViewLayout::Split {
            primary,
            secondary,
            vertical,
        } => {
            assert_eq!(primary.kind, ViewKind::Main);
            assert_eq!(secondary.kind, ViewKind::Diff);
            assert!(!vertical);
            assert_eq!(primary.height, 8);
            assert_eq!(secondary.height, 16);
        }
        ViewLayout::Single(_) => panic!("expected Split layout on Enter"),
    }

    // 2. Press 'd' (Action::OpenView(ViewKind::Diff)) while in Split Diff view: maximizes to full-window
    let flow = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), h);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(app.views.is_maximized());
    match app.view_layout(w, h as u16).expect("view layout") {
        ViewLayout::Single(pane) => {
            assert_eq!(pane.kind, ViewKind::Diff);
            assert_eq!(pane.width, w);
            assert_eq!(pane.height, h as u16);
        }
        ViewLayout::Split { .. } => panic!("expected Single layout on ViewDiff"),
    }

    // 3. Redundant 'd' (Action::OpenView(ViewKind::Diff)) when already in full-window Diff view: silent no-op
    app.ui.status_message = None;
    let flow = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), h);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(app.views.is_maximized());
    assert!(app.ui.status_message.is_none());

    // 4. Press 'm' (Action::OpenView(ViewKind::Main)): switches to Main view and maximizes it
    let flow = execute_action(&mut app, &Action::OpenView(ViewKind::Main), h);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert!(app.views.is_maximized());
    match app.view_layout(w, h as u16).expect("view layout") {
        ViewLayout::Single(pane) => {
            assert_eq!(pane.kind, ViewKind::Main);
            assert_eq!(pane.width, w);
            assert_eq!(pane.height, h as u16);
        }
        ViewLayout::Split { .. } => panic!("expected Single layout on ViewMain"),
    }

    // 5. Press 'd' (Action::OpenView(ViewKind::Diff)) directly from Main view: opens Diff in full-window
    let flow = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), h);
    assert_eq!(flow, Flow::Continue);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(app.views.is_maximized());
    match app.view_layout(w, h as u16).expect("view layout") {
        ViewLayout::Single(pane) => {
            assert_eq!(pane.kind, ViewKind::Diff);
            assert_eq!(pane.width, w);
            assert_eq!(pane.height, h as u16);
        }
        ViewLayout::Split { .. } => panic!("expected Single layout on ViewDiff from Main"),
    }

    // 6. Pop view (close Diff view): returns to Main view and resets maximized
    let popped = app.pop_active_view();
    assert_eq!(popped, Some(ViewKind::Diff));
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert_eq!(app.views.stack_len(), 1);
    assert!(!app.views.is_maximized());
    match app.view_layout(w, h as u16).expect("view layout") {
        ViewLayout::Single(pane) => {
            assert_eq!(pane.kind, ViewKind::Main);
            assert_eq!(pane.width, w);
            assert_eq!(pane.height, h as u16);
        }
        ViewLayout::Split { .. } => panic!("expected Single layout for single view on stack"),
    }
}

#[test]
fn test_all_14_canonical_views_parity() {
    let (_tmp, mut app, _ids) = diff_over_log_app(3);
    let h = 24;

    // Reset stack to Main view only
    app.views.focus_only(ViewKind::Main);

    // 1. 'l' (Action::OpenView(ViewKind::Log)) & 'm' (Action::OpenView(ViewKind::Main))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Log), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Log));
    assert!(matches!(
        app.view_layout(80, 24),
        Some(ViewLayout::Single(p)) if p.kind == ViewKind::Log
    ));

    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Main), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Main));

    // Test lazy initialization of MainView if None
    app.views.clear_view(ViewKind::Main);
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Main), h),
        Flow::Continue
    );
    assert!(app.views.main().is_some());
    assert_eq!(app.active_view(), Some(ViewKind::Main));

    // 2. 'd' (Action::OpenView(ViewKind::Diff))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Diff), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(app.views.is_maximized());

    // 3. 's' / 'S' (Action::OpenView(ViewKind::Status))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Status), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Status));
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Status), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // 4. 'c' (Action::ViewStage)
    // From normal commit diff (not status diff), 'c' reports no stage content
    app.ui.status_message = None;
    assert_eq!(
        execute_action(&mut app, &Action::ViewStage, h),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_ref()
            .unwrap()
            .contains("No stage content")
    );

    // Switch to Status view and test 'c' opens stage diff if item exists
    execute_action(&mut app, &Action::OpenView(ViewKind::Status), h);
    assert_eq!(app.active_view(), Some(ViewKind::Status));
    let status_item =
        tigrs_git::StatusItem::new('M', tigrs_git::StatusSection::Unstaged, "file.txt", None);
    let dummy_diff = app
        .engine
        .as_ref()
        .unwrap()
        .compute_status_item_diff(&status_item)
        .unwrap();
    app.open_diff_view(app.create_status_diff_view(dummy_diff, status_item), false);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    // Now 'c' in split `Status | Diff` maximizes the stage diff view
    assert!(!app.views.is_maximized());
    assert_eq!(
        execute_action(&mut app, &Action::ViewStage, h),
        Flow::Continue
    );
    assert!(app.views.is_maximized());

    // 5. 't' (Action::OpenView(ViewKind::Tree))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Tree), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Tree));
    assert!(app.views.tree().is_some());

    // 6. 'f' (Action::OpenView(ViewKind::Blob))
    // From Tree view with file selected
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Blob), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Blob));
    assert!(app.views.blob().is_some());

    // 7. 'b' (Action::OpenView(ViewKind::Blame))
    // From Blob view
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Blame), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Blame));
    assert!(app.views.blame().is_some());

    // Test ViewTree from Blame view
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Tree), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Tree));

    // 8. 'r' (Action::OpenView(ViewKind::Refs))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Refs), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Refs));
    assert!(app.views.refs().is_some());
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Refs), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Tree));

    // 9. 'y' (Action::OpenView(ViewKind::Stash))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Stash), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Stash));
    assert!(app.views.stash().is_some());
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Stash), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Tree));

    // 10. 'L' (Action::OpenView(ViewKind::Reflog))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Reflog), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Reflog));
    assert!(app.views.reflog().is_some());
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Reflog), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Tree));

    // 11. 'g' (Action::OpenView(ViewKind::Grep))
    // Initial grep: prompts :grep
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Grep), h),
        Flow::Continue
    );
    assert!(app.modal.is_some());
    app.modal = None;
    // Grep with existing grep_view
    app.views.set_grep(GrepView::new("v0".to_string(), vec![]));
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Grep), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Grep));
    // When in grep_view, pressing 'g' re-prompts
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Grep), h),
        Flow::Continue
    );
    assert!(app.modal.is_some());
    app.modal = None;

    // 12. 'p' (Action::OpenView(ViewKind::Pager))
    app.views.clear_view(ViewKind::Pager);
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Pager), h),
        Flow::Continue
    );
    assert_eq!(app.ui.status_message.as_deref(), Some("No pager content"));
    app.views.set_pager(PagerView::new(
        "Pager".to_string(),
        vec!["hello pager".to_string()],
    ));
    app.views.hide_view(ViewKind::Pager);
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Pager), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Pager));
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Pager), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Grep));

    // 13. 'h' (Action::OpenView(ViewKind::Help))
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Help), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Help));
    assert!(app.views.help().is_some());
    // Toggle back
    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Help), h),
        Flow::Continue
    );
    assert_eq!(app.active_view(), Some(ViewKind::Grep));

    // 14. Verify HelpView documents all 14 canonical view switching items
    let help = HelpView::new();
    let mut help_rendered = Vec::new();
    help.render(&mut help_rendered, 80, 50).unwrap();
    let help_text = String::from_utf8_lossy(&help_rendered);
    assert!(help_text.contains("view-main"));
    assert!(help_text.contains("view-diff"));
    assert!(help_text.contains("view-log"));
    assert!(help_text.contains("view-reflog"));
    assert!(help_text.contains("view-tree"));
    assert!(help_text.contains("view-blob"));
    assert!(help_text.contains("view-blame"));
    assert!(help_text.contains("view-refs"));
    assert!(help_text.contains("view-status"));
    assert!(help_text.contains("view-stage"));
    assert!(help_text.contains("view-stash"));
    assert!(help_text.contains("view-grep"));
    assert!(help_text.contains("view-pager"));
    assert!(help_text.contains("view-help"));
}

#[test]
fn test_all_toggle_actions_and_scroll_actions_coverage() {
    use crate::options::OptionId;
    let (_tmp, mut app, _ids) = diff_over_log_app(3);

    let toggle_actions = [
        Action::ToggleOption(OptionId::LineNumber),
        Action::ToggleOption(OptionId::Date),
        Action::ToggleOption(OptionId::Author),
        Action::ToggleOption(OptionId::Committer),
        Action::ToggleOption(OptionId::LineGraphics),
        Action::ToggleOption(OptionId::CommitTitleGraph),
        Action::ToggleOption(OptionId::FileName),
        Action::ToggleOption(OptionId::FileSize),
        Action::ToggleOption(OptionId::IgnoreSpace),
        Action::ToggleOption(OptionId::WordDiff),
        Action::ToggleOption(OptionId::CommitOrder),
        Action::ToggleOption(OptionId::CommitTitleRefs),
        Action::ToggleOption(OptionId::ShowChanges),
        Action::ToggleOption(OptionId::Id),
        Action::ToggleOption(OptionId::FileFilter),
        Action::ToggleOption(OptionId::RevFilter),
        Action::ToggleOption(OptionId::CommitTitleOverflow),
        Action::ToggleOption(OptionId::StatusShowUntrackedDirs),
        Action::ToggleOption(OptionId::VerticalSplit),
        Action::ToggleOption(OptionId::Mouse),
        Action::ToggleDiffContext(1),
        Action::ToggleDiffContext(-1),
        Action::ToggleOption(OptionId::DiffLayout),
        Action::ToggleOption(OptionId::DiffPresentation),
        Action::ToggleOption(OptionId::SyntaxHighlighting),
        Action::ToggleOption(OptionId::SyntaxTheme),
    ];

    for action in &toggle_actions {
        assert_eq!(execute_action(&mut app, action, 24), Flow::Continue);
        assert!(app.ui.status_message.is_some());
    }

    // Hunk / File navigation actions in DiffView
    assert_eq!(
        execute_action(&mut app, &Action::NextHunk, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::PrevHunk, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::NextFile, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::PrevFile, 24),
        Flow::Continue
    );

    // Scroll actions
    let scroll_actions = [
        Action::ScrollLineDown,
        Action::ScrollLineUp,
        Action::ScrollPageDown,
        Action::ScrollPageUp,
        Action::ScrollLeft,
        Action::ScrollRight,
        Action::ScrollFirstCol,
    ];
    for action in &scroll_actions {
        assert_eq!(execute_action(&mut app, action, 24), Flow::Continue);
    }

    // Maximize, ViewNext, Options, Prompt, Search, SearchBack, FindNext, FindPrev
    assert_eq!(
        execute_action(&mut app, &Action::Maximize, 24),
        Flow::Continue
    );
    assert!(app.views.is_maximized());
    assert_eq!(
        execute_action(&mut app, &Action::Maximize, 24),
        Flow::Continue
    );
    assert!(!app.views.is_maximized());

    assert_eq!(
        execute_action(&mut app, &Action::ViewNext, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::Options, 24),
        Flow::Continue
    );
    assert!(app.modal.is_some());
    assert_eq!(
        execute_action(&mut app, &Action::Prompt, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::Search, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::SearchBack, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::FindNext, 24),
        Flow::Continue
    );
    assert_eq!(
        execute_action(&mut app, &Action::FindPrev, 24),
        Flow::Continue
    );
}

#[test]
fn test_view_ref_view_mut_and_clear_view_all_13_kinds() {
    use super::dispatch::{
        NavMotion, scroll_view_down, scroll_view_first_col, scroll_view_left, scroll_view_right,
        scroll_view_up,
    };

    let (_tmp, mut app, ids) = diff_over_log_app(3);
    let head = ids[0];
    let engine = app.engine.as_ref().unwrap().clone();
    let diff_data = engine.compute_commit_diff(head).unwrap();
    let listing = engine.read_tree(head, "").unwrap();
    let blob = tigrs_git::BlobContent {
        oid: head,
        path: "file.txt".to_string(),
        size: 10,
        is_binary: false,
        lines: vec!["line 1".to_string(), "line 2".to_string()].into(),
    };
    let blame_res = engine.blame_file(head, "file.txt").unwrap();
    let (_src, token) = tigrs_core::cancel::CancellationToken::new();
    let status_report = engine.load_status(&token).unwrap();
    let refs_list = engine.list_refs().unwrap_or_default();
    let stashes = engine.list_stashes().unwrap_or_default();
    let reflog_entries = engine.read_reflog("HEAD").unwrap_or_default();

    let mut log_view = LogView::new("main".to_string());
    log_view.append_commit_diff(&diff_data, None);

    app.views.set_main(MainView::new("main".to_string()));
    app.views.set_diff(DiffView::new(diff_data));
    app.views.set_status(StatusView::new(status_report));
    app.views.set_tree(TreeView::new(listing));
    app.views.set_blob(BlobView::new(head, blob));
    app.views.set_blame(BlameView::from_result(blame_res));
    app.views.set_help(HelpView::new());
    app.views.set_refs(RefsView::new(refs_list));
    app.views.set_stash(StashView::new(stashes));
    app.views.set_grep(GrepView::new(
        "line".to_string(),
        vec![crate::view::GrepMatch {
            path: "file.txt".to_string(),
            raw_path: None,
            line_num: 1,
            content: "line 1".to_string(),
        }],
    ));
    app.views
        .set_reflog(ReflogView::new("HEAD".to_string(), reflog_entries));
    app.views.set_log(log_view);
    app.views.set_pager(PagerView::new(
        "pager".to_string(),
        vec!["pager line 1".to_string(), "pager line 2".to_string()],
    ));

    let all_kinds = [
        ViewKind::Main,
        ViewKind::Diff,
        ViewKind::Status,
        ViewKind::Tree,
        ViewKind::Blob,
        ViewKind::Blame,
        ViewKind::Help,
        ViewKind::Refs,
        ViewKind::Stash,
        ViewKind::Grep,
        ViewKind::Reflog,
        ViewKind::Log,
        ViewKind::Pager,
    ];

    let motions = [
        NavMotion::Down(1),
        NavMotion::Up(1),
        NavMotion::PageDown,
        NavMotion::PageUp,
        NavMotion::HalfPageDown,
        NavMotion::HalfPageUp,
        NavMotion::FirstLine,
        NavMotion::LastLine,
        NavMotion::ScrollDown(1),
        NavMotion::ScrollUp(1),
        NavMotion::SetCursor(0),
    ];

    for &kind in &all_kinds {
        // 1. ViewRef inspection & rendering
        let vref = app.view_ref(kind).expect("view_ref should exist");
        assert_eq!(vref.kind(), kind);
        let _ = vref.cursor();
        let _ = vref.scroll_offset();
        let _ = vref.line_count();
        let _ = vref.selected_commit_id();
        let mut buf = Vec::new();
        crate::canvas::render_view_to_writer(
            vref,
            &mut buf,
            80,
            24,
            &app.config.options,
            &app.config.caps,
        )
        .unwrap();

        // 2. ViewMut motions
        if let Some(vmut) = app.view_mut(kind) {
            for &motion in &motions {
                dispatch_motion(vmut, motion, 24);
            }
        }

        // 3. Scroll helpers
        scroll_view_right(&mut app, kind, 4);
        scroll_view_left(&mut app, kind, 2);
        scroll_view_first_col(&mut app, kind);
        scroll_view_down(&mut app, kind, 1, 24);
        scroll_view_up(&mut app, kind, 1, 24);

        // 4. clear_view
        app.clear_view(kind);
        assert!(app.view_ref(kind).is_none());
    }
}

#[test]
fn test_view_transitions_from_secondary_views_and_commands_coverage() {
    let tmp = tempfile::TempDir::new().unwrap();
    let p = tmp.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@test.com"]);
    std::fs::create_dir_all(p.join("sub")).unwrap();
    std::fs::write(p.join("sub/file.txt"), "line 1\nline 2\n").unwrap();
    std::fs::write(p.join("root.txt"), "root 1\nroot 2\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "commit 1"]);

    std::fs::write(p.join("sub/file.txt"), "line 1\nline 2 modified\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "commit 2"]);

    // Create a stash entry
    std::fs::write(p.join("root.txt"), "root 1 modified\n").unwrap();
    run(&["stash", "push", "-m", "test stash"]);

    // Leave unstaged modification
    std::fs::write(p.join("root.txt"), "root unstaged\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let head = engine.head_commit_id().unwrap();
    let diff_data = engine.compute_commit_diff(head).unwrap();
    let listing = engine.read_tree(head, "").unwrap();
    let blob = engine.read_blob_at_commit_path(head, "root.txt").unwrap();
    let blame_res = engine.blame_file(head, "root.txt").unwrap();
    let (_src, token) = tigrs_core::cancel::CancellationToken::new();
    let status_report = engine.load_status(&token).unwrap();
    let refs_list = engine.list_refs().unwrap_or_default();
    let stashes = engine.list_stashes().unwrap_or_default();
    let reflog_entries = engine.read_reflog("HEAD").unwrap_or_default();

    let mut log_view = LogView::new("main".to_string());
    log_view.append_commit_diff(&diff_data, None);

    let mut main_view = MainView::new("main".to_string());
    let (_src2, token2) = tigrs_core::cancel::CancellationToken::new();
    for batch in engine
        .stream_commits(Some(head), Some(10), token2)
        .unwrap()
        .flatten()
    {
        main_view.append_commits(batch);
    }
    main_view.set_finished();

    let mut app = AppState::default();
    app.views.set_main(main_view);
    app.views.set_diff(DiffView::new(diff_data));
    app.views.set_status(StatusView::new(status_report));
    app.views.set_tree(TreeView::new(listing));
    app.views.set_blob(BlobView::new(head, blob));
    app.views.set_blame(BlameView::from_result(blame_res));
    app.views.set_help(HelpView::new());
    app.views.set_refs(RefsView::new(refs_list));
    app.views.set_stash(StashView::new(stashes));
    app.views.set_grep(GrepView::new(
        "line".to_string(),
        vec![crate::view::GrepMatch {
            path: "sub/file.txt".to_string(),
            raw_path: None,
            line_num: 1,
            content: "line 1".to_string(),
        }],
    ));
    app.views
        .set_reflog(ReflogView::new("HEAD".to_string(), reflog_entries));
    app.views.set_log(log_view);
    app.engine = Some(engine);

    let secondary_views = [
        ViewKind::Tree,
        ViewKind::Blob,
        ViewKind::Blame,
        ViewKind::Refs,
        ViewKind::Stash,
        ViewKind::Reflog,
        ViewKind::Grep,
        ViewKind::Log,
        ViewKind::Status,
        ViewKind::Main,
        ViewKind::Diff,
    ];

    let actions_to_test = [
        Action::OpenView(ViewKind::Log),
        Action::OpenView(ViewKind::Diff),
        Action::ViewStage,
        Action::OpenView(ViewKind::Tree),
        Action::OpenView(ViewKind::Blob),
        Action::OpenView(ViewKind::Blame),
        Action::Enter,
        Action::Parent,
        Action::Back,
    ];

    for &view_kind in &secondary_views {
        for action in &actions_to_test {
            app.views.focus_only(ViewKind::Main);
            app.push_view(view_kind);
            let flow = execute_action(&mut app, action, 24);
            assert_eq!(flow, Flow::Continue);
        }
    }

    // Test TreeView subdirectory navigation with Enter, Parent, Back, and ViewClose
    let sub_listing = app.engine.as_ref().unwrap().read_tree(head, "sub").unwrap();
    app.views.focus_only(ViewKind::Main);
    app.views.open_tree(TreeView::new(sub_listing.clone()));
    // Enter on ParentDir row (cursor 0)
    execute_action(&mut app, &Action::Enter, 24);
    // Re-open sub
    app.views.focus_only(ViewKind::Main);
    app.views.open_tree(TreeView::new(sub_listing.clone()));
    execute_action(&mut app, &Action::Parent, 24);
    app.views.focus_only(ViewKind::Main);
    app.views.open_tree(TreeView::new(sub_listing.clone()));
    execute_action(&mut app, &Action::Back, 24);
    app.views.focus_only(ViewKind::Main);
    app.views.open_tree(TreeView::new(sub_listing));
    execute_action(&mut app, &Action::ViewClose, 24);

    // Test ParsedCommand::Goto with valid commit OID and short prefix
    app.views.focus_only(ViewKind::Main);
    let short_sha = &head.to_string()[..7];
    app.ui.status_message = None;
    execute_parsed_command(&mut app, ParsedCommand::Goto(head.to_string()), 24);
    assert!(app.ui.status_message.is_none());
    execute_parsed_command(&mut app, ParsedCommand::Goto(short_sha.to_string()), 24);
    assert!(app.ui.status_message.is_none());

    // Test ParsedCommand::Set with show-changes option
    execute_parsed_command(
        &mut app,
        ParsedCommand::parse(":set show-changes = yes"),
        24,
    );
    assert!(app.config.options.show_changes);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains(":set show-changes = yes")
    );

    execute_parsed_command(&mut app, ParsedCommand::parse(":toggle unknown-option"), 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Unknown option")
    );

    // Test search in LogView and MainView with ChangesRows
    app.views.focus_only(ViewKind::Log);
    execute_search(&mut app, "commit", SearchDirection::Forward, 24);
    execute_search(&mut app, "commit", SearchDirection::Backward, 24);

    app.views.focus_only(ViewKind::Main);
    app.config.options.show_changes = true;
    app.apply_changes_rows();
    execute_search(&mut app, "Unstaged", SearchDirection::Forward, 24);
    execute_search(&mut app, "commit", SearchDirection::Backward, 24);
}

#[test]
fn test_half_page_navigation_in_tree_blob_and_blame_views() {
    let (_tmp, mut app, ids) = diff_over_log_app(2);
    let commit_id = ids[0];

    let lines: Vec<String> = (1..=30).map(|i| format!("line {i}")).collect();
    let blob = tigrs_git::BlobContent {
        oid: commit_id,
        path: "test.rs".to_string(),
        size: 300,
        is_binary: false,
        lines: lines.into(),
    };

    // 1. BlobView with 30 lines
    app.views.set_blob(BlobView::new(commit_id, blob.clone()));
    app.views.focus_only(ViewKind::Blob);
    if let Some(v) = app.view_mut(ViewKind::Blob) {
        dispatch_motion(v, NavMotion::HalfPageDown, 20);
    }
    assert_eq!(
        app.views.blob().unwrap().cursor(),
        10,
        "HalfPageDown in BlobView with height=20 must advance 10 rows"
    );
    if let Some(v) = app.view_mut(ViewKind::Blob) {
        dispatch_motion(v, NavMotion::HalfPageUp, 20);
    }
    assert_eq!(
        app.views.blob().unwrap().cursor(),
        0,
        "HalfPageUp in BlobView must return to row 0"
    );

    // 2. BlameView with 30 lines
    app.views.set_blame(BlameView::from_blob(commit_id, blob));
    app.views.focus_only(ViewKind::Blame);
    if let Some(v) = app.view_mut(ViewKind::Blame) {
        dispatch_motion(v, NavMotion::HalfPageDown, 20);
    }
    assert_eq!(
        app.views.blame().unwrap().cursor(),
        10,
        "HalfPageDown in BlameView with height=20 must advance 10 rows"
    );
    if let Some(v) = app.view_mut(ViewKind::Blame) {
        dispatch_motion(v, NavMotion::HalfPageUp, 20);
    }
    assert_eq!(
        app.views.blame().unwrap().cursor(),
        0,
        "HalfPageUp in BlameView must return to row 0"
    );

    // 3. TreeView with 30 entries
    let entries: Vec<tigrs_git::TreeEntry> = (1..=30)
        .map(|i| tigrs_git::TreeEntry {
            name: format!("file_{i:02}.rs"),
            path: format!("file_{i:02}.rs"),
            raw_path: None,
            kind: tigrs_git::TreeEntryKind::Blob,
            oid: commit_id,
            mode: 0o100_644,
            size: Some(128),
        })
        .collect();
    let listing = tigrs_git::TreeListing {
        commit_oid: commit_id,
        path: String::new(),
        parent_path: None,
        entries,
    };
    app.views.set_tree(TreeView::new(listing));
    app.views.focus_only(ViewKind::Tree);
    if let Some(v) = app.view_mut(ViewKind::Tree) {
        dispatch_motion(v, NavMotion::HalfPageDown, 20);
    }
    assert_eq!(
        app.views.tree().unwrap().cursor(),
        10,
        "HalfPageDown in TreeView with height=20 must advance 10 rows"
    );
}

#[test]
fn test_option_effect_selective_refresh_and_active_macro_context() {
    use crate::options::OptionEffect;

    let (_tmp, mut app, ids) = diff_over_log_app(2);

    // Verify OptionEffect classification
    let (_, eff_lineno) = app
        .config
        .options
        .toggle_by_name_with_effect("line-number")
        .unwrap();
    assert_eq!(eff_lineno, OptionEffect::None);

    let (_, eff_changes) = app
        .config
        .options
        .toggle_by_name_with_effect("show-changes")
        .unwrap();
    assert_eq!(eff_changes, OptionEffect::RefreshChanges);

    let (_, eff_syntax) = app
        .config
        .options
        .toggle_by_name_with_effect("syntax-highlighting")
        .unwrap();
    assert_eq!(eff_syntax, OptionEffect::RefreshSyntax);

    let (_, eff_layout) = app
        .config
        .options
        .set_by_name("diff-layout", "side-by-side")
        .unwrap();
    assert_eq!(eff_layout, OptionEffect::RefreshDiff);

    // Verify macro_context prioritizes active view (e.g. StatusView) over background diff_view
    let status_report = tigrs_git::StatusReport {
        branch: "main".to_string(),
        head_commit: Some(ids[0]),
        staged: vec![],
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            tigrs_git::StatusSection::Unstaged,
            "priority_status_file.rs",
            None,
        )],
        untracked: vec![],
        unmerged: vec![],
    };
    app.views.focus_only(ViewKind::Diff);
    app.views.open_status(StatusView::new(status_report));
    assert_eq!(app.active_view(), Some(ViewKind::Status));

    let ctx = app.macro_context();
    assert_eq!(
        ctx.file.as_deref(),
        Some("priority_status_file.rs"),
        "macro_context must reflect active StatusView file rather than background DiffView"
    );
    assert_eq!(ctx.commit, None);
    assert_eq!(ctx.head, Some(ids[0].to_string()));
}

#[test]
fn test_view_ref_polymorphic_dispatch() {
    let help = HelpView::new();
    let mut vm = ViewManager::default();
    vm.set_help(help);
    let vref = vm.view_ref(ViewKind::Help).unwrap();
    assert_eq!(vref.kind(), ViewKind::Help);
    assert!(vref.line_count() > 0);

    let vmut = vm.view_mut(ViewKind::Help).unwrap();
    assert_eq!(vmut.kind(), ViewKind::Help);
}

#[test]
fn test_view_manager_and_app_state_split_borrowing() {
    let mut app = app_with(10);
    app.views.focus_only(ViewKind::Main);

    let AppState {
        ref mut views,
        ref mut config,
        ref mut ui,
        ..
    } = app;
    assert!(views.has_view(ViewKind::Main));
    assert_eq!(views.active_view(), Some(ViewKind::Main));

    // Mutate views and context concurrently without borrow conflict
    views.open_help(HelpView::new());
    config.options.line_number = true;
    ui.status_message = Some("Testing split borrow".to_string());

    assert_eq!(views.active_view(), Some(ViewKind::Help));
    let popped = views.pop_active_view();
    assert_eq!(popped, Some(ViewKind::Help));
    assert!(views.help().is_none());
}

#[test]
fn test_phase2_terminal_renderer_double_buffer_swap_and_invalidate() {
    let (_tmp, app, _ids) = diff_over_log_app(2);
    let mut out = Vec::new();
    render_active(&app, &mut out, 80, 24).unwrap();
    assert!(!out.is_empty());

    // After split rendering, back_grid should be valid
    {
        let renderer = app.ui.renderer.borrow();
        assert!(renderer.has_valid_back_grid());
    }

    // Repainting an identical split frame should emit zero diff bytes
    out.clear();
    render_active(&app, &mut out, 80, 24).unwrap();
    assert!(
        out.is_empty(),
        "Unchanged double-buffered split frame should emit 0 bytes, got {} bytes",
        out.len()
    );

    // Invalidating screen should force full repaint
    app.invalidate_screen();
    {
        let renderer = app.ui.renderer.borrow();
        assert!(!renderer.has_valid_back_grid());
    }
    out.clear();
    render_active(&app, &mut out, 80, 24).unwrap();
    assert!(!out.is_empty(), "Invalidated frame must emit full repaint");
}

#[test]
fn test_phase2_active_task_cancels_supersedes_previous_tokens() {
    let mut cancels = ActiveTaskCancels::default();

    let status_tok1 = cancels.reset_status();
    assert!(!status_tok1.is_cancelled());
    let status_tok2 = cancels.reset_status();
    assert!(
        status_tok1.is_cancelled(),
        "New status reset must cancel previous token"
    );
    assert!(!status_tok2.is_cancelled());

    let prefetch_tok1 = cancels.reset_prefetch();
    assert!(!prefetch_tok1.is_cancelled());
    let prefetch_tok2 = cancels.reset_prefetch();
    assert!(prefetch_tok1.is_cancelled());
    assert!(!prefetch_tok2.is_cancelled());
    cancels.cancel_prefetch();
    assert!(prefetch_tok2.is_cancelled());
}

#[test]
fn test_phase2_options_registry_and_option_id_exhaustive_consistency() {
    use crate::options::{OPTIONS_REGISTRY, OptionId};

    let mut opts = ViewOptions::default();
    for desc in OPTIONS_REGISTRY {
        let mut copy_a = opts.clone();
        let mut copy_b = opts.clone();

        let (msg_id, eff_id) = copy_a.toggle_by_id(desc.id);
        let (msg_name, eff_name) = copy_b
            .toggle_by_name_with_effect(desc.canonical_name)
            .expect("Canonical name in OPTIONS_REGISTRY must resolve");

        assert_eq!(msg_id, msg_name, "Mismatch for {:?}", desc.id);
        assert_eq!(eff_id, eff_name, "Effect mismatch for {:?}", desc.id);
        assert_eq!(
            copy_a, copy_b,
            "State mismatch after toggling {:?}",
            desc.id
        );

        let action = Action::ToggleOption(desc.id);
        assert_eq!(action.name(), desc.id.action_name());

        opts = copy_a;
    }

    // Verify Action::parse maps toggle commands directly to ToggleOption
    assert_eq!(
        Action::parse("toggle-lineno").unwrap(),
        Action::ToggleOption(OptionId::LineNumber)
    );
    assert_eq!(
        Action::parse("toggle-word-diff").unwrap(),
        Action::ToggleOption(OptionId::WordDiff)
    );
    assert_eq!(
        Action::parse("toggle-syntax-theme").unwrap(),
        Action::ToggleOption(OptionId::SyntaxTheme)
    );
}

#[test]
fn test_phase3_embedded_view_manager_disjoint_borrow() {
    let mut app = app_with(8);
    app.views.focus_only(ViewKind::Main);

    let AppState {
        ref mut views,
        ref mut config,
        ref mut ui,
        ..
    } = app;

    assert!(views.has_view(ViewKind::Main));
    assert_eq!(views.active_view(), Some(ViewKind::Main));

    views.open_help(HelpView::new());
    config.options.file_size = true;
    ui.status_message = Some("Embedded ViewManager disjoint borrow test".to_string());

    assert_eq!(app.active_view(), Some(ViewKind::Help));
    assert!(app.config.options.file_size);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Embedded ViewManager disjoint borrow test")
    );
}

#[test]
fn test_every_registry_option_round_trips_through_set_by_name() {
    use crate::options::{OPTIONS_REGISTRY, OptionId};
    let mut opts = ViewOptions::default();
    for desc in OPTIONS_REGISTRY {
        let res = opts.set_by_name(desc.canonical_name, "toggle");
        assert!(
            res.is_ok(),
            "ViewOptions::set_by_name({:?}, \"toggle\") failed: {:?}",
            desc.canonical_name,
            res
        );
        let explicit_val = match desc.id {
            OptionId::Date => "relative",
            OptionId::Author => "full",
            OptionId::LineGraphics => "utf-8",
            OptionId::CommitTitleGraph => "v2",
            OptionId::IgnoreSpace => "all",
            OptionId::CommitOrder => "topo",
            OptionId::VerticalSplit => "vertical",
            OptionId::DiffPresentation => "fancy",
            OptionId::DiffIndicator => "auto",
            OptionId::DiffLayout => "side-by-side",
            OptionId::WordDiffPairing => "similarity",
            OptionId::SyntaxTheme => "github-dark",
            OptionId::UiTheme => "catppuccin-mocha",
            OptionId::CommitTitleOverflow => "50",
            OptionId::MouseScroll => "5",
            OptionId::Language => "en",
            _ => "yes",
        };
        let res2 = opts.set_by_name(desc.canonical_name, explicit_val);
        assert!(
            res2.is_ok(),
            "ViewOptions::set_by_name({:?}, {:?}) failed: {:?}",
            desc.canonical_name,
            explicit_val,
            res2
        );
        // Also verify OptionId::descriptor(desc.id) matches
        assert_eq!(desc.id.descriptor().canonical_name, desc.canonical_name);
    }
}

#[test]
fn test_log_view_open_at_deep_index_uses_placeholders() {
    let (_tmp, mut app, ids) = diff_over_log_app(15);
    let (log_tx, _log_rx) = bounded(16);
    app.tasks.log_task.tx = Some(log_tx);
    app.views.clear_view(ViewKind::Log);

    // Move cursor to commit index 10 in MainView
    if let Some(main) = app.views.main_mut() {
        main.set_cursor(10, 24);
    }
    app.views.focus_only(ViewKind::Main);

    let _ = crate::app::actions::view_switch::handle_view_log(&mut app, 24);
    let log = app.views.log().expect("log_view must be created");

    // Verify selected commit in LogView matches target commit at index 10
    assert_eq!(log.selected_commit_id(), Some(ids[10]));

    let mut rendered = Vec::new();
    render_active(&app, &mut rendered, 100, 40).unwrap();
    let text = String::from_utf8_lossy(&rendered);
    assert!(
        text.contains(&ids[10].to_string()[..7]),
        "Log view should jump to and display target commit at index 10"
    );
}

#[test]
fn test_blame_back_preserves_history_when_cancelled() {
    use tigrs_git::BlameResult;
    let oid2 = ObjectId::from_bytes_or_panic(&[2; 20]);
    let mut blame = BlameView::from_result(BlameResult {
        commit_id: oid2,
        path: "src/lib.rs".to_string(),
        is_binary: false,
        lines: vec![],
    });
    blame.push_history();

    let (_tmp, mut app, _ids) = diff_over_log_app(2);
    let (blame_tx, _blame_rx) = bounded(16);
    app.tasks.blame_task.tx = Some(blame_tx);
    app.views.set_blame(blame);
    app.views.focus_only(ViewKind::Blame);

    // Trigger handle_back — should spawn async worker and NOT pop history yet
    let _ = crate::app::actions::navigation::handle_back(&mut app, 24);
    assert!(
        app.views.blame().unwrap().peek_history().is_some(),
        "Blame history must remain intact (peeked, not popped) while async blame is in flight"
    );

    // Cancel active blame task before worker finishes
    app.cancel_for_view(ViewKind::Blame);
    assert!(
        app.views.blame().unwrap().peek_history().is_some(),
        "Blame history must still be intact after cancellation"
    );
}

#[test]
fn test_closing_log_view_cancels_stream() {
    let mut app = app_with(5);
    let (_, token, _) = app.tasks.log_task.begin_request();
    assert!(!token.is_cancelled());

    app.views
        .set_log(crate::view::log_view::LogView::new("main".to_string()));
    app.push_view(ViewKind::Log);
    assert_eq!(app.active_view(), Some(ViewKind::Log));

    let popped = app.pop_active_view();
    assert_eq!(popped, Some(ViewKind::Log));
    assert!(
        token.is_cancelled(),
        "Popping LogView must cancel its active background streaming token"
    );
}

#[test]
fn test_phase5_async_task_slot_lifecycle() {
    let mut slot: AsyncTaskSlot<u32> = AsyncTaskSlot::default();
    assert!(!slot.has_sender());

    let (tx, _rx) = bounded::<u32>(4);
    slot.tx = Some(tx);
    assert!(slot.has_sender());

    let (req1, tok1, sender1) = slot.begin_request();
    assert_eq!(req1, 1);
    assert!(slot.is_current(1));
    assert!(!tok1.is_cancelled());
    assert!(sender1.is_some());

    let (req2, tok2, _) = slot.begin_request();
    assert_eq!(req2, 2);
    assert!(!slot.is_current(1));
    assert!(slot.is_current(2));
    assert!(
        tok1.is_cancelled(),
        "Superseding request must cancel previous token"
    );
    assert!(!tok2.is_cancelled());

    slot.cancel_in_flight();
    assert!(tok2.is_cancelled());
}

#[test]
fn test_phase5_never_channel_does_not_spin_in_select() {
    let rx = crossbeam_channel::never::<Vec<CommitSummary>>();
    let default_hit = crossbeam_channel::select! {
        recv(rx) -> _ => false,
        default => true,
    };
    assert!(default_hit);

    let (tx, disconnected_rx) = bounded::<Vec<CommitSummary>>(1);
    drop(tx);
    let mut active_rx = disconnected_rx;
    let mut iterations = 0;
    for _ in 0..5 {
        crossbeam_channel::select! {
            recv(active_rx) -> msg => {
                if msg.is_err() {
                    active_rx = crossbeam_channel::never();
                } else {
                    panic!("disconnected channel cannot yield Ok");
                }
            }
            default => {
                iterations += 1;
            }
        }
    }
    assert_eq!(
        iterations, 4,
        "After first iteration disconnects, remaining iterations must fall through to default without spinning"
    );
}

#[test]
fn test_options_panel_interactive_save_and_source_workflow() {
    let key_event = |code: KeyCode| Event::Key(KeyEvent::from(code));
    let dir = tempfile::tempdir().unwrap();
    let target_toml = dir.path().join("my_saved_config.toml");

    let mut app = AppState::default();
    app.config.config_file_path = Some(target_toml.clone());
    app.views.set_main(MainView::new("main".to_string()));
    app.push_view(ViewKind::Main);

    // 1. Open Options & Config drawer via 'o'
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('o')), &mut app, 100, 30);
    assert!(matches!(app.modal, Some(ModalState::OptionMenu(_))));

    // 2. Search line-number via '/' and toggle it with Space (drawer stays open!)
    assert!(!app.config.options.line_number);
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('/')), &mut app, 100, 30);
    for ch in "line-number".chars() {
        let _ = handle_event_with_dimensions(&key_event(KeyCode::Char(ch)), &mut app, 100, 30);
    }
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Enter), &mut app, 100, 30);
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char(' ')), &mut app, 100, 30);
    assert!(app.config.options.line_number);
    assert!(
        app.modal.is_some(),
        "Options drawer must remain open after Space toggle"
    );

    // 3. Press '3' for History & Graph tab, move down 3 rows to Commit Date, cycle forward/backward
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('3')), &mut app, 100, 30);
    for _ in 0..3 {
        let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('j')), &mut app, 100, 30);
    }
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Right), &mut app, 100, 30);
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short
    );
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('[')), &mut app, 100, 30);
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Relative
    );
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char(']')), &mut app, 100, 30);
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short
    );

    // 4. Render the active screen with the Options drawer open and verify contents
    let mut render_buf = Vec::new();
    render_active(&app, &mut render_buf, 100, 30).unwrap();
    let rendered_str = String::from_utf8_lossy(&render_buf);
    assert!(rendered_str.contains("Options & Config"));
    assert!(rendered_str.contains("Commit Date"));

    // 5. Press 'p' to save to the active config path; verify save notice appears on the bottom line
    //    while the drawer stays open, and clears on the next keypress.
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('p')), &mut app, 100, 30);
    assert!(
        target_toml.exists(),
        "Config TOML file should be created on disk by 'p'"
    );
    let mut term_saved = crate::headless::HeadlessTerminal::new(100, 30);
    render_active(&app, &mut term_saved, 100, 30).unwrap();
    assert!(
        term_saved.line_text(29).contains("Saved "),
        "Save result must appear on the bottom line while drawer stays open: {:?}",
        term_saved.line_text(29)
    );
    // Next keypress clears the notice and restores the key hint line.
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('j')), &mut app, 100, 30);
    let mut term_next = crate::headless::HeadlessTerminal::new(100, 30);
    render_active(&app, &mut term_next, 100, 30).unwrap();
    assert!(
        term_next.line_text(29).contains("p save") && term_next.line_text(29).contains("q close"),
        "Key hint line must return on the next key: {:?}",
        term_next.line_text(29)
    );

    // 5b. Failed save is visible on the bottom line while the drawer is open and clears on next key.
    let missing_dir_target = dir.path().join("no_such_dir").join("blocked.toml");
    // Creating a directory at the target file path guarantees write failure on every OS.
    std::fs::create_dir_all(&missing_dir_target).unwrap();
    app.config.config_file_path = Some(missing_dir_target);
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('p')), &mut app, 100, 30);
    let mut term_err = crate::headless::HeadlessTerminal::new(100, 30);
    render_active(&app, &mut term_err, 100, 30).unwrap();
    assert!(
        term_err.line_text(29).contains("Failed to save config"),
        "Failed save error must appear while drawer stays open: {:?}",
        term_err.line_text(29)
    );
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('k')), &mut app, 100, 30);
    let mut term_err_cleared = crate::headless::HeadlessTerminal::new(100, 30);
    render_active(&app, &mut term_err_cleared, 100, 30).unwrap();
    assert!(
        term_err_cleared.line_text(29).contains("p save"),
        "Key hint line must return after error notice is cleared: {:?}",
        term_err_cleared.line_text(29)
    );

    // 6. Close panel with 'q', reset options, then ':source <path>' restores saved values.
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('q')), &mut app, 100, 30);
    assert!(app.modal.is_none());

    app.config.options.line_number = false;
    app.config.options.date_format = crate::options::DateFormat::Relative;

    let cmd = ParsedCommand::parse(&format!("source {}", target_toml.display()));
    let _ = execute_parsed_command(&mut app, cmd, 24);
    assert!(
        app.config.options.line_number,
        ":source must restore saved line_number = true"
    );
    assert_eq!(
        app.config.options.date_format,
        crate::options::DateFormat::Short,
        ":source must restore saved date = short"
    );
}

#[test]
fn test_option_menu_notice_sanitizes_control_chars_and_newlines() {
    assert_eq!(
        super::sanitize_single_line_notice("Saved\x1b[31m!\x1b[0m\r\nNext\tline\rTail"),
        "Saved! Next line Tail"
    );
    assert_eq!(
        super::sanitize_single_line_notice("Err:\n\t\r\npermission denied"),
        "Err: permission denied"
    );

    // End-to-end check: a failed save whose path contains newlines/tabs renders as a
    // clean single-line drawer notice with no raw control characters.
    let dir = tempfile::tempdir().unwrap();
    let weird_dir = dir.path().join("line1\nline2\tdir");
    if std::fs::create_dir_all(&weird_dir).is_ok() {
        let mut app = AppState::default();
        app.config.config_file_path = Some(weird_dir);
        app.views.set_main(MainView::new("main".to_string()));
        app.push_view(ViewKind::Main);
        let key_event = |code: KeyCode| Event::Key(KeyEvent::from(code));
        let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('o')), &mut app, 100, 30);
        let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('p')), &mut app, 100, 30);
        let notice = app
            .modal
            .as_ref()
            .and_then(ModalState::as_option_menu)
            .and_then(|m| m.notice.as_deref())
            .expect("failed save should populate drawer notice");
        assert!(
            !notice.contains('\n') && !notice.contains('\r') && !notice.contains('\t'),
            "Drawer notice must not contain raw newlines or tabs: {notice:?}"
        );
    }
}

#[test]
fn test_option_menu_compact_fallback_keeps_hardware_cursor_hidden() {
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.push_view(ViewKind::Main);
    let mut menu = crate::options::OptionMenuState::new();
    menu.mode = crate::options::OptionMenuMode::Search;
    menu.filter_query = "date".to_string();
    app.modal = Some(ModalState::OptionMenu(menu));

    // Tiny height triggers the 1-line compact fallback (`height < 8`).
    let mut buf = Vec::new();
    render_active(&app, &mut buf, 60, 6).unwrap();
    let rendered = String::from_utf8_lossy(&buf);
    assert!(
        !rendered.contains("\x1b[?25h"),
        "Compact 1-line OptionMenu fallback must not unhide the hardware cursor: {rendered:?}"
    );
}

#[test]
fn test_options_panel_navigation_and_toggle_damage_tracking_byte_budget() {
    let key_event = |code: KeyCode| Event::Key(KeyEvent::from(code));
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.push_view(ViewKind::Main);

    // Prime initial frame into app.ui.renderer.back_grid
    let mut buf = Vec::new();
    render_active(&app, &mut buf, 120, 40).unwrap();

    // Open Options Panel ('o') and render frame
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('o')), &mut app, 120, 40);
    buf.clear();
    render_active(&app, &mut buf, 120, 40).unwrap();
    assert!(String::from_utf8_lossy(&buf).contains("Options & Config"));

    // Navigate Down ('j') inside Options Panel: only the 2 changed highlight rows + hint row
    // should be emitted via ScreenGrid damage tracking (< 1,500 bytes, not full 11 KB drawer).
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char('j')), &mut app, 120, 40);
    assert!(
        app.ui.renderer.borrow().has_valid_back_grid,
        "Options Panel navigation must not invalidate back_grid"
    );
    buf.clear();
    render_active(&app, &mut buf, 120, 40).unwrap();
    assert!(
        buf.len() < 1500,
        "Options panel 'j' navigation emitted {} bytes (expected < 1,500 bytes with ScreenGrid overlay compositing)",
        buf.len()
    );

    // Toggle option with Space: must not clear back_grid
    let _ = handle_event_with_dimensions(&key_event(KeyCode::Char(' ')), &mut app, 120, 40);
    assert!(
        app.ui.renderer.borrow().has_valid_back_grid,
        "Toggling an option in Options Panel must not trigger app.invalidate_screen()"
    );
}

#[test]
fn test_diff_document_cache_instant_relayout_and_toggle_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("c1.txt"), "commit 1\n").unwrap();
    run(&["add", "c1.txt"]);
    run(&["commit", "-m", "first commit"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let c1_id = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let diff = engine.compute_commit_diff(c1_id).unwrap();

    // First build populates DiffDocumentCache for Unified layout
    let view_unified = app.create_diff_view(std::sync::Arc::clone(&diff));
    let unified_doc_ptr = std::sync::Arc::as_ptr(view_unified.document_arc());
    assert_eq!(app.tasks.diff_document_cache.borrow().len(), 1);

    // Toggle to SideBySide: populates second entry in DiffDocumentCache
    app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
    let view_sbs = app.create_diff_view(std::sync::Arc::clone(&diff));
    let sbs_doc_ptr = std::sync::Arc::as_ptr(view_sbs.document_arc());
    assert_ne!(unified_doc_ptr, sbs_doc_ptr);
    assert_eq!(app.tasks.diff_document_cache.borrow().len(), 2);

    // Toggle back to Unified: must be an O(1) Arc pointer hit to the exact same DiffDocument!
    app.config.options.diff_layout = crate::options::DiffLayout::Unified;
    let view_unified_again = app.create_diff_view(std::sync::Arc::clone(&diff));
    assert_eq!(
        std::sync::Arc::as_ptr(view_unified_again.document_arc()),
        unified_doc_ptr,
        "Round-trip option toggle must reuse cached Arc<DiffDocument> without re-running Syntect"
    );
}

#[test]
fn test_status_split_diff_cache_and_submillisecond_command_polling() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("file_0.txt"), "initial line\n").unwrap();
    run(&["add", "file_0.txt"]);
    run(&["commit", "-m", "initial commit"]);
    std::fs::write(p.join("file_0.txt"), "modified line 1\nline 2\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    app.views
        .set_status(crate::view::status_view::StatusView::new(report));
    let head_diff = engine
        .compute_commit_diff(engine.head_commit_id().unwrap())
        .unwrap();
    app.views.set_diff(app.create_diff_view(head_diff));
    app.push_view(ViewKind::Status);
    app.views.set_maximized(false);

    // Select the unstaged file row in StatusView
    for _ in 0..5 {
        if app
            .views
            .status()
            .and_then(|sv| sv.selected_item())
            .is_some()
        {
            break;
        }
        if let Some(sv) = app.views.status_mut() {
            sv.move_down(1, 24);
        }
    }
    let selected = app
        .views
        .status()
        .and_then(|sv| sv.selected_item())
        .expect("Should select a StatusItem")
        .clone();

    // First sync populates status_item_diff_cache
    crate::app::sync_split_status_diff_if_open(&mut app);
    let generation = app.engine.as_ref().unwrap().generation();
    let render_key = app.current_diff_render_key();
    assert!(
        app.tasks
            .status_item_diff_cache
            .contains(&(selected.clone(), generation, render_key)),
        "sync_split_status_diff_if_open must cache StatusItem diff by (StatusItem, generation, render_key)"
    );
    let first_doc_ptr = std::sync::Arc::as_ptr(app.views.diff().unwrap().document_arc());

    // Second sync on same item & generation must reuse cached DiffView without spawning git diff
    crate::app::sync_split_status_diff_if_open(&mut app);
    let second_doc_ptr = std::sync::Arc::as_ptr(app.views.diff().unwrap().document_arc());
    assert_eq!(first_doc_ptr, second_doc_ptr);
}

#[test]
fn test_read_only_mode_default_badge_warnings_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("file_0.txt"), "initial line\n").unwrap();
    run(&["add", "file_0.txt"]);
    run(&["commit", "-m", "initial commit"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    assert!(!engine.is_read_only());

    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    assert!(!app.is_read_only());
    app.views
        .set_main(crate::view::MainView::new("main".to_string()));
    app.push_view(ViewKind::Main);

    // 0. By default (Update Mode), title bar does NOT display [RO] badge
    let mut term0 = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term0, 80, 24).unwrap();
    assert!(
        !term0.line_text(0).contains("[RO]"),
        "Title bar must not contain [RO] in default update mode"
    );

    // 1. Enabling Read-Only mode via `:set read-only = true` displays [RO] badge and syncs GitEngine
    execute_parsed_command(&mut app, ParsedCommand::parse(":set read-only = true"), 24);
    assert!(app.is_read_only());
    assert!(app.engine.as_ref().unwrap().is_read_only());
    let mut term = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term, 80, 24).unwrap();
    term.assert_line_contains(0, "[RO]");

    // 2. Saving config inside the repository worktree is blocked in Read-Only mode
    let inside_repo_cfg = p.join("inside_repo_config.toml");
    app.save_config_to_toml(Some(&inside_repo_cfg.to_string_lossy()), true);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );
    assert!(
        !inside_repo_cfg.exists(),
        "save_config_to_toml must not write inside the repository in read-only mode"
    );

    // 3. Unlock via `:set read-only = false` removes [RO] badge and syncs GitEngine
    execute_parsed_command(&mut app, ParsedCommand::parse(":set read-only = false"), 24);
    assert!(!app.is_read_only());
    assert!(!app.engine.as_ref().unwrap().is_read_only());

    let mut term2 = crate::headless::HeadlessTerminal::new(80, 24);
    render_active(&app, &mut term2, 80, 24).unwrap();
    assert!(
        !term2.line_text(0).contains("[RO]"),
        "Title bar must not contain [RO] after unlocking update mode"
    );

    // 4. Re-lock via `:read-only` / `:ro` and unlock via `:update-mode` / `:rw` / `:set noro`
    execute_parsed_command(&mut app, ParsedCommand::parse(":ro"), 24);
    assert!(app.is_read_only());
    assert!(app.engine.as_ref().unwrap().is_read_only());

    execute_parsed_command(&mut app, ParsedCommand::parse(":rw"), 24);
    assert!(!app.is_read_only());
    assert!(!app.engine.as_ref().unwrap().is_read_only());

    execute_parsed_command(&mut app, ParsedCommand::parse(":set ro"), 24);
    assert!(app.is_read_only());

    execute_parsed_command(&mut app, ParsedCommand::parse(":set noro"), 24);
    assert!(!app.is_read_only());
}

#[test]
fn test_render_active_main_view_spotlight_selected_row_full_width_and_lazy_total_commits() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("a.txt"), "one\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "feat: first commit"]);
    std::fs::write(p.join("a.txt"), "two\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "fix: second commit"]);
    run(&["-c", "pack.writeReverseIndex=true", "repack", "-ad", "-q"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    assert_eq!(engine.fast_commit_count_estimate(), Some(2));

    // Start in StatusView with `main_view = None`, then switch to MainView via `Action::ViewMain`:
    // `handle_view_main` must initialize `total_commits` from `engine.fast_commit_count_estimate()`.
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.views.open_status(crate::view::StatusView::new(
        tigrs_git::StatusReport::default(),
    ));
    assert!(app.views.main().is_none());

    let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Main), 24);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    let mv = app.views.main_mut().expect("MainView created");
    assert_eq!(
        mv.total_commits(),
        Some(2),
        "Lazily opened MainView must initialize total_commits from fast_commit_count_estimate()"
    );

    // Populate commits and render through `render_active` (which runs `MainView::render_with_options`
    // and `apply_ui_palette_to_terminal`) with the default `MainSpotlight::Author`.
    mv.set_current_user("Alice Developer", "alice@example.com");
    let c0 = CommitSummary {
        id: ObjectId::from_bytes_or_panic(&[1_u8; 20]),
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Alice Developer"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("feat: highlighted commit #42"),
    };
    let c1 = CommitSummary {
        id: ObjectId::from_bytes_or_panic(&[2_u8; 20]),
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Bob Reviewer"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("fix: earlier commit"),
    };
    mv.append_commits(vec![c0, c1]);
    mv.set_finished();

    assert_eq!(
        app.config.options.main_spotlight,
        tigrs_core::MainSpotlight::Author
    );

    // 1. Default theme: selected row (row 1) must keep REVERSE across all 80 columns.
    let mut term_default = crate::headless::HeadlessTerminal::new(80, 10);
    render_active(&app, &mut term_default, 80, 10).unwrap();
    for x in 0..80 {
        let cell = term_default.cell(x, 1).unwrap();
        assert!(
            cell.attrs.contains(crate::headless::CellAttrs::REVERSE),
            "render_active (Default theme) lost REVERSE on selected row at col {x}"
        );
    }

    // 2. Dracula theme: selected row (row 1) must keep cursor_row.bg across all 80 columns.
    app.config.options.ui_theme = tigrs_core::UiThemeId::Dracula;
    let expected_bg = app.config.options.ui_palette().cursor_row.bg;
    assert!(expected_bg.is_some());
    let mut term_dracula = crate::headless::HeadlessTerminal::new(80, 10);
    render_active(&app, &mut term_dracula, 80, 10).unwrap();
    for x in 0..80 {
        let cell = term_dracula.cell(x, 1).unwrap();
        assert_eq!(
            cell.bg, expected_bg,
            "render_active (Dracula theme) lost cursor_row.bg on selected row at col {x}"
        );
    }
}

#[test]
fn test_async_worker_completion_handlers_and_epoch_rejection() {
    let mut app = AppState::default();
    app.views.set_main(MainView::new("main".to_string()));
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);
    app.tasks.diff_task.active_request_id = 5;

    let c_oid = ObjectId::from_bytes_or_panic(&[0x42_u8; 20]);
    let mut updated_diff = test_diff();
    updated_diff.commit_id = c_oid;
    updated_diff.title = Arc::from("Updated async commit diff");
    let updated_arc = Arc::new(updated_diff);

    // 1. Stale request_id (4 != 5) is rejected by on_diff_result
    let stale_resp = DiffWorkerResponse {
        target: DiffRequestTarget::Commit(c_oid),
        render_key: Some(app.current_diff_render_key()),
        is_prefetch: false,
        generation: 0,
        report_generation: None,
        request_id: 4,
        result: Ok(Arc::clone(&updated_arc)),
        precomputed_view: None,
    };
    assert!(!on_diff_result(&mut app, stale_resp));
    assert_eq!(app.views.diff().unwrap().title(), "Add important feature");

    // 2. Speculative prefetch (`is_prefetch = true`) populates cache without replacing active diff_view
    let pre_view = app.create_diff_view(Arc::clone(&updated_arc));
    let prefetch_resp = DiffWorkerResponse {
        target: DiffRequestTarget::Commit(c_oid),
        render_key: Some(app.current_diff_render_key()),
        is_prefetch: true,
        generation: 0,
        report_generation: None,
        request_id: 0,
        result: Ok(Arc::clone(&updated_arc)),
        precomputed_view: Some(pre_view),
    };
    assert!(!on_diff_result(&mut app, prefetch_resp));
    assert!(
        app.tasks
            .diff_document_cache
            .borrow_mut()
            .get(c_oid, &app.current_diff_render_key())
            .is_some(),
        "Prefetch must populate DiffDocumentCache"
    );
    assert_eq!(app.views.diff().unwrap().title(), "Add important feature");

    // 3. Matching request_id (5 == 5) updates active diff_view and returns true (needs_render)
    let valid_resp = DiffWorkerResponse {
        target: DiffRequestTarget::Commit(c_oid),
        render_key: Some(app.current_diff_render_key()),
        is_prefetch: false,
        generation: 0,
        report_generation: None,
        request_id: 5,
        result: Ok(Arc::clone(&updated_arc)),
        precomputed_view: None,
    };
    assert!(on_diff_result(&mut app, valid_resp));
    assert_eq!(
        app.views.diff().unwrap().title(),
        "Updated async commit diff"
    );

    // 4. on_blame_result: stale request_id rejected, valid Initial/Parent/Back applied
    app.views.open_blame(BlameView::from_blob(
        c_oid,
        tigrs_git::BlobContent {
            oid: c_oid,
            path: "src/lib.rs".to_string(),
            size: 17,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec!["pub fn hello() {}".to_string()]),
        },
    ));
    app.tasks.blame_task.active_request_id = 9;

    let blame_res = tigrs_git::BlameResult {
        commit_id: c_oid,
        path: "src/lib.rs".to_string(),
        is_binary: false,
        lines: vec![tigrs_git::BlameLine {
            line_number: 1,
            commit_id: c_oid,
            parent_commit_id: None,
            short_commit_id: Arc::from("42424242"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("initial"),
            content: "pub fn hello() {}".to_string(),
            is_hunk_start: true,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    let blame_res = std::sync::Arc::new(blame_res);
    assert!(!on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(c_oid),
            path: "src/lib.rs".to_string(),
            request_id: 8,
            nav: BlameNavKind::Initial,
            result: Ok(std::sync::Arc::clone(&blame_res)),
        }
    ));
    assert!(app.views.blame().unwrap().is_loading());

    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(c_oid),
            path: "src/lib.rs".to_string(),
            request_id: 9,
            nav: BlameNavKind::Initial,
            result: Ok(blame_res),
        }
    ));
    assert!(!app.views.blame().unwrap().is_loading());
    assert_eq!(app.views.blame().unwrap().line_count(), 1);

    // 5. on_watcher_event arms debounce timer
    let mut debounce = Debounce::new(std::time::Duration::from_millis(50));
    on_watcher_event(&mut app, None, &mut debounce);
    assert!(
        debounce
            .time_until_fire(std::time::Instant::now())
            .is_some()
    );
}

#[test]
fn test_split_view_tree_and_grep_blob_sync_and_parent_stepping() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("alpha.rs"), "fn alpha() {}\n").unwrap();
    std::fs::write(p.join("beta.rs"), "fn beta() {}\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial files"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let head_id = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let listing = engine.read_tree(head_id, "").unwrap();
    app.views.set_tree(TreeView::new(listing));
    app.push_view(ViewKind::Tree);

    // 1. Press Enter on alpha.rs in TreeView: opens BlobView in split mode (Tree + Blob)
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 120, 40);
    assert_eq!(app.active_view(), Some(ViewKind::Blob));
    assert_eq!(
        app.views.split_views(),
        Some((ViewKind::Tree, ViewKind::Blob)),
        "Tree + Blob must form a dual split view"
    );
    assert_eq!(app.views.blob().unwrap().path(), "alpha.rs");

    // 2. While focused in BlobView, press 'J' (Action::Next) to step TreeView down to beta.rs
    //    and verify BlobView automatically synchronizes to beta.rs!
    execute_action(&mut app, &Action::Next, 20);
    assert_eq!(app.views.tree().unwrap().cursor(), 1);
    assert_eq!(
        app.views.blob().unwrap().path(),
        "beta.rs",
        "Stepping parent TreeView via Action::Next must synchronize split BlobView"
    );

    // 3. Press 'K' (Action::Previous) to step back to alpha.rs
    execute_action(&mut app, &Action::Previous, 20);
    assert_eq!(app.views.tree().unwrap().cursor(), 0);
    assert_eq!(app.views.blob().unwrap().path(), "alpha.rs");

    // 4. Test GrepView + BlobView split sync
    app.pop_active_view(); // pop Blob
    app.pop_active_view(); // pop Tree
    let matches = vec![
        GrepMatch {
            path: "alpha.rs".to_string(),
            raw_path: None,
            line_num: 1,
            content: "fn alpha() {}".to_string(),
        },
        GrepMatch {
            path: "beta.rs".to_string(),
            raw_path: None,
            line_num: 1,
            content: "fn beta() {}".to_string(),
        },
    ];
    app.views.set_grep(GrepView::new("fn".to_string(), matches));
    app.push_view(ViewKind::Grep);
    handle_event_with_dimensions(&key(KeyCode::Enter), &mut app, 120, 40);
    assert_eq!(
        app.views.split_views(),
        Some((ViewKind::Grep, ViewKind::Blob))
    );
    assert_eq!(app.views.blob().unwrap().path(), "alpha.rs");

    execute_action(&mut app, &Action::Next, 20);
    assert_eq!(
        app.views.blob().unwrap().path(),
        "beta.rs",
        "Stepping parent GrepView via Action::Next must synchronize split BlobView"
    );
}

#[test]
fn test_diff_view_revert_hunk_and_enter_opens_blob_and_action_wiring() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    let orig = (1..=12).fold(String::new(), |mut acc, i| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "line_{i}");
        acc
    });
    std::fs::write(p.join("multi.rs"), &orig).unwrap();
    run(&["add", "multi.rs"]);
    run(&["commit", "-m", "initial multi.rs"]);

    // Modify line 1 and line 12 (two distinct hunks)
    let modified = orig
        .replace("line_1\n", "line_1_modified\n")
        .replace("line_12\n", "line_12_modified\n");
    std::fs::write(p.join("multi.rs"), &modified).unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.views.set_status(StatusView::new(report));
    app.push_view(ViewKind::Status);

    // 1. Open DiffView from StatusView and jump to hunk 1
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    assert!(app.views.diff().unwrap().selected_hunk().is_some());

    // 2. Press '!' (Action::StatusRevert) inside DiffView to discard hunk 1 only
    handle_event(&key(KeyCode::Char('!')), &mut app, 24);
    let on_disk = std::fs::read_to_string(p.join("multi.rs")).unwrap();
    assert!(
        on_disk.starts_with("line_1\n"),
        "Hunk 1 must be reverted in worktree: {on_disk}"
    );
    assert!(
        on_disk.contains("line_12_modified\n"),
        "Hunk 2 must remain in worktree: {on_disk}"
    );

    // 3. Move cursor to a diff content line in the remaining hunk and press Enter to open BlobView
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    assert!(
        app.views
            .diff()
            .unwrap()
            .selected_file_and_lineno()
            .is_some()
    );
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(
        app.active_view(),
        Some(ViewKind::Blob),
        "Pressing Enter on a diff content row must open BlobView"
    );
    assert_eq!(app.views.blob().unwrap().path(), "multi.rs");

    // 4. Verify StageSplitChunk, StatusMerge, ToggleSortOrder, ToggleSortField set status messages
    execute_action(&mut app, &Action::StageSplitChunk, 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("split")
    );
    execute_action(&mut app, &Action::StatusMerge, 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("conflict")
    );
    execute_action(&mut app, &Action::ToggleSortOrder, 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Sorting")
    );
    execute_action(&mut app, &Action::ToggleSortField, 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Sorting")
    );
}

#[test]
fn test_diff_view_revert_on_header_does_not_discard_file_and_untracked_line_stage_and_expand() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    let orig = (1..=20).fold(String::new(), |mut acc, i| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "line_{i}");
        acc
    });
    std::fs::write(p.join("tracked.rs"), &orig).unwrap();
    run(&["add", "tracked.rs"]);
    run(&["commit", "-m", "initial tracked.rs"]);

    // Modify line 5 and line 18 (two distinct hunks, with line 1 above hunk 1 for '+' expansion)
    let modified = orig
        .replace("line_5\n", "line_5_modified\n")
        .replace("line_18\n", "line_18_modified\n");
    std::fs::write(p.join("tracked.rs"), &modified).unwrap();

    // Also create an untracked file with 4 lines
    std::fs::write(p.join("new_untracked.rs"), "alpha\nbeta\ngamma\ndelta\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_src, token) = CancellationToken::new();
    let report = engine.load_status(&token).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.views.set_status(StatusView::new(report));
    app.push_view(ViewKind::Status);

    // 1. Open DiffView for tracked.rs (cursor initially on file header row 0, not in a hunk)
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert!(app.views.diff().unwrap().selected_hunk().is_none());

    // Pressing '!' on a non-hunk header row must NOT discard the whole file!
    handle_event(&key(KeyCode::Char('!')), &mut app, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("No diff hunk selected")
    );
    let still_modified = std::fs::read_to_string(p.join("tracked.rs")).unwrap();
    assert_eq!(still_modified, modified);

    // 2. Jump to hunk 1 in tracked.rs and expand hunk context with '+'
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    let lines_before_expand = app.views.diff().unwrap().line_count();
    handle_event(&key(KeyCode::Char('+')), &mut app, 24);
    let lines_after_expand = app.views.diff().unwrap().line_count();
    assert!(
        lines_after_expand > lines_before_expand,
        "Expanding hunk context (+) on unstaged status diff must load worktree lines ({lines_before_expand} -> {lines_after_expand})"
    );

    // 3. Stage hunk 1 with 'u'; hunk 2 remains and DiffView stays open, then stage remaining hunk 2 to auto-pop DiffView
    handle_event(&key(KeyCode::Char('u')), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    handle_event(&key(KeyCode::Char('u')), &mut app, 24);
    assert_eq!(
        app.active_view(),
        Some(ViewKind::Status),
        "Staging the final hunk in DiffView must pop back to StatusView"
    );

    // 4. Select untracked file new_untracked.rs in StatusView and open its DiffView
    for _ in 0..10 {
        if app
            .views
            .status()
            .and_then(|s| s.selected_item())
            .is_some_and(|i| i.path == "new_untracked.rs")
        {
            break;
        }
        handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    }
    assert_eq!(
        app.views
            .status()
            .and_then(|s| s.selected_item())
            .map(|i| (i.section, i.path.as_str())),
        Some((tigrs_git::StatusSection::Untracked, "new_untracked.rs"))
    );
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Jump to hunk and move to first added line (+alpha), then press '1' to stage single line
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    handle_event(&key(KeyCode::Char('1')), &mut app, 24);

    // After staging 1 line of an untracked file, the status item transitions to Unstaged ('M')
    // and the remaining 3 lines (beta, gamma, delta) remain in DiffView
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert_eq!(
        app.views
            .diff()
            .and_then(|d| d.status_item())
            .map(|i| i.section),
        Some(tigrs_git::StatusSection::Unstaged)
    );

    // Pressing Enter on a content line of new_untracked.rs in DiffView must open worktree BlobView
    handle_event(&key(KeyCode::Char(')')), &mut app, 24);
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(
        app.active_view(),
        Some(ViewKind::Blob),
        "Pressing Enter on untracked/unstaged diff line must open worktree BlobView"
    );
    assert_eq!(app.views.blob().unwrap().path(), "new_untracked.rs");
}

#[test]
fn test_run_flags_exit_defers_quit_until_pending_handover_runs() {
    let mut app = AppState::default();
    let cmd = crate::keymap::RunCommand {
        command: "echo done".to_string(),
        flags: crate::keymap::RunFlags::EXIT,
    };
    let flow = crate::app::commands::execute_run_command(&mut app, "echo done", &cmd);
    assert!(
        app.ui.pending_handover.is_some(),
        "foreground command must queue pending_handover"
    );
    assert_eq!(
        flow,
        Flow::Continue,
        "RunFlags::EXIT on a foreground handover must return Flow::Continue so the handover executes before quitting"
    );
}

#[test]
fn test_on_diff_result_rejects_stale_render_key_and_stale_worktree_generation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let st = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "-b", "main"])
        .current_dir(dir.path())
        .status()
        .expect("git init");
    assert!(st.success());
    let engine = GitEngine::open(Some(dir.path())).expect("open engine");
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.views.set_main(MainView::new("main".to_string()));
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);
    app.tasks.diff_task.active_request_id = 11;

    // 1. Stale render_key: precomputed_view built for Unified must NOT overwrite SideBySide options
    app.config.options.diff_layout = tigrs_core::DiffLayout::Unified;
    let old_key = app.current_diff_render_key();
    let c_oid = ObjectId::from_bytes_or_panic(&[0x55_u8; 20]);
    let mut diff_obj = test_diff();
    diff_obj.commit_id = c_oid;
    let diff_arc = Arc::new(diff_obj);
    let unified_view = app.create_diff_view(Arc::clone(&diff_arc));
    assert!(
        !unified_view
            .document_arc()
            .rows
            .iter()
            .any(|r| r.right.is_some()),
        "Unified diff must have no right-pane rows"
    );

    // User switches to SideBySide while worker was in-flight
    app.config.options.diff_layout = tigrs_core::DiffLayout::SideBySide;
    let resp = DiffWorkerResponse {
        target: DiffRequestTarget::Commit(c_oid),
        render_key: Some(old_key),
        is_prefetch: false,
        generation: app.engine.as_ref().unwrap().generation(),
        report_generation: None,
        request_id: 11,
        result: Ok(Arc::clone(&diff_arc)),
        precomputed_view: Some(unified_view),
    };
    assert!(on_diff_result(&mut app, resp));
    assert!(
        app.views
            .diff()
            .unwrap()
            .document_arc()
            .rows
            .iter()
            .any(|r| r.right.is_some()),
        "on_diff_result must rebuild for SideBySide rather than installing a precomputed_view with a stale render_key"
    );

    // 2. Stale worktree generation: StatusItem response from an earlier generation must be rejected
    let old_gen = app.engine.as_ref().unwrap().generation();
    let _ = app.engine.as_mut().unwrap().purge_worktree_caches();
    let current_gen = app.engine.as_ref().unwrap().generation();
    assert_ne!(old_gen, current_gen);

    let item = tigrs_git::StatusItem::new('M', tigrs_git::StatusSection::Unstaged, "a.txt", None);
    let mut stale_diff = test_diff();
    stale_diff.title = Arc::from("STALE_WORKTREE_DIFF");
    let stale_arc = Arc::new(stale_diff);
    let stale_view = app.create_status_diff_view(Arc::clone(&stale_arc), item.clone());
    let stale_gen_resp = DiffWorkerResponse {
        target: DiffRequestTarget::StatusItem(item),
        render_key: Some(app.current_diff_render_key()),
        is_prefetch: false,
        generation: old_gen,
        report_generation: None,
        request_id: 11,
        result: Ok(stale_arc),
        precomputed_view: Some(stale_view),
    };
    assert!(
        !on_diff_result(&mut app, stale_gen_resp),
        "on_diff_result must reject worktree diff responses from a stale engine generation"
    );
    assert_ne!(app.views.diff().unwrap().title(), "STALE_WORKTREE_DIFF");
}

#[test]
fn test_refresh_diff_view_and_debounce_rearm_cancel_in_flight_diff_worker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let st = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "-b", "main"])
        .current_dir(dir.path())
        .status()
        .expect("git init");
    assert!(st.success());
    let engine = GitEngine::open(Some(dir.path())).expect("open engine");
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let (tx, _rx) = crossbeam_channel::bounded(4);
    app.tasks.diff_task.tx = Some(tx);
    app.views.set_main(MainView::new("main".to_string()));
    app.views.set_diff(DiffView::new(test_diff()));
    app.push_view(ViewKind::Main);
    app.push_view(ViewKind::Diff);

    // 1. Option change (`refresh_diff_view`) must cancel any in-flight diff & prefetch worker
    let in_flight_diff = app.tasks.diff_task.reset_cancel();
    let in_flight_prefetch = app.tasks.cancels.reset_prefetch();
    app.refresh_diff_view();
    assert!(
        in_flight_diff.is_cancelled(),
        "refresh_diff_view must cancel in-flight diff workers"
    );
    assert!(
        in_flight_prefetch.is_cancelled(),
        "refresh_diff_view must cancel in-flight speculative prefetch workers"
    );

    // 2. Re-arming debounce when selecting a new commit must cancel any in-flight diff worker
    let c1 = ObjectId::from_bytes_or_panic(&[0x11_u8; 20]);
    let in_flight_before_rearm = app.tasks.diff_task.reset_cancel();
    dispatch::request_commit_diff(&mut app, c1);
    assert!(
        in_flight_before_rearm.is_cancelled(),
        "debounce re-arming must cancel any previously running diff worker"
    );
}

#[test]
fn test_external_shell_uses_bin_sh_and_worktree_fallback_provider_resolves_null_oid() {
    let cmd = crate::app::commands::build_shell_command("printf '%s' 'ok'");
    assert_eq!(cmd.get_program(), std::ffi::OsStr::new("/bin/sh"));

    let dir = tempfile::tempdir().expect("tempdir");
    let st = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "-b", "main"])
        .current_dir(dir.path())
        .status()
        .expect("git init");
    assert!(st.success());
    std::fs::write(
        dir.path().join("wt.txt"),
        "worktree line 1\nworktree line 2\n",
    )
    .unwrap();

    let engine = GitEngine::open(Some(dir.path())).expect("open engine");
    let null_oid = ObjectId::null(gix::hash::Kind::Sha1);
    with_engine_diff_blob_source(Some(&engine), true, |source| {
        assert!(
            source.oid_provider.and_then(|p| p(null_oid)).is_none(),
            "null OID must never resolve via oid_provider"
        );
        let lines = source
            .worktree_provider
            .and_then(|p| p("wt.txt"))
            .expect("worktree_provider must resolve per-file worktree lines");
        assert_eq!(lines.len(), 2);
        assert_eq!(&*lines[0], "worktree line 1");
        assert_eq!(&*lines[1], "worktree line 2");
    });
    with_engine_diff_blob_source(Some(&engine), false, |source| {
        assert!(
            source.worktree_provider.is_none(),
            "non-worktree-backed diffs must not expose worktree_provider"
        );
    });
}

#[test]
fn test_create_diff_view_honors_diff_collapse_generated_false() {
    let sha1 = ObjectId::from_bytes_or_panic(&[0x42; 20]);
    let diff = tigrs_git::CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: sha1,
        parent_ids: vec![],
        author_name: Arc::from("Alice Developer"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice Developer"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Update generated file"),
        body: None,
        files: vec![
            tigrs_git::FileDiff {
                path: ".gitattributes".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                old_id: None,
                new_id: Some(sha1),
                old_mode: None,
                new_mode: Some(0o100_644),
                is_binary: false,
                additions: 1,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    func_context: None,
                    lines: vec![tigrs_git::HunkLine {
                        kind: tigrs_git::DiffLineKind::Add,
                        content: "gen.pb.rs linguist-generated=true".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            tigrs_git::FileDiff {
                path: "gen.pb.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                old_id: None,
                new_id: Some(sha1),
                old_mode: None,
                new_mode: Some(0o100_644),
                is_binary: false,
                additions: 1,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    func_context: None,
                    lines: vec![tigrs_git::HunkLine {
                        kind: tigrs_git::DiffLineKind::Add,
                        content: "pub const GENERATED: u32 = 1;".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: tigrs_git::DiffSummaryStats {
            files_changed: 2,
            insertions: 2,
            deletions: 0,
        },
    };

    let mut app = AppState::with_engine_and_config(None, None);
    app.config.options.diff_collapse_generated = false;
    let view = app.create_diff_view(diff);
    assert!(
        !view.is_file_folded(1) && !view.has_custom_fold_or_hunk_state(),
        "from_arc_and_document must honor diff_collapse_generated=false instead of hardcoding ViewOptions::default()"
    );
}

#[test]
fn test_on_blame_result_highlights_once_and_skips_when_disabled() {
    let oid = ObjectId::from_bytes_or_panic(&[0x33; 20]);
    let make_res = || tigrs_git::BlameResult {
        commit_id: oid,
        path: "src/main.rs".to_string(),
        is_binary: false,
        lines: vec![tigrs_git::BlameLine {
            line_number: 1,
            commit_id: oid,
            short_commit_id: Arc::from("33333333"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("init"),
            content: "fn main() {}".to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };

    // 1. With syntax_highlighting = true, on_blame_result must highlight ONCE (not twice).
    let mut app = AppState::with_engine_and_config(None, None);
    app.config.options.syntax_highlighting = true;
    let blame = BlameView::from_result(tigrs_git::BlameResult {
        commit_id: oid,
        path: "src/main.rs".to_string(),
        is_binary: false,
        lines: vec![],
    });
    blame.reset_highlight_pass_count();
    app.views.set_blame(blame);
    app.tasks.blame_task.active_request_id = 1;
    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(oid),
            path: "src/main.rs".to_string(),
            request_id: 1,
            nav: BlameNavKind::Initial,
            result: Ok(std::sync::Arc::new(make_res())),
        },
    ));
    assert_eq!(
        app.views.blame().unwrap().highlight_pass_count(),
        1,
        "on_blame_result must highlight blame lines exactly once, not redundantly twice"
    );

    // 2. With syntax_highlighting = false, on_blame_result must perform 0 highlighting passes.
    app.config.options.syntax_highlighting = false;
    app.views.blame().unwrap().reset_highlight_pass_count();
    app.tasks.blame_task.active_request_id = 2;
    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(oid),
            path: "src/main.rs".to_string(),
            request_id: 2,
            nav: BlameNavKind::Initial,
            result: Ok(std::sync::Arc::new(make_res())),
        },
    ));
    assert_eq!(
        app.views.blame().unwrap().highlight_pass_count(),
        0,
        "on_blame_result must perform 0 highlighting passes when syntax_highlighting=false"
    );
}

#[test]
fn test_reset_all_preserves_cli_read_only_override_and_capabilities() {
    let dir = tempfile::tempdir().expect("tempdir");
    let st = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "-b", "main"])
        .current_dir(dir.path())
        .status()
        .expect("git init");
    assert!(st.success());

    let engine = GitEngine::open(Some(dir.path())).expect("open engine");
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.config.caps = crate::TerminalCapabilities {
        supports_unicode_box: false,
        ..Default::default()
    };
    app.config.cli_read_only_override = Some(true);
    app.config.options.read_only = true;
    app.sync_read_only_state();
    assert!(app.is_read_only());
    assert!(app.engine.as_ref().unwrap().is_read_only());

    app.apply_menu_action(crate::options::MenuAction::ResetAll);
    assert!(
        app.is_read_only(),
        "MenuAction::ResetAll must never disarm --read-only CLI override"
    );
    assert!(
        app.engine.as_ref().unwrap().is_read_only(),
        "GitEngine read-only flag must remain locked after ResetAll"
    );
    assert_eq!(
        app.config.options.line_graphics,
        crate::options::LineGraphics::Ascii,
        "ResetAll must re-apply terminal capability clamps"
    );
}

#[test]
fn test_refresh_diff_view_toggles_collapse_generated_preserves_manual_unfold_and_updates_debounce()
{
    let sha1 = ObjectId::from_bytes_or_panic(&[0x44; 20]);
    let diff = tigrs_git::CommitDiff {
        is_shallow: false,
        synthetic_kind: None,
        commit_id: sha1,
        parent_ids: vec![],
        author_name: Arc::from("Alice Developer"),
        author_email: Arc::from("alice@example.com"),
        author_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        committer_name: Arc::from("Alice Developer"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: "Mon Sep 1 12:00:00 2026 +0000".to_string(),
        title: Arc::from("Generated fold lifecycle"),
        body: None,
        files: vec![
            tigrs_git::FileDiff {
                path: ".gitattributes".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                old_id: None,
                new_id: Some(sha1),
                old_mode: None,
                new_mode: Some(0o100_644),
                is_binary: false,
                additions: 1,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    func_context: None,
                    lines: vec![tigrs_git::HunkLine {
                        kind: tigrs_git::DiffLineKind::Add,
                        content: "gen.pb.rs linguist-generated=true".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            tigrs_git::FileDiff {
                path: "gen.pb.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                old_id: None,
                new_id: Some(sha1),
                old_mode: None,
                new_mode: Some(0o100_644),
                is_binary: false,
                additions: 1,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 1,
                    func_context: None,
                    lines: vec![tigrs_git::HunkLine {
                        kind: tigrs_git::DiffLineKind::Add,
                        content: "pub const GEN: u32 = 1;".to_string(),
                        no_newline_at_eof: false,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        stats: tigrs_git::DiffSummaryStats {
            files_changed: 2,
            insertions: 2,
            deletions: 0,
        },
    };

    let mut app = AppState::with_engine_and_config(None, None);
    app.config.options.diff_collapse_generated = true;
    let dv = app.create_diff_view(diff.clone());
    assert!(dv.is_file_folded(1), "gen.pb.rs should start folded");
    assert!(!dv.has_custom_fold_or_hunk_state());
    app.views.set_diff(dv);
    app.push_view(ViewKind::Diff);

    // 1. Toggling diff_collapse_generated true -> false must unfold gen.pb.rs.
    app.config.options.diff_collapse_generated = false;
    app.refresh_diff_view();
    assert!(
        !app.views.diff().unwrap().is_file_folded(1),
        "toggling diff_collapse_generated false must unfold generated file"
    );

    // 2. Toggle back true -> folds again; then manually unfold (`zR`), then toggle an
    //    unrelated option (`word_diff`) -> manual unfold must NOT be undone!
    app.config.options.diff_collapse_generated = true;
    app.refresh_diff_view();
    assert!(app.views.diff().unwrap().is_file_folded(1));
    let opts = app.config.options.clone();
    app.views
        .diff_mut()
        .unwrap()
        .unfold_all_files(&opts, None, 20);
    assert!(!app.views.diff().unwrap().is_file_folded(1));
    app.config.options.word_diff = !app.config.options.word_diff;
    app.refresh_diff_view();
    assert!(
        !app.views.diff().unwrap().is_file_folded(1),
        "unrelated diff option toggle must preserve user's manual unfold"
    );

    // 3. Armed pending_diff_target must have its req_id updated by refresh_diff_view()
    //    AND changes_warmup_cancel must be cancelled.
    let warmup_tok = app.tasks.cancels.reset_changes_warmup();
    let old_req = app.tasks.diff_task.active_request_id;
    app.tasks.pending_diff_target = Some((
        DiffRequestTarget::Commit(sha1),
        std::time::Instant::now() + std::time::Duration::from_secs(1),
        old_req,
    ));
    app.refresh_diff_view();
    assert!(warmup_tok.is_cancelled());
    let (_, _, updated_req) = app.tasks.pending_diff_target.as_ref().unwrap();
    assert_eq!(
        *updated_req, app.tasks.diff_task.active_request_id,
        "refresh_diff_view must update pending_diff_target req_id to match active_request_id"
    );

    // 4. on_diff_result must NOT insert a Changes response with a stale render_key into changes_diff_cache.
    let stale_opts = ViewOptions {
        word_diff: !app.config.options.word_diff,
        ..app.config.options.clone()
    };
    let stale_key =
        crate::diff::DiffRenderKey::from_options(&stale_opts, app.config.caps.color_profile);
    let stale_view = DiffView::new_with_options(diff.clone(), &stale_opts, None);
    let _ = on_diff_result(
        &mut app,
        DiffWorkerResponse {
            request_id: 9999,
            target: DiffRequestTarget::Changes(crate::view::ChangesKind::Unstaged),
            generation: 0,
            report_generation: Some(0),
            render_key: Some(stale_key),
            result: Ok(Arc::new(diff)),
            precomputed_view: Some(stale_view),
            is_prefetch: true,
        },
    );
    assert!(
        !app.tasks
            .changes_diff_cache
            .contains(&(crate::view::ChangesKind::Unstaged, 0)),
        "stale render_key Changes response must never poison changes_diff_cache"
    );
}

#[test]
fn test_runtime_commit_order_change_reloads_main_and_log_views() {
    let dir = tempfile::tempdir().expect("tempdir");
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(dir.path())
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(dir.path().join("a.txt"), "one\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "first_commit"]);
    std::fs::write(dir.path().join("a.txt"), "two\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "second_commit"]);

    let engine = GitEngine::open(Some(dir.path())).expect("open engine");
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let _ = crate::app::actions::view_switch::handle_view_main(&mut app);

    let main_before: Vec<&str> = app
        .views
        .main()
        .unwrap()
        .commits()
        .iter()
        .map(|c| c.summary.as_ref())
        .collect();
    assert_eq!(main_before, vec!["second_commit", "first_commit"]);

    // Changing commit-order via `:set commit-order = reverse` must reload MainView immediately.
    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::parse("set commit-order = reverse"),
        24,
    );
    let main_after: Vec<&str> = app
        .views
        .main()
        .unwrap()
        .commits()
        .iter()
        .map(|c| c.summary.as_ref())
        .collect();
    assert_eq!(main_after, vec!["first_commit", "second_commit"]);

    // Verify reachability and push-status flags survive clear_for_reload() + Reverse order!
    let head_oid = app.engine.as_ref().unwrap().head_commit_id().unwrap();
    let first_oid = app.views.main().unwrap().commits()[0].id;
    let first_hex = first_oid.to_hex().to_string();
    run(&["update-ref", "refs/remotes/origin/main", &first_hex]);
    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::parse("set commit-order = topo"),
        24,
    );
    let topo_main = app.views.main().unwrap();
    assert_ne!(
        topo_main.highlight_meta(0).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
        0,
        "ahead commit must retain FLAG_UNPUSHED after topo reload"
    );
    assert_ne!(
        topo_main.highlight_meta(1).unwrap().flags
            & crate::view::main_view::FLAG_REACHABLE_FROM_HEAD,
        0,
        "ancestor commit must retain FLAG_REACHABLE_FROM_HEAD after topo reload"
    );
    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::parse("set commit-order = reverse"),
        24,
    );
    let rev_main = app.views.main().unwrap();
    assert_ne!(
        rev_main.highlight_meta(0).unwrap().flags
            & crate::view::main_view::FLAG_REACHABLE_FROM_HEAD,
        0,
        "root commit in Reverse order must retain FLAG_REACHABLE_FROM_HEAD"
    );
    assert_ne!(
        rev_main.highlight_meta(1).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
        0,
        "ahead commit in Reverse order must retain FLAG_UNPUSHED"
    );

    // Split LogView (primary) + DiffView (focused secondary): changing commit-order must
    // preserve LogView on the stack, preserve its title, and update its order.
    let mut log_app = AppState::with_engine_and_config(app.engine.clone(), None);
    let log = crate::view::LogView::new("HEAD~1..HEAD");
    log_app.views.set_log(log);
    log_app.push_view(ViewKind::Log);
    let diff = log_app
        .engine
        .as_ref()
        .unwrap()
        .compute_commit_diff(head_oid)
        .unwrap();
    log_app.open_diff_view(log_app.create_diff_view(diff), false);

    let _ = execute_parsed_command(
        &mut log_app,
        ParsedCommand::parse("set commit-order = reverse"),
        24,
    );
    assert!(
        log_app.views.log().is_some(),
        "split primary LogView must never be dropped when DiffView is focused"
    );
    assert_eq!(
        log_app.views.log().unwrap().branch_name(),
        "HEAD~1..HEAD",
        "reloaded LogView must preserve its title"
    );
    assert_eq!(
        log_app.views.log().unwrap().selected_commit_id(),
        Some(first_oid),
        "reloaded LogView in reverse order must start at first_commit"
    );
    assert_eq!(
        log_app.views.diff().unwrap().commit_id(),
        first_oid,
        "split DiffView paired with LogView must sync to LogView's new selected commit"
    );

    // MenuAction::ResetAll must reload history back to default order (`head_oid` first)
    // while keeping the selected commit (`first_oid`) and split DiffView anchored.
    log_app.apply_menu_action(crate::options::MenuAction::ResetAll);
    assert_eq!(
        log_app.views.log().unwrap().line_at(0).map(|l| l.commit_id),
        Some(head_oid),
        "MenuAction::ResetAll must reload LogView back to default commit-order"
    );
    assert_eq!(
        log_app.views.log().unwrap().selected_commit_id(),
        Some(first_oid),
        "reloaded LogView must preserve the user's selected commit across commit-order changes"
    );
    assert_eq!(
        log_app.views.diff().unwrap().commit_id(),
        first_oid,
        "split DiffView paired with LogView must stay synced to the preserved selection after ResetAll"
    );

    // Unrelated split `(Status, Diff)` with background `MainView` must NOT be clobbered
    // when changing `commit-order`.
    std::fs::write(dir.path().join("dirty.txt"), "untracked\n").unwrap();
    let (_cancel_src, cancel_tok) = CancellationToken::new();
    let report = app
        .engine
        .as_ref()
        .unwrap()
        .load_status(&cancel_tok)
        .unwrap();
    let status_item = report.untracked.first().cloned().unwrap();
    let status_diff = app
        .engine
        .as_ref()
        .unwrap()
        .compute_status_item_diff(&status_item)
        .unwrap();
    let mut status_view = crate::view::StatusView::new(report);
    status_view.set_cursor(0, 24);
    app.views.open_status(status_view);
    app.open_diff_view(
        app.create_status_diff_view(status_diff, status_item.clone()),
        false,
    );

    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::parse("set commit-order = date"),
        24,
    );
    assert_eq!(
        app.views.diff().and_then(|d| d.status_item()),
        Some(&status_item),
        "background MainView reload must never clobber an active (Status, Diff) split"
    );
}

#[test]
fn test_piped_mode_external_command_applies_untrusted_repo_env() {
    let mut app = AppState::default();
    assert!(app.engine.is_none());

    let mut cmd = commands::build_shell_command("true");
    commands::harden_external_command(&app, &mut cmd)
        .expect("piped-mode command hardening must succeed");
    assert!(
        cmd.get_envs().any(|(k, v)| k == "GIT_CONFIG_COUNT"
            && v.and_then(|s| s.to_str())
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|n| n > 0)),
        "piped-mode external commands must still inject GIT_CONFIG_COUNT"
    );
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "GIT_NO_LAZY_FETCH" && v == Some(std::ffi::OsStr::new("1"))),
        "piped-mode external commands must still inject GIT_NO_LAZY_FETCH=1"
    );

    let run = crate::keymap::RunCommand {
        flags: crate::keymap::RunFlags::ECHO,
        command: "printf '%s:%s' \"$GIT_NO_LAZY_FETCH\" \"$GIT_CONFIG_COUNT\"".to_string(),
    };
    let flow = commands::execute_run_command(&mut app, &run.command, &run);
    assert_eq!(flow, Flow::Continue);
    let msg = app.ui.status_message.as_deref().unwrap_or("");
    assert!(
        msg.starts_with("1:") && msg[2..].parse::<usize>().is_ok_and(|n| n > 0),
        "RunFlags::ECHO in piped mode must execute with hardened Git env, got: {msg:?}"
    );

    // Round 10 P3-2: ModalState::Confirm must strip terminal control chars from expanded command.
    let mut confirm_app = AppState::default();
    let confirm_cmd = Arc::new(crate::keymap::RunCommand {
        flags: crate::keymap::RunFlags::CONFIRM,
        command: "echo \x1b]52;c;ZXZpbA==\x07ok".to_string(),
    });
    let _ = actions::prompt::handle_run_command_action(&mut confirm_app, &confirm_cmd);
    match &confirm_app.modal {
        Some(ModalState::Confirm(confirm)) => {
            assert!(
                !confirm.message.contains('\x1b') && !confirm.message.contains('\x07'),
                "Confirm prompt message must strip control chars: {:?}",
                confirm.message
            );
        }
        other => panic!("Expected ModalState::Confirm, got: {other:?}"),
    }
}

#[test]
fn test_phase5a_split_view_height_width_and_auto_orientation() {
    use crate::options::{SplitSize, VerticalSplitMode};

    let mut app = app_with(50);
    app.push_view(ViewKind::Main);
    app.views.set_diff(DiffView::new(tall_test_diff(200)));
    app.push_view(ViewKind::Diff);

    // 1. VerticalSplitMode::Auto chooses horizontal below 160 cols and vertical at >= 160 cols.
    app.config.options.vertical_split = VerticalSplitMode::Auto;
    let narrow = app.view_layout(120, 24).expect("narrow layout");
    match narrow {
        ViewLayout::Split {
            primary,
            secondary,
            vertical,
        } => {
            assert!(!vertical, "Auto at width 120 must split horizontally");
            assert_eq!(primary.height, 8);
            assert_eq!(secondary.height, 16);
        }
        ViewLayout::Single(_) => panic!("expected split layout"),
    }

    let wide = app.view_layout(160, 24).expect("wide layout");
    match wide {
        ViewLayout::Split {
            primary,
            secondary,
            vertical,
        } => {
            assert!(vertical, "Auto at width 160 must split vertically");
            assert_eq!(primary.width, 79);
            assert_eq!(secondary.width, 80);
            assert_eq!(primary.width + 1 + secondary.width, 160);
        }
        ViewLayout::Single(_) => panic!("expected split layout"),
    }

    // 2. Explicit split_view_height (Cells and clamping).
    app.config.options.vertical_split = VerticalSplitMode::Horizontal;
    app.config.options.split_view_height = SplitSize::Cells(10);
    match app.view_layout(80, 24).expect("cells height") {
        ViewLayout::Split {
            primary, secondary, ..
        } => {
            assert_eq!(secondary.height, 10);
            assert_eq!(primary.height, 14);
        }
        ViewLayout::Single(_) => panic!("expected split"),
    }

    // Extreme values clamp so both panes retain at least HSPLIT_MIN_PANE_HEIGHT (3).
    app.config.options.split_view_height = SplitSize::Cells(999);
    match app.view_layout(80, 24).expect("clamped high") {
        ViewLayout::Split {
            primary, secondary, ..
        } => {
            assert_eq!(primary.height, HSPLIT_MIN_PANE_HEIGHT);
            assert_eq!(secondary.height, 24 - HSPLIT_MIN_PANE_HEIGHT);
        }
        ViewLayout::Single(_) => panic!("expected split"),
    }
    app.config.options.split_view_height = SplitSize::Cells(1);
    match app.view_layout(80, 24).expect("clamped low") {
        ViewLayout::Split {
            primary, secondary, ..
        } => {
            assert_eq!(secondary.height, HSPLIT_MIN_PANE_HEIGHT);
            assert_eq!(primary.height, 24 - HSPLIT_MIN_PANE_HEIGHT);
        }
        ViewLayout::Single(_) => panic!("expected split"),
    }

    // 3. Explicit split_view_width (Percent, Cells, and clamping).
    app.config.options.vertical_split = VerticalSplitMode::Vertical;
    app.config.options.split_view_width = SplitSize::Cells(30);
    match app.view_layout(100, 24).expect("cells width") {
        ViewLayout::Split {
            primary, secondary, ..
        } => {
            assert_eq!(secondary.width, 30);
            assert_eq!(primary.width, 69);
            assert_eq!(secondary.x, 70);
        }
        ViewLayout::Single(_) => panic!("expected split"),
    }

    app.config.options.split_view_width = SplitSize::Cells(500);
    match app.view_layout(100, 24).expect("clamped width") {
        ViewLayout::Split {
            primary, secondary, ..
        } => {
            assert_eq!(primary.width, VSPLIT_MIN_PANE_WIDTH);
            assert_eq!(secondary.width, 99 - VSPLIT_MIN_PANE_WIDTH);
        }
        ViewLayout::Single(_) => panic!("expected split"),
    }
}

#[test]
fn test_phase5a_ignore_case_and_wrap_search_runtime_behavior() {
    use crate::options::IgnoreCaseMode;

    let mut app = AppState::default();
    app.views.open_pager(PagerView::new(
        "search".to_string(),
        vec![
            "alpha line".to_string(),
            "UPPER_NEEDLE here".to_string(),
            "lower_needle here".to_string(),
            "omega line".to_string(),
        ],
    ));

    // 1. IgnoreCaseMode::No (default): case-sensitive
    assert_eq!(app.config.options.ignore_case, IgnoreCaseMode::No);
    execute_search(&mut app, "upper_needle", SearchDirection::Forward, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 0);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|s| s.contains("Pattern not found"))
    );

    // 2. IgnoreCaseMode::Yes: case-insensitive (including via FindNext after `:set`)
    let _ = execute_parsed_command(&mut app, ParsedCommand::parse(":set ignore-case = yes"), 10);
    assert_eq!(app.config.options.ignore_case, IgnoreCaseMode::Yes);
    handle_event(&key(KeyCode::Char('n')), &mut app, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 1);

    // 3. IgnoreCaseMode::SmartCase: lowercase matches uppercase, uppercase is case-sensitive
    app.views.pager_mut().unwrap().set_cursor(0, 10);
    app.config.options.ignore_case = IgnoreCaseMode::SmartCase;
    execute_search(&mut app, "needle", SearchDirection::Forward, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 1);
    app.views.pager_mut().unwrap().set_cursor(0, 10);
    execute_search(&mut app, "LOWER_NEEDLE", SearchDirection::Forward, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 0);

    // 4. wrap_search = false stops at bottom/top without wrapping
    app.config.options.ignore_case = IgnoreCaseMode::Yes;
    app.config.options.wrap_search = false;
    app.views.pager_mut().unwrap().set_cursor(2, 10);
    execute_search(&mut app, "upper_needle", SearchDirection::Forward, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 2);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|s| s.contains("Search hit BOTTOM without match"))
    );

    app.views.pager_mut().unwrap().set_cursor(0, 10);
    execute_search(&mut app, "omega", SearchDirection::Backward, 10);
    assert_eq!(app.views.pager().unwrap().cursor(), 0);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|s| s.contains("Search hit TOP without match"))
    );
}

#[test]
fn test_phase5a_history_persistence_respects_read_only_and_history_size() {
    let dir = tempfile::tempdir().unwrap();
    let hist_path = dir.path().join("tigrs").join("history");

    let mut app = app_with(5);
    app.ui.history = HistoryManager::with_path(hist_path.clone(), 500);
    app.config.options.read_only = false;

    // Submit two commands in Update Mode -> persisted to disk
    for cmd in [":set line-number = yes", ":set date = iso"] {
        handle_event(&key(KeyCode::Char(':')), &mut app, 24);
        for ch in cmd.trim_start_matches(':').chars() {
            handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
        }
        handle_event(&key(KeyCode::Enter), &mut app, 24);
    }
    let content = std::fs::read_to_string(&hist_path).expect("history file must be created");
    assert!(content.contains("set line-number = yes"), "{content:?}");
    assert!(content.contains("set date = iso"), "{content:?}");

    // Enable read-only mode: new prompt submission must NOT write to disk
    app.config.options.read_only = true;
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for ch in "echo ro_secret".chars() {
        handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    app.save_history_if_writable();
    let ro_content = std::fs::read_to_string(&hist_path).unwrap();
    assert!(
        !ro_content.contains("ro_secret"),
        "read-only mode must never write history to disk, got: {ro_content:?}"
    );

    // Unlock and shrink history-size = 2 -> trims oldest entry on save
    app.config.options.read_only = false;
    let _ = execute_parsed_command(&mut app, ParsedCommand::parse(":set history-size = 2"), 24);
    app.ui.history_dirty = true;
    app.save_history_if_writable();
    let trimmed = std::fs::read_to_string(&hist_path).unwrap();
    assert_eq!(trimmed.lines().count(), 2, "trimmed history: {trimmed:?}");
    assert!(!trimmed.contains("set line-number = yes"));

    // history-size = 0 disables recording and saving
    let _ = execute_parsed_command(&mut app, ParsedCommand::parse(":set history-size = 0"), 24);
    let before_zero = std::fs::read_to_string(&hist_path).unwrap();
    handle_event(&key(KeyCode::Char(':')), &mut app, 24);
    for ch in "echo disabled_entry".chars() {
        handle_event(&key(KeyCode::Char(ch)), &mut app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(
        std::fs::read_to_string(&hist_path).unwrap(),
        before_zero,
        "history-size = 0 must not modify history file"
    );
}

#[test]
fn test_phase5a_horizontal_scroll_across_views_and_steps() {
    use crate::options::HorizontalScrollStep;

    let oid = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
    let long_line = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_TAIL_MARKER";

    // 1. BlobView with Percent(25) on 80-col terminal -> step = 20 cols
    let blob = tigrs_git::BlobContent {
        oid,
        path: "wide.txt".to_string(),
        size: long_line.len(),
        lines: vec![long_line.to_string()].into(),
        is_binary: false,
    };
    let mut app = AppState::default();
    app.config.options.horizontal_scroll = HorizontalScrollStep::Percent(25);
    app.views.set_blob(BlobView::new(oid, blob));
    app.push_view(ViewKind::Blob);
    handle_event_with_dimensions(&key(KeyCode::Right), &mut app, 80, 10);
    assert_eq!(app.views.blob().unwrap().col_offset(), 20);
    let mut term = crate::headless::HeadlessTerminal::new(30, 5);
    render_active(&app, &mut term, 30, 5).unwrap();
    let blob_row = term.line_text(1);
    assert!(
        blob_row.contains("KLMNOP") && !blob_row.contains("012345"),
        "BlobView must pan horizontally by col_offset=20, got: {blob_row:?}"
    );
    handle_event_with_dimensions(&key(KeyCode::Char('|')), &mut app, 80, 10);
    assert_eq!(app.views.blob().unwrap().col_offset(), 0);

    // 2. PagerView with fixed Columns(10)
    app.config.options.horizontal_scroll = HorizontalScrollStep::Columns(10);
    app.views.open_pager(PagerView::new(
        "wide".to_string(),
        vec![long_line.to_string()],
    ));
    handle_event_with_dimensions(&key(KeyCode::Right), &mut app, 80, 10);
    assert_eq!(app.views.pager().unwrap().col_offset(), 10);
    let mut term_p = crate::headless::HeadlessTerminal::new(30, 5);
    render_active(&app, &mut term_p, 30, 5).unwrap();
    let pager_row = term_p.line_text(1);
    assert!(
        pager_row.contains("ABCDEF") && !pager_row.contains("012345"),
        "PagerView must pan horizontally by col_offset=10, got: {pager_row:?}"
    );

    // 3. GrepView with fixed Columns(10)
    app.views.open_grep(GrepView::new(
        "TAIL".to_string(),
        vec![GrepMatch {
            path: "a.rs".to_string(),
            raw_path: None,
            line_num: 1,
            content: long_line.to_string(),
        }],
    ));
    handle_event_with_dimensions(&key(KeyCode::Right), &mut app, 80, 10);
    assert_eq!(app.views.grep().unwrap().col_offset(), 10);
    let mut term_g = crate::headless::HeadlessTerminal::new(30, 5);
    render_active(&app, &mut term_g, 30, 5).unwrap();
    let grep_row = term_g.line_text(1);
    assert!(
        grep_row.contains("ABCDEF") && !grep_row.contains("012345"),
        "GrepView must pan horizontally by col_offset=10, got: {grep_row:?}"
    );

    // 4. BlameView with fixed Columns(10)
    let blame_res = tigrs_git::BlameResult {
        commit_id: oid,
        path: "wide.rs".to_string(),
        is_binary: false,
        lines: vec![tigrs_git::BlameLine {
            line_number: 1,
            commit_id: oid,
            short_commit_id: Arc::from("01234567"),
            author: Arc::from("Alice"),
            author_date: Arc::from("2026-09-10"),
            summary: Arc::from("Init"),
            content: long_line.to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    app.views.set_blame(BlameView::from_result(blame_res));
    app.push_view(ViewKind::Blame);
    handle_event_with_dimensions(&key(KeyCode::Right), &mut app, 80, 10);
    assert_eq!(app.views.blame().unwrap().col_offset(), 10);
    handle_event_with_dimensions(&key(KeyCode::Left), &mut app, 80, 10);
    assert_eq!(app.views.blame().unwrap().col_offset(), 0);
}

#[test]
fn test_phase5b_keymap_scope_stage_dispatch_and_custom_stage_binding() {
    let mut app = AppState::default();
    let commit_diff = test_diff();

    // 1. Commit diff resolves to KeymapScope::Diff (not Stage).
    app.views.open_diff(DiffView::new(commit_diff.clone()));
    assert_eq!(app.active_keymap_scope(), KeymapScope::Diff);

    // Register a Stage-only custom binding (`;` -> `:echo stage_only_hit`),
    // verifying `;` is otherwise unbound in Diff/Generic scope.
    assert_eq!(
        app.ui
            .keymap
            .lookup(KeymapScope::Diff, &[crate::keymap::Key::from_char(';')]),
        crate::keymap::KeymapLookupResult::NoMatch
    );
    app.ui
        .keymap
        .bind_str("stage", ";", ":echo stage_only_hit")
        .expect("bind stage ;");

    // In commit Diff, pressing `\` (StageSplitChunk) or `;` does not fire Stage bindings.
    app.ui.status_message = None;
    handle_event(&key(KeyCode::Char('\\')), &mut app, 24);
    assert!(app.ui.status_message.is_none());
    handle_event(&key(KeyCode::Char(';')), &mut app, 24);
    assert!(app.ui.status_message.is_none());

    // 2. Status-item diff resolves to KeymapScope::Stage.
    let status_item = tigrs_git::StatusItem::new('M', StatusSection::Unstaged, "src/main.rs", None);
    app.views
        .open_diff(app.create_status_diff_view(commit_diff, status_item));
    assert_eq!(app.active_keymap_scope(), KeymapScope::Stage);

    // Stage-only built-in `\` fires StageSplitChunk.
    handle_event(&key(KeyCode::Char('\\')), &mut app, 24);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("split")),
        "expected StageSplitChunk message in Stage scope, got {:?}",
        app.ui.status_message
    );

    // Custom Stage-only binding `;` fires in Stage scope.
    handle_event(&key(KeyCode::Char(';')), &mut app, 24);
    assert_eq!(app.ui.status_message.as_deref(), Some("stage_only_hit"));
}

#[test]
fn test_phase5b_ambiguous_keymap_timeout_and_trailing_replay() {
    let mut app = app_with(20);
    // Create an explicit ambiguous prefix in Main: `g` -> MoveDown, `gx` -> MoveLastLine.
    app.ui
        .keymap
        .bind_str("main", "g", "move-down")
        .expect("bind g");
    app.ui
        .keymap
        .bind_str("main", "gx", "move-last-line")
        .expect("bind gx");

    // 1. Longer chord `gx` resolves immediately to MoveLastLine without executing `g`.
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    handle_event(&key(KeyCode::Char('g')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert!(app.ui.pending_ambiguous.is_some());
    handle_event(&key(KeyCode::Char('x')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 19);
    assert!(app.ui.pending_ambiguous.is_none());
    assert!(app.ui.pending_keys.is_empty());

    // 2. Timeout (~250ms) executes the shorter matched action `g` (MoveDown).
    app.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Char('g')), &mut app, 24);
    let deadline = app.ui.pending_ambiguous.as_ref().unwrap().deadline;
    assert_eq!(
        flush_pending_ambiguous(
            &mut app,
            deadline.checked_sub(Duration::from_millis(10)).unwrap(),
            24
        ),
        None
    );
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(
        flush_pending_ambiguous(&mut app, deadline + Duration::from_millis(1), 24),
        Some(Flow::Continue)
    );
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    assert!(app.ui.pending_ambiguous.is_none());
    assert!(app.ui.pending_keys.is_empty());

    // 3. Divergent trailing key (`g` then `j`) executes `g` (MoveDown) AND replays `j` (MoveDown).
    app.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Char('g')), &mut app, 24);
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 2);
    assert!(app.ui.pending_ambiguous.is_none());
    assert!(app.ui.pending_keys.is_empty());

    // 4. Esc cancels pending ambiguous chord without firing anything.
    app.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Char('g')), &mut app, 24);
    assert!(app.ui.pending_ambiguous.is_some());
    handle_event(&key(KeyCode::Esc), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert!(app.ui.pending_ambiguous.is_none());
    assert!(app.ui.pending_keys.is_empty());
}

#[test]
fn test_phase5b_async_grep_refresh_and_view_main_workers() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("hello.rs"), "pub fn phase5b_needle() {}\n").unwrap();
    run(&["add", "hello.rs"]);
    run(&["commit", "-m", "initial commit"]);

    let engine = GitEngine::open(Some(p)).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let (grep_tx, grep_rx) = bounded::<GrepWorkerResponse>(4);
    let (refresh_tx, refresh_rx) = bounded::<RefreshWorkerResponse>(4);
    app.tasks.grep_task.tx = Some(grep_tx);
    app.tasks.refresh_task.tx = Some(refresh_tx);
    app.tasks.async_history_reload = true;

    // 1. handle_view_main in async_history_reload mode opens MainView immediately and defers walk.
    let _ = crate::app::actions::view_switch::handle_view_main(&mut app);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert!(app.tasks.pending_history_reload);

    // 2. Async `:grep` spawns on ComputePool, ignores stale responses, and opens GrepView on current.
    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::Grep("phase5b_needle".to_string()),
        24,
    );
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Searching")),
        "async grep should set searching indicator, got {:?}",
        app.ui.status_message
    );
    let grep_resp = grep_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("async grep response");
    // Stale epoch must be rejected
    let stale_grep = GrepWorkerResponse {
        pattern: grep_resp.pattern.clone(),
        request_id: grep_resp.request_id.wrapping_sub(1),
        result: Ok(Vec::new()),
    };
    assert!(!on_grep_result(&mut app, stale_grep));
    assert_ne!(app.active_view(), Some(ViewKind::Grep));

    // Current epoch opens GrepView with matches
    assert!(on_grep_result(&mut app, grep_resp));
    assert_eq!(app.active_view(), Some(ViewKind::Grep));
    assert_eq!(app.views.grep().unwrap().line_count(), 1);

    // 3. Async `Action::Refresh` spawns on ComputePool and validates request_id.
    app.views.open_refs(RefsView::new(Vec::new()));
    let _ = execute_action(&mut app, &Action::Refresh, 24);
    let refresh_resp = refresh_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("async refresh response");
    let stale_refresh = RefreshWorkerResponse {
        request_id: refresh_resp.request_id.wrapping_sub(1),
        generation: refresh_resp.generation,
        payload: RefreshWorkerPayload::Refs {
            refs: Ok(Vec::new()),
            status_report: None,
            visible_height: 24,
        },
    };
    assert!(!on_refresh_result(&mut app, stale_refresh));
    assert!(on_refresh_result(&mut app, refresh_resp));
    assert_eq!(app.ui.status_message.as_deref(), Some("Refreshed"));
    assert!(
        app.views.refs().unwrap().line_count() >= 1,
        "RefsView must be populated by async refresh"
    );
}

#[test]
fn test_phase5b_bounded_lru_caches_and_dedicated_prefetch_channel() {
    let mut app = AppState::default();
    let sample_diff = Arc::new(test_diff());
    let sample_view = DiffView::new(test_diff());

    // 1. changes_diff_cache evicts beyond CHANGES_DIFF_CACHE_CAPACITY (16)
    for generation in 0..(CHANGES_DIFF_CACHE_CAPACITY as u64 + 8) {
        app.tasks.changes_diff_cache.put(
            (ChangesKind::Unstaged, generation),
            (Arc::clone(&sample_diff), sample_view.clone()),
        );
    }
    assert_eq!(
        app.tasks.changes_diff_cache.len(),
        CHANGES_DIFF_CACHE_CAPACITY
    );
    assert!(
        !app.tasks
            .changes_diff_cache
            .contains(&(ChangesKind::Unstaged, 0)),
        "oldest entry must be evicted"
    );

    // 2. status_item_diff_cache evicts beyond STATUS_ITEM_DIFF_CACHE_CAPACITY (64)
    let rkey = app.current_diff_render_key();
    for i in 0..(STATUS_ITEM_DIFF_CACHE_CAPACITY + 10) {
        let item =
            tigrs_git::StatusItem::new('M', StatusSection::Unstaged, format!("file_{i}.rs"), None);
        app.tasks
            .status_item_diff_cache
            .put((item, 1, rkey.clone()), sample_view.clone());
    }
    assert_eq!(
        app.tasks.status_item_diff_cache.len(),
        STATUS_ITEM_DIFF_CACHE_CAPACITY
    );

    // 3. Dedicated prefetch_tx receives warmup responses, never foreground diff_task.tx
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("a.txt"), "base\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "init"]);
    std::fs::write(p.join("a.txt"), "modified\n").unwrap();

    let engine = GitEngine::open(Some(p)).unwrap();
    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();

    let mut warmup_app = AppState::with_engine_and_config(Some(engine), None);
    let (diff_tx, diff_rx) = bounded::<DiffWorkerResponse>(8);
    let (prefetch_tx, prefetch_rx) = bounded::<DiffWorkerResponse>(8);
    warmup_app.tasks.diff_task.tx = Some(diff_tx);
    warmup_app.tasks.prefetch_tx = Some(prefetch_tx);

    let _ = on_changes_result(&mut warmup_app, report, 80, 24);
    let prefetched = prefetch_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("changes warmup must arrive on dedicated prefetch_rx");
    assert!(prefetched.is_prefetch);
    assert!(
        diff_rx.try_recv().is_err(),
        "foreground diff_rx must remain completely isolated from speculative warmup"
    );
}

#[test]
fn test_phase5b_help_view_reflects_live_keymap_and_source_reload() {
    let mut app = app_with(5);
    app.ui
        .keymap
        .bind_str("generic", "Q", "quit")
        .expect("bind Q -> quit");
    app.ui
        .keymap
        .bind_str("generic", "Z", ":echo custom_z")
        .expect("bind Z -> custom");

    let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Help), 24);
    assert_eq!(app.active_view(), Some(ViewKind::Help));
    let mut term = crate::headless::HeadlessTerminal::new(100, 60);
    render_active(&app, &mut term, 100, 60).unwrap();
    let screen = term.screen_text();
    assert!(
        screen.contains('Q'),
        "HelpView must dynamically render rebound key 'Q':\n{screen}"
    );
    let has_custom = app
        .views
        .help()
        .unwrap()
        .rows()
        .iter()
        .any(|r| matches!(r, crate::view::HelpRow::Binding { key, description, .. } if key == "Z" && description.contains("custom_z")));
    assert!(
        has_custom,
        "HelpView::from_keymap must list custom Action::Run bindings"
    );
}

#[test]
fn test_phase5_p0_ambiguous_replay_forwards_trailing_keys_into_modal_and_checks_scope() {
    // P0-3a: `g` opens `:grep ` modal, `gg` -> MoveFirstLine.
    // Pressing `g` then `f` must open `:grep ` AND forward `'f'` into the prompt buffer!
    let mut app = app_with(10);
    app.ui
        .keymap
        .bind_str("generic", "gg", "move-first-line")
        .expect("bind generic.gg");

    handle_event(&key(KeyCode::Char('g')), &mut app, 24);
    assert!(app.ui.pending_ambiguous.is_some());
    assert!(app.modal.is_none());

    handle_event(&key(KeyCode::Char('f')), &mut app, 24);
    match app.modal.as_ref() {
        Some(ModalState::Prompt(p)) => {
            assert_eq!(
                p.buffer, "grep f",
                "trailing 'f' must be forwarded to prompt"
            );
        }
        other => panic!("expected Prompt modal with 'grep f', got {other:?}"),
    }

    // P0-3b: Stale ambiguous prefix from a previous scope must NOT fire after async view switch.
    app.modal = None;
    app.ui.clear_pending_keymap();
    app.ui
        .keymap
        .bind_str("main", "q", "move-down")
        .expect("bind main.q");
    app.ui
        .keymap
        .bind_str("main", "qx", "move-last-line")
        .expect("bind main.qx");
    handle_event(&key(KeyCode::Char('q')), &mut app, 24);
    assert_eq!(
        app.ui.pending_ambiguous.as_ref().map(|a| a.scope),
        Some(KeymapScope::Main)
    );

    // Async grep result opens GrepView (clears pending keymap); even if a stale timeout
    // were present in another scope, flush_pending_ambiguous must not fire it.
    let (req_id, _, _) = app.tasks.grep_task.begin_request();
    assert!(on_grep_result(
        &mut app,
        GrepWorkerResponse {
            request_id: req_id,
            pattern: "foo".to_string(),
            result: Ok(vec![tigrs_git::GrepMatch {
                path: "a.rs".to_string(),
                raw_path: None,
                line_num: 1,
                content: "foo".to_string(),
            }]),
        }
    ));
    assert!(app.ui.pending_ambiguous.is_none());
    assert!(app.ui.pending_keys.is_empty());

    // Manually plant an expired PendingAmbiguous from Main while active scope is Grep.
    app.ui.pending_ambiguous = Some(PendingAmbiguous {
        scope: KeymapScope::Main,
        action: Action::MoveDown,
        prefix_len: 1,
        deadline: std::time::Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap(),
    });
    assert!(flush_pending_ambiguous(&mut app, std::time::Instant::now(), 24).is_none());
    assert!(app.ui.pending_ambiguous.is_none());
}

#[test]
fn test_phase5_p0_reconcile_split_state_never_orphans_split_base() {
    // P0-4: [Main, Status, Diff] (split_base = Status) -> Tab (focus Status) -> q (close Status).
    // split_base must re-anchor to Main (not remain orphaned as Status), and reopening Status
    // must NOT force an invalid (Status, Diff) split with Main's commit diff.
    let mut app = app_with(5);
    let report = tigrs_git::StatusReport {
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "src/lib.rs",
            None,
        )],
        ..Default::default()
    };
    app.views.open_status(StatusView::new(report.clone()));
    app.views.open_diff(DiffView::new(test_diff()));
    assert_eq!(
        app.views.split_views(),
        Some((ViewKind::Status, ViewKind::Diff))
    );

    // Tab to Status, then close Status via pop_active_view: Status's diff is no longer owned.
    assert!(app.views.cycle_next());
    assert_eq!(app.active_view(), Some(ViewKind::Status));
    app.pop_active_view();
    assert!(!app.is_view_on_stack(ViewKind::Status));
    assert_eq!(app.views.split_base(), None);
    assert_eq!(app.views.split_views(), None);

    // Reopening Status must NOT pair it with Main's commit DiffView
    app.views.open_status(StatusView::new(report));
    assert_ne!(
        app.views.split_views(),
        Some((ViewKind::Status, ViewKind::Diff))
    );
}

fn init_phase5_temp_git_repo() -> (tempfile::TempDir, GitEngine) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(p)
            .status()
            .unwrap();
        assert!(st.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice Developer"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(p.join("README.md"), "# Seed\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "initial commit"]);
    let engine = GitEngine::open(Some(p)).unwrap();
    (dir, engine)
}

#[test]
fn test_phase5_p0_sync_split_status_diff_preserves_unrelated_commit_diff() {
    // P0-5: Status is on the stack, user switches to Main and opens a commit Diff
    // (split_views == Some((Main, Diff))). Background on_changes_result or async
    // RefreshWorkerPayload::Status must NOT overwrite or close Main's commit DiffView.
    let (tmp, engine) = init_phase5_temp_git_repo();
    std::fs::write(tmp.path().join("README.md"), "modified worktree\n").unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let report = engine
        .load_status(&tigrs_core::CancellationToken::none())
        .unwrap();
    app.views.open_status(StatusView::new(report));

    let head = engine.head_commit_id().unwrap();
    let commit_diff = engine.compute_commit_diff(head).unwrap();
    let mut main = MainView::new("main".to_string());
    main.append_commits(vec![CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: std::sync::Arc::from("Alice Developer"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial commit"),
    }]);
    main.set_finished();
    app.views.open_main(main);
    app.views.open_diff(DiffView::new(commit_diff));
    assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
    assert!(app.views.diff().unwrap().status_item().is_none());

    // 1. Background watcher delivers clean status report: must NOT close Main's commit Diff!
    let _ = on_changes_result(&mut app, tigrs_git::StatusReport::default(), 80, 24);
    assert!(
        app.views.diff().is_some(),
        "clean worktree update must not close an unrelated commit DiffView"
    );
    assert!(app.views.diff().unwrap().status_item().is_none());

    // 2. Async RefreshWorkerPayload::Status with a dirty item must NOT clobber Main's commit Diff!
    let (req_id, _, _) = app.tasks.refresh_task.begin_request();
    let dirty_report = tigrs_git::StatusReport {
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "README.md",
            None,
        )],
        ..Default::default()
    };
    let cur_gen = app.engine.as_ref().map_or(0, GitEngine::generation);
    assert!(on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: req_id,
            generation: cur_gen,
            payload: RefreshWorkerPayload::Status {
                report: Ok(dirty_report),
                old_cursor: 0,
                visible_height: 20,
            },
        }
    ));
    assert!(
        app.views.diff().unwrap().status_item().is_none(),
        "async Status refresh must not clobber Main's commit DiffView"
    );
}

#[test]
fn test_phase5_p0_reopening_main_view_restores_changes_and_requests_ref_badges() {
    // P0-6: Closing MainView and reopening via `m` must restore cached changes rows
    // immediately and re-arm `pending_main_refs_reload` in async mode (and populate refs in sync mode).
    let (_tmp, engine) = init_phase5_temp_git_repo();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let report = tigrs_git::StatusReport {
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "README.md",
            None,
        )],
        ..Default::default()
    };
    app.tasks.changes_report = Some(report.clone());
    app.views.open_status(StatusView::new(report));
    assert!(app.views.main().is_none());

    // Async mode: sets pending_history_reload + pending_main_refs_reload and applies changes rows.
    app.tasks.async_history_reload = true;
    let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Main), 24);
    assert!(app.tasks.pending_history_reload);
    assert!(app.tasks.pending_main_refs_reload);
    assert!(
        app.views.main().is_some_and(|m| !m.changes().is_empty()),
        "reopened MainView must immediately show cached uncommitted-changes rows"
    );

    // Sync mode: populates ref badges and changes rows directly.
    app.views.clear_view(ViewKind::Main);
    app.tasks.async_history_reload = false;
    let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Main), 24);
    let main = app.views.main().expect("MainView reopened");
    assert!(!main.changes().is_empty());
    assert!(
        !main.ref_names_by_commit().is_empty(),
        "sync handle_view_main must populate ref badges on reopened MainView"
    );
}

#[test]
fn test_phase5_p1_history_size_zero_to_nonzero_preserves_disk_history() {
    let tmp = tempfile::tempdir().unwrap();
    let hist_path = tmp.path().join("history");
    std::fs::write(&hist_path, "old_cmd_1\nold_cmd_2\n").unwrap();

    let mut cfg = tigrs_core::Config::default();
    cfg.general.history_size = 0;
    let mut app = AppState::with_engine_and_config(None, Some(&cfg));
    app.ui.history = tigrs_core::history::HistoryManager::with_path(hist_path, 0);
    let _ = app.ui.history.load();
    assert!(app.ui.history.is_empty());

    // Enabling history at runtime loads existing entries before any subsequent save.
    app.config.options.history_size = 50;
    app.sync_history_size();
    assert_eq!(app.ui.history.prev(""), Some("old_cmd_2"));
    assert_eq!(app.ui.history.prev(""), Some("old_cmd_1"));

    // Read-only dirty -> 0 -> 50 transition also resets dirty and reloads disk history.
    app.ui.history_dirty = true;
    app.config.options.history_size = 0;
    app.sync_history_size();
    assert!(!app.ui.history_dirty);
    assert!(app.ui.history.is_empty());
    app.config.options.history_size = 50;
    app.sync_history_size();
    assert_eq!(app.ui.history.prev(""), Some("old_cmd_2"));
}

#[test]
fn test_phase5_r2_p0_refs_task_rejects_stale_out_of_order_responses() {
    // Round 2 P0-1: refs_task uses monotonic request_id and rejects stale responses.
    let mut app = app_with(3);
    let commit_id = app.views.main().unwrap().commits()[0].id;

    let (stale_req_id, _, _) = app.tasks.refs_task.begin_request();
    let (fresh_req_id, _, _) = app.tasks.refs_task.begin_request();
    assert_ne!(stale_req_id, fresh_req_id);

    let fresh_entry = tigrs_git::RefEntry {
        name: "fresh-branch".to_string(),
        full_name: "refs/heads/fresh-branch".to_string(),
        kind: tigrs_git::RefKind::LocalBranch,
        commit_id,
        author_name: "Alice".to_string(),
        author_time_secs: 100,
        summary: "fresh".to_string(),
    };
    let stale_entry = tigrs_git::RefEntry {
        name: "stale-branch".to_string(),
        full_name: "refs/heads/stale-branch".to_string(),
        kind: tigrs_git::RefKind::LocalBranch,
        commit_id,
        author_name: "Alice".to_string(),
        author_time_secs: 50,
        summary: "stale".to_string(),
    };

    assert!(on_refs_result(
        &mut app,
        &RefsWorkerResponse {
            request_id: fresh_req_id,
            refs: vec![fresh_entry],
            head_commit: None,
            upstream_merge_base: None,
        }
    ));
    assert!(!on_refs_result(
        &mut app,
        &RefsWorkerResponse {
            request_id: stale_req_id,
            refs: vec![stale_entry],
            head_commit: None,
            upstream_merge_base: None,
        }
    ));
    let names = app.views.main().unwrap().ref_names_by_commit();
    assert_eq!(
        names.get(&commit_id).map(Vec::as_slice),
        Some(&["fresh-branch".to_string()][..]),
        "stale ref-badge response must never overwrite newer ref badges"
    );
}

#[test]
fn test_phase5_r2_p0_pure_prefix_pending_keys_clears_on_async_scope_switch() {
    // Round 2 P0-2: Pure prefix `z` in Stage scope must clear when on_changes_result
    // closes DiffView (switching scope to Status), so `z-` doesn't stick or swallow `j`.
    let (_tmp, engine) = init_phase5_temp_git_repo();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let item = tigrs_git::StatusItem::new('M', StatusSection::Unstaged, "README.md", None);
    let report = tigrs_git::StatusReport {
        unstaged: vec![item.clone()],
        ..Default::default()
    };
    app.views.open_status(StatusView::new(report));
    app.views
        .open_diff(app.create_status_diff_view(test_diff(), item));
    assert_eq!(app.active_keymap_scope(), KeymapScope::Stage);

    // Press `z` (pure prefix in Stage, no pending_ambiguous)
    handle_event(&key(KeyCode::Char('z')), &mut app, 24);
    assert_eq!(app.ui.pending_keys.len(), 1);
    assert_eq!(app.ui.pending_keys_scope, Some(KeymapScope::Stage));
    assert!(app.ui.pending_ambiguous.is_none());

    // Async watcher reports clean worktree -> closes DiffView -> active scope becomes Status
    let _ = on_changes_result(&mut app, tigrs_git::StatusReport::default(), 80, 24);
    assert_eq!(app.active_keymap_scope(), KeymapScope::Status);
    assert!(
        app.ui.pending_keys.is_empty(),
        "pure-prefix pending_keys must clear when async update changes active scope"
    );
    assert!(app.ui.pending_keys_scope.is_none());
}

#[test]
fn test_phase5_r2_p0_per_secondary_split_ownership_prevents_fabricated_and_corrupted_splits() {
    let (_tmp, engine) = init_phase5_temp_git_repo();
    let head = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let mut main = MainView::new("main".to_string());
    main.append_commits(vec![CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: std::sync::Arc::from("Alice Developer"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial commit"),
    }]);
    main.set_finished();
    app.views.open_main(main);

    // Trigger A: Main -> Diff -> Status -> Blob -> close Blob must NOT fabricate (Status, Diff)
    app.views.open_diff(DiffView::new(test_diff()));
    assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

    let report = tigrs_git::StatusReport {
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            StatusSection::Unstaged,
            "README.md",
            None,
        )],
        ..Default::default()
    };
    app.views.open_status(StatusView::new(report.clone()));
    assert_eq!(app.split_views(), None);

    let blob = engine.read_blob_at_commit_path(head, "README.md").unwrap();
    app.views
        .open_blob(BlobView::new_with_options(head, blob, &app.config.options));
    assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Blob)));

    app.pop_active_view(); // close Blob -> stack [Main, Diff, Status]
    assert_eq!(
        app.split_views(),
        None,
        "closing Blob in Status must NOT fabricate a split with Main's underlying Diff"
    );
    app.pop_active_view(); // close Status -> stack [Main, Diff]
    assert_eq!(
        app.split_views(),
        Some((ViewKind::Main, ViewKind::Diff)),
        "closing Status must restore Main's original (Main, Diff) split"
    );

    // Trigger B: Main -> Status -> Diff -> Tree -> Help -> q -> q must preserve (Status, Diff)
    app.views.open_status(StatusView::new(report));
    app.views.open_diff(DiffView::new(test_diff()));
    assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Diff)));

    let listing = engine.read_tree(head, "").unwrap();
    app.views.open_tree(TreeView::new(listing));
    app.views.open_help(HelpView::from_keymap(&app.ui.keymap));
    assert_eq!(app.split_views(), None);

    app.pop_active_view(); // close Help
    assert_eq!(app.split_views(), None);
    app.pop_active_view(); // close Tree
    assert_eq!(
        app.split_views(),
        Some((ViewKind::Status, ViewKind::Diff)),
        "closing nested overlays must preserve (Status, Diff) without falling back to Main"
    );
}

#[test]
fn test_phase5_r2_p0_sibling_sync_guards_and_open_diff_view_cancels_stale_worker() {
    let (_tmp, engine) = init_phase5_temp_git_repo();
    let head = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let mut main = MainView::new("main".to_string());
    main.append_commits(vec![
        CommitSummary {
            id: head,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("initial commit"),
        },
        CommitSummary {
            id: head,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_001,
            summary: Box::from("second row"),
        },
    ]);
    main.set_finished();
    app.views.open_main(main);

    // Open Status + status-item Diff, then push Main on top (unpaired with Diff).
    let item = tigrs_git::StatusItem::new('M', StatusSection::Unstaged, "README.md", None);
    let report = tigrs_git::StatusReport {
        unstaged: vec![item.clone()],
        ..Default::default()
    };
    app.views.open_status(StatusView::new(report));
    let status_diff = app.create_status_diff_view(test_diff(), item.clone());
    app.open_diff_view(status_diff, false);
    assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Diff)));

    // Move to Main (top of stack, not paired with Status's Diff) and navigate down:
    // sync_split_diff_if_open must NOT overwrite Status's staging DiffView!
    app.push_view(ViewKind::Main);
    assert_eq!(app.split_views(), None);
    handle_event(&key(KeyCode::Char('j')), &mut app, 24);
    assert_eq!(
        app.views.diff().and_then(DiffView::status_item),
        Some(&item),
        "moving in unpaired MainView must not clobber Status's staging DiffView"
    );

    // open_diff_view must cancel pending_diff_target and bump diff_task request_id
    let (stale_req, _, _) = app.tasks.diff_task.begin_request();
    app.tasks.pending_diff_target = Some((
        DiffRequestTarget::Commit(head),
        std::time::Instant::now() + Duration::from_secs(10),
        stale_req,
    ));
    app.open_diff_view(DiffView::new(test_diff()), false);
    assert!(app.tasks.pending_diff_target.is_none());
    assert!(
        !app.tasks.diff_task.is_current(stale_req),
        "open_diff_view must invalidate any prior in-flight diff_task request_id"
    );
}

#[test]
fn test_phase5_r3_p0_view_stage_from_main_does_not_rebind_diff_owner_or_clobber_staging_diff() {
    // Round 3 P0-1: [Main, Status, Diff(status_item)] -> m -> c (ViewStage) must NOT bind
    // diff_owner to Main, fabricate (Main, Diff) on `O`, or clobber the staging diff on `.`/`J`.
    let (_tmp, engine) = init_phase5_temp_git_repo();
    let head = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    let mut main = MainView::new("main".to_string());
    main.append_commits(vec![
        CommitSummary {
            id: head,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("commit 1"),
        },
        CommitSummary {
            id: head,
            parents: tigrs_git::ParentIds::new(),
            author_name: std::sync::Arc::from("Alice Developer"),
            author_time_secs: 1_700_000_001,
            summary: Box::from("commit 2"),
        },
    ]);
    main.set_finished();
    app.views.open_main(main);

    let item = tigrs_git::StatusItem::new('M', StatusSection::Unstaged, "README.md", None);
    let report = tigrs_git::StatusReport {
        unstaged: vec![item.clone()],
        ..Default::default()
    };
    app.views.open_status(StatusView::new(report));
    let status_diff = app.create_status_diff_view(test_diff(), item.clone());
    app.open_diff_view(status_diff, false);
    assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Diff)));
    assert_eq!(app.active_keymap_scope(), KeymapScope::Stage);

    // Switch to Main (commit row 0), then press `c` (ViewStage) to re-focus staging Diff.
    handle_event(&key(KeyCode::Char('m')), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Main));
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);

    handle_event(&key(KeyCode::Char('c')), &mut app, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    assert_eq!(app.active_keymap_scope(), KeymapScope::Stage);
    assert_eq!(
        app.split_views(),
        None,
        "re-focusing a Status staging diff from Main must NOT bind diff_owner to Main"
    );

    // Pressing `.` or `J` (Action::Next) in Stage scope must NOT step Main or clobber staging diff.
    handle_event(&key(KeyCode::Char('.')), &mut app, 24);
    handle_event(&key(KeyCode::Char('J')), &mut app, 24);
    assert_eq!(app.views.main().unwrap().cursor_index(), 0);
    assert_eq!(
        app.views.diff().and_then(DiffView::status_item),
        Some(&item),
        "staging DiffView must remain intact after Action::Next"
    );

    // Pressing `O` (Maximize) must NOT fabricate a (Main, Diff) split.
    handle_event(&key(KeyCode::Char('O')), &mut app, 24);
    assert_eq!(app.split_views(), None);
}

#[test]
fn test_round7_async_refresh_on_bare_repo_and_split_main_diff_tab_in_flight() {
    use std::process::Command;

    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };

    // 1. Bare repository + async `Action::Refresh` (R) from MainView in split `Main | Diff`:
    //    must NOT fail with "must be run in a work tree" and must refresh DiffView cleanly!
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src_repo");
    let bare = tmp.path().join("bare.git");
    std::fs::create_dir_all(&src).expect("mkdir src");
    run_git(&src, &["init", "-b", "main"]);
    std::fs::write(src.join("file.txt"), "bare commit content\n").expect("write");
    run_git(&src, &["add", "."]);
    run_git(&src, &["commit", "-m", "bare initial commit"]);
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            src.to_str().expect("utf8"),
            bare.to_str().expect("utf8"),
        ],
    );

    let bare_eng = GitEngine::open(Some(&bare)).expect("open bare repo");
    assert!(bare_eng.info().is_bare);
    let head = bare_eng.head_commit_id().expect("bare head");
    let head_diff = bare_eng.compute_commit_diff(head).expect("bare head diff");

    let (refresh_tx, refresh_rx) = crossbeam_channel::bounded(4);
    let mut bare_app = AppState::with_engine_and_config(Some(bare_eng), None);
    bare_app.tasks.refresh_task.tx = Some(refresh_tx);
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![tigrs_git::CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("bare initial commit"),
    }]);
    mv.set_finished();
    bare_app.views.open_main(mv);
    let dv = bare_app.create_diff_view(head_diff);
    bare_app.open_diff_view(dv, false);
    // Focus MainView in split `Main | Diff` and trigger async `Action::Refresh`.
    bare_app.push_view(ViewKind::Main);
    assert_eq!(
        bare_app.split_views(),
        Some((ViewKind::Main, ViewKind::Diff))
    );

    let _ = execute_action(&mut bare_app, &Action::Refresh, 24);
    let resp = refresh_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bare async refresh response");
    assert!(
        matches!(
            resp.payload,
            RefreshWorkerPayload::General {
                report: Ok(None),
                ..
            }
        ),
        "bare repo General refresh should yield Ok(None), got: {:?}",
        resp.payload
    );
    assert!(on_refresh_result(&mut bare_app, resp));
    assert_eq!(bare_app.ui.status_message.as_deref(), Some("Refreshed"));
    assert_eq!(bare_app.views.diff().map(DiffView::commit_id), Some(head));

    // 2. Non-bare split `Main | Diff` showing UnstagedSection: user presses `R` on MainView,
    //    then presses `Tab` to focus DiffView BEFORE async refresh completes -> must STILL recompute V2!
    std::fs::write(src.join("file.txt"), "ASYNC_V1\n").expect("v1");
    let wt_eng = GitEngine::open(Some(&src)).expect("open wt");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep1 = wt_eng.load_status(&tok).expect("status 1");
    let (wt_tx, wt_rx) = crossbeam_channel::bounded(4);
    let mut wt_app = AppState::with_engine_and_config(Some(wt_eng), None);
    wt_app.tasks.refresh_task.tx = Some(wt_tx);
    let mut mv2 = MainView::new("main".to_string());
    mv2.append_commits(vec![tigrs_git::CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("bare initial commit"),
    }]);
    mv2.set_finished();
    wt_app.views.open_main(mv2);
    wt_app.tasks.changes_report = Some(rep1);
    wt_app.apply_changes_rows();
    handle_event(&key(KeyCode::Enter), &mut wt_app, 24);
    // Focus MainView in split `Main | Diff`.
    wt_app.push_view(ViewKind::Main);
    assert_eq!(wt_app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

    // Edit file V1 -> V2, fire async `R` from MainView, then switch focus to DiffView BEFORE response lands!
    std::fs::write(src.join("file.txt"), "ASYNC_V2_TAB_IN_FLIGHT\n").expect("v2");
    let _ = execute_action(&mut wt_app, &Action::Refresh, 24);
    wt_app.push_view(ViewKind::Diff);
    assert_eq!(wt_app.active_view(), Some(ViewKind::Diff));
    assert_eq!(wt_app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

    let resp2 = wt_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("wt async refresh response");
    assert!(on_refresh_result(&mut wt_app, resp2));
    assert_eq!(wt_app.ui.status_message.as_deref(), Some("Refreshed"));
    let diff_dump = format!("{:?}", wt_app.views.diff().expect("dv").diff().files);
    assert!(
        diff_dump.contains("ASYNC_V2_TAB_IN_FLIGHT"),
        "async General refresh after Tab-to-Diff must recompute V2 hunks, got: {diff_dump}"
    );
}

#[test]
fn test_round9_async_refresh_cancels_pending_diff_and_prevents_stale_short_circuit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("file.txt"), "BASE_R9\n").expect("base");
    run(&["add", "."]);
    run(&["commit", "-m", "initial"]);
    std::fs::write(rp.join("file.txt"), "R9_UNSTAGED_V1\n").expect("v1");

    let eng = GitEngine::open(Some(rp)).expect("open");
    let head = eng.head_commit_id().expect("head");
    let head_diff = eng.compute_commit_diff(head).expect("head diff");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep1 = eng.load_status(&tok).expect("status 1");

    let (refresh_tx, refresh_rx) = crossbeam_channel::bounded(4);
    let (diff_tx, _diff_rx) = crossbeam_channel::bounded(4);
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    app.tasks.refresh_task.tx = Some(refresh_tx);
    app.tasks.diff_task.tx = Some(diff_tx);
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![tigrs_git::CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial"),
    }]);
    mv.set_finished();
    app.views.open_main(mv);
    app.tasks.changes_report = Some(rep1);
    app.apply_changes_rows();
    // Open `Main | Diff` on UnstagedSection (V1), then focus MainView.
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    app.push_view(ViewKind::Main);
    assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
    let gen_before = eng.generation();
    assert_eq!(
        app.views.diff().and_then(DiffView::source_generation),
        Some(gen_before)
    );

    // 1. P0-1a: Arm pending_diff_target + pending_speculative_prefetch + in-flight diff_task
    //    before pressing `R` on MainView -> `Action::Refresh` must unconditionally cancel/clear all!
    let (old_req, old_tok, _) = app.tasks.diff_task.begin_request();
    app.tasks.pending_diff_target = Some((
        DiffRequestTarget::Commit(head),
        Instant::now() + Duration::from_secs(30),
        old_req,
    ));
    app.tasks.pending_speculative_prefetch = Some((head, Instant::now() + Duration::from_secs(30)));

    // Edit V1 -> V2 and trigger async `Action::Refresh` from MainView.
    std::fs::write(rp.join("file.txt"), "R9_UNSTAGED_V2_FRESH\n").expect("v2");
    let _ = execute_action(&mut app, &Action::Refresh, 24);
    assert!(
        old_tok.is_cancelled(),
        "Action::Refresh from MainView must cancel in-flight diff_task token"
    );
    assert!(
        app.tasks.pending_diff_target.is_none(),
        "Action::Refresh from MainView must clear pending_diff_target"
    );
    assert!(
        app.tasks.pending_speculative_prefetch.is_none(),
        "Action::Refresh from MainView must clear pending_speculative_prefetch"
    );
    assert_ne!(
        app.tasks.diff_task.active_request_id, old_req,
        "Action::Refresh must invalidate prior diff_task request_id"
    );

    // 2. P0-1b: A pre-refresh `Commit` DiffWorkerResponse (old generation) delivered after the
    //    generation bump MUST be rejected by `on_diff_result` and must NOT poison `diff_document_cache`.
    let rkey = app.current_diff_render_key();
    let stale_commit_view =
        DiffView::new_with_options(Arc::clone(&head_diff), &app.config.options, None);
    assert!(
        app.tasks
            .diff_document_cache
            .borrow_mut()
            .get(head, &rkey)
            .is_none()
    );
    let cur_req = app.tasks.diff_task.active_request_id;
    let stale_applied = on_diff_result(
        &mut app,
        DiffWorkerResponse {
            request_id: cur_req,
            target: DiffRequestTarget::Commit(head),
            generation: gen_before,
            report_generation: None,
            render_key: Some(rkey.clone()),
            result: Ok(Arc::clone(&head_diff)),
            precomputed_view: Some(stale_commit_view),
            is_prefetch: true,
        },
    );
    assert!(
        !stale_applied,
        "on_diff_result must reject stale-generation Commit response"
    );
    assert!(
        app.tasks
            .diff_document_cache
            .borrow_mut()
            .get(head, &rkey)
            .is_none(),
        "stale-generation Commit response must NOT poison diff_document_cache"
    );

    // 3. P0-2 (async): Deliver the async refresh response -> schedules debounced Changes(Unstaged).
    //    Pressing `Enter` BEFORE the debounce fires must NOT short-circuit on stale V1!
    let resp = refresh_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("async refresh response");
    assert!(on_refresh_result(&mut app, resp));
    assert!(
        matches!(
            app.tasks.pending_diff_target,
            Some((
                DiffRequestTarget::Changes(crate::view::ChangesKind::Unstaged),
                _,
                _
            ))
        ),
        "async refresh on Main|Diff with diff_task wired should arm debounced Changes(Unstaged)"
    );
    // Immediately press Enter before debounce fires.
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    let diff_dump = format!("{:?}", app.views.diff().expect("dv").diff().files);
    assert!(
        diff_dump.contains("R9_UNSTAGED_V2_FRESH"),
        "Enter during pending async refresh debounce must compute fresh V2, not short-circuit on V1: {diff_dump}"
    );
    assert_eq!(
        app.views.diff().and_then(DiffView::source_generation),
        Some(eng.generation())
    );
}

#[test]
fn test_round10_watcher_preserves_staging_state_and_syncs_main_split_diff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    let base_lines: Vec<String> = (1..=30).map(|i| format!("line_{i:02}")).collect();
    std::fs::write(rp.join("multi.txt"), format!("{}\n", base_lines.join("\n"))).expect("base");
    run(&["add", "."]);
    run(&["commit", "-m", "initial"]);

    // Modify two far-apart hunks in multi.txt + add an untracked multi-line file.
    let mut mod_lines = base_lines.clone();
    mod_lines[1] = "line_02_hunk1_edit".to_string();
    mod_lines[25] = "line_26_hunk2_edit".to_string();
    std::fs::write(rp.join("multi.txt"), format!("{}\n", mod_lines.join("\n"))).expect("mod");
    std::fs::write(
        rp.join("new_multi.txt"),
        "untracked_1\nuntracked_2\nuntracked_3\n",
    )
    .expect("untracked");

    let mut eng = GitEngine::open(Some(rp)).expect("open");
    let head = eng.head_commit_id().expect("head");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep1 = eng.load_status(&tok).expect("status 1");

    // 1. P0-2a: Interactive hunk staging (`u`) + expanded context (`+`) in `Status | Diff`
    //    must survive a subsequent `RepoWatcher` bounce (`purge_worktree_caches` + `on_changes_result` + `on_diff_result`).
    let (diff_tx, _diff_rx) = crossbeam_channel::bounded(4);
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    app.tasks.diff_task.tx = Some(diff_tx);
    app.views.open_status(StatusView::new(rep1));
    if let Some(sv) = app.views.status_mut() {
        assert!(sv.select_item(
            tigrs_git::StatusSection::Unstaged,
            std::ffi::OsStr::new("multi.txt"),
            24
        ));
    }
    handle_event(&key(KeyCode::Enter), &mut app, 24);
    assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Diff)));
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Move to hunk 2, expand hunk 1's context first or expand current hunk context, then stage hunk 1.
    // Move to hunk 1 (`line_02_hunk1_edit`) and stage hunk 2 so hunk 1 remains with expanded context!
    let hunk2_row = {
        let dv = app.views.diff_mut().expect("dv");
        // Expand hunk 0 first so `has_custom_fold_or_hunk_state()` is true on the remaining hunk!
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_hunk().is_some() {
                break;
            }
        }
        let _ = execute_action(&mut app, &Action::ExpandHunkContext, 24);
        let dv = app.views.diff_mut().expect("dv");
        assert!(dv.has_custom_fold_or_hunk_state());
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 24);
                dv.selected_line()
                    .is_some_and(|(_, h, li)| h.lines[li].content == "line_26_hunk2_edit")
            })
            .expect("find hunk 2 edit row")
    };
    app.views.diff_mut().expect("dv").set_cursor(hunk2_row, 24);
    let _ = execute_action(&mut app, &Action::StatusUpdate, 24);
    // Position cursor on a non-zero row of remaining hunk 1 to verify watcher doesn't snap to 0.
    let target_row = {
        let dv = app.views.diff_mut().expect("dv");
        let r = (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 24);
                dv.selected_line()
                    .is_some_and(|(_, h, li)| h.lines[li].content == "line_02_hunk1_edit")
            })
            .expect("remaining hunk 1 edit row");
        dv.set_cursor(r, 10);
        r
    };
    let cursor_before = app.views.diff().expect("dv").cursor();
    let scroll_before = app.views.diff().expect("dv").scroll_offset();
    assert_eq!(cursor_before, target_row);
    assert!(cursor_before > 0);
    assert!(
        app.views
            .diff()
            .expect("dv")
            .has_custom_fold_or_hunk_state()
    );

    // Simulate RepoWatcher bouncing 150ms later after our `.git/index` write!
    let _ = eng.purge_worktree_caches();
    let new_gen = eng.generation();
    let (_cs2, tok2) = tigrs_core::cancel::CancellationToken::new();
    let rep2 = eng.load_status(&tok2).expect("status 2");
    assert!(on_changes_result(&mut app, rep2, 100, 24));
    let (pending_target, _, req_id) = app
        .tasks
        .pending_diff_target
        .take()
        .expect("watcher should schedule debounced StatusItem diff");
    let DiffRequestTarget::StatusItem(pending_item) = pending_target else {
        panic!("expected StatusItem target");
    };
    let recomputed = eng
        .compute_status_item_diff(&pending_item)
        .expect("recompute status item");
    let precomputed = app.create_status_diff_view(recomputed.clone(), pending_item.clone());
    let rkey = app.current_diff_render_key();
    assert!(on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            request_id: req_id,
            target: DiffRequestTarget::StatusItem(pending_item),
            generation: new_gen,
            report_generation: None,
            render_key: Some(rkey),
            result: Ok(Arc::new(recomputed)),
            precomputed_view: Some(precomputed),
            is_prefetch: false,
        },
        10,
    ));
    let dv = app.views.diff().expect("dv");
    assert_eq!(
        dv.cursor(),
        cursor_before,
        "RepoWatcher bounce must NOT snap cursor back to row 0"
    );
    assert_eq!(
        dv.scroll_offset(),
        scroll_before,
        "RepoWatcher bounce must NOT reset scroll_offset"
    );
    assert!(
        dv.has_custom_fold_or_hunk_state(),
        "RepoWatcher bounce must NOT wipe expanded hunk context"
    );
    assert_eq!(dv.source_generation(), Some(new_gen));

    // 2. P0-2b: Partial line staging (`1`) on an untracked file transitions DiffView to Unstaged,
    //    syncs StatusView onto `(Unstaged, new_multi.txt)`, and survives a RepoWatcher bounce!
    let mut app_untr = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (_cs3, tok3) = tigrs_core::cancel::CancellationToken::new();
    let rep3 = eng.load_status(&tok3).expect("status 3");
    app_untr.views.open_status(StatusView::new(rep3));
    assert!(app_untr.views.status_mut().expect("sv").select_item(
        tigrs_git::StatusSection::Untracked,
        std::ffi::OsStr::new("new_multi.txt"),
        24,
    ));
    handle_event(&key(KeyCode::Enter), &mut app_untr, 24);
    let untr_line_row = {
        let dv = app_untr.views.diff_mut().expect("dv");
        (0..dv.line_count())
            .find(|&i| {
                dv.set_cursor(i, 24);
                dv.selected_line()
                    .is_some_and(|(_, h, li)| h.lines[li].content == "untracked_1")
            })
            .expect("find untracked_1 row")
    };
    app_untr
        .views
        .diff_mut()
        .expect("dv")
        .set_cursor(untr_line_row, 24);
    let _ = execute_action(&mut app_untr, &Action::StageUpdateLine, 24);
    assert_eq!(
        app_untr
            .views
            .diff()
            .and_then(DiffView::status_item)
            .map(|i| (i.section, i.path.as_str())),
        Some((tigrs_git::StatusSection::Unstaged, "new_multi.txt"))
    );
    assert_eq!(
        app_untr
            .views
            .status()
            .and_then(StatusView::selected_item)
            .map(|i| (i.section, i.path.as_str())),
        Some((tigrs_git::StatusSection::Unstaged, "new_multi.txt")),
        "StatusView must follow transitioned Untracked -> Unstaged item after partial line staging"
    );
    let _ = eng.purge_worktree_caches();
    let (_cs4, tok4) = tigrs_core::cancel::CancellationToken::new();
    let rep4 = eng.load_status(&tok4).expect("status 4");
    assert!(on_changes_result(&mut app_untr, rep4, 100, 24));
    assert_eq!(
        app_untr
            .views
            .diff()
            .and_then(DiffView::status_item)
            .map(|i| (i.section, i.path.as_str())),
        Some((tigrs_git::StatusSection::Unstaged, "new_multi.txt")),
        "RepoWatcher bounce after partial untracked line stage must NOT hijack DiffView"
    );

    // 3. P0-4: `on_changes_result` reconciles split `Main | Diff` showing `Unstaged changes`
    //    AND sets `needs_render = true` even while `Diff` is the focused split pane!
    let mut app_main = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![tigrs_git::CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial"),
    }]);
    mv.set_finished();
    app_main.views.open_main(mv);
    let (_cs5, tok5) = tigrs_core::cancel::CancellationToken::new();
    let rep5 = eng.load_status(&tok5).expect("status 5");
    app_main.tasks.changes_report = Some(rep5);
    app_main.apply_changes_rows();
    // Move to Unstaged changes row and open split `Main | Diff` (Diff focused!).
    if let Some(m) = app_main.views.main_mut() {
        for i in 0..m.line_count() {
            m.set_cursor(i, 24);
            if matches!(
                m.selected_row(),
                Some(crate::view::MainRow::Changes(c)) if c.kind == crate::view::ChangesKind::Unstaged
            ) {
                break;
            }
        }
    }
    handle_event(&key(KeyCode::Enter), &mut app_main, 24);
    assert_eq!(
        app_main.split_views(),
        Some((ViewKind::Main, ViewKind::Diff))
    );
    assert_eq!(app_main.active_view(), Some(ViewKind::Diff));

    // Edit multi.txt externally -> watcher purge -> `on_changes_result` while Diff is focused!
    std::fs::write(rp.join("multi.txt"), "R10_WATCHER_MAIN_DIFF_V2\n").expect("v2");
    let _ = eng.purge_worktree_caches();
    let (_cs6, tok6) = tigrs_core::cancel::CancellationToken::new();
    let rep6 = eng.load_status(&tok6).expect("status 6");
    assert!(
        on_changes_result(&mut app_main, rep6, 100, 24),
        "on_changes_result must return needs_render=true when Main|Diff updates with Diff focused"
    );
    let dump_v2 = format!("{:?}", app_main.views.diff().expect("dv").diff().files);
    assert!(
        dump_v2.contains("R10_WATCHER_MAIN_DIFF_V2"),
        "on_changes_result must reconcile split Main|Diff UnstagedSection to V2, got: {dump_v2}"
    );

    // Clean working tree completely -> watcher -> `on_changes_result` must switch Main|Diff to HEAD!
    run(&["reset", "--hard", "HEAD"]);
    let _ = std::fs::remove_file(rp.join("new_multi.txt"));
    let _ = eng.purge_worktree_caches();
    let (_cs7, tok7) = tigrs_core::cancel::CancellationToken::new();
    let rep7 = eng.load_status(&tok7).expect("status 7");
    assert!(rep7.is_empty());
    assert!(on_changes_result(&mut app_main, rep7, 100, 24));
    assert_eq!(
        app_main.views.diff().map(DiffView::commit_id),
        Some(head),
        "when Unstaged changes disappear in Main|Diff, on_changes_result must switch DiffView to HEAD"
    );
}

#[test]
fn test_round11_sole_diff_stack_watcher_debounce_stage_guard_and_focused_section() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "base_a\n").expect("a");
    run(&["add", "."]);
    run(&["commit", "-m", "initial"]);

    // 1. P0-1a: Staging last hunk or reverting untracked file when `DiffView` is the SOLE view
    //    on `view_stack` (`stack_len() == 1`) must NEVER leave `view_stack` empty!
    std::fs::write(rp.join("a.txt"), "modified_a\n").expect("a mod");
    std::fs::write(rp.join("u.txt"), "untracked_u\n").expect("u");
    let mut eng = GitEngine::open(Some(rp)).expect("open");
    let head = eng.head_commit_id().expect("head");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let rep1 = eng.load_status(&tok).expect("status 1");

    let mut sole_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let a_item = rep1
        .unstaged
        .iter()
        .find(|i| i.path == "a.txt")
        .expect("a.txt")
        .clone();
    let a_diff = eng.compute_status_item_diff(&a_item).expect("a diff");
    sole_app
        .views
        .set_diff(sole_app.create_status_diff_view(a_diff, a_item));
    sole_app.views.focus_only(ViewKind::Diff);
    assert_eq!(sole_app.views.stack(), &[ViewKind::Diff]);
    if let Some(dv) = sole_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_hunk().is_some() {
                break;
            }
        }
    }
    let _ = execute_action(&mut sole_app, &Action::StatusUpdate, 24);
    assert_eq!(
        sole_app.views.stack(),
        &[ViewKind::Diff],
        "staging last hunk in sole DiffView must NOT empty view_stack"
    );
    assert!(sole_app.views.diff().expect("dv").diff().files.is_empty());

    // Sole `[Diff]` reverting an untracked file (`!`) must ALSO keep `[Diff]` non-empty!
    let u_item = rep1
        .untracked
        .iter()
        .find(|i| i.path == "u.txt")
        .expect("u.txt")
        .clone();
    let u_diff = eng.compute_status_item_diff(&u_item).expect("u diff");
    sole_app
        .views
        .set_diff(sole_app.create_status_diff_view(u_diff, u_item));
    sole_app.views.focus_only(ViewKind::Diff);
    if let Some(dv) = sole_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_hunk().is_some() {
                break;
            }
        }
    }
    let _ = execute_action(&mut sole_app, &Action::StatusRevert, 24);
    assert_eq!(
        sole_app.views.stack(),
        &[ViewKind::Diff],
        "reverting untracked file in sole DiffView must NOT empty view_stack"
    );
    assert!(sole_app.views.diff().expect("dv").diff().files.is_empty());

    // 2. P0-1b: Async refresh race where stack drops to sole `[Diff]` before `on_refresh_result`
    //    lands for a cleaned item must empty `DiffView` in place instead of emptying `view_stack`!
    run(&["reset", "--hard", "HEAD"]);
    std::fs::write(rp.join("a.txt"), "async_race_mod\n").expect("a mod 2");
    let (_cs_r, tok_r) = tigrs_core::cancel::CancellationToken::new();
    let rep_r = eng.load_status(&tok_r).expect("status race");
    let a_item_r = rep_r
        .unstaged
        .iter()
        .find(|i| i.path == "a.txt")
        .expect("a.txt")
        .clone();
    let a_diff_r = eng.compute_status_item_diff(&a_item_r).expect("a diff r");
    let (r_tx, r_rx) = crossbeam_channel::bounded(4);
    let mut race_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    race_app.tasks.refresh_task.tx = Some(r_tx);
    race_app.views.open_status(StatusView::new(rep_r));
    race_app
        .views
        .open_diff(race_app.create_status_diff_view(a_diff_r, a_item_r));
    race_app.push_view(ViewKind::Status);
    // Clean `a.txt`, trigger async refresh on Status, then close Status leaving sole `[Diff]`.
    std::fs::write(rp.join("a.txt"), "base_a\n").expect("clean a");
    let _ = execute_action(&mut race_app, &Action::Refresh, 24);
    race_app.pop_active_view();
    assert_eq!(race_app.views.stack(), &[ViewKind::Diff]);
    let worker_msg = r_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("async refresh resp");
    assert!(on_refresh_result(&mut race_app, worker_msg));
    assert_eq!(
        race_app.views.stack(),
        &[ViewKind::Diff],
        "async refresh landing on sole DiffView for cleaned item must NOT empty view_stack"
    );
    assert!(race_app.views.diff().expect("dv").diff().files.is_empty());

    // 3. P0-4: Watcher debounce window (`on_watcher_event` bumps generation BEFORE `on_changes_result`)
    //    must NOT poison `changes_diff_cache[(Untracked, G+1)]` or stamp `source_generation = G+1`!
    std::fs::write(rp.join("old_untr.txt"), "OLD_UNTR\n").expect("old untr");
    let _ = eng.purge_worktree_caches();
    let gen_g = eng.generation();
    let (_cs_g, tok_g) = tigrs_core::cancel::CancellationToken::new();
    let rep_g = eng.load_status(&tok_g).expect("status g");
    let mut deb_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv = MainView::new("main".to_string());
    mv.append_commits(vec![tigrs_git::CommitSummary {
        id: head,
        parents: tigrs_git::ParentIds::new(),
        author_name: Arc::from("Tester"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial"),
    }]);
    mv.set_finished();
    deb_app.views.open_main(mv);
    let _ = on_changes_result(&mut deb_app, rep_g, 100, 24);
    assert_eq!(deb_app.tasks.changes_report_generation, Some(gen_g));

    // External event creates `new_untr.txt`; watcher fires `on_watcher_event` (bumps gen to G+1).
    std::fs::write(rp.join("new_untr.txt"), "NEW_UNTR_R11\n").expect("new untr");
    let mut debounce = Debounce::new(Duration::from_millis(150));
    on_watcher_event(&mut deb_app, None, &mut debounce);
    let gen_g1 = eng.generation();
    assert_ne!(gen_g, gen_g1);

    // Inside the 150ms debounce window (before `on_changes_result` arrives), user opens `Untracked changes`!
    handle_event(&key(KeyCode::Enter), &mut deb_app, 24);
    assert_eq!(
        deb_app.split_views(),
        Some((ViewKind::Main, ViewKind::Diff))
    );
    assert!(
        !deb_app
            .tasks
            .changes_diff_cache
            .contains(&(crate::view::ChangesKind::Untracked, gen_g1)),
        "stale-report diff computed during watcher debounce must NOT poison changes_diff_cache at G+1"
    );
    assert_eq!(
        deb_app.views.diff().and_then(DiffView::source_generation),
        Some(gen_g),
        "stale-report diff during watcher debounce must be stamped with report generation G, not G+1"
    );

    // Now the 150ms debounce scan completes and `on_changes_result` lands with `[old_untr.txt, new_untr.txt]`.
    let (_cs_g1, tok_g1) = tigrs_core::cancel::CancellationToken::new();
    let rep_g1 = eng.load_status(&tok_g1).expect("status g1");
    assert!(on_changes_result(&mut deb_app, rep_g1, 100, 24));
    let dump_g1 = format!("{:?}", deb_app.views.diff().expect("dv").diff().files);
    assert!(
        dump_g1.contains("old_untr.txt") && dump_g1.contains("new_untr.txt"),
        "on_changes_result after watcher debounce must refresh DiffView with new_untr.txt, got: {dump_g1}"
    );
    assert_eq!(
        deb_app.views.diff().and_then(DiffView::source_generation),
        Some(gen_g1)
    );

    // 4. P1 #1: `Action::StageUpdateLine` must no-op when a non-Diff view is active!
    std::fs::write(rp.join("a.txt"), "guard_line_1\n").expect("guard a");
    let (_cs_guard, guard_tok) = tigrs_core::cancel::CancellationToken::new();
    let guard_status = eng.load_status(&guard_tok).expect("status guard");
    let a_p1 = guard_status
        .unstaged
        .iter()
        .find(|i| i.path == "a.txt")
        .expect("a.txt")
        .clone();
    let a_p1_diff = eng.compute_status_item_diff(&a_p1).expect("a p1 diff");
    let mut guard_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv_g = MainView::new("main".to_string());
    mv_g.set_finished();
    guard_app.views.open_main(mv_g);
    guard_app.views.open_status(StatusView::new(guard_status));
    guard_app
        .views
        .open_diff(guard_app.create_status_diff_view(a_p1_diff, a_p1));
    if let Some(dv) = guard_app.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_lines().is_some() {
                break;
            }
        }
    }
    // Switch focus away from Diff to Main, then fire StageUpdateLine -> must NOT mutate index or pop Main!
    guard_app.push_view(ViewKind::Main);
    assert_eq!(guard_app.active_view(), Some(ViewKind::Main));
    let _ = execute_action(&mut guard_app, &Action::StageUpdateLine, 24);
    assert_eq!(guard_app.active_view(), Some(ViewKind::Main));
    let (_cs_chk, tok_chk) = tigrs_core::cancel::CancellationToken::new();
    let rep_chk = eng.load_status(&tok_chk).expect("status chk");
    assert!(
        rep_chk.staged.is_empty(),
        "StageUpdateLine while MainView is active must NOT stage lines from a buried DiffView"
    );

    // 5. P1 #2: Focused non-split synthetic section DiffView reconciles on `on_changes_result`!
    let mut non_split_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let sec_diff1 = eng
        .compute_status_section_diff(tigrs_git::StatusSection::Unstaged, &rep_chk.unstaged)
        .expect("sec diff 1");
    non_split_app
        .views
        .set_diff(non_split_app.create_diff_view(sec_diff1));
    non_split_app.views.focus_only(ViewKind::Diff);
    assert_eq!(non_split_app.split_views(), None);
    std::fs::write(rp.join("a.txt"), "NON_SPLIT_SECTION_V2\n").expect("v2");
    let _ = eng.purge_worktree_caches();
    let (_cs_ns, tok_ns) = tigrs_core::cancel::CancellationToken::new();
    let rep_ns = eng.load_status(&tok_ns).expect("status ns");
    assert!(on_changes_result(&mut non_split_app, rep_ns, 100, 24));
    let dump_ns = format!("{:?}", non_split_app.views.diff().expect("dv").diff().files);
    assert!(
        dump_ns.contains("NON_SPLIT_SECTION_V2"),
        "focused non-split synthetic section DiffView must reconcile on on_changes_result, got: {dump_ns}"
    );
}

#[test]
fn test_round12_changes_scan_gen_guard_async_debounce_no_poison_editor_reconcile_and_goto_sync() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "base_a\n").expect("a");
    run(&["add", "."]);
    run(&["commit", "-m", "commit 1"]);
    std::fs::write(rp.join("a.txt"), "commit_2_a\n").expect("a2");
    run(&["add", "."]);
    run(&["commit", "-m", "commit 2"]);

    let mut eng = GitEngine::open(Some(rp)).expect("open");
    let c2 = eng.head_commit_id().expect("c2");
    let c1 = eng.resolve_revision("HEAD~1").expect("c1");
    let load_status_now = |e: &GitEngine| {
        let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
        e.load_status(&tok).expect("status")
    };

    // 1. P0-1: Stale `on_changes_result_with_gen` tagged with old `scan_gen` is rejected after staging!
    std::fs::write(rp.join("a.txt"), "unstaged_r12\n").expect("mod a");
    let gen_before_stage = eng.generation();
    let stale_report = load_status_now(&eng);
    assert_eq!(stale_report.unstaged.len(), 1);
    let mut app1 = AppState::with_engine_and_config(Some(eng.clone()), None);
    app1.views
        .open_status(StatusView::new(stale_report.clone()));
    app1.set_changes_report(stale_report.clone());
    // Stage a.txt via `u` -> bumps generation and updates StatusView to Staged.
    assert!(app1.views.status_mut().expect("sv").select_item(
        tigrs_git::StatusSection::Unstaged,
        std::ffi::OsStr::new("a.txt"),
        24,
    ));
    let _ = execute_action(&mut app1, &Action::StatusUpdate, 24);
    assert!(
        app1.views
            .status()
            .expect("sv")
            .report()
            .unstaged
            .is_empty()
    );
    assert_eq!(app1.views.status().expect("sv").report().staged.len(), 1);
    // Late stale scan from `gen_before_stage` arrives -> MUST be rejected!
    assert!(
        !on_changes_result_with_gen(&mut app1, stale_report, Some(gen_before_stage), 100, 24),
        "on_changes_result_with_gen must reject stale scan_gen after staging"
    );
    assert!(
        app1.views
            .status()
            .expect("sv")
            .report()
            .unstaged
            .is_empty(),
        "stale scan must NOT revert staged StatusView back to unstaged"
    );

    // 2. P0-2: Async `DiffWorkerResponse` for `Changes` dispatched with stale `report_generation = G`
    //    landing AFTER `on_changes_result` installed `G+1` must NOT poison `changes_diff_cache`!
    run(&["reset", "--hard", "HEAD"]);
    std::fs::write(rp.join("old_u.txt"), "OLD_U\n").expect("old_u");
    let _ = eng.purge_worktree_caches();
    let gen_g = eng.generation();
    let rep_g = load_status_now(&eng);
    let stale_untr_diff = Arc::new(
        eng.compute_status_section_diff(tigrs_git::StatusSection::Untracked, &rep_g.untracked)
            .expect("stale untr diff"),
    );

    std::fs::write(rp.join("new_u.txt"), "NEW_U\n").expect("new_u");
    let _ = eng.purge_worktree_caches();
    let gen_g1 = eng.generation();
    let rep_g1 = load_status_now(&eng);

    let mut app2 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv2 = MainView::new("main".to_string());
    mv2.set_finished();
    app2.views.open_main(mv2);
    // `on_changes_result` already installed fresh G+1 report!
    assert!(on_changes_result_with_gen(
        &mut app2,
        rep_g1,
        Some(gen_g1),
        100,
        24
    ));
    let stale_view = app2.create_diff_view(Arc::clone(&stale_untr_diff));
    let rkey = app2.current_diff_render_key();
    let cur_req = app2.tasks.diff_task.active_request_id;
    let applied = on_diff_result_with_height(
        &mut app2,
        DiffWorkerResponse {
            target: DiffRequestTarget::Changes(crate::view::ChangesKind::Untracked),
            render_key: Some(rkey),
            is_prefetch: false,
            generation: gen_g1,
            report_generation: Some(gen_g),
            request_id: cur_req,
            result: Ok(stale_untr_diff),
            precomputed_view: Some(stale_view),
        },
        24,
    );
    assert!(!applied);
    assert!(
        !app2
            .tasks
            .changes_diff_cache
            .contains(&(crate::view::ChangesKind::Untracked, gen_g1)),
        "async Changes response with stale report_generation must NOT poison changes_diff_cache at G+1"
    );

    // 3. P0-3a & P0-3b: `tigrs status` (`changes_report_generation == None`) -> `on_watcher_event`
    //    -> `Enter` on `StatusRow::Header` during debounce must NOT poison cache or stamp G+1!
    let mut app3 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let rep_st1 = load_status_now(&eng);
    app3.views.open_status(StatusView::new(rep_st1));
    // Note: `changes_report` and `changes_report_generation` are both `None` (exact `tigrs status` state).
    assert!(app3.tasks.changes_report.is_none());
    assert!(app3.tasks.changes_report_generation.is_none());
    std::fs::write(rp.join("third_u.txt"), "THIRD_U\n").expect("third_u");
    let gen_before_w = eng.generation();
    let mut deb3 = Debounce::new(Duration::from_millis(150));
    on_watcher_event(&mut app3, None, &mut deb3);
    let gen_after_w = eng.generation();
    assert_eq!(app3.tasks.changes_report_generation, Some(gen_before_w));
    // Move cursor to row 0 (StatusRow::Header { Untracked }) and press Enter during debounce window.
    app3.views.status_mut().expect("sv").set_cursor(0, 24);
    assert_eq!(
        app3.views.status().expect("sv").selected_section(),
        Some(tigrs_git::StatusSection::Untracked)
    );
    handle_event(&key(KeyCode::Enter), &mut app3, 24);
    assert_eq!(
        app3.views.diff().and_then(DiffView::source_generation),
        Some(gen_before_w),
        "StatusRow::Header Enter during watcher debounce must stamp pre-watcher generation"
    );
    assert!(
        !app3
            .tasks
            .changes_diff_cache
            .contains(&(crate::view::ChangesKind::Untracked, gen_after_w))
    );
    let rep_st2 = load_status_now(&eng);
    assert!(on_changes_result_with_gen(
        &mut app3,
        rep_st2,
        Some(gen_after_w),
        100,
        24
    ));
    let dump3 = format!("{:?}", app3.views.diff().expect("dv").diff().files);
    assert!(
        dump3.contains("third_u.txt"),
        "on_changes_result must refresh Status|Diff header diff with third_u.txt, got: {dump3}"
    );

    // 4. P0-4 & P1 #3 & P1 #5: `refresh_after_editor` reconciles split `Main | Diff` when `Main`
    //    is focused; maximized `Main | Diff` closes on clean; `:goto` syncs split `Main | Diff`!
    let _ = std::fs::remove_file(rp.join("old_u.txt"));
    let _ = std::fs::remove_file(rp.join("new_u.txt"));
    let _ = std::fs::remove_file(rp.join("third_u.txt"));
    std::fs::write(rp.join("a.txt"), "EDITOR_V1\n").expect("ed v1");
    let _ = eng.purge_worktree_caches();
    let mut app4 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv4 = MainView::new("main".to_string());
    mv4.append_commits(vec![
        tigrs_git::CommitSummary {
            id: c2,
            parents: tigrs_git::ParentIds::from_slice(&[c1]),
            author_name: Arc::from("Tester"),
            author_time_secs: 1_700_000_002,
            summary: Box::from("commit 2"),
        },
        tigrs_git::CommitSummary {
            id: c1,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Tester"),
            author_time_secs: 1_700_000_001,
            summary: Box::from("commit 1"),
        },
    ]);
    mv4.set_finished();
    app4.views.open_main(mv4);
    let rep4 = load_status_now(&eng);
    app4.set_changes_report(rep4);
    app4.apply_changes_rows();
    // Open split `Main | Diff` on Unstaged changes (`EDITOR_V1`), then focus `Main`.
    handle_event(&key(KeyCode::Enter), &mut app4, 24);
    app4.push_view(ViewKind::Main);
    assert_eq!(app4.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
    // Edit file on disk (simulating `:! echo EDITOR_V2 > a.txt`) and run `refresh_after_editor`!
    std::fs::write(rp.join("a.txt"), "EDITOR_V2_SHELL_HANDOVER\n").expect("ed v2");
    refresh_after_editor(&mut app4, (100, 24));
    let dump4 = format!("{:?}", app4.views.diff().expect("dv").diff().files);
    assert!(
        dump4.contains("EDITOR_V2_SHELL_HANDOVER"),
        "refresh_after_editor with Main focused must reconcile split Main|Diff to V2, got: {dump4}"
    );

    // P1 #5: `:goto <c1>` from `Main | Diff` must sync split `DiffView` to `c1`!
    let _ = execute_parsed_command(&mut app4, ParsedCommand::Goto(c1.to_string()), 24);
    assert_eq!(
        app4.views.diff().map(DiffView::commit_id),
        Some(c1),
        "`:goto <rev>` must sync split Main|Diff to target commit"
    );

    // P1 #3: Maximized `Main | Diff` (`d` on Unstaged changes) closes when worktree becomes clean!
    app4.views.main_mut().expect("mv").set_cursor(0, 24);
    handle_event(&key(KeyCode::Char('d')), &mut app4, 24);
    assert!(app4.views.is_maximized());
    assert_eq!(app4.active_view(), Some(ViewKind::Diff));
    run(&["reset", "--hard", "HEAD"]);
    let _ = eng.purge_worktree_caches();
    let rep_clean = load_status_now(&eng);
    assert!(rep_clean.is_empty());
    assert!(on_changes_result(&mut app4, rep_clean, 100, 24));
    assert_eq!(
        app4.active_view(),
        Some(ViewKind::Main),
        "maximized Main|Diff synthetic section must close back to Main when clean, not morph into HEAD"
    );
    assert!(app4.views.diff().is_none());
}

#[test]
fn test_round13_editor_pop_status_latest_slot_commit_survives_watcher_refresh_gen_and_buried_diff()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "base_a\n").expect("a");
    run(&["add", "."]);
    run(&["commit", "-m", "commit 1"]);
    std::fs::write(rp.join("a.txt"), "commit_2_a\n").expect("a2");
    run(&["add", "."]);
    run(&["commit", "-m", "commit 2"]);

    let eng = GitEngine::open(Some(rp)).expect("open");
    let c2 = eng.head_commit_id().expect("c2");
    let c1 = eng.resolve_revision("HEAD~1").expect("c1");
    let load_status_now = |e: &GitEngine| {
        let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
        e.load_status(&tok).expect("status")
    };

    // 1. P0-1: `refresh_after_editor` popping a cleaned `DiffView` back to `StatusView`
    //    MUST refresh `StatusView` (never leave stale pre-edit rows on screen!).
    std::fs::write(rp.join("a.txt"), "dirty_for_editor\n").expect("dirty");
    let mut app1 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let rep1 = load_status_now(&eng);
    app1.views.open_status(StatusView::new(rep1));
    handle_event(&key(KeyCode::Enter), &mut app1, 24);
    assert_eq!(app1.active_view(), Some(ViewKind::Diff));
    // Clean `a.txt` (simulating `$EDITOR` or `:!git checkout -- a.txt`) and call `refresh_after_editor`.
    std::fs::write(rp.join("a.txt"), "commit_2_a\n").expect("clean");
    refresh_after_editor(&mut app1, (100, 24));
    assert_eq!(app1.active_view(), Some(ViewKind::Status));
    assert!(
        app1.views.status().expect("sv").report().is_empty(),
        "StatusView revealed when refresh_after_editor pops DiffView must be freshly refreshed!"
    );

    // 2. P0-2: Monotonic `publish_latest_changes_scan` slot prevents a preempted older worker
    //    (scan_gen = G) from overwriting or destroying a newer worker's (G+1) report!
    let slot: LatestChangesSlot = Arc::new(std::sync::Mutex::new(None));
    let (wake_tx, wake_rx) = crossbeam_channel::bounded(1);
    let fresh_rep = tigrs_git::StatusReport {
        staged: vec![tigrs_git::StatusItem::new(
            'M',
            tigrs_git::StatusSection::Staged,
            "fresh.txt",
            None,
        )],
        ..Default::default()
    };
    let stale_rep = tigrs_git::StatusReport {
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            tigrs_git::StatusSection::Unstaged,
            "stale.txt",
            None,
        )],
        ..Default::default()
    };
    assert!(publish_latest_changes_scan(&slot, &wake_tx, 10, fresh_rep));
    assert!(
        !publish_latest_changes_scan(&slot, &wake_tx, 9, stale_rep),
        "older worker (gen 9) must NEVER overwrite newer buffered scan (gen 10)"
    );
    assert!(wake_rx.try_recv().is_ok());
    let (got_gen, got_rep) = slot.lock().unwrap().take().expect("buffered scan");
    assert_eq!(got_gen, 10);
    assert_eq!(got_rep.staged.len(), 1);
    assert!(got_rep.unstaged.is_empty());

    // 3. P0-3: Foreground `DiffRequestTarget::Commit(c1)` survives worktree `on_watcher_event`
    //    generation bump instead of stranding split `Main | Diff` on `c2`!
    let mut app3 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv3 = MainView::new("main".to_string());
    mv3.append_commits(vec![
        tigrs_git::CommitSummary {
            id: c2,
            parents: tigrs_git::ParentIds::from_slice(&[c1]),
            author_name: Arc::from("Tester"),
            author_time_secs: 1_700_000_002,
            summary: Box::from("commit 2"),
        },
        tigrs_git::CommitSummary {
            id: c1,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Tester"),
            author_time_secs: 1_700_000_001,
            summary: Box::from("commit 1"),
        },
    ]);
    mv3.set_finished();
    app3.views.open_main(mv3);
    handle_event(&key(KeyCode::Enter), &mut app3, 24);
    app3.push_view(ViewKind::Main);
    assert_eq!(app3.views.diff().map(DiffView::commit_id), Some(c2));
    let (diff_tx3, _diff_rx3) = crossbeam_channel::bounded(4);
    app3.tasks.diff_task.tx = Some(diff_tx3);
    let gen_before_watcher = eng.generation();
    let (req_c1, _tok_c1, _) = app3.tasks.diff_task.begin_request();
    // Watcher fires worktree cache purge while `Commit(c1)` is in flight!
    let mut deb3 = Debounce::new(Duration::from_millis(150));
    on_watcher_event(&mut app3, None, &mut deb3);
    let gen_after_watcher = eng.generation();
    assert_ne!(gen_before_watcher, gen_after_watcher);

    let c1_diff = eng.compute_commit_diff(c1).expect("c1 diff");
    let c1_view = DiffView::new_with_options(Arc::clone(&c1_diff), &app3.config.options, None);
    let rkey3 = app3.current_diff_render_key();
    assert!(
        on_diff_result_with_height(
            &mut app3,
            DiffWorkerResponse {
                target: DiffRequestTarget::Commit(c1),
                render_key: Some(rkey3),
                is_prefetch: false,
                generation: gen_before_watcher,
                report_generation: None,
                request_id: req_c1,
                result: Ok(c1_diff),
                precomputed_view: Some(c1_view),
            },
            24,
        ),
        "foreground Commit diff must NOT be dropped by a worktree watcher generation bump"
    );
    assert_eq!(app3.views.diff().map(DiffView::commit_id), Some(c1));
    assert_eq!(
        app3.views.diff().and_then(DiffView::source_generation),
        Some(gen_after_watcher)
    );

    // 4. P0-4: Async `Action::Refresh` (`refresh_task`) is cancelled on staging AND rejects
    //    stale `generation` in `on_refresh_result`!
    std::fs::write(rp.join("a.txt"), "stage_race_r13\n").expect("stage race");
    let (refresh_sender, refresh_receiver) = crossbeam_channel::bounded(4);
    let mut app4 = AppState::with_engine_and_config(Some(eng.clone()), None);
    app4.tasks.refresh_task.tx = Some(refresh_sender);
    app4.views
        .open_status(StatusView::new(load_status_now(&eng)));
    let _ = execute_action(&mut app4, &Action::Refresh, 24);
    let pre_stage_resp = refresh_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("pre-stage refresh resp");
    let pre_stage_gen = pre_stage_resp.generation;
    // Stage `a.txt` via `u` -> cancels refresh_task & bumps generation.
    let _ = execute_action(&mut app4, &Action::StatusUpdate, 24);
    assert_eq!(app4.views.status().expect("sv").report().staged.len(), 1);
    assert!(
        app4.views
            .status()
            .expect("sv")
            .report()
            .unstaged
            .is_empty()
    );
    // Stale pre-stage RefreshWorkerResponse arrives (even with forged current request_id!) -> rejected!
    let forged_stale = RefreshWorkerResponse {
        request_id: app4.tasks.refresh_task.active_request_id,
        generation: pre_stage_gen,
        payload: pre_stage_resp.payload,
    };
    assert!(
        !on_refresh_result(&mut app4, forged_stale),
        "on_refresh_result must reject stale-generation RefreshWorkerResponse"
    );
    assert_eq!(app4.views.status().expect("sv").report().staged.len(), 1);
    assert!(
        app4.views
            .status()
            .expect("sv")
            .report()
            .unstaged
            .is_empty()
    );

    // 5. P0-5: Buried dynamic `DiffView` under `Help` (`[Main, Status, Diff, Help]`) is cleared
    //    on `on_changes_result_with_gen` when cleaned externally, so `q` returns to clean `Status`!
    run(&["reset", "--hard", "HEAD"]);
    std::fs::write(rp.join("a.txt"), "buried_under_help\n").expect("buried");
    let mut app5 = AppState::with_engine_and_config(Some(eng.clone()), None);
    app5.views
        .open_status(StatusView::new(load_status_now(&eng)));
    handle_event(&key(KeyCode::Enter), &mut app5, 24);
    handle_event(&key(KeyCode::Char('h')), &mut app5, 24);
    assert_eq!(app5.active_view(), Some(ViewKind::Help));
    assert!(app5.views.diff().is_some());
    // Clean `a.txt` externally and deliver watcher `on_changes_result_with_gen`.
    std::fs::write(rp.join("a.txt"), "commit_2_a\n").expect("clean buried");
    let rep_clean5 = load_status_now(&eng);
    assert!(rep_clean5.is_empty());
    let _ = on_changes_result_with_gen(&mut app5, rep_clean5, Some(eng.generation()), 100, 24);
    assert!(
        app5.views.diff().is_none(),
        "buried dynamic DiffView under Help must be cleared when item becomes clean"
    );
    handle_event(&key(KeyCode::Char('q')), &mut app5, 24);
    assert_eq!(app5.active_view(), Some(ViewKind::Status));

    // 6. P1 #3: Maximized `Main | Diff` showing `UntrackedSection` closes when `Untracked`
    //    becomes clean even while `Unstaged` shifts into row 0!
    std::fs::write(rp.join("a.txt"), "still_unstaged\n").expect("unstaged");
    std::fs::write(rp.join("temp_untr.txt"), "temp_untr\n").expect("untr");
    let mut app6 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv6 = MainView::new("main".to_string());
    mv6.set_finished();
    app6.views.open_main(mv6);
    app6.set_changes_report(load_status_now(&eng));
    app6.apply_changes_rows();
    // Row 0 is `Untracked changes`; maximize via `d`.
    handle_event(&key(KeyCode::Char('d')), &mut app6, 24);
    assert!(app6.views.is_maximized());
    assert_eq!(
        app6.views
            .diff()
            .and_then(|d| d.diff().synthetic_kind.as_ref()),
        Some(&tigrs_git::SyntheticDiffKind::UntrackedSection)
    );
    // Delete `temp_untr.txt` while `a.txt` remains unstaged -> `Unstaged` shifts into row 0!
    std::fs::remove_file(rp.join("temp_untr.txt")).expect("rm untr");
    let rep6_after = load_status_now(&eng);
    assert!(rep6_after.untracked.is_empty() && !rep6_after.unstaged.is_empty());
    assert!(on_changes_result_with_gen(
        &mut app6,
        rep6_after,
        Some(eng.generation()),
        100,
        24
    ));
    assert_eq!(
        app6.active_view(),
        Some(ViewKind::Main),
        "maximized UntrackedSection must close when untracked becomes clean, not morph into Unstaged"
    );
    assert!(app6.views.diff().is_none());
}

#[test]
fn test_round14_pending_diff_cancelled_on_stage_editor_sole_diff_cache_and_refresh() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(rp)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "a1\n").unwrap();
    std::fs::write(rp.join("b.txt"), "b1\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial commit"]);
    run(&["tag", "-a", "v1.0", "-m", "annotated v1.0"]);
    let eng = GitEngine::open(Some(rp)).unwrap();
    let load_status_now = |e: &GitEngine| {
        let (_s, tok) = CancellationToken::new();
        e.load_status(&tok).expect("status")
    };

    // 1. P0-1: Staging `a.txt` in `Status | Diff`, `refresh_after_editor`, and sole-view
    //    `close_or_empty_diff_view` MUST cancel armed `pending_diff_target` and `diff_task`.
    std::fs::write(rp.join("a.txt"), "a2\n").unwrap();
    std::fs::write(rp.join("b.txt"), "b2\n").unwrap();
    let (dtx, _drx) = crossbeam_channel::bounded(4);
    let mut app1 = AppState::with_engine_and_config(Some(eng.clone()), None);
    app1.tasks.diff_task.tx = Some(dtx);
    app1.views
        .open_status(StatusView::new(load_status_now(&eng)));
    handle_event(&key(KeyCode::Enter), &mut app1, 24);
    assert_eq!(app1.active_view(), Some(ViewKind::Diff));
    // Move back to Status, step to `b.txt` (arms pending_diff_target for b.txt), Tab back to Diff.
    handle_event(&key(KeyCode::Tab), &mut app1, 24);
    handle_event(&key(KeyCode::Char('j')), &mut app1, 24);
    assert!(app1.tasks.pending_diff_target.is_some());
    assert!(app1.tasks.pending_diff_armed_gen.is_some());
    let armed_req = app1.tasks.diff_task.active_request_id;
    handle_event(&key(KeyCode::Tab), &mut app1, 24);
    // Stage `a.txt` hunk via `u` -> must cancel the armed `b.txt` pending_diff_target!
    // Position on hunk line first.
    if let Some(dv) = app1.views.diff_mut() {
        for i in 0..dv.line_count() {
            dv.set_cursor(i, 24);
            if dv.selected_hunk().is_some() {
                break;
            }
        }
    }
    let _ = execute_action(&mut app1, &Action::StatusUpdate, 24);
    assert!(
        !app1.tasks.diff_task.is_current(armed_req),
        "staging in DiffView must invalidate previously armed diff_task request_id"
    );

    // Editor refresh also clears pending_diff_target & cancels diff_task.
    app1.tasks.pending_diff_target = Some((
        DiffRequestTarget::Commit(eng.head_commit_id().unwrap()),
        Instant::now(),
        app1.tasks.diff_task.active_request_id,
    ));
    let pre_ed_req = app1.tasks.diff_task.active_request_id;
    refresh_after_editor(&mut app1, (100, 24));
    assert!(app1.tasks.pending_diff_target.is_none());
    assert!(!app1.tasks.diff_task.is_current(pre_ed_req));

    // Sole-view close_or_empty_diff_view also cancels pending_diff_target & diff_task.
    let mut sole_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let item_b = load_status_now(&eng).unstaged[0].clone();
    let diff_b = eng.compute_status_item_diff(&item_b).unwrap();
    sole_app
        .views
        .open_diff(sole_app.create_status_diff_view(diff_b, item_b));
    let sole_req = sole_app.tasks.diff_task.active_request_id;
    sole_app.tasks.pending_diff_target = Some((
        DiffRequestTarget::Commit(eng.head_commit_id().unwrap()),
        Instant::now(),
        sole_req,
    ));
    sole_app.close_or_empty_diff_view(24);
    assert!(sole_app.tasks.pending_diff_target.is_none());
    assert!(!sole_app.tasks.diff_task.is_current(sole_req));

    // 2. P0-2: StatusView `Unstaged` header must NOT poison `changes_diff_cache` with
    //    `excludes_unmerged = true` for `MainView`, and `install_diff_preserving_same_target`
    //    must update `excludes_unmerged`.
    run(&["reset", "--hard", "HEAD"]);
    std::fs::write(rp.join("a.txt"), "unstaged_clean\n").unwrap();
    let mut app2 = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv2 = MainView::new("main".to_string());
    mv2.set_finished();
    app2.views.open_main(mv2);
    let rep2 = load_status_now(&eng);
    app2.set_changes_report(rep2.clone());
    app2.apply_changes_rows();
    app2.views.open_status(StatusView::new(rep2));
    app2.views.status_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Enter), &mut app2, 24);
    assert!(
        app2.views.diff().unwrap().excludes_unmerged(),
        "StatusView Unstaged header must set excludes_unmerged = true"
    );
    // Switch to MainView and open "Unstaged changes" -> MUST get excludes_unmerged = false!
    handle_event(&key(KeyCode::Char('m')), &mut app2, 24);
    app2.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Enter), &mut app2, 24);
    assert!(
        !app2.views.diff().unwrap().excludes_unmerged(),
        "MainView Unstaged changes must NOT receive poisoned excludes_unmerged = true from cache"
    );

    // 3. P0-6 & P1-4: Action::Refresh reloads new external commits, branch checkout, Reflog,
    //    worktree Blob, and `:goto <annotated-tag>` updates split `Main | Diff` even from Diff!
    run(&["reset", "--hard", "HEAD"]);
    let mut app3 = AppState::with_engine_and_config(Some(eng.clone()), None);
    app3.config.active_rev_args = Some(tigrs_git::ParsedRevArgs::default());
    let mut mv3 = MainView::new("main".to_string());
    mv3.set_finished();
    app3.views.open_main(mv3);
    app3.reload_history_sync();
    assert_eq!(app3.views.main().unwrap().commit_count(), 1);

    // Create a new commit on a new branch `feature` externally.
    run(&["checkout", "-b", "feature"]);
    std::fs::write(rp.join("a.txt"), "feature_commit\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "second commit on feature"]);
    let _ = execute_action(&mut app3, &Action::Refresh, 24);
    assert_eq!(
        app3.views.main().unwrap().commit_count(),
        2,
        "Action::Refresh must reload newly added commits into MainView"
    );
    assert_eq!(
        app3.views.main().unwrap().branch_name(),
        "feature",
        "Action::Refresh must update MainView branch_name after git checkout"
    );

    // Open split `Main | Diff` on HEAD (commit 2 at row 0), focus Diff, run `:goto v1.0` (annotated tag!).
    let c1 = eng.resolve_commit("v1.0").unwrap();
    app3.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Enter), &mut app3, 24);
    assert_eq!(app3.active_view(), Some(ViewKind::Diff));
    assert_ne!(app3.views.diff().unwrap().commit_id(), c1);
    commands::execute_parsed_command(
        &mut app3,
        crate::prompt::ParsedCommand::Goto("v1.0".to_string()),
        24,
    );
    assert_eq!(
        app3.views.diff().unwrap().commit_id(),
        c1,
        ":goto <annotated-tag> from focused Diff pane must resolve tag AND sync split DiffView"
    );

    // Worktree BlobView refresh reloads updated disk content.
    std::fs::write(rp.join("a.txt"), "BLOB_BEFORE_REFRESH\n").unwrap();
    let blob_before = Arc::new(eng.read_worktree_blob("a.txt").unwrap());
    app3.views.open_blob(
        BlobView::new_with_options(c1, blob_before, &app3.config.options)
            .with_worktree_backed(true),
    );
    std::fs::write(rp.join("a.txt"), "BLOB_AFTER_REFRESH\n").unwrap();
    let _ = execute_action(&mut app3, &Action::Refresh, 24);
    assert!(
        app3.views
            .blob()
            .unwrap()
            .raw_lines()
            .get(0)
            .is_some_and(|l| l.contains("BLOB_AFTER_REFRESH")),
        "Action::Refresh on worktree-backed BlobView must reload from disk"
    );

    // 4. P1-8: Pressing `s` in a bare repository surfaces an error message.
    let bare_dir = tempfile::TempDir::new().unwrap();
    let out_bare = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "--bare"])
        .current_dir(bare_dir.path())
        .output()
        .expect("git init bare");
    assert!(out_bare.status.success());
    let bare_eng = GitEngine::open(Some(bare_dir.path())).unwrap();
    let mut bare_app = AppState::with_engine_and_config(Some(bare_eng), None);
    bare_app.views.open_main(MainView::new("HEAD".to_string()));
    handle_event(&key(KeyCode::Char('s')), &mut bare_app, 24);
    assert!(
        bare_app
            .ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Status failed")),
        "pressing `s` in bare repo must report status error, got: {:?}",
        bare_app.ui.status_message
    );
}

#[test]
fn test_round15_ui_p0_and_p1_regressions() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tigrs Tester"]);
    run(&["config", "user.email", "tester@example.com"]);
    std::fs::write(rp.join("a.txt"), "line1\nline2\n").unwrap();
    std::fs::write(rp.join("b.txt"), "beta1\nbeta2\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial"]);
    run(&["branch", "topic"]);
    std::fs::write(rp.join("a.txt"), "stashed\n").unwrap();
    run(&["stash", "push", "-m", "s1"]);
    std::fs::write(rp.join("a.txt"), "stashed2\n").unwrap();
    run(&["stash", "push", "-m", "s2"]);

    let eng = GitEngine::open(Some(rp)).unwrap();
    let c1 = eng.resolve_commit("HEAD").unwrap();
    let c1_diff = eng.compute_commit_diff(c1).unwrap();

    // 1. UI P0-1: Forced refresh during async Main reload (`is_loading() == true`) must NOT destroy
    //    split `DiffView`; once finished with 0 commits, forced refresh clears stale `DiffView`.
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut mv = MainView::new("main".to_string());
    mv.clear_for_reload();
    assert!(mv.is_loading());
    app.views.open_main(mv);
    app.open_diff_view(app.create_diff_view(Arc::clone(&c1_diff)), false);
    assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
    dispatch::refresh_diff_for_main_selection_with_force(&mut app, true);
    assert!(
        app.views.diff().is_some(),
        "DiffView must survive forced refresh while MainView is reloading"
    );
    app.views.main_mut().unwrap().set_finished();
    dispatch::refresh_diff_for_main_selection_with_force(&mut app, true);
    assert!(
        app.views.diff().is_none(),
        "DiffView must clear once MainView finishes with 0 commits"
    );

    // 2. UI P0-2: Emptied sole-view DiffView (`files == []`) must NOT vacuously run whole-file `!` or `u`.
    std::fs::write(rp.join("a.txt"), "UNSTAGED_EDIT_KEEP_ME\n").unwrap();
    let mut sole_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (_cs, tok) = CancellationToken::new();
    let report = eng.load_status(&tok).unwrap();
    let unstaged_a = report
        .unstaged
        .iter()
        .find(|i| i.path == "a.txt")
        .unwrap()
        .clone();
    let mut empty_diff = (*c1_diff).clone();
    empty_diff.files.clear();
    let sole_dv = sole_app.create_status_diff_view(empty_diff, unstaged_a);
    sole_app.views.open_diff(sole_dv);
    assert_eq!(sole_app.views.stack_len(), 1);
    let _ = execute_action(&mut sole_app, &Action::StatusRevert, 24);
    assert_eq!(
        std::fs::read_to_string(rp.join("a.txt")).unwrap(),
        "UNSTAGED_EDIT_KEEP_ME\n",
        "emptied sole-view DiffView must NOT revert file on `!`"
    );
    let _ = execute_action(&mut sole_app, &Action::StatusUpdate, 24);
    let report_after = eng.load_status(&tok).unwrap();
    assert!(
        report_after.staged.is_empty(),
        "emptied sole-view DiffView must NOT stage file on `u`"
    );

    // 3. UI P0-3: Mode-only change (0 hunks, `old_mode != new_mode`) keeps DiffView open after staging.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        run(&["checkout", "--", "a.txt"]);
        let mut perms = std::fs::metadata(rp.join("a.txt")).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(rp.join("a.txt"), perms).unwrap();
        std::fs::write(rp.join("a.txt"), "line1\nline2\nadded_hunk\n").unwrap();

        let mut mode_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let rep_mode = eng.load_status(&tok).unwrap();
        let mode_item = rep_mode
            .unstaged
            .iter()
            .find(|i| i.path == "a.txt")
            .unwrap()
            .clone();
        mode_app.views.open_status(StatusView::new(rep_mode));
        let mode_diff = eng.compute_status_item_diff(&mode_item).unwrap();
        mode_app.open_diff_view(mode_app.create_status_diff_view(mode_diff, mode_item), true);
        // Move to first hunk and stage ONLY the hunk — mode change still remains in unstaged diff!
        let _ = execute_action(&mut mode_app, &Action::NextHunk, 24);
        let _ = execute_action(&mut mode_app, &Action::StatusUpdate, 24);
        assert!(
            mode_app.views.diff().is_some(),
            "DiffView must remain open when a 0-hunk mode change still remains after staging the last hunk"
        );
        run(&["reset", "--hard", "HEAD"]);
    }

    // 4. UI P0-4: `refresh_after_editor` from GrepView reloads visible/buried worktree-backed BlobView.
    std::fs::write(rp.join("a.txt"), "BEFORE_EDITOR_EDIT\n").unwrap();
    let mut ed_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let grep_matches = eng.grep("BEFORE_EDITOR_EDIT").unwrap();
    ed_app.views.open_grep(GrepView::new(
        "BEFORE_EDITOR_EDIT".to_string(),
        grep_matches,
    ));
    let wt_blob = Arc::new(eng.read_worktree_blob("a.txt").unwrap());
    ed_app.views.open_blob(
        BlobView::new_with_options(c1, wt_blob, &ed_app.config.options).with_worktree_backed(true),
    );
    // Focus GrepView in the `Grep | Blob` split (`Tab`).
    ed_app.views.cycle_next();
    assert_eq!(ed_app.active_view(), Some(ViewKind::Grep));
    std::fs::write(rp.join("a.txt"), "BEFORE_EDITOR_EDIT AFTER_EDITOR_EDIT\n").unwrap();
    refresh_after_editor(&mut ed_app, (100, 30));
    assert!(
        ed_app
            .views
            .blob()
            .unwrap()
            .raw_lines()
            .get(0)
            .is_some_and(|l| l.contains("AFTER_EDITOR_EDIT")),
        "refresh_after_editor from non-Blob active view must reload open worktree BlobView"
    );
    run(&["checkout", "--", "a.txt"]);

    // 5. UI P0-5: `toggle_option("read-only")` refreshes open DiffView and clears `changes_diff_cache`
    //    when `diff_formatter` is set.
    let mut ro_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    ro_app.config.options.diff_formatter = "cat".to_string();
    ro_app
        .views
        .open_diff(ro_app.create_diff_view(Arc::clone(&c1_diff)));
    assert!(
        ro_app.views.diff().unwrap().is_external_formatter(),
        "formatter should be active while writable"
    );
    ro_app.tasks.changes_diff_cache.put(
        (ChangesKind::Unstaged, eng.generation()),
        (
            Arc::clone(&c1_diff),
            ro_app.create_diff_view(Arc::clone(&c1_diff)),
        ),
    );
    ro_app.toggle_option("read-only");
    assert!(ro_app.config.options.read_only);
    assert!(
        !ro_app.views.diff().unwrap().is_external_formatter(),
        ":toggle read-only must disable external diff_formatter on open DiffView"
    );
    assert!(
        ro_app.tasks.changes_diff_cache.is_empty(),
        ":toggle read-only must invalidate changes_diff_cache"
    );
    // Restore writable mode on the shared GitEngine handle for subsequent subtests.
    ro_app.toggle_option("read-only");
    assert!(!ro_app.config.options.read_only);
    assert!(ro_app.views.diff().unwrap().is_external_formatter());

    // 6. UI P1-1: `Action::parse` accepts `<`, `+`, and `>` run-command flag prefixes.
    for (raw, expected_flag) in [
        ("+!echo hello", crate::keymap::RunFlags::ECHO),
        ("<!echo bye", crate::keymap::RunFlags::EXIT),
        (">!echo fast", crate::keymap::RunFlags::QUICK),
    ] {
        match Action::parse(raw).unwrap_or_else(|e| panic!("Action::parse({raw:?}) failed: {e}")) {
            Action::Run(cmd) => {
                assert!(cmd.flags.contains(expected_flag), "missing flag for {raw}");
                assert!(cmd.command.starts_with("echo "));
            }
            other => panic!("expected Action::Run for {raw:?}, got {other:?}"),
        }
    }

    // 7. UI P1-2: `RunFlags::ECHO` (`:+...`) refreshes views while preserving echoed output.
    let mut echo_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    echo_app.config.active_rev_args = Some(tigrs_git::ParsedRevArgs::default());
    let mut echo_mv = MainView::new("main".to_string());
    echo_mv.set_finished();
    echo_app.views.open_main(echo_mv);
    echo_app.reload_history_sync();
    assert_eq!(echo_app.views.main().unwrap().commit_count(), 1);
    let echo_action =
        Action::parse("+!git commit --allow-empty -m echo_commit && echo ECHO_OK").unwrap();
    let _ = execute_action(&mut echo_app, &echo_action, 24);
    assert_eq!(
        echo_app.views.main().unwrap().commit_count(),
        2,
        "RunFlags::ECHO command must reload repository history after running; status_message={:?}",
        echo_app.ui.status_message
    );
    assert!(
        echo_app
            .ui
            .status_message
            .as_deref()
            .is_some_and(|m| !m.is_empty()),
        "RunFlags::ECHO command must preserve its echoed stdout status message"
    );

    // 8. UI P1-4: Action::Refresh preserves cursor in RefsView and StashView.
    let mut cur_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut refs_view = RefsView::new(eng.list_refs().unwrap());
    refs_view.set_cursor(1, 24);
    assert_eq!(refs_view.cursor(), 1);
    cur_app.views.open_refs(refs_view);
    let _ = execute_action(&mut cur_app, &Action::Refresh, 24);
    assert_eq!(
        cur_app.views.refs().unwrap().cursor(),
        1,
        "Action::Refresh must preserve RefsView cursor"
    );
    let mut stash_view = StashView::new(eng.list_stashes().unwrap());
    stash_view.set_cursor(1, 24);
    assert_eq!(stash_view.cursor(), 1);
    cur_app.views.open_stash(stash_view);
    let _ = execute_action(&mut cur_app, &Action::Refresh, 24);
    assert_eq!(
        cur_app.views.stash().unwrap().cursor(),
        1,
        "Action::Refresh must preserve StashView cursor"
    );

    // 9. UI P1-5: `toggle_maximized` returns `None` on non-split `[Main, Status]` and
    //    preserves buried `[Main, Diff]` maximization when `O` is pressed on `Help`.
    let mut max_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    max_app.views.open_main(MainView::new("main".to_string()));
    max_app
        .views
        .open_status(StatusView::new(eng.load_status(&tok).unwrap()));
    assert_eq!(max_app.split_views(), None);
    assert_eq!(max_app.views.toggle_maximized(), None);
    assert!(!max_app.views.is_maximized());

    max_app.pop_active_view();
    max_app.open_diff_view(max_app.create_diff_view(Arc::clone(&c1_diff)), false);
    assert_eq!(max_app.views.toggle_maximized(), Some(true));
    max_app.views.open_help(HelpView::new());
    assert_eq!(max_app.views.toggle_maximized(), None);
    assert!(
        max_app.views.is_maximized(),
        "pressing O on Help over maximized split must not clobber buried split maximization"
    );

    // 10. UI P1-7: `on_watcher_event` clears stale `"Refreshing..."` status notice.
    let mut watch_app = AppState::with_engine_and_config(Some(eng), None);
    let cat = crate::i18n::catalog(watch_app.config.options.locale());
    watch_app.ui.status_message = Some(cat.notices.refreshing.to_string());
    let mut debounce = Debounce::new(std::time::Duration::from_millis(50));
    on_watcher_event(&mut watch_app, None, &mut debounce);
    assert_eq!(
        watch_app.ui.status_message, None,
        "on_watcher_event must clear stale Refreshing... notice when cancelling refresh_task"
    );
}

#[test]
fn test_round16_unmerged_diff_and_ui_p1_regressions() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tigrs Tester"]);
    run(&["config", "user.email", "tester@example.com"]);
    std::fs::write(rp.join("conflict.txt"), "line1\nBASE\nline3\n").unwrap();
    std::fs::write(rp.join("blame.txt"), "alpha\nbeta\n").unwrap();
    std::fs::write(rp.join("no_nl.txt"), "old_line_no_nl").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "base"]);

    run(&["checkout", "-b", "theirs"]);
    std::fs::write(rp.join("conflict.txt"), "line1\nTHEIRS\nline3\n").unwrap();
    run(&["add", "conflict.txt"]);
    run(&["commit", "-m", "theirs edit"]);

    run(&["checkout", "main"]);
    std::fs::write(rp.join("conflict.txt"), "line1\nOURS\nline3\n").unwrap();
    std::fs::write(rp.join("blame.txt"), "alpha\nbeta_v2\n").unwrap();
    std::fs::write(rp.join("no_nl.txt"), "new_line_no_nl").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "ours edit"]);

    // 1. UI P0-1: Real merge conflict resolved to `ours` (`count(" +") == count(" -") == 1`):
    //    `!` in DiffView must NOT silently corrupt the worktree file to `THEIRS`;
    //    `1` must refuse line-level staging; `u` must cleanly stage the resolved file!
    let merge_out = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["merge", "theirs"])
        .current_dir(rp)
        .output()
        .expect("git merge");
    assert!(
        !merge_out.status.success(),
        "expected merge conflict on conflict.txt"
    );
    // Resolve conflict in worktree to keep OURS (`diff --cc` has ` +OURS` and ` -THEIRS`).
    std::fs::write(rp.join("conflict.txt"), "line1\nOURS\nline3\n").unwrap();

    let eng = GitEngine::open(Some(rp)).unwrap();
    let (_cs, tok) = CancellationToken::new();
    let report = eng.load_status(&tok).unwrap();
    let unmerged_item = report
        .unmerged
        .iter()
        .find(|i| i.path == "conflict.txt")
        .expect("conflict.txt must be Unmerged")
        .clone();
    let unmerged_diff = eng.compute_status_item_diff(&unmerged_item).unwrap();

    let mut conflict_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    conflict_app.views.open_status(StatusView::new(report));
    conflict_app.open_diff_view(
        conflict_app.create_status_diff_view(unmerged_diff, unmerged_item),
        true,
    );
    let _ = execute_action(&mut conflict_app, &Action::NextHunk, 24);
    let cat = crate::i18n::catalog(conflict_app.config.options.locale());

    // `!` must block and leave resolved working-tree content completely untouched!
    let _ = execute_action(&mut conflict_app, &Action::StatusRevert, 24);
    assert_eq!(
        conflict_app.ui.status_message.as_deref(),
        Some(cat.notices.revert_unmerged_blocked),
        "reverting Unmerged in DiffView must display revert_unmerged_blocked"
    );
    assert_eq!(
        std::fs::read_to_string(rp.join("conflict.txt")).unwrap(),
        "line1\nOURS\nline3\n",
        "live worktree resolution must NOT be corrupted by `!` on diff --cc"
    );

    // `1` must refuse line-level staging cleanly.
    let _ = execute_action(&mut conflict_app, &Action::StageUpdateLine, 24);
    assert_eq!(
        conflict_app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_unmerged_blocked)
    );

    // `u` must stage the resolved file cleanly (moving it out of unmerged).
    let _ = execute_action(&mut conflict_app, &Action::StatusUpdate, 24);
    let report_after = eng.load_status(&tok).unwrap();
    assert!(
        report_after.unmerged.is_empty(),
        "pressing `u` on Unmerged in DiffView must resolve/stage the conflict"
    );
    run(&["merge", "--abort"]);

    // 2. UI P1-4: Pressing `Enter` on `\ No newline at end of file` must NOT fold the file.
    let head_oid = eng.resolve_commit("HEAD").unwrap();
    let head_diff = eng.compute_commit_diff(head_oid).unwrap();
    let nl_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut nl_dv = nl_app.create_diff_view(Arc::clone(&head_diff));
    let no_nl_idx = nl_dv
        .document_arc()
        .rows
        .iter()
        .position(|r| {
            r.left
                .as_ref()
                .is_some_and(|c| c.text.starts_with("\\ No newline"))
        })
        .expect("head commit diff should contain a No newline row for no_nl.txt");
    nl_dv.set_cursor(no_nl_idx, 24);
    let before_lines = nl_dv.line_count();
    let enter_msg = nl_dv.handle_enter(&nl_app.config.options, None, 24);
    assert_eq!(
        enter_msg, None,
        "Enter on \\ No newline row must NOT toggle file fold"
    );
    assert_eq!(
        nl_dv.line_count(),
        before_lines,
        "line count must remain unchanged after Enter on \\ No newline"
    );

    // 3. UI P1-2: `Main | Diff` open on HEAD stays anchored on HEAD when dirty worktree changes appear,
    //    and `on_changes_result_with_gen` must NOT hijack a maximized commit DiffView.
    let mut pin_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut pin_mv = MainView::new("main".to_string());
    let spec = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec, Some(10), tok.clone())
        .unwrap()
    {
        pin_mv.append_commits(b.unwrap());
    }
    pin_mv.set_finished();
    pin_app.views.open_main(pin_mv);
    pin_app.open_diff_view(pin_app.create_diff_view(Arc::clone(&head_diff)), true);
    assert_eq!(pin_app.views.main().unwrap().cursor(), 0);
    assert_eq!(pin_app.views.diff().unwrap().commit_id(), head_oid);

    std::fs::write(rp.join("blame.txt"), "dirty_for_watcher\n").unwrap();
    let dirty_rep = eng.load_status(&tok).unwrap();
    let _ = on_changes_result_with_gen(&mut pin_app, dirty_rep, Some(eng.generation()), 100, 30);
    assert_eq!(
        pin_app.views.main().unwrap().selected_commit_id(),
        Some(head_oid),
        "MainView must keep selection anchored on HEAD when Diff is open"
    );
    assert_eq!(
        pin_app.views.diff().unwrap().commit_id(),
        head_oid,
        "maximized commit DiffView must NOT be hijacked by background changes scan"
    );
    run(&["checkout", "--", "blame.txt"]);

    // 4. UI P1-3: BlameView history survives `Action::Refresh` (sync & async) and `refresh_after_editor`,
    //    and stale async Refresh payloads for a different Blame/Blob target are ignored.
    let mut bl_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let blame_head = eng.blame_file(head_oid, "blame.txt").unwrap();
    let parent_oid = eng.resolve_commit("HEAD~1").unwrap();
    let mut bv = BlameView::from_result_with_options(blame_head, &bl_app.config.options);
    bv.set_cursor(1, 24);
    bl_app.views.open_blame(bv);
    // Press `,` (`Parent`) to push blame history and navigate to `parent_oid`.
    let _ = execute_action(&mut bl_app, &Action::Parent, 24);
    assert_eq!(bl_app.views.blame().unwrap().commit_oid(), parent_oid);

    let _ = execute_action(&mut bl_app, &Action::Refresh, 24);
    refresh_after_editor(&mut bl_app, (100, 30));
    // Stale async refresh for `head_oid` must NOT overwrite `parent_oid`!
    let (rtx, _rrx) = crossbeam_channel::bounded(2);
    bl_app.tasks.refresh_task.tx = Some(rtx);
    let (req_id, _t, _) = bl_app.tasks.refresh_task.begin_request();
    let _ = on_refresh_result(
        &mut bl_app,
        RefreshWorkerResponse {
            request_id: req_id,
            generation: eng.generation(),
            payload: RefreshWorkerPayload::Blame {
                commit_oid: head_oid,
                path: "blame.txt".to_string(),
                result: Ok(eng.blame_file(head_oid, "blame.txt").unwrap()),
                status_report: None,
                visible_height: 24,
            },
        },
    );
    assert_eq!(
        bl_app.views.blame().unwrap().commit_oid(),
        parent_oid,
        "stale async Blame refresh must not overwrite navigated BlameView"
    );
    // Pressing `<` (`Back`) must still pop back to `head_oid` (history preserved!).
    let _ = execute_action(&mut bl_app, &Action::Back, 24);
    assert_eq!(
        bl_app.views.blame().unwrap().commit_oid(),
        head_oid,
        "BlameView history stack must survive Action::Refresh and refresh_after_editor"
    );

    // 5. UI P1-5: `Action::Refresh` on GrepView re-runs grep and updates live matches.
    std::fs::write(rp.join("grep_target.txt"), "NEEDLE_R16_ALPHA\n").unwrap();
    run(&["add", "grep_target.txt"]);
    let mut gr_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let m1 = eng.grep("NEEDLE_R16").unwrap();
    assert_eq!(m1.len(), 1);
    gr_app
        .views
        .open_grep(GrepView::new("NEEDLE_R16".to_string(), m1));
    std::fs::write(
        rp.join("grep_target.txt"),
        "NEEDLE_R16_ALPHA\nNEEDLE_R16_BETA\n",
    )
    .unwrap();
    let _ = execute_action(&mut gr_app, &Action::Refresh, 24);
    assert_eq!(
        gr_app.views.grep().unwrap().line_count(),
        2,
        "Action::Refresh on GrepView must re-run grep and pick up new matches"
    );

    // 6. UI P1-6: Refreshing a BlobView opened on a staged index-only file reloads the updated index blob.
    let mut idx_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    std::fs::write(rp.join("index_only.txt"), "INDEX_V1\n").unwrap();
    run(&["add", "index_only.txt"]);
    let st_rep = eng.load_status(&tok).unwrap();
    let mut sv = StatusView::new(st_rep);
    assert!(sv.select_item(
        tigrs_git::StatusSection::Staged,
        std::ffi::OsStr::new("index_only.txt"),
        24
    ));
    idx_app.views.open_status(sv);
    let _ = execute_action(&mut idx_app, &Action::OpenView(ViewKind::Blob), 24);
    assert_eq!(idx_app.active_view(), Some(ViewKind::Blob));
    assert_eq!(
        idx_app.views.blob().unwrap().source(),
        crate::view::BlobSource::IndexStaged
    );
    assert_eq!(
        idx_app.views.blob().unwrap().raw_lines().get(0),
        Some("INDEX_V1")
    );
    // Update & re-stage the file, then press `R` -> must show `INDEX_V2`, not fail looking up `HEAD:index_only.txt`!
    std::fs::write(rp.join("index_only.txt"), "INDEX_V2\n").unwrap();
    run(&["add", "index_only.txt"]);
    let _ = execute_action(&mut idx_app, &Action::Refresh, 24);
    assert_eq!(
        idx_app.views.blob().unwrap().raw_lines().get(0),
        Some("INDEX_V2"),
        "Action::Refresh on staged BlobView must reload updated index blob"
    );

    // 7. UI P1-1: `on_log_batch` restores `pending_reload_log_commit` and preserves maximized focused DiffView.
    let mut log_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (ltx, _lrx) = crossbeam_channel::bounded(4);
    log_app.tasks.log_task.tx = Some(ltx);
    let (log_req_id, _ltok, _) = log_app.tasks.log_task.begin_request();
    let parent_diff = eng.compute_commit_diff(parent_oid).unwrap();
    log_app.views.open_log(LogView::new("main".to_string()));
    log_app.open_diff_view(log_app.create_diff_view(Arc::clone(&parent_diff)), true);
    log_app.tasks.pending_reload_log_commit = Some(parent_oid);
    let _ = on_log_batch(
        &mut log_app,
        LogWorkerResponse {
            request_id: log_req_id,
            diffs: vec![
                (Arc::clone(&head_diff), None),
                (Arc::clone(&parent_diff), None),
            ],
            is_final: true,
        },
    );
    assert_eq!(
        log_app.views.log().unwrap().selected_commit_id(),
        Some(parent_oid),
        "on_log_batch must restore pending_reload_log_commit selection"
    );
    assert_eq!(
        log_app.views.diff().unwrap().commit_id(),
        parent_oid,
        "maximized focused DiffView must remain on parent_oid across log reload"
    );
}

#[test]
fn test_round17_ui_p1_regressions() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tigrs Tester"]);
    run(&["config", "user.email", "tester@example.com"]);
    std::fs::write(rp.join("a.txt"), "R17_MATCH_LINE\nline2\n").unwrap();
    std::fs::write(rp.join("b.txt"), "b1\nb2\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "c1"]);
    std::fs::write(rp.join("a.txt"), "R17_MATCH_LINE\nline2_v2\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "c2"]);

    let eng = GitEngine::open(Some(rp)).unwrap();
    let head_oid = eng.resolve_commit("HEAD").unwrap();
    let parent_oid = eng.resolve_commit("HEAD~1").unwrap();
    let head_diff = eng.compute_commit_diff(head_oid).unwrap();
    let (_cs, tok) = CancellationToken::new();

    // 1. UI P1-1: `MainView::set_changes_preserving_selection` keeps `scroll_offset <= cursor`.
    let mut mv = MainView::new("main".to_string());
    let spec = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec, Some(10), tok.clone())
        .unwrap()
    {
        mv.append_commits(b.unwrap());
    }
    mv.set_finished();
    mv.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);
    assert_eq!(mv.cursor(), 0);
    assert_eq!(mv.scroll_offset(), 0);
    // Append Staged after Unstaged with `pin_top = false` (split Main|Diff): cursor stays 0, scroll must stay 0!
    mv.set_changes_preserving_selection(
        vec![
            ChangesRow::new(ChangesKind::Unstaged, 1),
            ChangesRow::new(ChangesKind::Staged, 1),
        ],
        false,
    );
    assert_eq!(mv.cursor(), 0);
    assert!(
        mv.scroll_offset() <= mv.cursor(),
        "scroll_offset ({}) must never exceed cursor ({})",
        mv.scroll_offset(),
        mv.cursor()
    );

    // 2. UI P1-2: `Grep | Blob` split reloads worktree `BlobView` on `R` and clears when 0 matches remain,
    //    and `refresh_after_editor` refreshes `GrepView` + split `BlobView`.
    let mut g_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let gm = eng.grep("R17_MATCH_LINE").unwrap();
    assert_eq!(gm.len(), 1);
    g_app.views.open_grep(GrepView::new("R17_MATCH_LINE", gm));
    handle_event(&key(KeyCode::Enter), &mut g_app, 24);
    assert_eq!(g_app.split_views(), Some((ViewKind::Grep, ViewKind::Blob)));
    g_app.views.cycle_next(); // Focus Grep
    assert_eq!(g_app.active_view(), Some(ViewKind::Grep));

    std::fs::write(rp.join("a.txt"), "R17_MATCH_LINE_UPDATED\nline2_v2\n").unwrap();
    let _ = execute_action(&mut g_app, &Action::Refresh, 24);
    assert!(
        g_app
            .views
            .blob()
            .unwrap()
            .raw_lines()
            .get(0)
            .is_some_and(|l| l.contains("R17_MATCH_LINE_UPDATED")),
        "R in Grep | Blob split must reload worktree BlobView from disk"
    );

    // Removing the match and returning from editor must update GrepView to 0 matches and clear stale BlobView.
    std::fs::write(rp.join("a.txt"), "NO_LONGER_MATCHING\n").unwrap();
    refresh_after_editor(&mut g_app, (100, 30));
    assert_eq!(g_app.views.grep().unwrap().line_count(), 0);
    assert!(
        g_app.views.blob().is_none(),
        "refresh_after_editor must clear stale split BlobView when GrepView has 0 matches"
    );
    run(&["checkout", "--", "a.txt"]);

    // 3. UI P1-3: `on_log_batch` EOF with 0 commits clears stale split `DiffView`, and toggling
    //    `show-changes` re-syncs split `Main | Diff` away from the hidden synthetic section.
    let mut log_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (ltx, _lrx) = crossbeam_channel::bounded(4);
    log_app.tasks.log_task.tx = Some(ltx);
    let (lreq, _ltok, _) = log_app.tasks.log_task.begin_request();
    log_app
        .views
        .open_log(LogView::new("main..main".to_string()));
    log_app.open_diff_view(log_app.create_diff_view(Arc::clone(&head_diff)), false);
    assert_eq!(log_app.split_views(), Some((ViewKind::Log, ViewKind::Diff)));
    let _ = on_log_batch(
        &mut log_app,
        LogWorkerResponse {
            request_id: lreq,
            diffs: Vec::new(),
            is_final: true,
        },
    );
    assert!(
        log_app.views.diff().is_none(),
        "on_log_batch final empty reload must clear stale split DiffView"
    );

    std::fs::write(rp.join("a.txt"), "DIRTY_FOR_TOGGLE\n").unwrap();
    let mut sc_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut sc_mv = MainView::new("main".to_string());
    let spec2 = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec2, Some(10), tok.clone())
        .unwrap()
    {
        sc_mv.append_commits(b.unwrap());
    }
    sc_mv.set_finished();
    sc_app.views.open_main(sc_mv);
    sc_app.set_changes_report(eng.load_status(&tok).unwrap());
    let _ = sc_app.apply_changes_rows();
    sc_app.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Enter), &mut sc_app, 24);
    assert!(sc_app.views.diff().unwrap().diff().synthetic_kind.is_some());
    sc_app.views.cycle_next(); // Focus Main
    sc_app.toggle_option("show-changes");
    assert_eq!(
        sc_app.views.diff().unwrap().diff().synthetic_kind,
        None,
        "toggling show-changes off must re-sync split DiffView away from hidden changes row"
    );
    assert_eq!(sc_app.views.diff().unwrap().commit_id(), head_oid);
    run(&["checkout", "--", "a.txt"]);

    // 4. UI P1-4: Explicit navigation clears `pending_reload_main_selection` & `pending_reload_log_commit`.
    let mut nav_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    nav_app.views.open_main(mv);
    nav_app.tasks.pending_reload_main_selection = Some((None, Some(parent_oid)));
    dispatch::dispatch_nav_motion_for_view(
        &mut nav_app,
        ViewKind::Main,
        dispatch::NavMotion::Down(1),
        24,
    );
    assert_eq!(nav_app.tasks.pending_reload_main_selection, None);

    nav_app.views.open_log(LogView::new("main".to_string()));
    nav_app.tasks.pending_reload_log_commit = Some(parent_oid);
    dispatch::dispatch_nav_motion_for_view(
        &mut nav_app,
        ViewKind::Log,
        dispatch::NavMotion::Down(1),
        24,
    );
    assert_eq!(nav_app.tasks.pending_reload_log_commit, None);

    // 5. UI P1-5: Narrow `SideBySide` DiffView downgraded to Unified via `effective_diff_options()`
    //    still renders the `[unified layout: ...]` status-bar badge.
    let mut sbs_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    sbs_app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
    sbs_app.config.options.side_by_side_min_width = 100;
    sbs_app.ui.last_terminal_size = Some((70, 24));
    let sbs_dv = sbs_app.create_diff_view(Arc::clone(&head_diff));
    assert!(!sbs_dv.is_side_by_side_document());
    sbs_app.views.open_diff(sbs_dv);
    let mut out = Vec::new();
    render_active(&sbs_app, &mut out, 70, 24).unwrap();
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        rendered.contains("[unified layout:"),
        "narrow SideBySide DiffView must show [unified layout: ...] badge even after primary doc downgrade"
    );

    // 6. UI P1-6: `DiffView` for `StatusSection::Unmerged` renders `"u: stage"`, NOT `"u: stage hunk"`.
    let unmerged_item =
        tigrs_git::StatusItem::new('U', tigrs_git::StatusSection::Unmerged, "a.txt", None);
    let mut um_app = AppState::with_engine_and_config(Some(eng), None);
    um_app
        .views
        .open_diff(um_app.create_status_diff_view((*head_diff).clone(), unmerged_item));
    let mut um_out = Vec::new();
    render_active(&um_app, &mut um_out, 120, 24).unwrap();
    let um_rendered = String::from_utf8_lossy(&um_out);
    assert!(
        um_rendered.contains("u: stage") && !um_rendered.contains("u: stage hunk"),
        "Unmerged DiffView status bar must show 'u: stage', not 'u: stage hunk'"
    );
}

#[test]
fn test_round18_ui_p0_and_p1_regressions() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nline2\nline3\n").unwrap();
    std::fs::write(rp.join("b.txt"), "BETA_TWO\nline2\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "c1"]);
    std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nline2_v2\nline3\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "c2"]);

    let eng = GitEngine::open(Some(rp)).unwrap();
    let head_oid = eng.resolve_commit("HEAD").unwrap();
    let parent_oid = eng.resolve_commit("HEAD~1").unwrap();
    let head_diff = eng.compute_commit_diff(head_oid).unwrap();
    let (_cs, tok) = CancellationToken::new();

    // 1. UI P0-1: Stage DiffView (`status_item.is_some()`) ignores `diff_formatter` so interactive
    //    `u`, `1`, `!`, `]`/`[` keep working, while commit diffs still use `diff_formatter`.
    #[cfg(unix)]
    {
        std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nline2_dirty\nline3\n").unwrap();
        let mut fmt_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        fmt_app.config.options.read_only = false;
        fmt_app.config.options.diff_formatter = "cat".to_string();

        let commit_dv = fmt_app.create_diff_view(Arc::clone(&head_diff));
        assert!(
            commit_dv.is_external_formatter(),
            "commit DiffView must still honor diff_formatter when configured"
        );

        let st = eng.load_status(&tok).unwrap();
        let unstaged_item = st
            .unstaged
            .iter()
            .find(|i| i.path == "a.txt")
            .unwrap()
            .clone();
        let item_diff = eng.compute_status_item_diff(&unstaged_item).unwrap();
        let stage_dv = fmt_app.create_status_diff_view(item_diff.clone(), unstaged_item.clone());
        assert!(
            !stage_dv.is_external_formatter(),
            "Stage DiffView (create_status_diff_view) must bypass diff_formatter"
        );

        let cancel_dv = DiffView::new_cancellable_with_caps_and_source(
            Arc::new(item_diff),
            Some(unstaged_item),
            &fmt_app.config.options,
            Some(&fmt_app.config.caps),
            crate::view::diff_view::DiffBlobSource::default(),
            &tok,
        )
        .unwrap();
        assert!(
            !cancel_dv.is_external_formatter(),
            "Stage DiffView (new_cancellable_with_caps_and_source) must bypass diff_formatter"
        );

        fmt_app.views.open_diff(stage_dv);
        fmt_app.refresh_diff_view();
        assert!(
            !fmt_app.views.diff().unwrap().is_external_formatter(),
            "refresh_diff_view must keep Stage DiffView on native DiffDocument"
        );
        // Move to hunk and stage it interactively with `u`.
        let _ = execute_action(&mut fmt_app, &Action::NextHunk, 24);
        assert!(
            fmt_app.views.diff().unwrap().selected_hunk().is_some(),
            "NextHunk must locate a structured hunk on Stage DiffView even when diff_formatter is set"
        );
        let _ = execute_action(&mut fmt_app, &Action::StatusUpdate, 24);
        let st_after = eng.load_status(&tok).unwrap();
        assert!(
            st_after.staged.iter().any(|i| i.path == "a.txt"),
            "interactive `u` must stage hunk even when diff_formatter is configured"
        );
        run(&["reset", "HEAD", "--", "a.txt"]);
        run(&["checkout", "--", "a.txt"]);
    }

    // 2. UI P1-1: `:grep` (sync & async `on_grep_result`) updates or clears an open `Grep | Blob` split.
    let mut g_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let m_alpha = eng.grep("ALPHA_ONE").unwrap();
    g_app.views.open_grep(GrepView::new("ALPHA_ONE", m_alpha));
    handle_event(&key(KeyCode::Enter), &mut g_app, 24);
    assert_eq!(g_app.split_views(), Some((ViewKind::Grep, ViewKind::Blob)));
    assert_eq!(g_app.views.blob().unwrap().path(), "a.txt");
    g_app.views.cycle_next(); // Focus Grep
    let _ = crate::app::commands::execute_parsed_command(
        &mut g_app,
        crate::ParsedCommand::Grep("BETA_TWO".to_string()),
        24,
    );
    assert_eq!(
        g_app.views.blob().unwrap().path(),
        "b.txt",
        "sync :grep must update open Grep | Blob split to new first match"
    );
    // Async `on_grep_result` returning 0 matches must clear the stale split BlobView.
    let (gtx, _grx) = crossbeam_channel::bounded(4);
    g_app.tasks.grep_task.tx = Some(gtx);
    let (greq, _gtok, _) = g_app.tasks.grep_task.begin_request();
    let _ = on_grep_result(
        &mut g_app,
        GrepWorkerResponse {
            pattern: "NO_SUCH_NEEDLE_R18".to_string(),
            request_id: greq,
            result: Ok(Vec::new()),
        },
    );
    assert!(
        g_app.views.blob().is_none(),
        "async on_grep_result with 0 matches must clear stale split BlobView"
    );

    // 3. UI P1-2: `:source` and `MenuAction::ResetAll` toggling `show_changes` re-sync `Main | Diff`.
    std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nDIRTY_R18\nline3\n").unwrap();
    let mut sc_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut sc_mv = MainView::new("main".to_string());
    let spec = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec, Some(10), tok.clone())
        .unwrap()
    {
        sc_mv.append_commits(b.unwrap());
    }
    sc_mv.set_finished();
    sc_app.views.open_main(sc_mv);
    sc_app.set_changes_report(eng.load_status(&tok).unwrap());
    let _ = sc_app.apply_changes_rows();
    sc_app.views.main_mut().unwrap().set_cursor(0, 24);
    handle_event(&key(KeyCode::Enter), &mut sc_app, 24);
    assert!(sc_app.views.diff().unwrap().diff().synthetic_kind.is_some());
    sc_app.views.cycle_next(); // Focus Main

    let cfg_file = rp.join("hide_changes.toml");
    std::fs::write(&cfg_file, "[view]\nshow_changes = false\n").unwrap();
    sc_app.source_config_from_toml(cfg_file.to_str().unwrap());
    assert!(
        !sc_app.config.options.show_changes,
        ":source must apply [view].show_changes = false"
    );
    assert_eq!(
        sc_app.views.diff().unwrap().diff().synthetic_kind,
        None,
        ":source with show_changes = false must re-sync Main | Diff to HEAD commit"
    );
    assert_eq!(sc_app.views.diff().unwrap().commit_id(), head_oid);

    // `ResetAll` restores `show_changes = true` and keeps `Main | Diff` synced.
    sc_app.apply_menu_action(crate::options::MenuAction::ResetAll);
    assert!(sc_app.config.options.show_changes);
    assert!(!sc_app.views.main().unwrap().changes().is_empty());
    assert_eq!(
        sc_app.views.main().unwrap().selected_commit_id(),
        Some(head_oid),
        "ResetAll in Main | Diff must keep MainView selection anchored to HEAD"
    );
    let _ = std::fs::remove_file(&cfg_file);
    run(&["checkout", "--", "a.txt"]);

    // 4. UI P1-3: `handle_view_log` clears `pending_reload_log_commit` on both fresh open and jump.
    let mut vl_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    vl_app.views.open_main(MainView::new("main".to_string()));
    vl_app.tasks.pending_reload_log_commit = Some(parent_oid);
    let _ = execute_action(&mut vl_app, &Action::OpenView(ViewKind::Log), 24);
    assert_eq!(
        vl_app.tasks.pending_reload_log_commit, None,
        "opening LogView via ViewLog must clear pending_reload_log_commit"
    );
    vl_app.push_view(ViewKind::Main);
    vl_app.tasks.pending_reload_log_commit = Some(parent_oid);
    let _ = execute_action(&mut vl_app, &Action::OpenView(ViewKind::Log), 24);
    assert_eq!(
        vl_app.tasks.pending_reload_log_commit, None,
        "re-focusing LogView via ViewLog must clear pending_reload_log_commit"
    );

    // 5. UI P1-4: DiffView-only handlers no-op when MainView is focused in a `Main | Diff` split.
    let mut nf_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut nf_mv = MainView::new("main".to_string());
    let spec_nf = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec_nf, Some(10), tok.clone())
        .unwrap()
    {
        nf_mv.append_commits(b.unwrap());
    }
    nf_mv.set_finished();
    nf_app.views.open_main(nf_mv);
    nf_app.open_diff_view(nf_app.create_diff_view(Arc::clone(&head_diff)), false);
    nf_app.views.cycle_next(); // Focus Main
    assert_eq!(nf_app.active_view(), Some(ViewKind::Main));
    let before_cursor = nf_app.views.diff().unwrap().cursor();
    let before_details = nf_app.views.diff().unwrap().is_showing_file_details();
    for act in [
        Action::NextHunk,
        Action::PrevHunk,
        Action::NextFile,
        Action::PrevFile,
        Action::ToggleFileFold,
        Action::FoldAllFiles,
        Action::UnfoldAllFiles,
        Action::ExpandHunkContext,
        Action::ShrinkHunkContext,
        Action::ToggleDiffFileDetails,
        Action::YankDiffText,
    ] {
        let _ = execute_action(&mut nf_app, &act, 24);
    }
    assert_eq!(nf_app.views.diff().unwrap().cursor(), before_cursor);
    assert_eq!(
        nf_app.views.diff().unwrap().is_showing_file_details(),
        before_details
    );
    assert!(nf_app.ui.pending_clipboard_yank.borrow().is_none());

    // 6. UI P1-5: `macro_context()` omits null OID on status diffs, populates `GrepView` file/lineno,
    //    and unborn `BlobView` returns `None` for `selected_commit_id()` and `selected_file_target().commit_id`.
    std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nMACRO_DIRTY\nline3\n").unwrap();
    let mut mc_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let st_mc = eng.load_status(&tok).unwrap();
    let item_mc = st_mc
        .unstaged
        .iter()
        .find(|i| i.path == "a.txt")
        .unwrap()
        .clone();
    let item_diff_mc = eng.compute_status_item_diff(&item_mc).unwrap();
    mc_app.views.open_status(StatusView::new(st_mc));
    mc_app.open_diff_view(mc_app.create_status_diff_view(item_diff_mc, item_mc), false);
    let ctx_status_diff = mc_app.macro_context();
    assert_ne!(
        ctx_status_diff.commit.as_deref(),
        Some("0000000000000000000000000000000000000000"),
        "macro_context() must never emit a 40-zero null OID for a StatusItem DiffView"
    );
    let mut grep_mc_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    grep_mc_app.views.open_grep(GrepView::new(
        "BETA_TWO",
        vec![GrepMatch {
            path: "b.txt".to_string(),
            raw_path: None,
            line_num: 7,
            content: "BETA_TWO".to_string(),
        }],
    ));
    let grep_ctx = grep_mc_app.macro_context();
    assert_eq!(grep_ctx.file.as_deref(), Some("b.txt"));
    assert_eq!(grep_ctx.lineno, Some(7));

    let null_oid = ObjectId::null(gix::hash::Kind::Sha1);
    let unborn_blob = BlobView::new(
        null_oid,
        Arc::new(tigrs_git::BlobContent {
            oid: null_oid,
            path: "unborn.txt".to_string(),
            size: 3,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec!["hi".to_string()]),
        }),
    );
    assert_eq!(crate::view::View::selected_commit_id(&unborn_blob), None);
    assert!(matches!(
        crate::view::View::selected_file_target(&unborn_blob),
        Some(crate::view::SelectedFileTarget::File {
            commit_id: None,
            ..
        })
    ));
    let mut unborn_app = AppState::with_engine_and_config(None, None);
    unborn_app.views.open_blob(unborn_blob);
    assert_eq!(unborn_app.macro_context().commit, None);
    run(&["checkout", "--", "a.txt"]);

    // 7. UI P1-6: Sync `Action::Refresh` on `Blob`, `Blame`, and `Reflog` reconciles buried
    //    `StatusView` and clears stale `DiffView`.
    for target_kind in [ViewKind::Blob, ViewKind::Blame, ViewKind::Reflog] {
        std::fs::write(rp.join("a.txt"), "ALPHA_ONE\nSYNC_REFRESH_DIRTY\nline3\n").unwrap();
        let mut r_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let st_r = eng.load_status(&tok).unwrap();
        let item_r = st_r
            .unstaged
            .iter()
            .find(|i| i.path == "a.txt")
            .unwrap()
            .clone();
        let diff_r = eng.compute_status_item_diff(&item_r).unwrap();
        r_app.views.open_status(StatusView::new(st_r));
        r_app.open_diff_view(r_app.create_status_diff_view(diff_r, item_r), false);
        match target_kind {
            ViewKind::Blob => {
                let b = eng.read_blob_at_commit_path(head_oid, "a.txt").unwrap();
                r_app.views.open_blob(BlobView::new(head_oid, b));
            }
            ViewKind::Blame => {
                let bl = eng.blame_file(head_oid, "a.txt").unwrap();
                r_app.views.open_blame(BlameView::from_result(bl));
            }
            ViewKind::Reflog => {
                let rl = eng.read_reflog("HEAD").unwrap();
                r_app
                    .views
                    .open_reflog(ReflogView::new("HEAD".to_string(), rl));
            }
            _ => unreachable!(),
        }
        // Clean the worktree externally and press sync `R` from Blob/Blame/Reflog.
        run(&["checkout", "--", "a.txt"]);
        let _ = execute_action(&mut r_app, &Action::Refresh, 24);
        assert!(
            r_app.views.diff().is_none(),
            "sync Action::Refresh on {target_kind:?} must clear stale buried StatusItem DiffView"
        );
        assert!(
            r_app.views.status().unwrap().report().unstaged.is_empty()
                && r_app.views.status().unwrap().selected_item().is_none(),
            "sync Action::Refresh on {target_kind:?} must refresh buried StatusView"
        );
    }
}

#[test]
fn test_round19_ui_p0_and_p1_regressions() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Alice"]);
    run(&["config", "user.email", "alice@example.com"]);
    std::fs::write(
        rp.join("repro.rs"),
        "let alpha_value = 100;\nlet beta_value = 200;\nlet gamma_value = 300;\n",
    )
    .unwrap();
    std::fs::write(rp.join("delete_me.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "c1"]);
    std::fs::write(rp.join("other.txt"), "second\n").unwrap();
    std::fs::remove_file(rp.join("delete_me.txt")).unwrap();
    run(&["add", "-A"]);
    run(&["commit", "-m", "c2"]);
    run(&["branch", "old-feature"]);
    run(&["tag", "v1.0"]);

    let eng = GitEngine::open(Some(rp)).unwrap();
    let head_oid = eng.resolve_commit("HEAD").unwrap();
    let parent_oid = eng.resolve_commit("HEAD~1").unwrap();
    let head_diff = eng.compute_commit_diff(head_oid).unwrap();
    let (_cs, tok) = CancellationToken::new();

    // 1. UI P0-1 end-to-end: Side-by-Side Similarity alignment + `1` (`StageUpdateLine`) stages
    //    `alpha_value = 101` in-place before `beta_value = 200` without reordering.
    std::fs::write(
        rp.join("repro.rs"),
        "let header_comment = 0;\nlet alpha_value = 101;\nlet beta_value = 201;\nlet gamma_value = 301;\n",
    )
    .unwrap();
    let mut sbs_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    sbs_app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
    sbs_app.config.options.word_diff_pairing = tigrs_core::WordDiffPairing::Similarity;
    sbs_app.ui.last_terminal_size = Some((140, 30));
    let st = eng.load_status(&tok).unwrap();
    let repro_item = st
        .unstaged
        .iter()
        .find(|i| i.path == "repro.rs")
        .unwrap()
        .clone();
    let repro_diff = eng.compute_status_item_diff(&repro_item).unwrap();
    sbs_app
        .views
        .open_diff(sbs_app.create_status_diff_view(repro_diff, repro_item));
    // Locate the Similarity-paired row containing `alpha_value = 100` / `alpha_value = 101`.
    let alpha_row = sbs_app
        .views
        .diff()
        .unwrap()
        .document()
        .rows
        .iter()
        .position(|r| {
            r.left
                .as_ref()
                .is_some_and(|lt| lt.text.contains("alpha_value = 100"))
                && r.right
                    .as_ref()
                    .is_some_and(|rt| rt.text.contains("alpha_value = 101"))
        })
        .expect("Similarity-paired alpha_value row in Side-by-Side DiffView");
    sbs_app.views.diff_mut().unwrap().set_cursor(alpha_row, 24);
    let _ = execute_action(&mut sbs_app, &Action::StageUpdateLine, 24);
    assert_eq!(
        run(&["show", ":repro.rs"]),
        "let alpha_value = 101;\nlet beta_value = 200;\nlet gamma_value = 300;\n",
        "Side-by-Side Similarity + `1` must replace alpha_value in-place without reordering"
    );
    run(&["reset", "HEAD", "--", "repro.rs"]);
    run(&["checkout", "--", "repro.rs"]);

    // 2. UI P0-2: `macro_context()` targets selected ref in `RefsView` (not checked-out `main`),
    //    populates `%(stash)`/`%(refname)`/`%(tag)`/`%(remote)`/`LogView` `%(file)`, and never
    //    leaks buried `DiffView` commits on uncommitted-changes rows.
    let mut mc_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    mc_app.views.open_refs(RefsView::new(vec![
        tigrs_git::RefEntry {
            name: "old-feature".to_string(),
            full_name: "refs/heads/old-feature".to_string(),
            kind: tigrs_git::RefKind::LocalBranch,
            commit_id: head_oid,
            summary: "c2".to_string(),
            author_name: "Alice".to_string(),
            author_time_secs: 0,
        },
        tigrs_git::RefEntry {
            name: "origin/topic".to_string(),
            full_name: "refs/remotes/origin/topic".to_string(),
            kind: tigrs_git::RefKind::RemoteBranch,
            commit_id: head_oid,
            summary: "c2".to_string(),
            author_name: "Alice".to_string(),
            author_time_secs: 0,
        },
        tigrs_git::RefEntry {
            name: "v1.0".to_string(),
            full_name: "refs/tags/v1.0".to_string(),
            kind: tigrs_git::RefKind::Tag,
            commit_id: head_oid,
            summary: "c2".to_string(),
            author_name: "Alice".to_string(),
            author_time_secs: 0,
        },
    ]));
    let ctx_local = mc_app.macro_context();
    assert_eq!(ctx_local.branch.as_deref(), Some("old-feature"));
    assert_eq!(ctx_local.refname.as_deref(), Some("refs/heads/old-feature"));
    mc_app.views.refs_mut().unwrap().move_down(1, 24);
    let ctx_remote = mc_app.macro_context();
    assert_eq!(ctx_remote.branch.as_deref(), Some("origin/topic"));
    assert_eq!(ctx_remote.remote.as_deref(), Some("origin"));
    assert_eq!(
        ctx_remote.refname.as_deref(),
        Some("refs/remotes/origin/topic")
    );
    mc_app.views.refs_mut().unwrap().move_down(1, 24);
    let ctx_tag = mc_app.macro_context();
    assert_eq!(ctx_tag.tag.as_deref(), Some("v1.0"));
    assert_eq!(
        ctx_tag.branch, None,
        "highlighting a tag must clear %(branch)"
    );
    assert_eq!(ctx_tag.refname.as_deref(), Some("refs/tags/v1.0"));

    mc_app
        .views
        .open_stash(StashView::new(vec![tigrs_git::StashEntry {
            index: 2,
            commit_id: head_oid,
            summary: "WIP".to_string(),
            time_secs: 0,
        }]));
    assert_eq!(mc_app.macro_context().stash.as_deref(), Some("stash@{2}"));

    // Uncommitted-changes row in MainView must NOT leak a buried DiffView's commit.
    let mut leak_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut leak_mv = MainView::new("main".to_string());
    leak_mv.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);
    leak_app
        .views
        .open_diff(leak_app.create_diff_view(Arc::clone(&head_diff)));
    leak_app.views.open_main(leak_mv);
    assert_eq!(leak_app.macro_context().commit, None);

    // LogView populates %(file) on diffstat rows and does not leak buried files on header rows.
    let mut lv = LogView::new("main".to_string());
    lv.append_commit_diff(&head_diff, None);
    let mut lv_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    lv_app.views.open_grep(GrepView::new(
        "x",
        vec![GrepMatch {
            path: "buried_stale.txt".to_string(),
            raw_path: None,
            line_num: 1,
            content: "x".to_string(),
        }],
    ));
    lv_app.views.open_log(lv);
    assert_eq!(
        lv_app.macro_context().file,
        None,
        "LogView commit header must not leak buried GrepView file"
    );
    let file_row = (0..lv_app.views.log().unwrap().line_count())
        .find(|&i| {
            lv_app.views.log_mut().unwrap().set_cursor(i, 24);
            lv_app.views.log().unwrap().selected_file().is_some()
        })
        .expect("diffstat file row in LogView");
    lv_app.views.log_mut().unwrap().set_cursor(file_row, 24);
    assert!(lv_app.macro_context().file.is_some());

    // 3. UI P0-4: Blame cache-hit fast paths cancel any in-flight `blame_task`.
    let mut bl_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (btx, _brx) = crossbeam_channel::bounded(4);
    bl_app.tasks.blame_task.tx = Some(btx);
    let _ = eng.blame_file(head_oid, "repro.rs").unwrap(); // populate cache
    let (stale_req, _tok, _) = bl_app.tasks.blame_task.begin_request();
    assert!(bl_app.tasks.blame_task.is_current(stale_req));
    dispatch::open_blame(&mut bl_app, head_oid, "repro.rs", 0, 24);
    assert!(
        !bl_app.tasks.blame_task.is_current(stale_req),
        "open_blame cache hit must cancel in-flight blame_task"
    );

    // 4. UI P0-5: `handle_view_reflog` (`L`) opens `"HEAD"` even on detached HEAD.
    run(&["checkout", "--detach", "HEAD"]);
    let eng_detached = GitEngine::open(Some(rp)).unwrap();
    let mut rl_app = AppState::with_engine_and_config(Some(eng_detached), None);
    let _ = execute_action(&mut rl_app, &Action::OpenView(ViewKind::Reflog), 24);
    let rl = rl_app
        .views
        .reflog()
        .expect("ReflogView opened on detached HEAD");
    assert_eq!(rl.ref_name(), "HEAD");
    assert!(
        rl.line_count() > 0,
        "ReflogView on detached HEAD must contain HEAD reflog entries"
    );
    run(&["checkout", "main"]);

    // 5. UI P1-3 & P1-4: Internal `:goto %(commit)` expands unquoted; `InteractiveMacro`
    //    preserves invocation-time `MacroContext`.
    let mut im_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut im_mv = MainView::new("main".to_string());
    let spec = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec, Some(10), tok.clone())
        .unwrap()
    {
        im_mv.append_commits(b.unwrap());
    }
    im_mv.set_finished();
    im_app.views.open_main(im_mv);
    let goto_cmd = Arc::new(crate::keymap::RunCommand {
        flags: crate::keymap::RunFlags::INTERNAL,
        command: format!("goto {parent_oid}"),
    });
    let _ = execute_action(&mut im_app, &Action::Run(goto_cmd), 24);
    assert_eq!(
        im_app.views.main().unwrap().selected_commit_id(),
        Some(parent_oid)
    );
    // Verify `expand_unquoted` does not wrap tokens in POSIX single quotes.
    let mut raw_ctx = tigrs_core::macro_ctx::MacroContext::new();
    raw_ctx.commit = Some(head_oid.to_string());
    assert_eq!(
        raw_ctx.expand_unquoted("goto %(commit)", |_| None).unwrap(),
        format!("goto {head_oid}")
    );
    // Invocation-time MacroContext snapshot on InteractiveMacro survives StatusView mutation.
    let mut snap_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let st_snap1 = tigrs_git::StatusReport {
        branch: "main".to_string(),
        head_commit: Some(head_oid),
        staged: vec![],
        unstaged: vec![
            tigrs_git::StatusItem::new('M', tigrs_git::StatusSection::Unstaged, "first.rs", None),
            tigrs_git::StatusItem::new('M', tigrs_git::StatusSection::Unstaged, "second.rs", None),
        ],
        untracked: vec![],
        unmerged: vec![],
    };
    snap_app.views.open_status(StatusView::new(st_snap1));
    let prompt_cmd = Arc::new(crate::keymap::RunCommand {
        flags: crate::keymap::RunFlags::INTERNAL,
        command: "echo %(file) %(prompt Note)".to_string(),
    });
    let _ = execute_action(&mut snap_app, &Action::Run(prompt_cmd), 24);
    // Simulate background watcher removing `first.rs` while the user is typing into `%(prompt)`.
    snap_app
        .views
        .status_mut()
        .unwrap()
        .refresh(tigrs_git::StatusReport {
            branch: "main".to_string(),
            head_commit: Some(head_oid),
            staged: vec![],
            unstaged: vec![tigrs_git::StatusItem::new(
                'M',
                tigrs_git::StatusSection::Unstaged,
                "second.rs",
                None,
            )],
            untracked: vec![],
            unmerged: vec![],
        });
    assert_eq!(
        snap_app
            .views
            .status()
            .unwrap()
            .selected_item()
            .unwrap()
            .path,
        "second.rs"
    );
    // Type "ok" and press Enter: must expand %(file) as "first.rs" from invocation snapshot!
    for ch in ['o', 'k'] {
        handle_event(&key(KeyCode::Char(ch)), &mut snap_app, 24);
    }
    handle_event(&key(KeyCode::Enter), &mut snap_app, 24);
    assert_eq!(snap_app.ui.status_message.as_deref(), Some("first.rs ok"));

    // 6. UI P1-5, P1-7, P1-15, P1-18, P1-20, P1-27, P1-28, P1-30 quick assertions.
    let parsed_style = crate::diff::theme::style_from_spec(&tigrs_core::ColorSpec::String(
        "white blue bold".to_string(),
    ));
    assert_eq!(parsed_style.fg, Some(crate::canvas::Color::White));
    assert_eq!(parsed_style.bg, Some(crate::canvas::Color::Blue));
    assert!(parsed_style.attrs.contains(crate::canvas::CellAttrs::BOLD));

    // P1-15: StopLoading clears BlameView::is_loading.
    let mut bl_stop_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let blob_repro = eng.read_blob_at_commit_path(head_oid, "repro.rs").unwrap();
    bl_stop_app
        .views
        .open_blame(BlameView::from_blob_with_options(
            head_oid,
            &blob_repro,
            &bl_stop_app.config.options,
        ));
    assert!(bl_stop_app.views.blame().unwrap().is_loading());
    let _ = execute_action(&mut bl_stop_app, &Action::StopLoading, 24);
    assert!(!bl_stop_app.views.blame().unwrap().is_loading());

    // P1-18: HalfPageDown/Up on visible_height == 1 moves 1 row.
    let mut hp_mv = MainView::new("main".to_string());
    let spec_hp = eng
        .resolve_spec_tips(eng.parse_rev_args(&[]).unwrap())
        .unwrap();
    for b in eng
        .stream_commits_spec(spec_hp, Some(10), tok.clone())
        .unwrap()
    {
        hp_mv.append_commits(b.unwrap());
    }
    hp_mv.set_finished();
    assert_eq!(hp_mv.cursor(), 0);
    dispatch::dispatch_motion(&mut hp_mv, dispatch::NavMotion::HalfPageDown, 1);
    assert_eq!(hp_mv.cursor(), 1);
    dispatch::dispatch_motion(&mut hp_mv, dispatch::NavMotion::HalfPageUp, 1);
    assert_eq!(hp_mv.cursor(), 0);

    // P1-20: Deleted 5-line file Banner hunk header displays `1..5` (NOT `1..1`).
    let del_dv = DiffView::new(Arc::clone(&head_diff));
    let all_rows: String = (0..del_dv.line_count())
        .filter_map(|i| del_dv.line_text(i))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        all_rows.contains("1..5"),
        "deleted 5-line file hunk header must display 1..5, got:\n{all_rows}"
    );

    // P1-27: StatusView::refresh clean -> dirty lands cursor on first item, not section header.
    let mut sv = StatusView::new(tigrs_git::StatusReport {
        branch: "main".to_string(),
        head_commit: Some(head_oid),
        staged: vec![],
        unstaged: vec![],
        untracked: vec![],
        unmerged: vec![],
    });
    assert!(sv.selected_item().is_none());
    sv.refresh(tigrs_git::StatusReport {
        branch: "main".to_string(),
        head_commit: Some(head_oid),
        staged: vec![],
        unstaged: vec![tigrs_git::StatusItem::new(
            'M',
            tigrs_git::StatusSection::Unstaged,
            "repro.rs",
            None,
        )],
        untracked: vec![],
        unmerged: vec![],
    });
    assert_eq!(
        sv.selected_item().map(|i| i.path.as_str()),
        Some("repro.rs"),
        "StatusView::refresh clean->dirty must select first item instead of header"
    );

    // P1-28: `clear_for_reload` resets `total_commits`; `set_ref_badges` does not over-merge nested remote.
    hp_mv.set_total_commits(50_000);
    assert_eq!(hp_mv.total_commits(), Some(50_000));
    hp_mv.clear_for_reload();
    assert_eq!(hp_mv.total_commits(), None);
    hp_mv.set_ref_badges(&[
        tigrs_git::RefEntry {
            name: "fix".to_string(),
            full_name: "refs/heads/fix".to_string(),
            kind: tigrs_git::RefKind::LocalBranch,
            commit_id: head_oid,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
        tigrs_git::RefEntry {
            name: "origin/team/fix".to_string(),
            full_name: "refs/remotes/origin/team/fix".to_string(),
            kind: tigrs_git::RefKind::RemoteBranch,
            commit_id: head_oid,
            summary: String::new(),
            author_name: String::new(),
            author_time_secs: 0,
        },
    ]);
    let badges = hp_mv.ref_names_by_commit();
    let head_badges = badges.get(&head_oid).expect("badges for head_oid");
    assert!(
        head_badges.iter().any(|b| b == "fix")
            && head_badges.iter().any(|b| b == "origin/team/fix")
            && !head_badges.iter().any(|b| b.contains("⇄")),
        "origin/team/fix must NOT merge into local branch fix, got: {head_badges:?}"
    );

    // P1-7: `:source` resets custom keybindings removed from the sourced config.
    let mut km_app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let cfg1 = rp.join("km1.toml");
    let cfg2 = rp.join("km2.toml");
    std::fs::write(&cfg1, "[keybindings]\n\"generic.Z\" = \":echo custom_z\"\n").unwrap();
    std::fs::write(&cfg2, "[view]\nshow_changes = true\n").unwrap();
    km_app.source_config_from_toml(cfg1.to_str().unwrap());
    assert!(matches!(
        km_app.ui.keymap.lookup(
            crate::keymap::KeymapScope::Generic,
            &[crate::keymap::Key::from_char('Z')]
        ),
        crate::keymap::KeymapLookupResult::Match(Action::Run(_))
    ));
    km_app.source_config_from_toml(cfg2.to_str().unwrap());
    assert!(
        !matches!(
            km_app.ui.keymap.lookup(
                crate::keymap::KeymapScope::Generic,
                &[crate::keymap::Key::from_char('Z')]
            ),
            crate::keymap::KeymapLookupResult::Match(Action::Run(_))
        ),
        ":source must reset removed custom keybindings"
    );
    let _ = std::fs::remove_file(&cfg1);
    let _ = std::fs::remove_file(&cfg2);

    // P1-30: HeadlessTerminal handles OSC `ESC \` terminator split across two `write()` calls.
    let mut term = crate::headless::HeadlessTerminal::new(20, 2);
    std::io::Write::write_all(&mut term, b"\x1b]0;title\x1b").unwrap();
    std::io::Write::write_all(&mut term, b"\\OK").unwrap();
    assert!(
        term.line_text(0).contains("OK"),
        "HeadlessTerminal must exit OSC state when ESC and \\ arrive in separate writes"
    );
}

#[test]
fn test_round20_ui_p0_and_p1_regressions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Author One"]);
    run(&["config", "user.email", "author@example.com"]);
    std::fs::write(rp.join("a.txt"), "hello world\nkeep\n").unwrap();
    std::fs::write(rp.join("del me.txt"), "delete target\nline two\n").unwrap();
    run(&["add", "a.txt", "del me.txt"]);
    run(&["commit", "-m", "initial commit"]);
    let c1_hex = run(&["rev-parse", "HEAD"]);
    let c1_oid = tigrs_git::ObjectId::from_hex(c1_hex.as_bytes()).unwrap();

    // Commit 2 deletes `del me.txt` with distinct committer identity.
    std::fs::remove_file(rp.join("del me.txt")).unwrap();
    std::fs::write(rp.join("a.txt"), "hello   world  \nkeep\n").unwrap();
    run(&["add", "-A"]);
    let commit2_status = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_COMMITTER_NAME", "Committer Two")
        .env("GIT_COMMITTER_EMAIL", "committer@example.com")
        .env("GIT_COMMITTER_DATE", "2026-06-15T10:20:30+00:00")
        .args(["commit", "-m", "delete and ws tweak"])
        .current_dir(rp)
        .status()
        .expect("git commit");
    assert!(commit2_status.success());
    let c2_hex = run(&["rev-parse", "HEAD"]);
    let c2_oid = tigrs_git::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();

    let eng = GitEngine::open(Some(rp)).expect("open engine");

    // 1. UI P0-3: `:+...` shell-quotes macro expansions AND `:!...` with `%(prompt)` does NOT
    //    double-expand user input or enter an infinite prompt loop.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let diff2 = eng.compute_commit_diff(c2_oid).unwrap();
        let mut log_v = crate::view::LogView::new("main");
        log_v.append_commit_diff(&diff2, None);
        let del_row = (0..log_v.line_count())
            .find(|&i| log_v.line_at(i).and_then(|l| l.file_path.as_deref()) == Some("del me.txt"))
            .expect("del me.txt diffstat row");
        log_v.set_cursor(del_row, 24);
        app.views.open_log(log_v);

        // `:+printf '[%s]' %(file)` must shell-quote `del me.txt` so the space stays in one arg
        // (`[del me.txt]`, NOT `[del][me.txt]`).
        let plus_cmd = std::sync::Arc::new(crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::INTERNAL,
            command: "+printf '[%s]' %(file)".to_string(),
        });
        let _ = crate::app::actions::prompt::handle_run_command_action(&mut app, &plus_cmd);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("[del me.txt]"),
            ":+ binding must shell-quote %(file) into a single argument"
        );

        // `:!echo %(prompt)` with user input containing `%(prompt) %(file)` must expand ONCE
        // and queue handover directly instead of re-prompting infinitely.
        let bang_prompt = std::sync::Arc::new(crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::INTERNAL,
            command: "!echo %(prompt)".to_string(),
        });
        let _ = crate::app::actions::prompt::handle_run_command_action(&mut app, &bang_prompt);
        assert!(
            matches!(
                app.modal,
                Some(crate::app::ModalState::Prompt(ref p))
                    if matches!(p.kind, crate::prompt::PromptKind::InteractiveMacro { .. })
            ),
            ":!echo %(prompt) must open InteractiveMacro prompt"
        );
        // Type literal `%(prompt) %(file)` and submit Enter.
        for ch in "%(prompt) %(file)".chars() {
            let _ = handle_event_with_dimensions(
                &Event::Key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE)),
                &mut app,
                80,
                24,
            );
        }
        let _ = handle_event_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            &mut app,
            80,
            24,
        );
        assert!(
            app.modal.is_none(),
            "submitting %(prompt) containing literal %(prompt) must NOT re-prompt infinitely"
        );
        let (handover_line, _) = app
            .ui
            .pending_handover
            .take()
            .expect("expanded :! command must queue handover");
        assert!(
            handover_line.contains("'%(prompt) %(file)'"),
            "user prompt input must not be double-expanded, got: {handover_line:?}"
        );
    }

    // 2. UI P0-6: Diverged/ahead remote upstream must NOT mark all commits `↑`, detaching clears
    //    stale flags, and pathspec-filtered view without HEAD must NOT dim all rows.
    {
        let mut mv = crate::view::MainView::new("main -- a.txt".to_string());
        let (_cs, tok) = CancellationToken::new();
        let commits: Vec<_> = eng
            .stream_commits(Some(c2_oid), Some(10), tok)
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        mv.append_commits(commits);
        mv.set_finished();

        // Simulate origin/main pointing at a diverged remote commit NOT present in `mv`.
        let diverged_remote_oid =
            tigrs_git::ObjectId::from_hex(b"9999999999999999999999999999999999999999").unwrap();
        mv.set_ref_badges(&[
            tigrs_git::RefEntry {
                name: "main".to_string(),
                full_name: "refs/heads/main".to_string(),
                kind: tigrs_git::RefKind::LocalBranch,
                commit_id: c2_oid,
                summary: String::new(),
                author_name: String::new(),
                author_time_secs: 0,
            },
            tigrs_git::RefEntry {
                name: "origin/main".to_string(),
                full_name: "refs/remotes/origin/main".to_string(),
                kind: tigrs_git::RefKind::RemoteBranch,
                commit_id: diverged_remote_oid,
                summary: String::new(),
                author_name: String::new(),
                author_time_secs: 0,
            },
        ]);
        for i in 0..mv.commits().len() {
            assert_eq!(
                mv.highlight_meta(i).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
                0,
                "diverged/unloaded upstream tip must NOT falsely mark commit {i} as FLAG_UNPUSHED"
            );
        }

        // Now set exact merge-base (c1_oid) via `set_head_and_upstream`: only c2 is unpushed.
        mv.set_head_and_upstream(Some(c2_oid), Some(c1_oid));
        assert_ne!(
            mv.highlight_meta(0).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
            0
        );
        assert_eq!(
            mv.highlight_meta(1).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
            0
        );

        // Detach HEAD (`upstream = None`) -> stale `FLAG_UNPUSHED` must clear.
        mv.set_head_and_upstream(Some(c2_oid), None);
        assert_eq!(
            mv.highlight_meta(0).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
            0
        );

        // Non-HEAD commit view: HEAD (`diverged_remote_oid`) absent -> rows must NOT be dimmed.
        mv.set_head_and_upstream(Some(diverged_remote_oid), None);
        mv.set_cursor(1, 10);
        let opts = crate::options::ViewOptions {
            main_dim_unreachable: true,
            ..Default::default()
        };
        let mut buf = Vec::new();
        mv.render_with_options(&mut buf, 100, 10, &opts).unwrap();
        let rendered = String::from_utf8_lossy(&buf);
        assert!(
            !rendered.contains("\x1b[2m"),
            "when HEAD is not present in walked commits, rows must not be falsely dimmed"
        );
    }

    // 3. UI P0-7 + P0-8 (`committer`): LogView diffstat metadata (`is_deleted`, `is_submodule`,
    //    `blob_oid`, `first_parent_of`) enables ViewBlob, ViewBlame parent fallback, and Edit refusal,
    //    and `committer = true` renders `Committer:` and `CommitDate:`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let mut diff2 = (*eng.compute_commit_diff(c2_oid).unwrap()).clone();
        diff2.files.push(tigrs_git::FileDiff {
            path: "submod".to_string(),
            status: tigrs_git::FileChangeStatus::Modified,
            old_id: Some(c1_oid),
            new_id: Some(c2_oid),
            old_mode: Some(0o160_000),
            new_mode: Some(0o160_000),
            ..Default::default()
        });
        let mut log_v = crate::view::LogView::new("main");
        log_v.append_commit_diff(&diff2, None);
        assert_eq!(log_v.first_parent_of(c2_oid), Some(c1_oid));

        // Render with `committer = true` on both selected and unselected rows.
        let opts_committer = crate::options::ViewOptions {
            committer: true,
            ..Default::default()
        };
        let mut out_sel = Vec::new();
        log_v.set_cursor(1, 20); // Author/Committer row selected
        crate::canvas::render_view_to_writer(
            &log_v,
            &mut out_sel,
            100,
            20,
            &opts_committer,
            &crate::term_cap::TerminalCapabilities::default(),
        )
        .unwrap();
        let rendered_committer =
            tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&out_sel)).into_owned();
        assert!(
            rendered_committer.contains("Committer: Committer Two <committer@example.com>"),
            "selected Author row must render Committer when committer=true:\n{rendered_committer}"
        );
        assert!(
            rendered_committer.contains("CommitDate:"),
            "unselected Date row must render CommitDate when committer=true:\n{rendered_committer}"
        );

        // Select deleted file `del me.txt` -> `is_deleted`, `blob_oid`, `EditRefusal::Deleted`,
        // `ViewBlame` resolves against parent commit `c1_oid`, and `ViewBlob` opens old blob!
        let del_row = (0..log_v.line_count())
            .find(|&i| log_v.line_at(i).and_then(|l| l.file_path.as_deref()) == Some("del me.txt"))
            .unwrap();
        let sub_row = (0..log_v.line_count())
            .find(|&i| log_v.line_at(i).and_then(|l| l.file_path.as_deref()) == Some("submod"))
            .unwrap();
        log_v.set_cursor(del_row, 24);
        app.views.open_log(log_v);

        match crate::view::View::selected_file_target(app.views.log().unwrap()) {
            Some(crate::view::SelectedFileTarget::File {
                path,
                blob_oid,
                is_deleted,
                is_submodule,
                ..
            }) => {
                assert_eq!(path, "del me.txt");
                assert!(blob_oid.is_some(), "deleted file must expose old blob_oid");
                assert!(is_deleted);
                assert!(!is_submodule);
            }
            other => panic!("unexpected target: {other:?}"),
        }
        assert_eq!(
            crate::editor::resolve_edit_target(&app),
            Err(crate::editor::EditRefusal::Deleted)
        );
        let _ = crate::app::actions::view_switch::handle_view_blame(&mut app, 24);
        assert_eq!(
            app.active_view(),
            Some(ViewKind::Blame),
            "ViewBlame on deleted LogView diffstat row must fall back to parent commit"
        );
        assert_eq!(
            app.views.blame().unwrap().commit_oid(),
            c1_oid,
            "deleted-file blame from LogView must target first parent"
        );
        app.pop_active_view();
        let _ = crate::app::actions::view_switch::handle_view_blob(&mut app, 24);
        assert_eq!(
            app.active_view(),
            Some(ViewKind::Blob),
            "ViewBlob on deleted LogView diffstat row must open old blob via blob_oid"
        );
        app.pop_active_view();

        // Select submodule row -> `EditRefusal::NotAFile`.
        app.views.log_mut().unwrap().set_cursor(sub_row, 24);
        assert_eq!(
            crate::editor::resolve_edit_target(&app),
            Err(crate::editor::EditRefusal::NotAFile)
        );
    }

    // 4. UI P0-8: `ignore-space` (`All`/`Some`/`AtEol`), `file-name` in `GrepView`,
    //    `file-filter`/`rev-filter` history reloads, `show-untracked` & `status-show-untracked-dirs`,
    //    and P1-11 (`:set editor-line-number`).
    {
        // 4a. `ignore-space` collapses whitespace-only change in `a.txt` (`"hello world"` -> `"hello   world  "`).
        let diff2 = eng.compute_commit_diff(c2_oid).unwrap();
        let opts_no = crate::options::ViewOptions {
            ignore_space: tigrs_core::IgnoreSpace::No,
            ..Default::default()
        };
        let doc_no = crate::diff::build_diff_document(
            &diff2,
            &opts_no,
            &crate::term_cap::TerminalCapabilities::default(),
            None,
        );
        let has_a_add_no = doc_no.rows.iter().any(|r| {
            r.row_type == crate::diff::DiffLineType::DiffAdd
                && r.left.as_ref().is_some_and(|c| c.text.contains("hello"))
        });
        assert!(
            has_a_add_no,
            "with ignore-space=no, whitespace change is shown as DiffAdd"
        );

        let mut opts_some = opts_no.clone();
        opts_some.ignore_space = tigrs_core::IgnoreSpace::Some;
        let doc_some = crate::diff::build_diff_document(
            &diff2,
            &opts_some,
            &crate::term_cap::TerminalCapabilities::default(),
            None,
        );
        let has_a_add_some = doc_some.rows.iter().any(|r| {
            r.row_type == crate::diff::DiffLineType::DiffAdd
                && r.left.as_ref().is_some_and(|c| c.text.contains("hello"))
        });
        assert!(
            !has_a_add_some,
            "with ignore-space=some, whitespace-only change must collapse into Context"
        );

        // 4b. `file-name = false` hides `<path>:` prefix in `GrepView`.
        let gv = crate::view::GrepView::new(
            "hello",
            vec![tigrs_git::grep::GrepMatch {
                path: "src/secret_path.rs".to_string(),
                raw_path: None,
                line_num: 42,
                content: "hello world".to_string(),
            }],
        );
        let opts_fn_off = crate::options::ViewOptions {
            file_name: false,
            ..Default::default()
        };
        let mut gbuf = Vec::new();
        crate::canvas::render_view_to_writer(
            &gv,
            &mut gbuf,
            80,
            6,
            &opts_fn_off,
            &crate::term_cap::TerminalCapabilities::default(),
        )
        .unwrap();
        let gtxt =
            tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&gbuf)).into_owned();
        assert!(
            gtxt.contains("42: hello world") && !gtxt.contains("src/secret_path.rs"),
            "GrepView with file-name=false must hide path prefix:\n{gtxt}"
        );

        // 4c. `file-filter` and `rev-filter` reload history when toggled.
        let mut fapp = AppState::with_engine_and_config(Some(eng.clone()), None);
        fapp.config.active_rev_args = Some(tigrs_git::ParsedRevArgs {
            rev_tokens: vec![c1_hex.clone()],
            pathspecs: vec!["del me.txt".to_string()],
        });
        fapp.config.options.file_filter = true;
        fapp.config.options.rev_filter = true;
        let _ = crate::app::actions::view_switch::handle_view_main(&mut fapp);
        assert_eq!(fapp.views.main().unwrap().commits().len(), 1);
        assert_eq!(fapp.views.main().unwrap().commits()[0].id, c1_oid);
        // Disable rev-filter -> now walks HEAD (`c2_oid` + `c1_oid`) filtered by `del me.txt` (both touch it).
        let _ = execute_parsed_command(&mut fapp, ParsedCommand::parse("set rev-filter = no"), 24);
        assert_eq!(
            fapp.views.main().unwrap().commits().len(),
            2,
            "disabling rev-filter must reload MainView with HEAD instead of active rev_tokens"
        );
        // Disable file-filter -> still 2 commits, title no longer includes ` -- del me.txt`.
        let _ = execute_parsed_command(&mut fapp, ParsedCommand::parse("set file-filter = no"), 24);
        assert!(
            !fapp
                .views
                .main()
                .unwrap()
                .branch_name()
                .contains("del me.txt"),
            "disabling file-filter must remove pathspec from active revwalk title"
        );

        // 4d. `show-untracked` and `status-show-untracked-dirs` in `StatusView` (and safe staging!).
        // Tracked directory `u_dir/` keeps its direct untracked child `u_dir/loose.txt` uncollapsed
        // (matching `git status --untracked-files=normal`), while purely untracked nested subdir
        // `u_dir/pure_sub/` collapses to `u_dir/pure_sub/`.
        std::fs::create_dir_all(rp.join("u_dir/pure_sub")).unwrap();
        std::fs::write(rp.join("u_dir/loose.txt"), "loose\n").unwrap();
        std::fs::write(rp.join("u_dir/pure_sub/one.txt"), "u1\n").unwrap();
        std::fs::write(rp.join("u_dir/pure_sub/two.txt"), "u2\n").unwrap();
        std::fs::write(rp.join("u_dir/tracked.txt"), "v1\n").unwrap();
        run(&["add", "u_dir/tracked.txt"]);
        run(&["commit", "-m", "track file in u_dir"]);
        std::fs::write(rp.join("u_dir/tracked.txt"), "v2_unstaged\n").unwrap();

        let eng_u = GitEngine::open(Some(rp)).unwrap();
        let mut sapp = AppState::with_engine_and_config(Some(eng_u), None);
        let _ = crate::app::actions::view_switch::handle_view_status(&mut sapp);
        assert_eq!(sapp.views.status().unwrap().report().untracked.len(), 3);

        // Collapse untracked dirs (`status-show-untracked-dirs = no`):
        // - `u_dir/loose.txt` stays individual (parent `u_dir/` is tracked!)
        // - `u_dir/pure_sub/` appears collapsed once (purely untracked!)
        let _ = execute_parsed_command(
            &mut sapp,
            ParsedCommand::parse("set status-show-untracked-dirs = no"),
            24,
        );
        let sv = sapp.views.status().unwrap();
        assert!(
            (0..sv.line_count()).any(|i| sv
                .row_text(i)
                .is_some_and(|t| t.contains("u_dir/loose.txt"))),
            "untracked file inside tracked directory u_dir/ must NOT be collapsed into u_dir/"
        );
        let collapsed_row = (0..sv.line_count())
            .find(|&i| {
                sv.row_text(i)
                    .is_some_and(|t| t.trim_end().ends_with("u_dir/pure_sub/"))
            })
            .expect("collapsed u_dir/pure_sub/ row must appear");
        assert!(
            !(0..sv.line_count()).any(|i| sv
                .row_text(i)
                .is_some_and(|t| t.contains("u_dir/pure_sub/one.txt"))),
            "individual untracked files under purely untracked u_dir/pure_sub/ must be collapsed"
        );
        sapp.views
            .status_mut()
            .unwrap()
            .set_cursor(collapsed_row, 24);
        assert_eq!(
            crate::view::View::selected_file_target(sapp.views.status().unwrap()),
            None,
            "collapsed directory row must not expose a single-file edit/blame target"
        );
        // Pressing `u` on collapsed `u_dir/pure_sub/` stages ONLY `pure_sub/one.txt` & `two.txt`
        // WITHOUT staging `u_dir/tracked.txt` or `u_dir/loose.txt`!
        let _ = crate::app::actions::staging::handle_status_update(&mut sapp, 24);
        let rep_after = sapp.views.status().unwrap().report();
        assert_eq!(
            rep_after.untracked.len(),
            1,
            "only u_dir/loose.txt should remain untracked after staging u_dir/pure_sub/"
        );
        assert_eq!(rep_after.untracked[0].path, "u_dir/loose.txt");
        assert!(
            rep_after
                .unstaged
                .iter()
                .any(|it| it.path == "u_dir/tracked.txt"),
            "staging collapsed u_dir/pure_sub/ must NOT stage u_dir/tracked.txt"
        );

        // Test `show-untracked = no` hides the Untracked section.
        let _ = execute_parsed_command(
            &mut sapp,
            ParsedCommand::parse("set show-untracked = no"),
            24,
        );
        let sv2 = sapp.views.status().unwrap();
        assert!(
            !(0..sv2.line_count()).any(|i| sv2
                .row_text(i)
                .is_some_and(|t| t.contains("u_dir/loose.txt"))),
            "show-untracked=no must hide Untracked section in StatusView"
        );

        // 4e. P1-11: `:set editor-line-number` and `:toggle editor-line-number` work cleanly.
        assert!(sapp.config.options.editor_line_number);
        let _ = execute_parsed_command(
            &mut sapp,
            ParsedCommand::parse("set editor-line-number = no"),
            24,
        );
        assert!(!sapp.config.options.editor_line_number);
        sapp.toggle_option("editor-line-number");
        assert!(sapp.config.options.editor_line_number);
    }
}

#[test]
fn test_round21_ui_p0_and_p1_regressions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Author Alpha"]);
    run(&["config", "user.email", "alpha@example.com"]);
    std::fs::write(
        rp.join("code.txt"),
        "old_a\nold_b\nsame  ws\nold_c\nold_d\n",
    )
    .unwrap();
    run(&["add", "code.txt"]);
    run(&["commit", "-m", "c1"]);

    std::fs::write(rp.join("code.txt"), "new_x\nnew_y\nsame ws\nnew_z\nnew_w\n").unwrap();
    run(&["add", "code.txt"]);
    let st = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_COMMITTER_NAME", "Committer Zebra")
        .env("GIT_COMMITTER_EMAIL", "zebra@example.com")
        .env("GIT_COMMITTER_DATE", "2026-07-20T15:30:00+00:00")
        .args(["commit", "-m", "c2 multiline replacement"])
        .current_dir(rp)
        .status()
        .expect("git commit");
    assert!(st.success());
    let c2_hex = run(&["rev-parse", "HEAD"]);
    let c2_oid = tigrs_git::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();

    // Create two purely untracked directories for P0-1, P1-2, and P1-7.
    std::fs::create_dir_all(rp.join("dir1")).unwrap();
    std::fs::create_dir_all(rp.join("dir2")).unwrap();
    std::fs::write(rp.join("dir1/f1.txt"), "dir1 file\n").unwrap();
    std::fs::write(rp.join("dir2/f2.txt"), "dir2 file\n").unwrap();

    let eng = GitEngine::open(Some(rp)).expect("open engine");

    // 1. UI P0-1 + P1-2: `Enter` on collapsed untracked dir opens non-binary multi-file diff
    //    with `status_item == None` and `untracked_dir_prefix == Some(b"dir1/")`; async
    //    render-key fallback preserves `status_item == None` + `untracked_dir_prefix`;
    //    switching to `dir2/` resets target; refreshing keeps ONLY `dir1/` scope!
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.config.options.status_show_untracked_dirs = false;
        let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
        let dir1_row = (0..app.views.status().unwrap().line_count())
            .find(|&i| {
                app.views
                    .status()
                    .unwrap()
                    .row_text(i)
                    .is_some_and(|t| t.trim_end().ends_with("dir1/"))
            })
            .expect("collapsed dir1/ row");
        app.views.status_mut().unwrap().set_cursor(dir1_row, 24);
        let _ = crate::app::actions::navigation::handle_enter(&mut app, 24);
        let dv = app
            .views
            .diff()
            .expect("Enter must open DiffView for dir1/");
        assert_eq!(
            dv.status_item(),
            None,
            "collapsed untracked dir DiffView must NOT attach status_item"
        );
        assert_eq!(dv.untracked_dir_prefix(), Some(&b"dir1/"[..]));
        assert_eq!(dv.diff().files.len(), 1);
        assert_eq!(dv.diff().files[0].path, "dir1/f1.txt");
        assert!(!dv.diff().files[0].is_binary);

        // Refreshing via `reconcile_open_diff_after_status_refresh` must keep ONLY `dir1/`
        // (must NOT expand to include `dir2/f2.txt`).
        let (_cs, tok) = CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();
        let _ = crate::app::dispatch::reconcile_open_diff_after_status_refresh(
            &mut app,
            Some(&report),
            24,
        );
        let dv_refreshed = app.views.diff().unwrap();
        assert_eq!(dv_refreshed.untracked_dir_prefix(), Some(&b"dir1/"[..]));
        assert_eq!(dv_refreshed.diff().files.len(), 1);
        assert_eq!(dv_refreshed.diff().files[0].path, "dir1/f1.txt");

        // Switching to `dir2/` via `install_diff_preserving_same_target` must reset cursor/scroll
        // (different `untracked_dir_prefix`), NOT treat `dir1/` and `dir2/` as the same target.
        app.views.diff_mut().unwrap().set_cursor(5, 24);
        let dir2_item =
            tigrs_git::StatusItem::new('?', tigrs_git::StatusSection::Untracked, "dir2/", None);
        let dir2_view = crate::app::dispatch::get_or_create_status_item_diff_view_result(
            &mut app,
            dir2_item.clone(),
        )
        .unwrap()
        .unwrap();
        app.install_diff_preserving_same_target(dir2_view, 24);
        let dv2 = app.views.diff().unwrap();
        assert_eq!(dv2.untracked_dir_prefix(), Some(&b"dir2/"[..]));
        assert_eq!(
            dv2.cursor(),
            0,
            "switching dir1/ -> dir2/ must reset cursor"
        );

        // Async render-key-mismatch fallback for `DiffRequestTarget::StatusItem("dir2/")` must
        // ALSO construct a directory-scoped diff (`status_item == None`, `untracked_dir_prefix == Some(b"dir2/")`).
        let req_id = app.tasks.diff_task.active_request_id;
        let dir2_diff = eng
            .compute_status_section_diff(
                tigrs_git::StatusSection::Untracked,
                &[tigrs_git::StatusItem::new(
                    '?',
                    tigrs_git::StatusSection::Untracked,
                    "dir2/f2.txt",
                    None,
                )],
            )
            .unwrap();
        let applied = on_diff_result_with_height(
            &mut app,
            DiffWorkerResponse {
                target: DiffRequestTarget::StatusItem(dir2_item),
                render_key: None,
                is_prefetch: false,
                generation: eng.generation(),
                report_generation: None,
                request_id: req_id,
                result: Ok(std::sync::Arc::new(dir2_diff)),
                precomputed_view: None,
            },
            24,
        );
        assert!(applied);
        let dv_async = app.views.diff().unwrap();
        assert_eq!(dv_async.status_item(), None);
        assert_eq!(dv_async.untracked_dir_prefix(), Some(&b"dir2/"[..]));
    }

    // 2. UI P0-2: `apply_ignore_space_filter` must NEVER interleave `DiffDel` / `DiffAdd` in
    //    multi-line replacement blocks (must preserve contiguous `Del*` followed by `Add*`).
    {
        let diff2 = eng.compute_commit_diff(c2_oid).unwrap();
        let opts_ws = crate::options::ViewOptions {
            ignore_space: tigrs_core::IgnoreSpace::Some,
            ..Default::default()
        };
        let doc = crate::diff::build_diff_document(
            &diff2,
            &opts_ws,
            &crate::term_cap::TerminalCapabilities::default(),
            None,
        );
        let patch_kinds: Vec<(crate::diff::DiffLineType, &str)> = doc
            .rows
            .iter()
            .filter(|r| {
                matches!(
                    r.row_type,
                    crate::diff::DiffLineType::DiffDel
                        | crate::diff::DiffLineType::DiffAdd
                        | crate::diff::DiffLineType::DiffContext
                )
            })
            .map(|r| (r.row_type, r.left.as_ref().map_or("", |c| c.text.as_ref())))
            .collect();
        assert_eq!(
            patch_kinds,
            vec![
                (crate::diff::DiffLineType::DiffDel, "old_a"),
                (crate::diff::DiffLineType::DiffDel, "old_b"),
                (crate::diff::DiffLineType::DiffAdd, "new_x"),
                (crate::diff::DiffLineType::DiffAdd, "new_y"),
                (crate::diff::DiffLineType::DiffContext, "same ws"),
                (crate::diff::DiffLineType::DiffDel, "old_c"),
                (crate::diff::DiffLineType::DiffDel, "old_d"),
                (crate::diff::DiffLineType::DiffAdd, "new_z"),
                (crate::diff::DiffLineType::DiffAdd, "new_w"),
            ],
            "apply_ignore_space_filter must emit contiguous Del* then Add* around matched Context"
        );
    }

    // 3. UI P1-1: Mid-stream `set_head_and_upstream` before `upstream` arrives recomputes
    //    `FLAG_UNPUSHED` for early batches once `upstream` streams in!
    {
        let make_oid = |b: u8| {
            let mut bytes = [0u8; 20];
            bytes[0] = b;
            bytes[19] = b;
            tigrs_git::ObjectId::from_bytes_or_panic(&bytes)
        };
        let o0 = make_oid(0x10);
        let o1 = make_oid(0x11);
        let o2 = make_oid(0x12);
        let o3 = make_oid(0x13);
        let mk = |id, parent: Option<tigrs_git::ObjectId>| tigrs_git::CommitSummary {
            id,
            parents: parent.into_iter().collect(),
            author_name: std::sync::Arc::from("Alice"),
            author_time_secs: 1000,
            summary: Box::from("msg"),
        };
        let mut mv = crate::view::MainView::new("main".to_string());
        // Batch 1 arrives (HEAD + 1 commit), then `refs_task` sets `upstream = o3` (not loaded yet).
        mv.append_commits(vec![mk(o0, Some(o1)), mk(o1, Some(o2))]);
        mv.set_head_and_upstream(Some(o0), Some(o3));
        assert_eq!(
            mv.highlight_meta(0).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
            0,
            "before upstream arrives, FLAG_UNPUSHED stays 0"
        );
        // Batch 2 arrives containing `o3` (the merge-base).
        mv.append_commits(vec![mk(o2, Some(o3)), mk(o3, None)]);
        mv.set_finished();
        for idx in 0..3 {
            assert_ne!(
                mv.highlight_meta(idx).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
                0,
                "commit {idx} ahead of merge-base must have FLAG_UNPUSHED once merge-base arrives"
            );
        }
        assert_eq!(
            mv.highlight_meta(3).unwrap().flags & crate::view::main_view::FLAG_UNPUSHED,
            0,
            "merge-base commit itself must NOT have FLAG_UNPUSHED"
        );
    }

    // 4. UI P1-5: Ephemeral CLI `file_filter`/`rev_filter` activation does NOT leak into
    //    `effective_disk_options()` or `:save-config`!
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.config.cli_file_filter_override = Some(true);
        app.config.options.file_filter = true;
        app.config.cli_rev_filter_override = Some(true);
        app.config.options.rev_filter = true;
        let disk_opts = app.effective_disk_options();
        assert!(!disk_opts.file_filter);
        assert!(!disk_opts.rev_filter);
        assert_eq!(
            disk_opts.count_modified_from(&app.config.saved_options_baseline),
            0,
            "ephemeral CLI file_filter/rev_filter must not report unsaved modifications"
        );
        assert_eq!(
            disk_opts.count_modified_from(&crate::options::ViewOptions::default()),
            0,
            "ephemeral CLI file_filter/rev_filter must not report custom badges"
        );
        let cfg_out = rp.join("saved_r21.toml");
        app.save_config_to_toml(Some(cfg_out.to_str().unwrap()), true);
        let saved = std::fs::read_to_string(&cfg_out).unwrap();
        assert!(
            !saved.contains("file_filter = true") && !saved.contains("rev_filter = true"),
            ":save-config must not leak ephemeral CLI file_filter/rev_filter:\n{saved}"
        );
        let _ = std::fs::remove_file(&cfg_out);
    }

    // 5. UI P1-6: `execute_run_command` preserves `RunFlags::EXIT` on internal `:!` bindings.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let cmd = crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::INTERNAL | crate::keymap::RunFlags::EXIT,
            command: "!echo exiting".to_string(),
        };
        let _ = crate::app::commands::execute_run_command(&mut app, &cmd.command, &cmd);
        let (_, queued_cmd) = app
            .ui
            .pending_handover
            .take()
            .expect("<! internal shell command must queue handover");
        assert!(
            queued_cmd.flags.contains(crate::keymap::RunFlags::EXIT),
            "RunFlags::EXIT must be preserved on <:!cmd bindings"
        );
    }

    // 6. UI P1-7: `StatusView` title bar excludes hidden untracked files when `show_untracked = false`.
    {
        let (_cs, tok) = CancellationToken::new();
        let rep = eng.load_status(&tok).unwrap();
        assert_eq!(rep.untracked.len(), 2);
        let sv = crate::view::StatusView::new_with_options(rep, false, true);
        let mut buf = Vec::new();
        crate::canvas::render_view_to_writer(
            &sv,
            &mut buf,
            80,
            6,
            &crate::options::ViewOptions::default(),
            &crate::term_cap::TerminalCapabilities::default(),
        )
        .unwrap();
        let rendered =
            tigrs_core::ansi::strip_control_chars(&String::from_utf8_lossy(&buf)).into_owned();
        assert!(
            rendered.contains("0 changes"),
            "StatusView title bar must show 0 changes when all changes are hidden untracked files:\n{rendered}"
        );
    }

    // 7. UI P1-8: `LogView::matches_search` matches `Committer` name and `CommitDate`.
    {
        let diff2 = eng.compute_commit_diff(c2_oid).unwrap();
        let mut lv = crate::view::LogView::new("main");
        lv.append_commit_diff(&diff2, None);
        let pat_committer = crate::search::SearchPattern::new("Committer Zebra", Some(true));
        let pat_cdate = crate::search::SearchPattern::new("CommitDate:", Some(true));
        assert!(
            (0..lv.line_count()).any(|i| crate::view::View::matches_search(
                &lv,
                i,
                &pat_committer,
                tigrs_core::Locale::En
            )),
            "LogView search must match Committer name"
        );
        assert!(
            (0..lv.line_count()).any(|i| crate::view::View::matches_search(
                &lv,
                i,
                &pat_cdate,
                tigrs_core::Locale::En
            )),
            "LogView search must match Committer date prefix"
        );
    }
}

#[test]
fn test_round22_maximized_dir_emptied_exit_internal_header_diff_and_revert_notice() {
    use tigrs_core::cancel::CancellationToken;

    let tmp = tempfile::tempdir().expect("tempdir");
    let rp = tmp.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(rp)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tigrs Tester"]);
    run(&["config", "user.email", "tester@example.com"]);
    std::fs::write(rp.join("tracked.txt"), "base\n").unwrap();
    run(&["add", "tracked.txt"]);
    run(&["commit", "-m", "initial"]);

    std::fs::create_dir_all(rp.join("dir_a")).unwrap();
    std::fs::create_dir_all(rp.join("dir_b")).unwrap();
    std::fs::write(rp.join("dir_a/a.txt"), "alpha\n").unwrap();
    std::fs::write(rp.join("dir_b/b.txt"), "beta\n").unwrap();

    let eng = tigrs_git::GitEngine::open(Some(rp)).expect("open");
    let (_cs, tok) = CancellationToken::new();

    // 1. UI P0-1 + P1-2: Collapsed untracked dir `dir_b/` in `Status | Diff`:
    //    (a) unmaximized refresh while cursor is on `StatusRow::Header` preserves `dir_b/` scope;
    //    (b) maximized `dir_b/` empties/closes when `dir_b/` is deleted even though `dir_a/` remains.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.config.options.status_show_untracked_dirs = false;
        let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
        // Move cursor to collapsed `dir_b/` and press Enter to open split diff.
        let dir_b_idx = (0..app.views.status().unwrap().line_count())
            .find(|&i| {
                app.views
                    .status()
                    .unwrap()
                    .row_text(i)
                    .is_some_and(|t| t.trim_end().ends_with("dir_b/"))
            })
            .expect("collapsed dir_b/ row");
        app.views.status_mut().unwrap().set_cursor(dir_b_idx, 24);
        let _ = crate::app::actions::execute_action(&mut app, &Action::Enter, 24);
        assert_eq!(
            app.views
                .diff()
                .and_then(crate::view::DiffView::untracked_dir_prefix),
            Some(b"dir_b/".as_slice())
        );

        // Move StatusView cursor back to the Untracked `StatusRow::Header` (row 0), edit `dir_b/b.txt`,
        // bump generation, and refresh: split DiffView must preserve `dir_b/` scope (NOT leak `dir_a/`).
        app.views.status_mut().unwrap().set_cursor(0, 24);
        assert!(app.views.status().unwrap().selected_item().is_none());
        std::fs::write(rp.join("dir_b/b.txt"), "beta_v2\n").unwrap();
        let _ = app.engine.as_mut().unwrap().purge_caches();
        let rep2 = app.engine.as_ref().unwrap().load_status(&tok).unwrap();
        let tracked2 = app
            .engine
            .as_ref()
            .unwrap()
            .tracked_ancestor_dirs(&rep2.untracked);
        app.views
            .status_mut()
            .unwrap()
            .refresh_with_tracked(rep2, tracked2);
        crate::app::dispatch::sync_split_status_diff_if_open(&mut app);
        let dv = app.views.diff().expect("diff still open");
        assert_eq!(dv.untracked_dir_prefix(), Some(b"dir_b/".as_slice()));
        assert!(
            dv.diff().files.iter().all(|f| f.path.starts_with("dir_b/")),
            "header refresh must preserve dir_b/ prefix scope, got {:?}",
            dv.diff().files.iter().map(|f| &f.path).collect::<Vec<_>>()
        );

        // Now maximize `dir_b/` diff, delete `dir_b/`, and deliver live `on_changes_result_with_gen`:
        // maximized `dir_b/` must close/empty instead of hijacking with sibling `dir_a/`.
        app.push_view(ViewKind::Diff);
        app.views.set_maximized(true);
        std::fs::remove_dir_all(rp.join("dir_b")).unwrap();
        let _ = app.engine.as_mut().unwrap().purge_caches();
        let rep3 = app.engine.as_ref().unwrap().load_status(&tok).unwrap();
        let gen3 = app.engine.as_ref().unwrap().generation();
        let _ = crate::app::on_changes_result_with_gen(&mut app, rep3, Some(gen3), 80, 24);
        let dir_a_hijacked = app
            .views
            .diff()
            .is_some_and(|d| d.diff().files.iter().any(|f| f.path.starts_with("dir_a/")));
        assert!(
            !dir_a_hijacked,
            "deleting maximized dir_b/ must NOT silently hijack DiffView with sibling dir_a/"
        );
    }

    // 2. UI P0-2: `RunFlags::EXIT | RunFlags::INTERNAL` (`<:echo`, `<:edit`).
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let echo_cmd = crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::INTERNAL | crate::keymap::RunFlags::EXIT,
            command: "echo bye".to_string(),
        };
        let flow =
            crate::app::commands::execute_run_command(&mut app, &echo_cmd.command, &echo_cmd);
        assert_eq!(flow, Flow::Quit, "<:echo must return Flow::Quit");

        // `<:edit` on a real status file must queue `pending_editor` AND set `pending_exit_after_editor`.
        let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
        let file_idx = (0..app.views.status().unwrap().line_count())
            .find(|&i| {
                app.views
                    .status()
                    .unwrap()
                    .row_text(i)
                    .is_some_and(|t| t.trim_end().ends_with("dir_a/a.txt"))
            })
            .expect("untracked file row");
        app.views.status_mut().unwrap().set_cursor(file_idx, 24);
        let edit_cmd = crate::keymap::RunCommand {
            flags: crate::keymap::RunFlags::INTERNAL | crate::keymap::RunFlags::EXIT,
            command: "edit".to_string(),
        };
        let edit_flow =
            crate::app::commands::execute_run_command(&mut app, &edit_cmd.command, &edit_cmd);
        assert_eq!(
            edit_flow,
            Flow::Continue,
            "<:edit must defer quit until editor handover finishes"
        );
        assert!(app.ui.pending_editor.is_some());
        assert!(app.ui.pending_exit_after_editor);
    }

    // 3. UI P1-3 + P1-4: `d` (`ViewDiff`) and `c` (`ViewStage`) on `StatusRow::Header` open the
    //    section diff maximized; pressing `!` (`StatusRevert`) on that synthetic section diff
    //    shows `revert_section_diff_blocked` rather than `revert_commit_diff_blocked`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng), None);
        let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
        app.views.status_mut().unwrap().set_cursor(0, 24);
        assert!(app.views.status().unwrap().selected_item().is_none());
        assert!(app.views.status().unwrap().selected_section().is_some());

        let _ =
            crate::app::actions::execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 24);
        assert_eq!(app.active_view(), Some(ViewKind::Diff));
        assert!(app.views.is_maximized());
        assert!(app.views.diff().unwrap().diff().synthetic_kind.is_some());

        let _ = crate::app::actions::execute_action(&mut app, &Action::StatusRevert, 24);
        let cat = crate::i18n::catalog(app.config.options.locale());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.revert_section_diff_blocked),
            "StatusRevert on synthetic section diff must show section-diff notice, not commit-diff notice"
        );

        // Return to StatusView header and verify `c` (`ViewStage`) also opens maximized section diff.
        app.pop_active_view();
        assert_eq!(app.active_view(), Some(ViewKind::Status));
        let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
        assert_eq!(app.active_view(), Some(ViewKind::Diff));
        assert!(app.views.is_maximized());
    }
}

#[cfg(unix)]
#[test]
fn test_round23_ui_p0_1_atomic_typechange_staging_and_revert() {
    let dir = tempfile::TempDir::new().unwrap();
    let rp = dir.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(rp)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tigrs Tester"]);
    run(&["config", "user.email", "tester@example.com"]);
    std::fs::write(rp.join("target.txt"), "hello\n").unwrap();
    std::fs::write(rp.join("item"), "regular file content\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial"]);

    // Replace regular file `item` with symlink -> TypeChanged ('T').
    std::fs::remove_file(rp.join("item")).unwrap();
    std::os::unix::fs::symlink("target.txt", rp.join("item")).unwrap();

    let eng = tigrs_git::GitEngine::open(Some(rp)).unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng), None);
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);

    let item_idx = (0..app.views.status().unwrap().line_count())
        .find(|&i| {
            app.views
                .status()
                .unwrap()
                .row_text(i)
                .is_some_and(|t| t.trim_end().ends_with("item"))
        })
        .expect("typechange item row in StatusView");
    app.views.status_mut().unwrap().set_cursor(item_idx, 24);

    // Open stage/diff view on the typechange item.
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    // Move cursor to first content row (`DiffDel` / `DiffAdd`) inside the hunk.
    let dv = app.views.diff().unwrap();
    let content_row = (0..dv.line_count())
        .find(|&i| {
            matches!(
                dv.document().rows[i].row_type,
                crate::view::DiffLineType::DiffDel | crate::view::DiffLineType::DiffAdd
            )
        })
        .expect("content row in typechange diff");
    app.views
        .diff_mut()
        .unwrap()
        .set_cursor_wrap(content_row, 24);

    // 1. Line staging on a typechange item must be blocked with notice.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdateLine, 24);
    let cat = crate::i18n::catalog(app.config.options.locale());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_typechange_blocked)
    );
    for &loc in tigrs_core::Locale::ALL {
        assert!(
            !crate::i18n::catalog(loc)
                .notices
                .stage_line_typechange_blocked
                .is_empty()
        );
    }

    // 2. Hunk staging (`StatusUpdate`, bound to `'u'`) stages the typechange atomically as whole-file.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    let (_cs, tok) = CancellationToken::new();
    let rep_staged = app.engine.as_ref().unwrap().load_status(&tok).unwrap();
    assert!(
        rep_staged
            .staged
            .iter()
            .any(|it| it.path == "item" && it.status_code == 'T'),
        "typechange must stage atomically: {:?}",
        rep_staged.staged
    );
    assert!(!rep_staged.unstaged.iter().any(|it| it.path == "item"));

    // 3. `StatusUpdate` on the now-staged item unstages it atomically back to Unstaged.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    let rep_unstaged = app.engine.as_ref().unwrap().load_status(&tok).unwrap();
    assert!(
        rep_unstaged
            .unstaged
            .iter()
            .any(|it| it.path == "item" && it.status_code == 'T'),
        "typechange must unstage atomically: {:?}",
        rep_unstaged.unstaged
    );

    // 4. Reverting (`StatusRevert`) restores `item` from symlink back to regular file.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusRevert, 24);
    let meta = std::fs::symlink_metadata(rp.join("item")).unwrap();
    assert!(
        meta.file_type().is_file(),
        "reverted typechange must be regular file"
    );
    assert_eq!(
        std::fs::read_to_string(rp.join("item")).unwrap(),
        "regular file content\n"
    );
}

#[cfg(unix)]
#[test]
fn test_atomic_symlink_and_submodule_staging_and_revert_actions() {
    let tmp = tempfile::tempdir().unwrap();
    let rp = tmp.path().join("repo");
    std::fs::create_dir_all(&rp).unwrap();
    let run_in = |dir: &std::path::Path, args: &[&str]| -> Vec<u8> {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} in {} failed: {}",
            args,
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };

    run_in(&rp, &["init", "-b", "main"]);
    run_in(&rp, &["config", "user.name", "Test"]);
    run_in(&rp, &["config", "user.email", "test@example.com"]);
    run_in(&rp, &["config", "commit.gpgsign", "false"]);
    std::os::unix::fs::symlink("target_a", rp.join("link")).unwrap();
    run_in(&rp, &["add", "link"]);
    run_in(&rp, &["commit", "-m", "add symlink"]);

    // Add a submodule and commit.
    let sub_origin = tmp.path().join("sub_origin");
    std::fs::create_dir_all(&sub_origin).unwrap();
    run_in(&sub_origin, &["init", "-b", "main"]);
    run_in(&sub_origin, &["config", "user.name", "Test"]);
    run_in(&sub_origin, &["config", "user.email", "test@example.com"]);
    run_in(&sub_origin, &["config", "commit.gpgsign", "false"]);
    std::fs::write(sub_origin.join("f.txt"), "v1\n").unwrap();
    run_in(&sub_origin, &["add", "f.txt"]);
    run_in(&sub_origin, &["commit", "-m", "sub v1"]);
    run_in(
        &rp,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "sub",
        ],
    );
    run_in(&rp, &["commit", "-m", "add sub"]);

    // Retarget symlink and advance submodule HEAD.
    std::fs::remove_file(rp.join("link")).unwrap();
    std::os::unix::fs::symlink("target_b", rp.join("link")).unwrap();
    let sub_wt = rp.join("sub");
    let old_oid = String::from_utf8(run_in(&sub_wt, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_string();
    std::fs::write(sub_wt.join("f.txt"), "v2\n").unwrap();
    run_in(&sub_wt, &["config", "user.name", "Test"]);
    run_in(&sub_wt, &["config", "user.email", "test@example.com"]);
    run_in(&sub_wt, &["config", "commit.gpgsign", "false"]);
    run_in(&sub_wt, &["add", "f.txt"]);
    run_in(&sub_wt, &["commit", "-m", "sub v2"]);
    let new_oid = String::from_utf8(run_in(&sub_wt, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_string();

    let eng = tigrs_git::GitEngine::open(Some(&rp)).unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng), None);
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
    let cat = crate::i18n::catalog(app.config.options.locale());

    for &loc in tigrs_core::Locale::ALL {
        let c = crate::i18n::catalog(loc);
        assert!(!c.notices.stage_line_symlink_blocked.is_empty());
        assert!(!c.notices.stage_line_submodule_blocked.is_empty());
        assert!(!c.notices.revert_submodule_blocked.is_empty());
    }

    let select_status_item =
        |app: &mut AppState, section: tigrs_git::StatusSection, suffix: &str| {
            let idx = (0..app.views.status().unwrap().line_count())
                .find(|&i| {
                    app.views.status_mut().unwrap().set_cursor(i, 24);
                    app.views
                        .status()
                        .unwrap()
                        .selected_item()
                        .is_some_and(|it| it.section == section && it.path.ends_with(suffix))
                })
                .unwrap_or_else(|| panic!("item ({section:?}, *{suffix}) not found in StatusView"));
            app.views.status_mut().unwrap().set_cursor(idx, 24);
        };

    // --- Symlink workflow ---
    select_status_item(&mut app, tigrs_git::StatusSection::Unstaged, "link");
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    for target_type in [
        crate::view::DiffLineType::DiffDel,
        crate::view::DiffLineType::DiffAdd,
    ] {
        let row = {
            let dv = app.views.diff().unwrap();
            (0..dv.line_count())
                .find(|&i| dv.document().rows[i].row_type == target_type)
                .expect("diff row for symlink")
        };
        app.views.diff_mut().unwrap().set_cursor_wrap(row, 24);
        app.ui.status_message = None;
        let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdateLine, 24);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.stage_line_symlink_blocked)
        );
        app.ui.status_message = None;
        let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdatePart, 24);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(cat.notices.stage_line_symlink_blocked)
        );
        assert_eq!(run_in(&rp, &["show", ":link"]), b"target_a");
    }

    // `u` stages symlink atomically.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    assert_eq!(run_in(&rp, &["show", ":link"]), b"target_b");

    // Re-open the staged symlink in DiffView; verify line unstaging is blocked, then `u` unstages.
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
    select_status_item(&mut app, tigrs_git::StatusSection::Staged, "link");
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let staged_link_row = {
        let dv = app.views.diff().unwrap();
        (0..dv.line_count())
            .find(|&i| dv.document().rows[i].row_type == crate::view::DiffLineType::DiffDel)
            .expect("DiffDel row for staged symlink")
    };
    app.views
        .diff_mut()
        .unwrap()
        .set_cursor_wrap(staged_link_row, 24);
    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdateLine, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_symlink_blocked)
    );
    assert_eq!(run_in(&rp, &["show", ":link"]), b"target_b");
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    assert_eq!(run_in(&rp, &["show", ":link"]), b"target_a");

    // Re-open the unstaged symlink in DiffView and revert (`!`) back to `target_a`.
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
    select_status_item(&mut app, tigrs_git::StatusSection::Unstaged, "link");
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusRevert, 24);
    assert_eq!(
        std::fs::read_link(rp.join("link")).unwrap(),
        std::path::Path::new("target_a")
    );

    // --- Submodule workflow ---
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
    select_status_item(&mut app, tigrs_git::StatusSection::Unstaged, "sub");
    // `!` in StatusView must report revert_submodule_blocked instead of silently no-oping.
    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusRevert, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.revert_submodule_blocked)
    );
    assert_eq!(
        String::from_utf8(run_in(&sub_wt, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim(),
        new_oid
    );

    // Open submodule in DiffView.
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let sub_row = {
        let dv = app.views.diff().unwrap();
        (0..dv.line_count())
            .find(|&i| dv.document().rows[i].row_type == crate::view::DiffLineType::DiffAdd)
            .expect("DiffAdd row for submodule")
    };
    app.views.diff_mut().unwrap().set_cursor_wrap(sub_row, 24);

    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdateLine, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_submodule_blocked)
    );
    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdatePart, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_submodule_blocked)
    );
    assert!(
        String::from_utf8(run_in(&rp, &["ls-files", "-s", "sub"]))
            .unwrap()
            .contains(&old_oid)
    );

    // `!` in DiffView must report revert_submodule_blocked without running `git apply --reverse`.
    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusRevert, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.revert_submodule_blocked)
    );
    assert_eq!(
        String::from_utf8(run_in(&sub_wt, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim(),
        new_oid
    );

    // `u` stages submodule atomically via `stage_file_os`.
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    assert!(
        String::from_utf8(run_in(&rp, &["ls-files", "-s", "sub"]))
            .unwrap()
            .contains(&new_oid)
    );

    // Re-open staged submodule in DiffView; verify line unstage is blocked, then `u` unstages.
    let _ = crate::app::actions::view_switch::handle_view_status(&mut app);
    select_status_item(&mut app, tigrs_git::StatusSection::Staged, "sub");
    let _ = crate::app::actions::execute_action(&mut app, &Action::ViewStage, 24);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let staged_sub_row = {
        let dv = app.views.diff().unwrap();
        (0..dv.line_count())
            .find(|&i| dv.document().rows[i].row_type == crate::view::DiffLineType::DiffAdd)
            .expect("DiffAdd row for staged submodule")
    };
    app.views
        .diff_mut()
        .unwrap()
        .set_cursor_wrap(staged_sub_row, 24);
    app.ui.status_message = None;
    let _ = crate::app::actions::execute_action(&mut app, &Action::StageUpdateLine, 24);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.stage_line_submodule_blocked)
    );
    let _ = crate::app::actions::execute_action(&mut app, &Action::StatusUpdate, 24);
    assert!(
        String::from_utf8(run_in(&rp, &["ls-files", "-s", "sub"]))
            .unwrap()
            .contains(&old_oid)
    );
}

#[test]
fn test_macro_context_populates_repo_prefix_cdup_head_remote_text_and_old_side() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let nested = repo_root.join("a/b");
    std::fs::create_dir_all(&nested).unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .current_dir(&repo_root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["remote", "add", "origin", "https://example.com/origin.git"]);
    run_git(&[
        "remote",
        "add",
        "upstream",
        "https://example.com/upstream.git",
    ]);
    run_git(&["config", "branch.main.remote", "upstream"]);
    std::fs::write(nested.join("old.txt"), "line1\nline2\nline3\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial subject line"]);

    // 1. Subdirectory engine: prefix = "a/b/", cdup = "../../", head = "main", remote = "upstream".
    let sub_engine = GitEngine::open(Some(&nested)).unwrap();
    let head_oid = sub_engine.head_commit_id().unwrap();
    let mut main_view = crate::view::MainView::new("main".to_string());
    main_view.append_commits(vec![tigrs_git::CommitSummary {
        id: head_oid,
        parents: tigrs_git::ParentIds::new(),
        author_name: std::sync::Arc::from("Test User"),
        author_time_secs: 1_700_000_000,
        summary: Box::from("initial subject line"),
    }]);
    let mut app = AppState::with_engine_and_config(Some(sub_engine), None);
    app.views.open_main(main_view);

    let ctx = app.macro_context();
    assert_eq!(ctx.repo_prefix.as_deref(), Some("a/b/"));
    assert_eq!(ctx.repo_cdup.as_deref(), Some("../../"));
    assert_eq!(ctx.repo_head.as_deref(), Some("main"));
    assert_eq!(ctx.repo_remote.as_deref(), Some("upstream"));
    assert_eq!(ctx.text.as_deref(), Some("initial subject line"));
    let expanded = ctx
        .expand(
            "echo %(repo:prefix) %(repo:cdup) %(repo:head) %(repo:remote) %(text)",
            |_| None,
        )
        .expect("all repo + text macros must expand");
    assert_eq!(
        expanded,
        "echo 'a/b/' '../../' 'main' 'upstream' 'initial subject line'"
    );

    // 2. Repo root + detached HEAD falls back to full commit OID for repo:head and "origin" for repo:remote.
    let head_sha = run_git(&["rev-parse", "HEAD"]).trim().to_string();
    run_git(&["checkout", "--detach", "HEAD"]);
    let root_engine = GitEngine::open(Some(&repo_root)).unwrap();
    let detached_app = AppState::with_engine_and_config(Some(root_engine), None);
    let detached_ctx = detached_app.macro_context();
    assert_eq!(detached_ctx.repo_prefix.as_deref(), Some(""));
    assert_eq!(detached_ctx.repo_cdup.as_deref(), Some(""));
    assert_eq!(detached_ctx.repo_head.as_deref(), Some(head_sha.as_str()));
    assert_eq!(detached_ctx.repo_remote.as_deref(), Some("origin"));

    // 3. PagerView populates `%(text)` even without a repository engine.
    let pager = crate::view::PagerView::new(
        "stdin".to_string(),
        vec!["first piped line".to_string(), "second line".to_string()],
    );
    let mut pager_app = AppState::with_engine_and_config(None, None);
    pager_app.views.open_pager(pager);
    let pager_ctx = pager_app.macro_context();
    assert_eq!(pager_ctx.text.as_deref(), Some("first piped line"));
    assert_eq!(
        pager_ctx.expand("printf %s %(text)", |_| None).unwrap(),
        "printf %s 'first piped line'"
    );
}

#[test]
fn test_round1_c2_d1_d8_d10_d15_d16_d31_app_correctness_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let rp = tmp.path().join("repo");
    std::fs::create_dir_all(&rp).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(&rp)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("a.txt"), "v1\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "first commit"]);
    std::fs::write(rp.join("a.txt"), "v2\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "second commit"]);
    // Create an unstaged edit so MainView gets an Unstaged Changes row at index 0.
    std::fs::write(rp.join("a.txt"), "v3\n").unwrap();
    // Create a staged file so StatusView has a Staged item for D31.
    std::fs::write(rp.join("staged.txt"), "staged\n").unwrap();
    run(&["add", "staged.txt"]);

    let eng = GitEngine::open(Some(&rp)).unwrap();
    let head_oid = eng.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let (_src, tok) = CancellationToken::new();
    let commits: Vec<CommitSummary> = eng
        .stream_commits(None, Some(10), tok.clone())
        .unwrap()
        .flat_map(|b| b.unwrap())
        .collect();
    assert_eq!(commits.len(), 2);

    let mut mv = crate::view::MainView::new("main".to_string());
    mv.append_commits(commits);
    mv.set_finished();
    mv.set_changes_preserving_selection(
        vec![crate::view::ChangesRow {
            kind: crate::view::ChangesKind::Unstaged,
            file_count: 1,
        }],
        true,
    );
    mv.set_cursor(2, 20); // On "first commit" (index 2; index 0=Unstaged, index 1=HEAD)
    app.views.open_main(mv);

    // D1: Action::GotoHead lands on HEAD commit (index 1), NOT Changes row (index 0).
    let _ = execute_action(&mut app, &Action::GotoHead, 20);
    assert_eq!(app.views.main().unwrap().cursor_index(), 1);
    assert_eq!(
        app.views.main().unwrap().selected_commit().map(|c| c.id),
        Some(head_oid)
    );

    // C2: Mismatched-generation DiffWorkerResponse still clears `in_flight_diff_request_id`.
    app.tasks.in_flight_diff_request_id = Some(77);
    let stale_resp = crate::app::tasks::DiffWorkerResponse {
        target: crate::app::tasks::DiffRequestTarget::Changes(crate::view::ChangesKind::Unstaged),
        render_key: None,
        is_prefetch: false,
        generation: eng.generation() + 99,
        report_generation: None,
        request_id: 77,
        result: Err(tigrs_core::error::TigError::Cancelled),
        precomputed_view: None,
    };
    assert!(!crate::app::on_diff_result_with_height(
        &mut app, stale_resp, 20
    ));
    assert_eq!(
        app.tasks.in_flight_diff_request_id, None,
        "gen-mismatched response must still clear in_flight_diff_request_id"
    );

    // D8: `is_internal_non_shell_command` treats `:@...`, `:!...`, `::!...` as shell commands
    // (NOT internal commands) so macros get shell-quoted, and `:echo` does not double-expand.
    let run_cmd = |s: &str| crate::keymap::RunCommand {
        flags: crate::keymap::RunFlags::INTERNAL,
        command: s.to_string(),
    };
    assert!(!crate::app::commands::is_internal_non_shell_command(
        &run_cmd("!git show %(file)"),
        "!git show %(file)"
    ));
    assert!(!crate::app::commands::is_internal_non_shell_command(
        &run_cmd("@git show %(file)"),
        "@git show %(file)"
    ));
    assert!(!crate::app::commands::is_internal_non_shell_command(
        &run_cmd(":!git show %(file)"),
        ":!git show %(file)"
    ));
    assert!(crate::app::commands::is_internal_non_shell_command(
        &run_cmd("goto 10"),
        "goto 10"
    ));
    assert!(crate::app::commands::is_internal_non_shell_command(
        &run_cmd(":goto 10"),
        ":goto 10"
    ));

    // D10: `execute_search` preserves leading/trailing spaces in query.
    let pager = crate::view::PagerView::new(
        "ws".to_string(),
        vec!["nospacefoo".to_string(), "has  foo  spaces".to_string()],
    );
    app.views.open_pager(pager);
    crate::app::commands::execute_search(
        &mut app,
        "  foo  ",
        crate::search::SearchDirection::Forward,
        20,
    );
    assert_eq!(app.views.pager().unwrap().cursor(), 1);
    assert_eq!(
        app.ui.active_search.as_ref().map(|s| s.pattern.raw()),
        Some("  foo  ")
    );

    // D15: `ResetAll` preserves CLI `file_filter` / `rev_filter` overrides.
    app.config.cli_file_filter_override = Some(false);
    app.config.cli_rev_filter_override = Some(false);
    app.config.options.file_filter = true;
    app.config.options.rev_filter = true;
    app.apply_menu_action(crate::options::MenuAction::ResetAll);
    assert!(!app.config.options.file_filter);
    assert!(!app.config.options.rev_filter);

    // D16: Re-enabling `editor-line-number` via `:set`, `:toggle`, or `ResetAll` clears
    // `editor_line_number_disabled`.
    app.config.editor_line_number_disabled = true;
    execute_parsed_command(
        &mut app,
        ParsedCommand::parse(":set editor-line-number = yes"),
        20,
    );
    assert!(!app.config.editor_line_number_disabled);

    app.config.editor_line_number_disabled = true;
    app.apply_menu_action(crate::options::MenuAction::ResetAll);
    assert!(!app.config.editor_line_number_disabled);

    // D31: `Action::StatusRevert` (`!`) on a Staged item in StatusView emits `revert_staged_blocked`.
    let report = eng.load_status(&tok).unwrap();
    app.views.open_status(crate::view::StatusView::new(report));
    let staged_idx = (0..app.views.status().unwrap().line_count())
        .find(|&i| {
            app.views.status_mut().unwrap().set_cursor(i, 20);
            app.views
                .status()
                .unwrap()
                .selected_item()
                .is_some_and(|it| it.section == tigrs_git::StatusSection::Staged)
        })
        .expect("staged row");
    app.views.status_mut().unwrap().set_cursor(staged_idx, 20);
    app.ui.status_message = None;
    let _ = execute_action(&mut app, &Action::StatusRevert, 20);
    let cat = crate::i18n::catalog(app.config.options.locale());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(cat.notices.revert_staged_blocked)
    );
}

#[test]
fn test_round1_d9_d26_d27_d28_d29_d30_views_splits_and_async_refresh_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let rp = tmp.path().join("repo");
    std::fs::create_dir_all(&rp).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(&rp)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    let mut many_lines = String::new();
    for i in 1..=30 {
        use std::fmt::Write as _;
        let _ = writeln!(many_lines, "line {i}");
    }
    std::fs::write(rp.join("alpha.txt"), &many_lines).unwrap();
    std::fs::write(rp.join("beta.txt"), "beta v1\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "commit one"]);
    let c1_oid = {
        let eng_tmp = GitEngine::open(Some(&rp)).unwrap();
        eng_tmp.head_commit_id().unwrap()
    };

    std::fs::write(rp.join("beta.txt"), "beta v2\n").unwrap();
    run(&["add", "beta.txt"]);
    run(&["commit", "-m", "commit two"]);

    // Modify both files so StatusView lists both, plus a collapsed untracked dir with one valid
    // file and one escaping symlink (D9 partial-failure refresh test on Unix).
    std::fs::write(rp.join("alpha.txt"), format!("{many_lines}extra\n")).unwrap();
    std::fs::write(rp.join("beta.txt"), "beta v3\n").unwrap();

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "secret\n").unwrap();
        std::fs::create_dir_all(rp.join("untr_dir")).unwrap();
        std::fs::write(rp.join("untr_dir/aaa_good.txt"), "ok\n").unwrap();
        std::os::unix::fs::symlink(&outside, rp.join("untr_dir/zzz_escape")).unwrap();
    }

    let eng = GitEngine::open(Some(&rp)).unwrap();
    let c2_oid = eng.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    app.ui.last_terminal_size = Some((100, 24));
    let (_src, tok) = CancellationToken::new();

    // D9: Partial failure while staging collapsed untracked directory still refreshes StatusView
    // so `untr_dir/good.txt` appears in Staged immediately.
    #[cfg(unix)]
    {
        app.config.options.status_show_untracked_dirs = true;
        let report = eng.load_status(&tok).unwrap();
        let mut sv = crate::view::StatusView::new_with_options(report, true, false);
        let dir_row = (0..sv.line_count())
            .find(|&i| {
                sv.set_cursor(i, 20);
                sv.selected_item().is_some_and(|it| it.path == "untr_dir/")
            })
            .expect("collapsed untr_dir/ row");
        sv.set_cursor(dir_row, 20);
        app.views.open_status(sv);
        let _ = execute_action(&mut app, &Action::StatusUpdate, 20);
        assert!(
            app.views
                .status()
                .unwrap()
                .report()
                .staged
                .iter()
                .any(|it| it.path == "untr_dir/aaa_good.txt"),
            "partial failure during collapsed-dir staging must still refresh StatusView with succeeded files"
        );
    }

    // D26: Split `Status | Blob` syncs `BlobView` when scrolling between files in `StatusView`.
    {
        let report = eng.load_status(&tok).unwrap();
        let mut sv = crate::view::StatusView::new(report);
        let alpha_row = (0..sv.line_count())
            .find(|&i| {
                sv.set_cursor(i, 20);
                sv.selected_item().is_some_and(|it| it.path == "alpha.txt")
            })
            .expect("alpha.txt row");
        sv.set_cursor(alpha_row, 20);
        app.views.open_status(sv);
        app.views.set_maximized(false);
        let _ = crate::app::actions::view_switch::handle_view_blob(&mut app, 20);
        assert_eq!(app.views.blob().unwrap().path(), "alpha.txt");
        // Focus Status while keeping split `Status | Blob` open, then move to `beta.txt`.
        app.push_view(ViewKind::Status);
        app.views.set_maximized(false);
        assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Blob)));
        let _ = execute_action(&mut app, &Action::MoveDown, 20);
        assert_eq!(
            app.views.blob().unwrap().path(),
            "beta.txt",
            "scrolling StatusView in Status | Blob split must sync BlobView to selected file"
        );
    }

    // D27: `:goto <commit>` works in LogView-only sessions AND focuses buried MainView.
    {
        let mut log_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        log_app.ui.last_terminal_size = Some((100, 24));
        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        let d1 = eng.compute_commit_diff(c1_oid).unwrap();
        let mut lv = crate::view::LogView::new("main".to_string());
        lv.append_commit_diff(&d2, None);
        lv.append_commit_diff(&d1, None);
        log_app.views.open_log(lv);
        assert!(log_app.views.main().is_none());

        let c1_hex = c1_oid.to_hex().to_string();
        execute_parsed_command(&mut log_app, ParsedCommand::Goto(c1_hex.clone()), 20);
        assert_eq!(
            log_app.views.log().unwrap().selected_commit_id(),
            Some(c1_oid),
            ":goto must jump inside LogView when MainView is not open"
        );

        // When MainView is buried behind StatusView, `:goto` must jump and focus MainView.
        let commits: Vec<CommitSummary> = eng
            .stream_commits(None, Some(10), tok.clone())
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(commits);
        mv.set_finished();
        log_app.views.open_main(mv);
        log_app
            .views
            .open_status(crate::view::StatusView::new(eng.load_status(&tok).unwrap()));
        assert_eq!(log_app.active_view(), Some(ViewKind::Status));
        execute_parsed_command(&mut log_app, ParsedCommand::Goto(c1_hex), 20);
        assert_eq!(log_app.active_view(), Some(ViewKind::Main));
        assert_eq!(
            log_app
                .views
                .main()
                .unwrap()
                .selected_commit()
                .map(|c| c.id),
            Some(c1_oid)
        );
    }

    // D28: Opening BlobView in split mode at line 25 clamps viewport with post-split pane height.
    {
        let mut split_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        split_app.ui.last_terminal_size = Some((80, 24));
        split_app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        let matches = vec![tigrs_git::grep::GrepMatch {
            path: "alpha.txt".to_string(),
            raw_path: None,
            line_num: 25,
            content: "line 25".to_string(),
        }];
        let gv = crate::view::GrepView::new("line 25".to_string(), matches);
        split_app.views.open_grep(gv);
        split_app.views.set_maximized(false);
        let _ = execute_action(&mut split_app, &Action::Enter, 22);
        let bv = split_app.views.blob().expect("BlobView opened in split");
        let split_h = split_app.visible_height_for(ViewKind::Blob, 22);
        assert!(split_h < 22, "horizontal split must shrink BlobView height");
        assert_eq!(bv.cursor(), 24);
        assert!(
            bv.cursor() >= bv.scroll_offset() && bv.cursor() < bv.scroll_offset() + split_h,
            "BlobView target line must be visible inside post-split pane height {split_h}, scroll={}",
            bv.scroll_offset()
        );
    }

    // D29: `handle_view_log` rebuilds cached LogView when target commit is missing from it.
    {
        let mut log_rebuild_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let commits: Vec<CommitSummary> = eng
            .stream_commits(None, Some(10), tok.clone())
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(commits);
        mv.set_finished();
        // Pre-seed cached LogView with ONLY c2_oid (missing c1_oid).
        let mut stale_lv = crate::view::LogView::new("main".to_string());
        stale_lv.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        log_rebuild_app.views.set_log(stale_lv);
        // Select c1_oid in MainView and open LogView -> must rebuild LogView containing c1_oid!
        mv.set_cursor(1, 20);
        assert_eq!(mv.selected_commit().map(|c| c.id), Some(c1_oid));
        log_rebuild_app.views.open_main(mv);
        let _ = execute_action(&mut log_rebuild_app, &Action::OpenView(ViewKind::Log), 20);
        assert_eq!(
            log_rebuild_app.views.log().unwrap().selected_commit_id(),
            Some(c1_oid),
            "handle_view_log must rebuild cached LogView when target commit is absent"
        );
    }

    // D30: Async `RefreshWorkerPayload::Blame` refreshes split `Blame | Diff` AND does not let
    // `reconcile_open_diff_after_status_refresh` overwrite the commit diff.
    {
        let mut blame_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        blame_app.ui.last_terminal_size = Some((120, 24));
        let blob_v2 = eng.read_blob_at_commit_path(c2_oid, "beta.txt").unwrap();
        let bv = crate::view::BlameView::from_blob(c2_oid, blob_v2);
        blame_app.views.open_blame(bv);
        let d1 = eng.compute_commit_diff(c1_oid).unwrap();
        blame_app.views.set_diff(blame_app.create_diff_view(d1));
        blame_app.views.push_view(ViewKind::Diff);
        blame_app.views.push_view(ViewKind::Blame);
        blame_app.views.set_maximized(false);
        assert_eq!(
            blame_app.split_views(),
            Some((ViewKind::Blame, ViewKind::Diff))
        );

        // Deliver async RefreshWorkerPayload::Blame for c2_oid -> must sync split DiffView to c2_oid!
        let blame_v2 = eng.blame_file(c2_oid, "beta.txt").unwrap();
        let (req_id, _, _) = blame_app.tasks.refresh_task.begin_request();
        let resp = crate::app::tasks::RefreshWorkerResponse {
            request_id: req_id,
            generation: eng.generation(),
            payload: crate::app::tasks::RefreshWorkerPayload::Blame {
                commit_oid: c2_oid,
                path: "beta.txt".to_string(),
                result: Ok(blame_v2),
                status_report: Some(eng.load_status(&tok).unwrap()),
                visible_height: 22,
            },
        };
        assert!(crate::app::on_refresh_result(&mut blame_app, resp));
        assert_eq!(
            blame_app.views.diff().unwrap().commit_id(),
            c2_oid,
            "async RefreshWorkerPayload::Blame must sync split Blame | Diff to refreshed commit"
        );
    }
}

#[test]
fn test_round2_b2_c6_c7_c8_c9_split_blob_confirm_log_cancel_goto_clear_and_reconcile() {
    let tmp = tempfile::tempdir().unwrap();
    let rp = tmp.path().join("repo");
    std::fs::create_dir_all(&rp).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .current_dir(&rp)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    std::fs::write(rp.join("file.txt"), "v1 line\n").unwrap();
    run(&["add", "file.txt"]);
    run(&["commit", "-m", "commit 1"]);
    let c1_oid = GitEngine::open(Some(&rp))
        .unwrap()
        .head_commit_id()
        .unwrap();
    std::fs::write(rp.join("file.txt"), "v2 line\n").unwrap();
    run(&["add", "file.txt"]);
    run(&["commit", "-m", "commit 2"]);
    let eng = GitEngine::open(Some(&rp)).unwrap();
    let c2_oid = eng.head_commit_id().unwrap();
    let (_src, tok) = CancellationToken::new();

    // R2-B2 (Blame | Blob): Parent (`,`) and Back (`B`) sync split BlobView to parent/restored commit.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let blame_c2 = eng.blame_file(c2_oid, "file.txt").unwrap();
        app.views
            .open_blame(crate::view::BlameView::from_result(blame_c2));
        app.views.set_maximized(false);
        let _ = crate::app::actions::view_switch::handle_view_blob(&mut app, 22);
        assert_eq!(app.views.blob().unwrap().commit_oid(), c2_oid);
        app.push_view(ViewKind::Blame);
        app.views.set_maximized(false);
        assert_eq!(app.split_views(), Some((ViewKind::Blame, ViewKind::Blob)));

        let _ = execute_action(&mut app, &Action::Parent, 22);
        assert_eq!(
            app.views.blob().unwrap().commit_oid(),
            c1_oid,
            "Blame Parent must sync split BlobView to parent commit"
        );
        let _ = execute_action(&mut app, &Action::Back, 22);
        assert_eq!(
            app.views.blob().unwrap().commit_oid(),
            c2_oid,
            "Blame Back must sync split BlobView back to original commit"
        );
    }

    // R2-B2 (Status | Blob): Clearing last untracked item via revert clears stale split BlobView.
    {
        std::fs::write(rp.join("only_untracked.txt"), "temp\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let report = eng.load_status(&tok).unwrap();
        app.views.open_status(crate::view::StatusView::new(report));
        app.views.set_maximized(false);
        let _ = crate::app::actions::view_switch::handle_view_blob(&mut app, 22);
        assert_eq!(app.views.blob().unwrap().path(), "only_untracked.txt");
        app.push_view(ViewKind::Status);
        app.views.set_maximized(false);
        assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Blob)));

        let _ = execute_action(&mut app, &Action::StatusRevert, 22);
        assert!(
            app.views.blob().is_none(),
            "reverting the last status item must clear stale split BlobView"
        );
    }

    // R2-C6: Internal binding wrapping inner `?` (`:<?echo ...`) must open Confirm modal in
    // writable mode and be blocked immediately in Read-Only mode.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.views
            .open_main(crate::view::MainView::new("main".to_string()));
        let action = Action::parse(":<?echo confirmed_cmd").expect("parse :<? binding");
        let _ = execute_action(&mut app, &action, 22);
        assert!(
            matches!(app.modal, Some(ModalState::Confirm(_))),
            "internal `:<?...` binding must open confirmation modal before executing"
        );

        app.modal = None;
        app.config.options.read_only = true;
        app.sync_read_only_state();
        let _ = execute_action(&mut app, &action, 22);
        assert!(
            app.modal.is_none(),
            "read-only mode must block `:<?...` without opening confirmation modal"
        );
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(crate::app::READ_ONLY_WARNING_MSG)
        );
    }

    // R2-C7: Rebuilding LogView with <= 5 commits cancels any in-flight `log_task`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let (log_tx, _log_rx) = crossbeam_channel::unbounded();
        app.tasks.log_task.tx = Some(log_tx);
        let (old_req_id, _old_tok, _) = app.tasks.log_task.begin_request();
        assert!(app.tasks.log_task.is_current(old_req_id));

        // Seed cached LogView with ONLY c2_oid, then open LogView targeting c1_oid (2 total commits <= 5).
        let mut cached_log = crate::view::LogView::new("main".to_string());
        cached_log.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        app.views.set_log(cached_log);

        let commits: Vec<CommitSummary> = eng
            .stream_commits(None, Some(10), tok.clone())
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(commits);
        mv.set_finished();
        mv.set_cursor(1, 20); // c1_oid
        app.views.open_main(mv);

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Log), 20);
        assert!(
            !app.tasks.log_task.is_current(old_req_id),
            "rebuilding LogView with <= 5 commits must cancel previous in-flight log_task"
        );
    }

    // R2-C8: `Action::GotoHead` and `ParsedCommand::Goto` clear `pending_reload_log_commit`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let mut lv = crate::view::LogView::new("main".to_string());
        lv.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        lv.append_commit_diff(&eng.compute_commit_diff(c1_oid).unwrap(), None);
        lv.jump_to_commit(&c1_oid, 20);
        app.views.open_log(lv);

        app.tasks.pending_reload_log_commit = Some(c1_oid);
        let _ = execute_action(&mut app, &Action::GotoHead, 20);
        assert_eq!(app.tasks.pending_reload_log_commit, None);

        app.tasks.pending_reload_log_commit = Some(c2_oid);
        execute_parsed_command(
            &mut app,
            ParsedCommand::Goto(c1_oid.to_hex().to_string()),
            20,
        );
        assert_eq!(app.tasks.pending_reload_log_commit, None);
    }

    // R2-C9: Un-maximizing horizontal split and switching `vertical-split` keep cursor visible.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 24));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(
            (0..30)
                .map(|i| CommitSummary {
                    id: ObjectId::from_bytes_or_panic(&[i as u8 + 1; 20]),
                    parents: tigrs_git::ParentIds::new(),
                    author_name: std::sync::Arc::from("Dev"),
                    author_time_secs: 1_700_000_000,
                    summary: Box::from(format!("commit {i}")),
                })
                .collect(),
        );
        mv.set_finished();
        app.views.open_main(mv);
        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        app.views.open_diff(app.create_diff_view(d2));
        app.push_view(ViewKind::Main);
        // Maximize Main (22 rows), put cursor at row 15 with scroll_offset = 0, then un-maximize.
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        app.views.main_mut().unwrap().set_cursor(15, 22);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        let split_h = app.visible_height_for(ViewKind::Main, 22);
        let mv_after = app.views.main().unwrap();
        assert!(
            mv_after.cursor_index() >= mv_after.scroll_offset()
                && mv_after.cursor_index() < mv_after.scroll_offset() + split_h,
            "un-maximizing horizontal split must adjust scroll so cursor {} stays inside [{}..{})",
            mv_after.cursor_index(),
            mv_after.scroll_offset(),
            mv_after.scroll_offset() + split_h
        );

        // Wide terminal: vertical split (38 rows), cursor at row 25, switch to horizontal -> must reconcile.
        app.ui.last_terminal_size = Some((180, 40));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
        app.views.main_mut().unwrap().home();
        app.views.main_mut().unwrap().set_cursor(25, 38);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "vertical-split".to_string(),
                value: "horizontal".to_string(),
            },
            38,
        );
        let horiz_h = app.visible_height_for(ViewKind::Main, 38);
        let mv_horiz = app.views.main().unwrap();
        assert!(
            mv_horiz.cursor_index() >= mv_horiz.scroll_offset()
                && mv_horiz.cursor_index() < mv_horiz.scroll_offset() + horiz_h,
            "switching vertical-split to horizontal must keep cursor {} visible inside [{}..{})",
            mv_horiz.cursor_index(),
            mv_horiz.scroll_offset(),
            mv_horiz.scroll_offset() + horiz_h
        );
    }
}

#[test]
fn test_round3_resize_diff_refresh_goto_split_open_and_editor_blob_sync() {
    use crossterm::event::Event;
    use std::fmt::Write as _;

    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "R3 Tester"]);
    run(&["config", "user.email", "r3@example.com"]);
    std::fs::write(repo_dir.join("a.txt"), "line1\nline2\nline3\n").unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "c1"]);
    let c1_oid = GitEngine::open(Some(repo_dir))
        .unwrap()
        .head_commit_id()
        .unwrap();

    // Commit 2 modifies a.txt and adds a long generated Cargo.lock for diff-collapse-generated test.
    std::fs::write(repo_dir.join("a.txt"), "line1\nline2_v2\nline3\n").unwrap();
    let mut lock_body = String::new();
    for i in 0..60 {
        let _ = writeln!(lock_body, "pkg = \"v{i}\"");
    }
    std::fs::write(repo_dir.join("Cargo.lock"), lock_body).unwrap();
    run(&["add", "a.txt", "Cargo.lock"]);
    run(&["commit", "-m", "c2"]);
    let eng = GitEngine::open(Some(repo_dir)).unwrap();
    let c2_oid = eng.head_commit_id().unwrap();

    let make_main_30 = || {
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(
            (0..30)
                .map(|i| CommitSummary {
                    id: ObjectId::from_bytes_or_panic(&[i as u8 + 1; 20]),
                    parents: tigrs_git::ParentIds::new(),
                    author_name: std::sync::Arc::from("Dev"),
                    author_time_secs: 1_700_000_000,
                    summary: Box::from(format!("commit {i}")),
                })
                .collect(),
        );
        mv.set_finished();
        mv
    };

    // R3-6: `Event::Resize` shrink keeps cursor visible, AND grow clamps `scroll_offset` to `max_scroll`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 24));
        app.views.open_main(make_main_30());
        app.views.main_mut().unwrap().set_cursor(15, 22);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

        // Shrink height 24 -> 12 (visible height = 10): cursor 15 must be scrolled into view.
        let _ = handle_event(&Event::Resize(80, 12), &mut app, 10);
        assert_eq!(app.ui.last_terminal_size, Some((80, 12)));
        let mv_shrunk = app.views.main().unwrap();
        assert!(
            mv_shrunk.cursor_index() >= mv_shrunk.scroll_offset()
                && mv_shrunk.cursor_index() < mv_shrunk.scroll_offset() + 10,
            "shrink resize must keep cursor {} visible in [{}..{})",
            mv_shrunk.cursor_index(),
            mv_shrunk.scroll_offset(),
            mv_shrunk.scroll_offset() + 10
        );
        assert!(mv_shrunk.scroll_offset() > 0);

        // Grow height 12 -> 40 (visible height = 38 > 30 rows): scroll_offset must clamp back to 0.
        let _ = handle_event(&Event::Resize(80, 40), &mut app, 38);
        assert_eq!(
            app.views.main().unwrap().scroll_offset(),
            0,
            "grow resize taller than total rows must clamp scroll_offset back to 0"
        );
    }

    // R3-8: `refresh_diff_view()` clamps `scroll_offset` when collapsing generated files AND
    // toggling `wrap-lines` off reconciles scroll_offset.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 14));
        app.config.options.diff_collapse_generated = false;
        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        let mut dv = app.create_diff_view(d2);
        dv.end(12);
        assert!(dv.scroll_offset() > 20);
        app.views.open_diff(dv);

        app.config.options.diff_collapse_generated = true;
        app.refresh_diff_view();
        let dv_after = app.views.diff().unwrap();
        let max_scroll = dv_after.line_count().saturating_sub(12);
        assert!(
            dv_after.scroll_offset() <= max_scroll,
            "refresh_diff_view must clamp scroll_offset {} <= max_scroll {max_scroll}",
            dv_after.scroll_offset()
        );

        // Toggling `wrap-lines` off while scrolled to bottom of tall wrapped lines must clamp scroll.
        app.config.options.wrap_lines = true;
        let wide_diff = Arc::new(tigrs_git::CommitDiff {
            files: vec![tigrs_git::FileDiff {
                path: "wide.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                additions: 15,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 15,
                    func_context: None,
                    lines: (0..15)
                        .map(|i| tigrs_git::HunkLine {
                            kind: tigrs_git::DiffLineKind::Add,
                            content: format!("line_{i}_{}", "x".repeat(140)),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    raw_lines: Vec::new(),
                }],
                ..Default::default()
            }],
            ..(*eng.compute_commit_diff(c2_oid).unwrap()).clone()
        });
        let mut wdv = app.create_diff_view(wide_diff);
        let mut sink = Vec::new();
        wdv.render_with_options(&mut sink, 60, 14, &app.config.options)
            .unwrap();
        wdv.end(12);
        let wrapped_scroll = wdv.scroll_offset();
        app.views.open_diff(wdv);
        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "wrap-lines".to_string(),
                value: "false".to_string(),
            },
            12,
        );
        let dv_unwrapped = app.views.diff().unwrap();
        let unwrapped_max = dv_unwrapped.line_count().saturating_sub(12);
        assert!(
            wrapped_scroll >= unwrapped_max && dv_unwrapped.scroll_offset() <= unwrapped_max,
            "turning off wrap-lines must clamp scroll_offset {} <= {unwrapped_max}",
            dv_unwrapped.scroll_offset()
        );
    }

    // R3-11: `:goto` focuses buried `Log`, prefers visible `Log | Diff` over buried `Main`,
    // and focuses `Main` when maximized `Main | Pager` is on `Pager`.
    {
        // Case A: Log-only stack [Log, Help] -> `:goto c1` pushes/focuses Log and jumps to c1.
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let mut lv = crate::view::LogView::new("main".to_string());
        lv.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        lv.append_commit_diff(&eng.compute_commit_diff(c1_oid).unwrap(), None);
        app.views.open_log(lv);
        app.views
            .open_help(crate::view::HelpView::from_keymap(&app.ui.keymap));
        assert_eq!(app.active_view(), Some(ViewKind::Help));
        execute_parsed_command(
            &mut app,
            ParsedCommand::Goto(c1_oid.to_hex().to_string()),
            20,
        );
        assert_eq!(app.active_view(), Some(ViewKind::Log));
        assert_eq!(app.views.log().unwrap().selected_commit_id(), Some(c1_oid));

        // Case B: [Main, Log, Diff] split `Log | Diff` focused on `Diff` (maximized) -> `:goto c1`
        // jumps `Log` (NOT `Main`) and stays on maximized `Diff`.
        let mut app_ld = AppState::with_engine_and_config(Some(eng.clone()), None);
        let mut mv = crate::view::MainView::new("main".to_string());
        let (_s, tok) = CancellationToken::new();
        let commits: Vec<CommitSummary> = eng
            .stream_commits(None, Some(10), tok)
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        mv.append_commits(commits);
        mv.set_finished();
        app_ld.views.open_main(mv);
        let mut lv2 = crate::view::LogView::new("main".to_string());
        lv2.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        lv2.append_commit_diff(&eng.compute_commit_diff(c1_oid).unwrap(), None);
        app_ld.views.open_log(lv2);
        app_ld.open_diff_view(
            app_ld.create_diff_view(eng.compute_commit_diff(c2_oid).unwrap()),
            true,
        );
        execute_parsed_command(
            &mut app_ld,
            ParsedCommand::Goto(c1_oid.to_hex().to_string()),
            20,
        );
        assert_eq!(app_ld.active_view(), Some(ViewKind::Diff));
        assert_eq!(
            app_ld.views.log().unwrap().selected_commit_id(),
            Some(c1_oid)
        );

        // Case C: Maximized `Main | Pager` focused on `Pager` -> `:goto c1` pushes/focuses `Main`.
        let mut app_mp = AppState::with_engine_and_config(Some(eng.clone()), None);
        let mut mv2 = crate::view::MainView::new("main".to_string());
        let (_s2, tok2) = CancellationToken::new();
        let commits2: Vec<CommitSummary> = eng
            .stream_commits(None, Some(10), tok2)
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        mv2.append_commits(commits2);
        mv2.set_finished();
        app_mp.views.open_main(mv2);
        app_mp.views.open_pager(crate::view::PagerView::new(
            "pager".to_string(),
            vec!["hello".to_string()],
        ));
        app_mp.views.set_maximized(true);
        assert_eq!(app_mp.active_view(), Some(ViewKind::Pager));
        execute_parsed_command(
            &mut app_mp,
            ParsedCommand::Goto(c1_oid.to_hex().to_string()),
            20,
        );
        assert_eq!(app_mp.active_view(), Some(ViewKind::Main));
        assert_eq!(
            app_mp.views.main().unwrap().selected_commit_id(),
            Some(c1_oid)
        );
    }

    // R3-12: Opening split `Diff`, `Blob`, or `Pager` reconciles primary `Main` scroll_offset.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 24));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        app.views.open_main(make_main_30());
        app.views.main_mut().unwrap().set_cursor(15, 22);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);

        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        app.open_diff_view(app.create_diff_view(d2), false);
        let split_h = app.visible_height_for(ViewKind::Main, 22);
        let mv_d = app.views.main().unwrap();
        assert!(
            mv_d.cursor_index() >= mv_d.scroll_offset()
                && mv_d.cursor_index() < mv_d.scroll_offset() + split_h,
            "open_diff_view must reconcile Main scroll_offset"
        );

        // Open BlobView in split over GrepView (valid Blob split owner) at row 15 -> must reconcile.
        app.views.clear_view(ViewKind::Diff);
        let matches: Vec<tigrs_git::GrepMatch> = (1..=30)
            .map(|ln| tigrs_git::GrepMatch {
                path: "a.txt".to_string(),
                raw_path: None,
                line_num: ln,
                content: format!("match line {ln}"),
            })
            .collect();
        let mut gv = crate::view::GrepView::new("match".to_string(), matches);
        gv.set_cursor(15, 22);
        assert_eq!(gv.scroll_offset(), 0);
        app.views.open_grep(gv);
        let blob = eng.read_blob_at_commit_path(c2_oid, "a.txt").unwrap();
        app.open_blob_view(
            crate::view::BlobView::new_with_options(c2_oid, blob, &app.config.options),
            false,
        );
        let grep_split_h = app.visible_height_for(ViewKind::Grep, 22);
        let gv_b = app.views.grep().unwrap();
        assert!(
            gv_b.cursor() >= gv_b.scroll_offset()
                && gv_b.cursor() < gv_b.scroll_offset() + grep_split_h,
            "open_blob_view must reconcile Grep scroll_offset"
        );

        // Reset to unsplit Main at row 15, open hidden cached PagerView in split.
        app.views.clear_view(ViewKind::Blob);
        app.views.clear_view(ViewKind::Grep);
        app.views.set_pager(crate::view::PagerView::new(
            "pager".to_string(),
            vec!["p".to_string()],
        ));
        app.views.hide_view(ViewKind::Pager);
        app.views.main_mut().unwrap().home();
        app.views.main_mut().unwrap().set_cursor(15, 22);
        assert_eq!(app.views.main().unwrap().scroll_offset(), 0);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Pager), 22);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Pager)));
        let mv_p = app.views.main().unwrap();
        assert!(
            mv_p.cursor_index() >= mv_p.scroll_offset()
                && mv_p.cursor_index() < mv_p.scroll_offset() + split_h,
            "handle_view_pager must reconcile Main scroll_offset"
        );
    }

    // R3-13: `refresh_after_editor` syncs/clears `Status | Blob` & `Blame | Blob`, and
    // `reload_history_sync` syncs `Log | Blob`.
    {
        // Dirty worktree edit -> open Status | Blob, edit file on disk, verify refresh updates Blob,
        // then restore clean file and verify refresh clears stale Blob.
        std::fs::write(repo_dir.join("a.txt"), "line1\nedited_v1\nline3\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let (_s, tok) = CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();
        let mut sv = crate::view::StatusView::new(report);
        // Move cursor onto the file entry (`a.txt`) in StatusView.
        let file_row = (0..sv.line_count())
            .find(|&i| matches!(sv.row_at(i), Some(crate::view::StatusRow::Item(_))))
            .expect("status entry row");
        sv.set_cursor(file_row, 20);
        app.views.open_status(sv);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Blob), 20);
        assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Blob)));
        app.push_view(ViewKind::Status);

        std::fs::write(repo_dir.join("a.txt"), "line1\nedited_v2_on_disk\nline3\n").unwrap();
        refresh_after_editor(&mut app, (120, 24));
        let updated_lines = app
            .views
            .blob()
            .expect("blob refreshed")
            .raw_lines()
            .iter()
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            updated_lines.contains("edited_v2_on_disk"),
            "refresh_after_editor must update split Status | Blob, got: {updated_lines:?}"
        );

        // Revert file to HEAD (working tree becomes clean) -> split BlobView must be cleared.
        std::fs::write(repo_dir.join("a.txt"), "line1\nline2_v2\nline3\n").unwrap();
        refresh_after_editor(&mut app, (120, 24));
        assert!(
            app.views.blob().is_none(),
            "refresh_after_editor must clear stale split BlobView when Status becomes empty"
        );

        // `reload_history_sync` with `Log | Blob` syncs the split BlobView.
        let mut app_lb = AppState::with_engine_and_config(Some(eng.clone()), None);
        app_lb.ui.last_terminal_size = Some((120, 24));
        let mut lv = crate::view::LogView::new("main".to_string());
        lv.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        lv.append_commit_diff(&eng.compute_commit_diff(c1_oid).unwrap(), None);
        // Position LogView cursor on a file line in `a.txt` under c2_oid.
        let a_row = (0..lv.line_count())
            .find(|&i| {
                lv.line_at(i)
                    .is_some_and(|l| l.file_path.as_deref() == Some("a.txt"))
            })
            .expect("log a.txt row");
        lv.set_cursor(a_row, 20);
        app_lb.views.open_log(lv);
        let stale_blob = eng.read_blob_at_commit_path(c1_oid, "a.txt").unwrap();
        app_lb.open_blob_view(
            crate::view::BlobView::new_with_options(c1_oid, stale_blob, &app_lb.config.options),
            false,
        );
        app_lb.push_view(ViewKind::Log);
        assert_eq!(app_lb.views.blob().unwrap().commit_oid(), c1_oid);
        app_lb.reload_history_sync();
        assert_eq!(
            app_lb.views.blob().unwrap().commit_oid(),
            c2_oid,
            "reload_history_sync must resync split Log | Blob to active LogView commit"
        );

        // `refresh_after_editor` with `Blame | Blob` keeps the split BlobView synced.
        let mut blame_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        blame_app.ui.last_terminal_size = Some((120, 24));
        let blame_res = eng.blame_file(c2_oid, "a.txt").unwrap();
        let mut bv_blame =
            crate::view::BlameView::from_result_with_options(blame_res, &blame_app.config.options);
        bv_blame.set_cursor(1, 20); // line 2 modified in c2_oid
        blame_app.views.open_blame(bv_blame);
        let stale_blob_bb = eng.read_blob_at_commit_path(c1_oid, "a.txt").unwrap();
        blame_app.open_blob_view(
            crate::view::BlobView::new_with_options(
                c1_oid,
                stale_blob_bb,
                &blame_app.config.options,
            ),
            false,
        );
        blame_app.push_view(ViewKind::Blame);
        assert_eq!(blame_app.views.blob().unwrap().commit_oid(), c1_oid);
        refresh_after_editor(&mut blame_app, (120, 24));
        assert_eq!(
            blame_app.views.blob().unwrap().commit_oid(),
            c2_oid,
            "refresh_after_editor must resync split Blame | Blob to active BlameView line commit"
        );
    }
}

#[test]
fn test_round4_view_maximize_tab_wrap_aliases_and_maximized_stepping() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "R4 Tester"]);
    run(&["config", "user.email", "r4@example.com"]);
    std::fs::write(repo_dir.join("alpha.txt"), "a1\na2\n").unwrap();
    std::fs::write(repo_dir.join("beta.txt"), "b1\nb2\n").unwrap();
    run(&["add", "alpha.txt", "beta.txt"]);
    run(&["commit", "-m", "c1"]);
    let c1_oid = GitEngine::open(Some(repo_dir))
        .unwrap()
        .head_commit_id()
        .unwrap();

    std::fs::write(repo_dir.join("alpha.txt"), "a1\na2_v2\n").unwrap();
    std::fs::write(repo_dir.join("beta.txt"), "b1\nb2_v2\n").unwrap();
    run(&["add", "alpha.txt", "beta.txt"]);
    run(&["commit", "-m", "c2"]);
    let eng = GitEngine::open(Some(repo_dir)).unwrap();
    let c2_oid = eng.head_commit_id().unwrap();

    let make_main_n = |n: usize| {
        let mut mv = crate::view::MainView::new("main".to_string());
        mv.append_commits(
            (0..n)
                .map(|i| CommitSummary {
                    id: ObjectId::from_bytes_or_panic(&[i as u8 + 1; 20]),
                    parents: tigrs_git::ParentIds::new(),
                    author_name: std::sync::Arc::from("Dev"),
                    author_time_secs: 1_700_000_000,
                    summary: Box::from(format!("commit {i}")),
                })
                .collect(),
        );
        mv.set_finished();
        mv
    };

    // R4-4a: Maximizing narrow vertical-split SBS `DiffView` via `d` (`ViewDiff`) upgrades to
    // SideBySide immediately.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 40));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Vertical;
        app.config.options.diff_layout = crate::options::DiffLayout::SideBySide;
        app.config.options.side_by_side_min_width = 80;
        app.views.open_main(make_main_n(10));
        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        app.open_diff_view(app.create_diff_view(d2), false);
        assert!(
            !app.views.diff().unwrap().is_side_by_side_document(),
            "split 60-col diff pane (< 80) starts downgraded to Unified"
        );
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 38);
        assert!(app.views.is_maximized());
        assert!(
            app.views.diff().unwrap().is_side_by_side_document(),
            "maximizing Diff via ViewDiff (`d`) to 120 cols (>= 80) must upgrade to SideBySide"
        );
    }

    // R4-4b & R4-4c: `ViewMain` maximize clamps `scroll_offset`, and `ViewNext` (`Tab`) after
    // terminal shrink while buried brings the cursor back on-screen.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 24));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        app.views.open_main(make_main_n(15));
        let d2 = eng.compute_commit_diff(c2_oid).unwrap();
        app.open_diff_view(app.create_diff_view(d2), false);
        app.push_view(ViewKind::Main);
        let split_h = app.visible_height_for(ViewKind::Main, 22);
        app.views.main_mut().unwrap().set_cursor(14, split_h);
        assert!(app.views.main().unwrap().scroll_offset() > 0);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Main), 22);
        assert!(app.views.is_maximized());
        assert_eq!(
            app.views.main().unwrap().scroll_offset(),
            0,
            "maximizing 15-row Main to 22 rows via ViewMain must clamp scroll_offset to 0"
        );

        // Buried 30-row Main with cursor at 20, scroll 0 -> maximize Diff -> shrink 80x12 -> Tab.
        let mut tab_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        tab_app.ui.last_terminal_size = Some((80, 24));
        tab_app.views.open_main(make_main_n(30));
        tab_app.views.main_mut().unwrap().set_cursor(20, 22);
        assert_eq!(tab_app.views.main().unwrap().scroll_offset(), 0);
        tab_app.open_diff_view(
            tab_app.create_diff_view(eng.compute_commit_diff(c2_oid).unwrap()),
            true,
        );
        let _ = handle_event(&crossterm::event::Event::Resize(80, 12), &mut tab_app, 10);
        let _ = execute_action(&mut tab_app, &Action::ViewNext, 10);
        assert_eq!(tab_app.active_view(), Some(ViewKind::Main));
        let mv = tab_app.views.main().unwrap();
        assert!(
            mv.cursor_index() >= mv.scroll_offset() && mv.cursor_index() < mv.scroll_offset() + 10,
            "Tab onto buried Main after shrink must scroll cursor {} into [{}..{})",
            mv.cursor_index(),
            mv.scroll_offset(),
            mv.scroll_offset() + 10
        );
    }

    // R4-5: `:set wrap = no` and `:set line-wrap = yes` aliases reconcile `DiffView` scroll.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((60, 14));
        app.config.options.wrap_lines = true;
        let wide_diff = Arc::new(tigrs_git::CommitDiff {
            files: vec![tigrs_git::FileDiff {
                path: "wide.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                additions: 15,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 15,
                    func_context: None,
                    lines: (0..15)
                        .map(|i| tigrs_git::HunkLine {
                            kind: tigrs_git::DiffLineKind::Add,
                            content: format!("line_{i}_{}", "x".repeat(140)),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    raw_lines: Vec::new(),
                }],
                ..Default::default()
            }],
            ..(*eng.compute_commit_diff(c2_oid).unwrap()).clone()
        });
        let mut wdv = app.create_diff_view(wide_diff);
        let mut sink = Vec::new();
        wdv.render_with_options(&mut sink, 60, 14, &app.config.options)
            .unwrap();
        wdv.end(12);
        app.views.open_diff(wdv);

        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "wrap".to_string(),
                value: "no".to_string(),
            },
            12,
        );
        let dv_no = app.views.diff().unwrap();
        let max_no = dv_no.line_count().saturating_sub(12);
        assert!(
            dv_no.scroll_offset() <= max_no,
            "`:set wrap = no` must clamp scroll_offset {} <= {max_no}",
            dv_no.scroll_offset()
        );

        execute_parsed_command(
            &mut app,
            ParsedCommand::Set {
                variable: "line-wrap".to_string(),
                value: "yes".to_string(),
            },
            12,
        );
        let dv_yes = app.views.diff().unwrap();
        assert!(
            dv_yes.scroll_offset() > max_no,
            "`:set line-wrap = yes` must adjust wrapped scroll_offset ({}) so bottom cursor stays on screen",
            dv_yes.scroll_offset()
        );
    }

    // R4-6 & R4-7: `Action::Next` (`J`) works in maximized `Status | Blob`, `Log | Blob`,
    // `Blame | Blob`, AND maximized `Status | Diff` opened from a `StatusRow::Header`.
    {
        std::fs::write(repo_dir.join("alpha.txt"), "a1\na2_dirty\n").unwrap();
        std::fs::write(repo_dir.join("beta.txt"), "b1\nb2_dirty\n").unwrap();
        let (_s, tok) = CancellationToken::new();
        let report = eng.load_status(&tok).unwrap();

        // R4-6a: Maximized `Status | Blob` steps from `alpha.txt` to `beta.txt`.
        let mut status_blob_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        status_blob_app.ui.last_terminal_size = Some((120, 24));
        let mut sv = crate::view::StatusView::new(report.clone());
        let first_item = (0..sv.line_count())
            .find(|&i| matches!(sv.row_at(i), Some(crate::view::StatusRow::Item(_))))
            .expect("first status item");
        sv.set_cursor(first_item, 20);
        status_blob_app.views.open_status(sv);
        let _ = execute_action(&mut status_blob_app, &Action::OpenView(ViewKind::Blob), 20);
        status_blob_app.set_maximized(true);
        let initial_path = status_blob_app.views.blob().unwrap().path().to_string();
        let _ = execute_action(&mut status_blob_app, &Action::Next, 20);
        assert_ne!(
            status_blob_app.views.blob().unwrap().path(),
            initial_path,
            "Action::Next in maximized Status | Blob must advance BlobView to the next file"
        );

        // R4-6b: Maximized `Log | Blob` steps from first diffstat file to second diffstat file.
        let mut log_blob_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        log_blob_app.ui.last_terminal_size = Some((120, 24));
        let mut lv = crate::view::LogView::new("main".to_string());
        lv.append_commit_diff(&eng.compute_commit_diff(c2_oid).unwrap(), None);
        let first_log_file = (0..lv.line_count())
            .find(|&i| lv.line_at(i).is_some_and(|l| l.file_path.is_some()))
            .expect("first log diffstat file");
        lv.set_cursor(first_log_file, 20);
        log_blob_app.views.open_log(lv);
        let _ = execute_action(&mut log_blob_app, &Action::OpenView(ViewKind::Blob), 20);
        log_blob_app.set_maximized(true);
        let log_blob_path_1 = log_blob_app.views.blob().unwrap().path().to_string();
        let _ = execute_action(&mut log_blob_app, &Action::Next, 20);
        assert_ne!(
            log_blob_app.views.blob().unwrap().path(),
            log_blob_path_1,
            "Action::Next in maximized Log | Blob must advance BlobView to next diffstat file"
        );

        // R4-6c: Maximized `Blame | Blob` steps `BlobView` cursor from line 1 (0) to line 2 (1).
        let mut app_blame = AppState::with_engine_and_config(Some(eng.clone()), None);
        app_blame.ui.last_terminal_size = Some((120, 24));
        let blame_res = eng.blame_file(c2_oid, "alpha.txt").unwrap();
        let mut blv =
            crate::view::BlameView::from_result_with_options(blame_res, &app_blame.config.options);
        blv.set_cursor(0, 20);
        app_blame.views.open_blame(blv);
        let _ = execute_action(&mut app_blame, &Action::OpenView(ViewKind::Blob), 20);
        app_blame.set_maximized(true);
        assert_eq!(app_blame.views.blob().unwrap().cursor(), 0);
        assert_ne!(c1_oid, c2_oid);
        let _ = execute_action(&mut app_blame, &Action::Next, 20);
        assert_eq!(
            app_blame.views.blob().unwrap().cursor(),
            1,
            "Action::Next in maximized Blame | Blob must advance BlobView cursor to line 2"
        );

        // R4-7: Maximized `Status | Diff` opened from `StatusRow::Header` steps onto first file item.
        let mut status_diff_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        status_diff_app.ui.last_terminal_size = Some((120, 24));
        let mut sv2 = crate::view::StatusView::new(report);
        let header_row = (0..sv2.line_count())
            .find(|&i| matches!(sv2.row_at(i), Some(crate::view::StatusRow::Header { .. })))
            .expect("status section header");
        sv2.set_cursor(header_row, 20);
        status_diff_app.views.open_status(sv2);
        let _ = execute_action(&mut status_diff_app, &Action::OpenView(ViewKind::Diff), 20);
        assert!(status_diff_app.views.is_maximized());
        assert!(
            status_diff_app
                .views
                .diff()
                .unwrap()
                .status_item()
                .is_none(),
            "header diff opens as synthetic section diff"
        );
        let _ = execute_action(&mut status_diff_app, &Action::Next, 20);
        assert!(
            status_diff_app
                .views
                .diff()
                .unwrap()
                .status_item()
                .is_some(),
            "Action::Next in maximized Status | Diff opened from header must step onto file item diff"
        );
    }
}

#[test]
fn test_round5_log_filters_wrap_width_reconcile_refs_sync_and_open_blame() {
    use std::fmt::Write as _;

    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "R5 Tester"]);
    run(&["config", "user.email", "r5@example.com"]);

    let mut long_v1 = String::new();
    for i in 1..=20 {
        let _ = writeln!(long_v1, "line_{i:02}_v1");
    }
    std::fs::write(repo_dir.join("a.txt"), &long_v1).unwrap();
    run(&["add", "a.txt"]);
    run(&["commit", "-m", "c1_a"]);
    let c1_oid = GitEngine::open(Some(repo_dir))
        .unwrap()
        .head_commit_id()
        .unwrap();
    run(&["branch", "older_ref"]);

    std::fs::write(repo_dir.join("b.txt"), "b_v1\n").unwrap();
    run(&["add", "b.txt"]);
    run(&["commit", "-m", "c2_b"]);
    let eng = GitEngine::open(Some(repo_dir)).unwrap();
    let c2_oid = eng.head_commit_id().unwrap();

    // R5-10: `handle_view_log` preserves filtered MainView / cached LogView / `commit_order`
    // instead of unconditionally falling back to HEAD when active view has no selected commit.
    {
        std::fs::write(repo_dir.join("b.txt"), "b_dirty\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.config.active_rev_args = Some(tigrs_git::ParsedRevArgs {
            rev_tokens: Vec::new(),
            pathspecs: vec!["a.txt".to_string()],
        });
        app.config.options.file_filter = true;
        let (_s, tok) = CancellationToken::new();
        let spec = app.resolve_active_revwalk_spec(&eng).unwrap();
        let commits: Vec<CommitSummary> = eng
            .stream_commits_spec(spec, Some(10), tok.clone())
            .unwrap()
            .flat_map(|b| b.unwrap())
            .collect();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].id, c1_oid);

        let mut mv = crate::view::MainView::new("main -- a.txt".to_string());
        mv.set_changes(vec![crate::view::ChangesRow {
            kind: crate::view::ChangesKind::Unstaged,
            file_count: 1,
        }]);
        mv.append_commits(commits);
        mv.set_finished();
        mv.set_cursor(0, 20); // cursor on "Unstaged changes" (`selected_commit_id() == None`)
        app.views.open_main(mv);

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Log), 20);
        let lv = app.views.log().expect("LogView opened");
        assert_eq!(
            lv.commit_indices().len(),
            1,
            "ViewLog from Unstaged changes row must preserve filtered MainView [C1] instead of falling back to HEAD"
        );
        assert_eq!(lv.selected_commit_id(), Some(c1_oid));

        // Switching Status -> ViewLog must reuse cached filtered LogView without clobbering it.
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Log), 20);
        assert_eq!(app.views.log().unwrap().commit_indices().len(), 1);
        assert_eq!(app.views.log().unwrap().selected_commit_id(), Some(c1_oid));

        // Without MainView and with `commit_order = Reverse`, ViewLog must honor `resolve_active_revwalk_spec`.
        let mut rev_app = AppState::with_engine_and_config(Some(eng.clone()), None);
        rev_app.config.options.commit_order = tigrs_core::CommitOrder::Reverse;
        rev_app
            .views
            .open_status(crate::view::StatusView::new(eng.load_status(&tok).unwrap()));
        let _ = execute_action(&mut rev_app, &Action::OpenView(ViewKind::Log), 20);
        let rev_lv = rev_app.views.log().expect("reverse LogView");
        assert_eq!(
            rev_lv.selected_commit_id(),
            Some(c1_oid),
            "ViewLog without MainView must use resolve_active_revwalk_spec (Reverse puts c1 first)"
        );
        std::fs::write(repo_dir.join("b.txt"), "b_v1\n").unwrap();
    }

    // R5-11: `reconcile_split_viewports()` updates `WrapLayoutKey.width` on resize so narrowing
    // keeps bottom cursor visible and widening clamps scroll_offset back to 0.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        app.config.options.wrap_lines = true;
        let long_diff = Arc::new(tigrs_git::CommitDiff {
            files: vec![tigrs_git::FileDiff {
                path: "wrap_w.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                additions: 7,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 7,
                    func_context: None,
                    lines: (0..7)
                        .map(|i| tigrs_git::HunkLine {
                            kind: tigrs_git::DiffLineKind::Add,
                            content: format!("row_{i:02}_{}", "w".repeat(100)),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    raw_lines: Vec::new(),
                }],
                ..Default::default()
            }],
            ..(*eng.compute_commit_diff(c2_oid).unwrap()).clone()
        });
        let mut dv = app.create_diff_view(long_diff);
        let mut sink = Vec::new();
        dv.render_with_options(&mut sink, 120, 24, &app.config.options)
            .unwrap();
        dv.end(22);
        app.views.open_diff(dv);
        let scroll_wide = app.views.diff().unwrap().scroll_offset();
        assert_eq!(
            scroll_wide, 0,
            "all rows fit in 22 screen rows at width 120"
        );

        let _ = handle_event(&crossterm::event::Event::Resize(40, 24), &mut app, 22);
        assert!(
            app.views.diff().unwrap().scroll_offset() > 0,
            "narrowing to width 40 must update WrapLayoutKey.width and advance scroll_offset"
        );

        let _ = handle_event(&crossterm::event::Event::Resize(120, 24), &mut app, 22);
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            0,
            "widening back to 120 must clamp scroll_offset back to 0"
        );
    }

    // R5-12: `handle_view_refs` invoked while focused in `Refs | Diff` resyncs split `DiffView`
    // to the newly refreshed row-0 ref commit.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let refs = eng.list_refs().unwrap();
        let mut rv = crate::view::RefsView::new(refs);
        let row0_oid = rv.selected_commit_id().expect("row 0 commit");
        let other_idx = (0..rv.line_count())
            .find(|&i| {
                rv.set_cursor(i, 20);
                rv.selected_commit_id().is_some_and(|id| id != row0_oid)
            })
            .expect("second distinct ref commit");
        rv.set_cursor(other_idx, 20);
        let other_oid = rv.selected_commit_id().unwrap();
        app.views.open_refs(rv);
        app.open_diff_view(
            app.create_diff_view(eng.compute_commit_diff(other_oid).unwrap()),
            false,
        );
        assert_eq!(app.split_views(), Some((ViewKind::Refs, ViewKind::Diff)));
        assert_eq!(app.views.diff().unwrap().commit_id(), other_oid);

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Refs), 20);
        assert_eq!(
            app.views.diff().unwrap().commit_id(),
            row0_oid,
            "ViewRefs from Refs | Diff must resync split DiffView to refreshed row-0 ref"
        );
    }

    // R5-13: `open_blame` uses post-open horizontal split height AND syncs split `DiffView`
    // on the cached blame path.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 24));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        // Prime blame cache for `a.txt` at `c2_oid` (all 20 lines blamed to `c1_oid`).
        let cached = eng.blame_file(c2_oid, "a.txt").unwrap();
        app.views
            .open_blame(crate::view::BlameView::from_result_with_options(
                cached,
                &app.config.options,
            ));
        app.open_diff_view(
            app.create_diff_view(eng.compute_commit_diff(c2_oid).unwrap()),
            false,
        );
        assert_eq!(app.split_views(), Some((ViewKind::Blame, ViewKind::Diff)));
        assert_eq!(app.views.diff().unwrap().commit_id(), c2_oid);

        // Call `open_blame` from focused Diff (visible_height = 14) targeting line 13 (cursor = 12).
        crate::app::dispatch::open_blame(&mut app, c2_oid, "a.txt", 12, 14);
        let blame_vis = app.visible_height_for(ViewKind::Blame, 22);
        let bv = app.views.blame().unwrap();
        assert!(
            bv.cursor() >= bv.scroll_offset() && bv.cursor() < bv.scroll_offset() + blame_vis,
            "open_blame must scroll cursor {} into post-open split height {blame_vis} (scroll={})",
            bv.cursor(),
            bv.scroll_offset()
        );
        assert_eq!(
            app.views.diff().unwrap().commit_id(),
            c1_oid,
            "cached open_blame in Blame | Diff must sync split DiffView to blamed commit c1_oid"
        );
    }
}

#[test]
fn test_round6_tree_blob_sync_changes_diff_height_and_wrap_option_reconcile() {
    use std::fmt::Write as _;

    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    let mut base_content = String::new();
    for i in 1..=30 {
        writeln!(base_content, "line_{i:02}").unwrap();
    }
    std::fs::write(repo_dir.join("a.txt"), &base_content).unwrap();
    std::fs::write(repo_dir.join("b.txt"), "content_of_b\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    let eng = tigrs_git::GitEngine::open(Some(repo_dir)).unwrap();
    let head_oid = eng.head_commit_id().unwrap();

    // R6-2: Pressing `t` (ViewTree) while focused in `Tree | Blob` resets TreeView to row 0
    // (`a.txt`) AND resyncs the split BlobView from `b.txt` to `a.txt`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let listing = eng.read_tree(head_oid, "").unwrap();
        let mut tv = crate::view::TreeView::new(listing);
        let b_idx = (0..tv.line_count())
            .find(|&i| {
                tv.set_cursor(i, 20);
                matches!(
                    tv.selected_file_target(),
                    Some(crate::view::SelectedFileTarget::File { path, .. }) if path == "b.txt"
                )
            })
            .expect("b.txt entry");
        tv.set_cursor(b_idx, 20);
        app.views.open_tree(tv);
        let _ = execute_action(&mut app, &Action::Enter, 20);
        assert_eq!(app.split_views(), Some((ViewKind::Tree, ViewKind::Blob)));
        assert_eq!(app.active_view(), Some(ViewKind::Blob));
        assert_eq!(app.views.blob().unwrap().path(), "b.txt");

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Tree), 20);
        assert_eq!(app.split_views(), Some((ViewKind::Tree, ViewKind::Blob)));
        assert_eq!(
            app.views.blob().unwrap().path(),
            "a.txt",
            "ViewTree from focused Tree | Blob must resync split BlobView to row-0 entry a.txt"
        );
    }

    // R6-3: Synchronous `request_changes_diff_with_force` uses `diff_visible_height(app)`
    // instead of hardcoded 24 so a shorter horizontal split pane keeps its cursor visible.
    {
        let mut mod_v1 = String::new();
        for i in 1..=30 {
            if i <= 15 {
                writeln!(mod_v1, "modified_v1_{i:02}").unwrap();
            } else {
                writeln!(mod_v1, "line_{i:02}").unwrap();
            }
        }
        std::fs::write(repo_dir.join("a.txt"), &mod_v1).unwrap();

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((80, 20));
        app.config.options.vertical_split = crate::options::VerticalSplitMode::Horizontal;
        let tok = tigrs_core::CancellationToken::none();
        let report = eng.load_status(&tok).unwrap();
        let mv = MainView::new("main".to_string());
        app.views.open_main(mv);
        app.tasks.changes_report = Some(report);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 8);
        let _ = execute_action(&mut app, &Action::Enter, 18);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
        let diff_vis = app.visible_height_for(ViewKind::Diff, 18);
        assert!(
            diff_vis <= 12,
            "expected compact horizontal diff height, got {diff_vis}"
        );
        let target_row = 18.min(app.views.diff().unwrap().line_count().saturating_sub(1));
        app.views
            .diff_mut()
            .unwrap()
            .set_cursor(target_row, diff_vis);
        assert!(
            app.views.diff().unwrap().scroll_offset() > 0,
            "cursor {target_row} must require scrolling in {diff_vis}-row pane"
        );
        app.push_view(ViewKind::Main);

        // Modify file on disk (same line count) and refresh synchronously.
        let mut mod_v2 = String::new();
        for i in 1..=30 {
            if i <= 15 {
                writeln!(mod_v2, "modified_v2_{i:02}").unwrap();
            } else {
                writeln!(mod_v2, "line_{i:02}").unwrap();
            }
        }
        std::fs::write(repo_dir.join("a.txt"), &mod_v2).unwrap();
        let _ = execute_action(&mut app, &Action::Refresh, 18);
        let dv = app.views.diff().unwrap();
        assert!(
            dv.cursor() >= dv.scroll_offset() && dv.cursor() < dv.scroll_offset() + diff_vis,
            "sync changes diff refresh must keep cursor {} inside [{}..{}) (height {diff_vis})",
            dv.cursor(),
            dv.scroll_offset(),
            dv.scroll_offset() + diff_vis
        );
        std::fs::write(repo_dir.join("a.txt"), &base_content).unwrap();
    }

    // R6-5: Toggling `line-number`, `diff-indicator`, and `diff-presentation` while `wrap-lines`
    // is enabled immediately updates `WrapLayoutKey` and re-clamps/adjusts `DiffView` scroll.
    {
        let mut app = AppState::with_engine_and_config(Some(eng), None);
        app.ui.last_terminal_size = Some((40, 34));
        app.config.options.wrap_lines = true;
        app.config.options.line_number = true;
        app.config.options.diff_presentation = crate::options::DiffPresentation::Banner;
        app.config.options.diff_indicator = crate::options::DiffIndicator::Auto;
        let wrap_diff = Arc::new(tigrs_git::CommitDiff {
            files: vec![tigrs_git::FileDiff {
                path: "wrap_opt.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                additions: 12,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 12,
                    func_context: None,
                    // 37 chars: fits on 1 row when line_number=false (first_w=40),
                    // wraps to 2 rows when line_number=true (first_w=35).
                    lines: (0..12)
                        .map(|i| tigrs_git::HunkLine {
                            kind: tigrs_git::DiffLineKind::Add,
                            content: format!("ln{i:02}_{}", "x".repeat(32)),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    raw_lines: Vec::new(),
                }],
                ..Default::default()
            }],
            ..(*app
                .engine
                .as_ref()
                .unwrap()
                .compute_commit_diff(head_oid)
                .unwrap())
            .clone()
        });
        let mut dv = app.create_diff_view(wrap_diff);
        let mut sink = Vec::new();
        dv.render_with_options(&mut sink, 40, 34, &app.config.options)
            .unwrap();
        dv.end(32);
        app.views.open_diff(dv);
        assert!(
            app.views.diff().unwrap().scroll_offset() > 0,
            "wrapped 37-char lines with line-number=true must overflow 32 rows"
        );

        // Toggling `line-number` OFF widens content area so all rows fit -> scroll_offset clamps to 0.
        app.toggle_option("line-number");
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            0,
            "disabling line-number must update WrapLayoutKey and clamp scroll_offset to 0"
        );

        // Toggling `line-number` back ON narrows content area -> scroll_offset advances to keep bottom cursor visible.
        app.toggle_option("line-number");
        assert!(
            app.views.diff().unwrap().scroll_offset() > 0,
            "enabling line-number must update WrapLayoutKey and scroll bottom cursor into view"
        );

        // Toggling `diff-presentation` (`Fancy` strips signs -> `Classic` shows `+`) via
        // `refresh_diff_view`, and toggling `diff-indicator` (`Auto` -> `No` strips signs) via
        // `toggle_option`, must both immediately update WrapLayoutKey and adjust/clamp scroll.
        app.toggle_option("line-number"); // off -> scroll_offset = 0
        assert_eq!(app.views.diff().unwrap().scroll_offset(), 0);
        app.toggle_option("diff-presentation"); // Banner -> Fancy (strip_signs = true)
        let _ = handle_event(&crossterm::event::Event::Resize(37, 34), &mut app, 32);
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            0,
            "37-char lines in Fancy (strip_signs=true) fit in 37 cols"
        );
        app.toggle_option("diff-presentation"); // Fancy -> Classic (shows `+`, shrinking content width to 36)
        assert!(
            app.views.diff().unwrap().scroll_offset() > 0,
            "switching diff-presentation to Classic (showing `+` column) must update WrapLayoutKey and advance scroll"
        );
        let _ = crate::app::commands::execute_parsed_command(
            &mut app,
            crate::prompt::ParsedCommand::Set {
                variable: "diff-indicator".to_string(),
                value: "no".to_string(),
            },
            32,
        );
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            0,
            "setting diff-indicator=no must update WrapLayoutKey and clamp scroll_offset back to 0"
        );
    }
}

#[test]
fn test_round7_changes_blob_diff_reconcile_horiz_wrap_untracked_dir_and_status_sync() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
    std::fs::write(repo_dir.join("b.txt"), "base_b\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    let eng = tigrs_git::GitEngine::open(Some(repo_dir)).unwrap();
    let head_oid = eng.head_commit_id().unwrap();
    let tok = tigrs_core::CancellationToken::none();

    // R7-4: `handle_view_status` calls `apply_changes_rows()` so `MainView` gets dirty changes rows
    // even if `StatusView` is opened before the initial post-paint changes scan runs.
    {
        std::fs::write(repo_dir.join("a.txt"), "dirty_r74\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((100, 24));
        app.views.open_main(MainView::new("main".to_string()));
        assert!(app.views.main().unwrap().changes().is_empty());

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        assert!(
            !app.views.main().unwrap().changes().is_empty(),
            "handle_view_status must populate MainView changes rows via apply_changes_rows()"
        );
        let _ = execute_action(&mut app, &Action::ViewClose, 22);
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        assert!(
            app.views
                .main()
                .unwrap()
                .changes()
                .iter()
                .any(|c| c.kind == crate::view::ChangesKind::Unstaged)
        );
        std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
    }

    // R7-1 (Cases A & B): `on_changes_result_with_gen` must NOT misattribute `Status | Blob`
    // maximization to buried `DiffView`, and must reconcile BOTH `Status | Blob` AND buried dynamic `Diff`.
    for maximize_status_blob in [true, false] {
        std::fs::write(repo_dir.join("a.txt"), "dirty_r71\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let dirty_report = eng.load_status(&tok).unwrap();
        app.views.open_main(MainView::new("main".to_string()));
        app.set_changes_report(dirty_report);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 20);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Blob), 22);
        assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Blob)));
        if maximize_status_blob {
            let _ = execute_action(&mut app, &Action::ViewNext, 22); // focus Status
            let _ = execute_action(&mut app, &Action::Maximize, 22); // maximize Status | Blob
            assert!(app.views.is_maximized());
        }

        // Externally revert `a.txt` -> worktree is now clean.
        std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
        let clean_report = eng.load_status(&tok).unwrap();
        assert!(clean_report.is_empty());
        let cur_gen = eng.generation();
        let _ = on_changes_result_with_gen(&mut app, clean_report, Some(cur_gen), 120, 24);

        assert!(
            app.views.blob().is_none(),
            "clean status update must clear Status | Blob (maximize_status_blob={maximize_status_blob})"
        );
        assert!(
            app.views.diff().is_none(),
            "clean status update must also clear buried stale UnstagedSection Diff (maximize_status_blob={maximize_status_blob})"
        );
    }

    // R7-2: Horizontal scrolling across `col_offset == 0` in soft-wrapped `DiffView` immediately
    // reconciles `scroll_offset` in both directions (`0 -> >0` and `>0 -> 0`).
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((40, 10));
        app.config.options.wrap_lines = true;
        app.config.options.line_number = false;
        let long_diff = Arc::new(tigrs_git::CommitDiff {
            files: vec![tigrs_git::FileDiff {
                path: "hscroll.rs".to_string(),
                status: tigrs_git::FileChangeStatus::Added,
                additions: 20,
                deletions: 0,
                hunks: vec![tigrs_git::DiffHunk {
                    old_start: 0,
                    old_len: 0,
                    new_start: 1,
                    new_len: 20,
                    func_context: None,
                    lines: (0..20)
                        .map(|i| tigrs_git::HunkLine {
                            kind: tigrs_git::DiffLineKind::Add,
                            content: format!("h_{i:02}_{}", "z".repeat(130)),
                            no_newline_at_eof: false,
                        })
                        .collect(),
                    raw_lines: Vec::new(),
                }],
                ..Default::default()
            }],
            ..(*eng.compute_commit_diff(head_oid).unwrap()).clone()
        });
        let mut dv = app.create_diff_view(long_diff);
        let mut sink = Vec::new();
        dv.render_with_options(&mut sink, 40, 10, &app.config.options)
            .unwrap();
        let total_rows = dv.line_count();
        dv.end(8);
        let wrapped_scroll = dv.scroll_offset();
        let unwrapped_max = total_rows.saturating_sub(8);
        assert!(
            wrapped_scroll > unwrapped_max,
            "wrapped end() scroll {wrapped_scroll} must exceed unwrapped max_scroll {unwrapped_max}"
        );
        app.views.open_diff(dv);

        // Direction A (`0 -> >0`): scrolling right disables soft-wrap and clamps scroll_offset immediately.
        let _ = execute_action(&mut app, &Action::ScrollRight, 8);
        assert!(app.views.diff().unwrap().col_offset() > 0);
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            unwrapped_max,
            "ScrollRight out of col 0 must clamp scroll_offset to unwrapped max_scroll {unwrapped_max}"
        );

        // Direction B (`>0 -> 0`): scrolling back to col 0 re-enables soft-wrap and restores wrapped scroll
        // so `ScrollLineUp` steps by 1 instead of teleporting back to unwrapped scroll_offset.
        let _ = execute_action(&mut app, &Action::ScrollFirstCol, 8);
        assert_eq!(app.views.diff().unwrap().col_offset(), 0);
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            wrapped_scroll,
            "ScrollFirstCol back to col 0 must reconcile scroll_offset back to wrapped_scroll {wrapped_scroll}"
        );
        let _ = execute_action(&mut app, &Action::ScrollLineUp, 8);
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            wrapped_scroll - 1,
            "ScrollLineUp after returning to col 0 must scroll smoothly by 1 row"
        );
    }

    // R7-3: `MainView` `"Untracked changes"` must NOT reuse a `StatusView` collapsed-dir
    // `DiffView` (`untracked_dir_prefix().is_some()`), omitting other untracked files.
    {
        std::fs::create_dir_all(repo_dir.join("dir_a")).unwrap();
        std::fs::write(repo_dir.join("dir_a/foo.txt"), "inside_dir_a\n").unwrap();
        std::fs::write(repo_dir.join("root_untracked.txt"), "at_root\n").unwrap();

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        app.config.options.status_show_untracked_dirs = false;
        let report = eng.load_status(&tok).unwrap();
        app.views.open_main(MainView::new("main".to_string()));
        app.set_changes_report(report);
        app.apply_changes_rows();

        // Open StatusView, select collapsed `dir_a/`, and open its scoped DiffView.
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let dir_a_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item()
                        .is_some_and(|it| it.path == "dir_a/" || it.path == "dir_a")
                })
                .expect("collapsed dir_a/ row in StatusView")
        };
        app.views.status_mut().unwrap().set_cursor(dir_a_row, 20);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert!(
            app.views
                .diff()
                .and_then(DiffView::untracked_dir_prefix)
                .is_some(),
            "Status collapsed-dir DiffView must carry untracked_dir_prefix"
        );
        assert_eq!(app.views.diff().unwrap().diff().files.len(), 1);

        // Switch to MainView, select `"Untracked changes"`, and press Enter -> must show BOTH files!
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Main), 22);
        let untr_row = app
            .views
            .main()
            .unwrap()
            .changes()
            .iter()
            .position(|c| c.kind == crate::view::ChangesKind::Untracked)
            .expect("Untracked changes row in MainView");
        app.views.main_mut().unwrap().set_cursor(untr_row, 20);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        let dv = app.views.diff().unwrap();
        assert_eq!(
            dv.untracked_dir_prefix(),
            None,
            "MainView Untracked changes must not retain collapsed-dir untracked_dir_prefix"
        );
        let paths: Vec<&str> = dv.diff().files.iter().map(|f| f.path.as_str()).collect();
        assert!(
            paths.contains(&"dir_a/foo.txt") && paths.contains(&"root_untracked.txt"),
            "MainView Untracked changes must include all untracked files, got: {paths:?}"
        );
    }
}

#[test]
fn test_round8_maximized_synthetic_diff_and_stale_report_status_diff_freshness() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    std::fs::write(repo_dir.join("tracked.txt"), "base\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    let mut eng = tigrs_git::GitEngine::open(Some(repo_dir)).unwrap();
    let head_oid = eng.head_commit_id().unwrap();
    let tok = tigrs_core::CancellationToken::none();

    // R8-2: In maximized `Main | Diff` focused on `UntrackedSection`, hiding `show-untracked`
    // in `MainView` and receiving `on_changes_result_with_gen` must refresh `UntrackedSection`
    // in place instead of overwriting it with hidden `MainView`'s commit `C1`.
    {
        std::fs::write(repo_dir.join("u.txt"), "untracked_v1\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![tigrs_git::CommitSummary {
            id: head_oid,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Test User"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("initial"),
        }]);
        mv.set_finished();
        app.views.open_main(mv);
        let rep1 = eng.load_status(&tok).unwrap();
        app.set_changes_report(rep1);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 22);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));
        assert!(app.views.is_maximized());
        assert_eq!(
            app.views.diff().unwrap().diff().synthetic_kind,
            Some(tigrs_git::SyntheticDiffKind::UntrackedSection)
        );

        // Hide untracked rows from MainView -> hidden Main cursor falls onto commit `head_oid`.
        app.toggle_option("show-untracked");
        assert_eq!(
            app.views.main().unwrap().selected_commit_id(),
            Some(head_oid)
        );

        // Edit `u.txt` and deliver updated StatusReport via `on_changes_result_with_gen`.
        std::fs::write(repo_dir.join("u.txt"), "untracked_v2\n").unwrap();
        let rep2 = eng.load_status(&tok).unwrap();
        let cur_gen = eng.generation();
        let _ = on_changes_result_with_gen(&mut app, rep2, Some(cur_gen), 120, 24);
        let dv = app.views.diff().unwrap();
        assert_eq!(
            dv.diff().synthetic_kind,
            Some(tigrs_git::SyntheticDiffKind::UntrackedSection),
            "on_changes_result_with_gen must keep maximized UntrackedSection instead of replacing with hidden Main commit"
        );
        let joined: String = dv
            .document()
            .rows
            .iter()
            .map(crate::diff::RowPair::search_text)
            .collect();
        assert!(
            joined.contains("untracked_v2"),
            "maximized UntrackedSection must refresh in place to show untracked_v2"
        );
        let _ = std::fs::remove_file(repo_dir.join("u.txt"));
    }

    // R8-3 (Paths A & B): Collapsed untracked-dir & StatusSection diffs computed while
    // `!app.is_changes_report_fresh(generation)` must not poison `status_item_diff_cache`
    // or stamp fresh `source_generation = Some(G1)`, so delivering `report_G1` refreshes them.
    {
        std::fs::create_dir_all(repo_dir.join("dir_r8")).unwrap();
        std::fs::write(repo_dir.join("dir_r8/a.txt"), "only_a\n").unwrap();

        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        app.config.options.status_show_untracked_dirs = false;
        let g0 = eng.generation();
        let rep0 = eng.load_status(&tok).unwrap();
        let tracked0 = eng.tracked_ancestor_dirs(&rep0.untracked);
        app.set_changes_report(rep0.clone());
        app.views
            .open_status(StatusView::new_with_options_and_tracked(
                rep0, true, false, tracked0,
            ));

        // Add `dir_r8/b.txt` on disk and bump engine generation to G1 BEFORE fresh status lands.
        std::fs::write(repo_dir.join("dir_r8/b.txt"), "added_b\n").unwrap();
        eng.purge_worktree_caches().unwrap();
        let g1 = eng.generation();
        assert_ne!(g0, g1);
        assert!(!app.is_changes_report_fresh(g1));

        // Path A: Open collapsed `dir_r8/` during stale-report window -> source_generation stays `Some(g0)`
        // and `status_item_diff_cache` is NOT poisoned at `g1`.
        let dir_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item()
                        .is_some_and(|it| it.path == "dir_r8/" || it.path == "dir_r8")
                })
                .expect("collapsed dir_r8/ row")
        };
        app.views.status_mut().unwrap().set_cursor(dir_row, 20);
        let dir_item = app.views.status().unwrap().selected_item().unwrap().clone();
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(
            app.views.diff().unwrap().source_generation(),
            Some(g0),
            "collapsed-dir DiffView computed from stale report_G0 must retain source_generation Some(G0)"
        );
        let render_key = app.current_diff_render_key();
        assert!(
            app.tasks
                .status_item_diff_cache
                .get(&(dir_item, g1, render_key))
                .is_none(),
            "stale collapsed-dir diff must not poison status_item_diff_cache at G1"
        );

        // Fresh report_G1 arrives -> Status | Diff must refresh to include BOTH `dir_r8/a.txt` and `dir_r8/b.txt`!
        let rep1 = eng.load_status(&tok).unwrap();
        let _ = on_changes_result_with_gen(&mut app, rep1, Some(g1), 120, 24);
        let paths: Vec<&str> = app
            .views
            .diff()
            .unwrap()
            .diff()
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(
            paths.contains(&"dir_r8/a.txt") && paths.contains(&"dir_r8/b.txt"),
            "after fresh report_G1 lands, collapsed-dir DiffView must refresh to show both files, got: {paths:?}"
        );

        // Path B: Async `StatusSection` diff response built from stale `report_generation = Some(g1)`
        // at generation `g2` must keep `source_generation = Some(g1)`, so delivering `report_G2` refreshes it.
        std::fs::write(repo_dir.join("dir_r8/c.txt"), "added_c\n").unwrap();
        eng.purge_worktree_caches().unwrap();
        let g2 = eng.generation();
        assert!(!app.is_changes_report_fresh(g2));

        // Focus the Untracked header row and deliver a stale `StatusSection` worker response at `g2`.
        app.views.status_mut().unwrap().set_cursor(0, 20);
        let stale_section_diff = eng
            .compute_status_section_diff(
                tigrs_git::StatusSection::Untracked,
                &app.views.status().unwrap().report().untracked,
            )
            .unwrap();
        let req_id = app.tasks.diff_task.active_request_id;
        let resp = crate::app::tasks::DiffWorkerResponse {
            target: crate::app::tasks::DiffRequestTarget::StatusSection {
                section: tigrs_git::StatusSection::Untracked,
                excludes_unmerged: false,
                untracked_dir_prefix: None,
            },
            generation: g2,
            report_generation: Some(g1),
            request_id: req_id,
            is_prefetch: false,
            result: Ok(Arc::new(stale_section_diff)),
            render_key: None,
            precomputed_view: None,
        };
        assert!(on_diff_result_with_height(&mut app, resp, 22));
        assert_eq!(
            app.views.diff().unwrap().source_generation(),
            Some(g1),
            "stale StatusSection worker response must retain report_generation Some(G1), not fresh Some(G2)"
        );
        let rep2 = eng.load_status(&tok).unwrap();
        let _ = on_changes_result_with_gen(&mut app, rep2, Some(g2), 120, 24);
        let paths2: Vec<&str> = app
            .views
            .diff()
            .unwrap()
            .diff()
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(
            paths2.contains(&"dir_r8/c.txt"),
            "delivering fresh report_G2 must refresh stale StatusSection DiffView to include dir_r8/c.txt, got: {paths2:?}"
        );
    }
}

#[test]
fn test_round9_unmaximize_resync_refresh_maximized_superseded_worker_and_force_cache() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
    std::fs::write(repo_dir.join("b.txt"), "base_b\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);

    let mut eng = tigrs_git::GitEngine::open(Some(repo_dir)).unwrap();
    let head_oid = eng.head_commit_id().unwrap();
    let tok = tigrs_core::CancellationToken::none();

    // R9-1 & R9-2: Maximized `Main | Diff` on `UntrackedSection` with `show-untracked = false`:
    // - `reconcile_open_diff_after_status_refresh` (R9-2) refreshes `UntrackedSection` in place
    //   instead of overwriting with hidden `MainView`'s commit `head_oid`.
    // - Pressing `O` (`Action::Maximize`, R9-1) to restore split view resyncs `DiffView` to
    //   now-visible `MainView`'s `head_oid` so split panes agree.
    {
        std::fs::write(repo_dir.join("u.txt"), "u_v1\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![tigrs_git::CommitSummary {
            id: head_oid,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Test User"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("initial"),
        }]);
        mv.set_finished();
        app.views.open_main(mv);
        let rep1 = eng.load_status(&tok).unwrap();
        app.set_changes_report(rep1);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 22);
        assert!(app.views.is_maximized());
        assert_eq!(
            app.views.diff().unwrap().diff().synthetic_kind,
            Some(tigrs_git::SyntheticDiffKind::UntrackedSection)
        );

        // Hide untracked row in Main -> hidden Main cursor moves to `head_oid`.
        app.toggle_option("show-untracked");
        assert_eq!(
            app.views.main().unwrap().selected_commit_id(),
            Some(head_oid)
        );

        // R9-2: Edit `u.txt` and call `reconcile_open_diff_after_status_refresh`.
        std::fs::write(repo_dir.join("u.txt"), "u_v2_refreshed\n").unwrap();
        let rep2 = eng.load_status(&tok).unwrap();
        let _ = dispatch::reconcile_open_diff_after_status_refresh(&mut app, Some(&rep2), 22);
        assert_eq!(
            app.views.diff().unwrap().diff().synthetic_kind,
            Some(tigrs_git::SyntheticDiffKind::UntrackedSection),
            "R9-2: reconcile_open_diff_after_status_refresh must keep maximized UntrackedSection in place"
        );
        let joined: String = app
            .views
            .diff()
            .unwrap()
            .document()
            .rows
            .iter()
            .map(crate::diff::RowPair::search_text)
            .collect();
        assert!(
            joined.contains("u_v2_refreshed"),
            "R9-2: maximized UntrackedSection must reflect u_v2_refreshed"
        );

        // R9-1: Restore split view (`O`) -> `DiffView` must resync to visible `MainView`'s `head_oid`!
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(!app.views.is_maximized());
        assert_eq!(
            app.views.diff().unwrap().diff().synthetic_kind,
            None,
            "R9-1: restoring diverged Main | Diff split must resync DiffView to Main's commit"
        );
        assert_eq!(app.views.diff().unwrap().commit_id(), head_oid);

        let _ = std::fs::remove_file(repo_dir.join("u.txt"));
    }

    // R9-1 (`Status | Blob` unmaximize resync): maximize `Blob` on `a.txt`, revert `a.txt` so
    // `Status` selects `b.txt`, restore split (`O`) -> `BlobView` resyncs to `b.txt`.
    {
        std::fs::write(repo_dir.join("a.txt"), "mod_a\n").unwrap();
        std::fs::write(repo_dir.join("b.txt"), "mod_b\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let a_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item().is_some_and(|it| it.path == "a.txt")
                })
                .expect("a.txt in StatusView")
        };
        app.views.status_mut().unwrap().set_cursor(a_row, 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Blob), 22);
        assert_eq!(app.views.blob().unwrap().path(), "a.txt");
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(app.views.is_maximized());

        // Revert `a.txt` so StatusView drops `a.txt` and selects `b.txt` while Blob is maximized.
        std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
        eng.purge_worktree_caches().unwrap();
        let rep = eng.load_status(&tok).unwrap();
        let _ = on_changes_result_with_gen(&mut app, rep, Some(eng.generation()), 120, 24);
        assert_eq!(
            app.views.blob().unwrap().path(),
            "a.txt",
            "maximized BlobView stays preserved while maximized"
        );

        // Unmaximize -> `BlobView` resyncs to `b.txt`!
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(!app.views.is_maximized());
        assert_eq!(
            app.views.blob().unwrap().path(),
            "b.txt",
            "R9-1: unmaximizing diverged Status | Blob must resync BlobView to b.txt"
        );
        std::fs::write(repo_dir.join("b.txt"), "base_b\n").unwrap();
    }

    // R9-3: Superseded stale-report `StatusSection` worker arriving AFTER `changes_report_generation == Some(G1)`
    // already landed must NOT install stale G0 diff and must immediately re-arm `pending_diff_target`.
    {
        std::fs::write(repo_dir.join("a.txt"), "mod_r93\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let (diff_tx, _diff_rx) = crossbeam_channel::unbounded();
        app.tasks.diff_task.tx = Some(diff_tx);

        let g0 = eng.generation();
        let rep0 = eng.load_status(&tok).unwrap();
        let tracked0 = eng.tracked_ancestor_dirs(&rep0.untracked);
        app.views
            .open_status(StatusView::new_with_options_and_tracked(
                rep0.clone(),
                true,
                true,
                tracked0,
            ));
        let stale_section = eng
            .compute_status_section_diff(tigrs_git::StatusSection::Unstaged, &rep0.unstaged)
            .unwrap();
        // Open an existing DiffView and bump to G1 with fresh report ALREADY landed at G1.
        app.open_diff_view(app.create_diff_view(Arc::new(stale_section.clone())), false);
        eng.purge_worktree_caches().unwrap();
        let g1 = eng.generation();
        let rep1 = eng.load_status(&tok).unwrap();
        app.set_changes_report(rep1);
        assert_eq!(app.tasks.changes_report_generation, Some(g1));

        let req_id = app.tasks.diff_task.active_request_id;
        let resp = crate::app::tasks::DiffWorkerResponse {
            target: crate::app::tasks::DiffRequestTarget::StatusSection {
                section: tigrs_git::StatusSection::Unstaged,
                excludes_unmerged: true,
                untracked_dir_prefix: None,
            },
            generation: g1,
            report_generation: Some(g0),
            request_id: req_id,
            is_prefetch: false,
            result: Ok(Arc::new(stale_section)),
            render_key: None,
            precomputed_view: None,
        };
        assert!(
            !on_diff_result_with_height(&mut app, resp, 22),
            "R9-3: superseded report_G0 worker must not install stale diff when report_G1 already landed"
        );
        assert!(
            matches!(
                app.tasks.pending_diff_target,
                Some((
                    crate::app::tasks::DiffRequestTarget::StatusSection {
                        section: tigrs_git::StatusSection::Unstaged,
                        ..
                    },
                    _,
                    _
                ))
            ),
            "R9-3: must immediately re-arm pending_diff_target against fresh report_G1"
        );
        assert_eq!(app.tasks.pending_diff_armed_gen, Some(g1));
        std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
    }

    // R9-5: `Action::Refresh` when `changes_report_generation == None` saves `prev_gen` before
    // `purge_caches()` so `is_changes_report_fresh(new_gen)` is `false` during in-flight refresh.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        let (refresh_tx, _refresh_rx) = crossbeam_channel::unbounded();
        app.tasks.refresh_task.tx = Some(refresh_tx);
        let rep = eng.load_status(&tok).unwrap();
        app.views.open_status(StatusView::new(rep));
        assert_eq!(app.tasks.changes_report_generation, None);
        let g_before = eng.generation();

        let _ = execute_action(&mut app, &Action::Refresh, 22);
        let g_after = eng.generation();
        assert_ne!(g_before, g_after);
        assert_eq!(
            app.tasks.changes_report_generation,
            Some(g_before),
            "R9-5: Action::Refresh must preserve prev_gen when changes_report_generation was None"
        );
        assert!(
            !app.is_changes_report_fresh(g_after),
            "R9-5: stale gen-0 report must NOT look fresh at gen-1 during in-flight Action::Refresh"
        );
    }

    // R9-6: Synchronous `sync_split_status_diff_if_open_force(..., true)` bypasses
    // `status_item_diff_cache` so on-disk edits at the same generation refresh cleanly.
    {
        std::fs::write(repo_dir.join("a.txt"), "r96_v1\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let a_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item().is_some_and(|it| it.path == "a.txt")
                })
                .expect("a.txt in StatusView")
        };
        app.views.status_mut().unwrap().set_cursor(a_row, 20);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(app.split_views(), Some((ViewKind::Status, ViewKind::Diff)));

        // Modify `a.txt` on disk WITHOUT bumping generation -> cache holds `r96_v1`.
        std::fs::write(repo_dir.join("a.txt"), "r96_v2_forced\n").unwrap();
        let _ = dispatch::sync_split_status_diff_if_open_force(&mut app, true);
        let joined: String = app
            .views
            .diff()
            .unwrap()
            .document()
            .rows
            .iter()
            .map(crate::diff::RowPair::search_text)
            .collect();
        assert!(
            joined.contains("r96_v2_forced"),
            "R9-6: forced sync_split_status_diff_if_open_force must bypass status_item_diff_cache"
        );
        std::fs::write(repo_dir.join("a.txt"), "base_a\n").unwrap();
    }
}

#[test]
fn test_round10_buried_staging_maximized_grep_refs_and_unmaximize_preservation() {
    use std::fmt::Write as _;

    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(repo_dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);

    let mut long_a = String::new();
    for i in 1..=60 {
        if i == 1 {
            writeln!(long_a, "FIXME line_01 {}", "x".repeat(80)).unwrap();
        } else {
            writeln!(long_a, "line_{i:02} {}", "x".repeat(80)).unwrap();
        }
    }
    std::fs::write(repo_dir.join("a.txt"), &long_a).unwrap();
    std::fs::write(repo_dir.join("b.txt"), "FIXME in b\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "c1"]);
    let mut eng = tigrs_git::GitEngine::open(Some(repo_dir)).unwrap();
    let c1_oid = eng.head_commit_id().unwrap();
    git(&["branch", "b-branch"]);

    std::fs::write(repo_dir.join("b.txt"), "FIXME in b v2\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "c2"]);
    let c2_oid = eng.head_commit_id().unwrap();
    let tok = tigrs_core::CancellationToken::none();

    // R10-1: Reverting an untracked file in `StatusView` while `Main | Diff` (`UntrackedSection`)
    // is buried beneath `Status` reconciles/clears the buried stale `DiffView`.
    {
        std::fs::write(repo_dir.join("u_r10.txt"), "temp_untracked\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![tigrs_git::CommitSummary {
            id: c2_oid,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Test User"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("c2"),
        }]);
        mv.set_finished();
        app.views.open_main(mv);
        let rep = eng.load_status(&tok).unwrap();
        app.set_changes_report(rep);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 20);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(app.split_views(), Some((ViewKind::Main, ViewKind::Diff)));

        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let u_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item().is_some_and(|it| it.path == "u_r10.txt")
                })
                .expect("u_r10.txt in StatusView")
        };
        app.views.status_mut().unwrap().set_cursor(u_row, 20);
        // Trigger StatusRevert + confirm 'y'.
        let _ = execute_action(&mut app, &Action::StatusRevert, 22);
        let _ = handle_event(
            &crossterm::event::Event::Key(crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char('y'),
                crossterm::event::KeyModifiers::NONE,
            )),
            &mut app,
            22,
        );
        assert!(
            app.views.diff().is_none(),
            "R10-1: reverting last untracked file in StatusView must clear buried Main | Diff UntrackedSection"
        );
    }

    // R10-2: `refresh_after_editor` preserves maximized `Grep | Blob` (`BlobView` focused on `a.txt`).
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let matches = eng.grep("FIXME").unwrap();
        let mut gv = crate::view::GrepView::new("FIXME".to_string(), matches);
        let a_row = (0..gv.line_count())
            .find(|&i| {
                gv.set_cursor(i, 20);
                gv.selected_match().is_some_and(|m| m.path == "a.txt")
            })
            .expect("a.txt match in GrepView");
        gv.set_cursor(a_row, 20);
        app.views.open_grep(gv);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(app.split_views(), Some((ViewKind::Grep, ViewKind::Blob)));
        assert_eq!(app.views.blob().unwrap().path(), "a.txt");
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        app.views.blob_mut().unwrap().set_cursor(9, 22);

        // Remove FIXME from `a.txt` so `GrepView` shifts to `b.txt`, then run `refresh_after_editor`.
        let fixed_a = long_a.replace("FIXME", "FIXED");
        std::fs::write(repo_dir.join("a.txt"), &fixed_a).unwrap();
        refresh_after_editor(&mut app, (120, 24));
        assert_eq!(
            app.views.blob().map(crate::view::BlobView::path),
            Some("a.txt"),
            "R10-2: refresh_after_editor must not overwrite maximized Grep | Blob with b.txt"
        );
        assert_eq!(
            app.views.blob().unwrap().cursor(),
            9,
            "R10-2: refresh_after_editor must preserve maximized BlobView cursor"
        );
        std::fs::write(repo_dir.join("a.txt"), &long_a).unwrap();
    }

    // R10-3: Handover refresh on `Refs | Diff` preserves maximized focused `DiffView` commit `c2_oid`.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let refs = eng.list_refs().unwrap();
        let mut rv = crate::view::RefsView::new(refs);
        let c2_row = (0..rv.line_count())
            .find(|&i| {
                rv.set_cursor(i, 20);
                rv.selected_commit_id() == Some(c2_oid)
            })
            .expect("c2 ref row");
        rv.set_cursor(c2_row, 20);
        app.views.open_refs(rv);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 22);
        assert!(app.views.is_maximized());
        assert_eq!(app.views.diff().unwrap().commit_id(), c2_oid);

        // Add branch sorting ahead (`a-new` -> `c1_oid`) and run handover refresh.
        git(&["branch", "a-new", &c1_oid.to_hex().to_string()]);
        refresh_history_and_secondary_views_after_handover(&mut app, (120, 24));
        assert_eq!(
            app.views.diff().unwrap().commit_id(),
            c2_oid,
            "R10-3: handover refresh must not hijack maximized Refs | Diff commit"
        );
        git(&["branch", "-D", "a-new"]);
    }

    // R10-4: Unmaximizing an unchanged commit `Main | Diff` after a worktree watcher bump
    // preserves `DiffView` cursor & scroll.
    {
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let mut mv = MainView::new("main".to_string());
        mv.append_commits(vec![tigrs_git::CommitSummary {
            id: c1_oid,
            parents: tigrs_git::ParentIds::new(),
            author_name: Arc::from("Test User"),
            author_time_secs: 1_700_000_000,
            summary: Box::from("c1"),
        }]);
        mv.set_finished();
        mv.set_cursor(0, 20);
        app.views.open_main(mv);
        let _ = execute_action(&mut app, &Action::Enter, 22);
        let diff_vis = app.visible_height_for(ViewKind::Diff, 22);
        app.views.diff_mut().unwrap().set_cursor(25, diff_vis);
        let saved_cur = app.views.diff().unwrap().cursor();
        let saved_scroll = app.views.diff().unwrap().scroll_offset();
        assert!(saved_cur >= 20 && saved_scroll > 0);

        let _ = execute_action(&mut app, &Action::Maximize, 22);
        eng.purge_worktree_caches().unwrap();
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert_eq!(
            app.views.diff().unwrap().cursor(),
            saved_cur,
            "R10-4: unmaximizing unchanged commit DiffView after worktree bump must preserve cursor"
        );
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            saved_scroll,
            "R10-4: unmaximizing unchanged commit DiffView after worktree bump must preserve scroll"
        );

        // R11-3: Switching to MainView and pressing Enter on the same non-shallow commit after
        // another worktree watcher bump must ALSO preserve DiffView cursor & scroll.
        let _ = execute_action(&mut app, &Action::ViewNext, 22);
        assert_eq!(app.active_view(), Some(ViewKind::Main));
        eng.purge_worktree_caches().unwrap();
        let _ = execute_action(&mut app, &Action::Enter, 22);
        assert_eq!(
            app.views.diff().unwrap().cursor(),
            saved_cur,
            "R11-3: Enter on unchanged non-shallow commit after worktree bump must preserve cursor"
        );
        assert_eq!(
            app.views.diff().unwrap().scroll_offset(),
            saved_scroll,
            "R11-3: Enter on unchanged non-shallow commit after worktree bump must preserve scroll"
        );
    }

    // R11-1 & R11-2: Unmaximizing `Stash | Diff` after `StashView` becomes empty clears stale `DiffView`,
    // and unmaximizing `Grep | Blob` after `GrepView` becomes empty (0 matches) clears stale `BlobView`.
    {
        // R11-1: Stash | Diff -> drop last stash -> unmaximize clears stale DiffView.
        std::fs::write(repo_dir.join("b.txt"), "stashed_work\n").unwrap();
        git(&["stash", "push", "-q", "-m", "temp_stash"]);
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let stashes = eng.list_stashes().unwrap();
        assert_eq!(stashes.len(), 1);
        app.views.open_stash(crate::view::StashView::new(stashes));
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 22);
        assert!(app.views.is_maximized());

        git(&["stash", "drop", "-q"]);
        refresh_history_and_secondary_views_after_handover(&mut app, (120, 24));
        assert!(
            app.views.diff().is_some(),
            "maximized Stash | Diff stays preserved while maximized"
        );
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(
            app.views.diff().is_none(),
            "R11-1: unmaximizing Stash | Diff onto empty StashView must clear stale DiffView"
        );
        assert_eq!(app.ui.status_message, None);

        // R11-2: Grep | Blob -> remove last match so GrepView has 0 matches -> unmaximize clears stale BlobView.
        let mut gapp = AppState::with_engine_and_config(Some(eng.clone()), None);
        gapp.ui.last_terminal_size = Some((120, 24));
        let matches = eng.grep("FIXME").unwrap();
        gapp.views
            .open_grep(crate::view::GrepView::new("FIXME".to_string(), matches));
        let _ = execute_action(&mut gapp, &Action::Enter, 22);
        let _ = execute_action(&mut gapp, &Action::Maximize, 22);
        assert!(gapp.views.is_maximized());

        std::fs::write(repo_dir.join("a.txt"), long_a.replace("FIXME", "DONE")).unwrap();
        std::fs::write(repo_dir.join("b.txt"), "DONE in b v2\n").unwrap();
        refresh_after_editor(&mut gapp, (120, 24));
        assert!(
            gapp.views.blob().is_some(),
            "maximized Grep | Blob stays preserved while maximized"
        );
        let _ = execute_action(&mut gapp, &Action::Maximize, 22);
        assert!(
            gapp.views.blob().is_none(),
            "R11-2: unmaximizing Grep | Blob onto empty GrepView must clear stale BlobView"
        );
        assert_eq!(gapp.ui.status_message, None);
        std::fs::write(repo_dir.join("a.txt"), &long_a).unwrap();
        std::fs::write(repo_dir.join("b.txt"), "FIXME in b v2\n").unwrap();

        // 0-byte empty file `Blame | Blob` must remain intact across maximize -> restore.
        std::fs::write(repo_dir.join("empty.txt"), "").unwrap();
        git(&["add", "empty.txt"]);
        git(&["commit", "-q", "-m", "add empty file"]);
        let c3_oid = eng.head_commit_id().unwrap();
        let empty_blame = eng.blame_file(c3_oid, "empty.txt").unwrap();
        assert_eq!(empty_blame.lines.len(), 0);
        let mut bapp = AppState::with_engine_and_config(Some(eng.clone()), None);
        bapp.ui.last_terminal_size = Some((120, 24));
        bapp.views
            .open_blame(crate::view::BlameView::from_result_with_options(
                empty_blame,
                &bapp.config.options,
            ));
        let _ = execute_action(&mut bapp, &Action::OpenView(ViewKind::Blob), 22);
        assert_eq!(bapp.split_views(), Some((ViewKind::Blame, ViewKind::Blob)));
        let _ = execute_action(&mut bapp, &Action::Maximize, 22);
        let _ = execute_action(&mut bapp, &Action::Maximize, 22);
        assert_eq!(
            bapp.split_views(),
            Some((ViewKind::Blame, ViewKind::Blob)),
            "unmaximizing 0-byte empty Blame | Blob must keep valid BlobView open"
        );
    }

    // R10-5: Unmaximizing `Main | Diff` when `MainView` has become empty clears stale `DiffView`
    // and omits the misleading "Split view restored" toast.
    {
        std::fs::write(repo_dir.join("u_empty.txt"), "only_row\n").unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let mut mv = MainView::new("main".to_string());
        mv.set_finished(); // 0 commits (simulating unborn/filtered empty MainView)
        app.views.open_main(mv);
        let rep = eng.load_status(&tok).unwrap();
        app.set_changes_report(rep);
        app.apply_changes_rows();
        app.views.main_mut().unwrap().set_cursor(0, 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Diff), 22);
        assert!(app.views.is_maximized());

        app.toggle_option("show-untracked");
        assert_eq!(dispatch::main_selection(&app), (None, None));
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert!(
            app.views.diff().is_none(),
            "R10-5: unmaximizing Main | Diff onto empty MainView must clear stale DiffView"
        );
        assert_eq!(
            app.ui.status_message, None,
            "R10-5: clearing stale child on unmaximize must not show Split view restored"
        );
        let _ = std::fs::remove_file(repo_dir.join("u_empty.txt"));
    }

    // R10-6: Unmaximizing an unchanged `Status | Blob` preserves `scroll_offset` and `col_offset`.
    {
        let edited_a = format!("{long_a}extra_mod\n");
        std::fs::write(repo_dir.join("a.txt"), &edited_a).unwrap();
        let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
        app.ui.last_terminal_size = Some((120, 24));
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Status), 22);
        let a_row = {
            let sv = app.views.status_mut().unwrap();
            (0..sv.line_count())
                .find(|&i| {
                    sv.set_cursor(i, 20);
                    sv.selected_item().is_some_and(|it| it.path == "a.txt")
                })
                .expect("a.txt in StatusView")
        };
        app.views.status_mut().unwrap().set_cursor(a_row, 20);
        let _ = execute_action(&mut app, &Action::OpenView(ViewKind::Blob), 22);
        let blob_vis = app.visible_height_for(ViewKind::Blob, 22);
        {
            let bv = app.views.blob_mut().unwrap();
            bv.set_cursor(35, blob_vis);
            bv.scroll_right(14);
        }
        let saved_scroll = app.views.blob().unwrap().scroll_offset();
        let saved_col = app.views.blob().unwrap().col_offset();
        assert!(saved_scroll > 0 && saved_col == 14);

        let _ = execute_action(&mut app, &Action::Maximize, 22);
        let _ = execute_action(&mut app, &Action::Maximize, 22);
        assert_eq!(
            app.views.blob().unwrap().col_offset(),
            saved_col,
            "R10-6: unmaximizing unchanged Status | Blob must preserve col_offset"
        );
        assert_eq!(
            app.views.blob().unwrap().scroll_offset(),
            saved_scroll,
            "R10-6: unmaximizing unchanged Status | Blob must preserve scroll_offset"
        );
        std::fs::write(repo_dir.join("a.txt"), &long_a).unwrap();
    }
}

/// BUG-30 (`app/mod.rs:5025` refresh sync): `RefreshWorkerPayload::Blame` must match `BlameView`
/// by exact raw path rather than stripped display path, rejecting lookalike results and accepting
/// exact raw-path results.
#[test]
fn bug_30_app_blame_refresh_matches_raw_path() {
    let commit_oid = ObjectId::from_bytes_or_panic(&[0x63u8; 20]);
    let raw_path = "src/\x1b[31mapp.rs".to_string();
    let blob = tigrs_git::BlobContent {
        oid: ObjectId::from_bytes_or_panic(&[0x64u8; 20]),
        path: raw_path.clone(),
        size: 12,
        is_binary: false,
        lines: tigrs_core::LineBuffer::from(vec!["fn main() {}".to_string()]),
    };

    let mut app = AppState::default();
    app.views.open_blame(BlameView::from_blob(commit_oid, blob));
    assert!(app.views.blame().unwrap().is_loading());

    // Deliver a refresh payload for the stripped lookalike `"src/app.rs"` -> MUST NOT match/clobber!
    let (req_wrong, _, _) = app.tasks.refresh_task.begin_request();
    let wrong_res = tigrs_git::BlameResult {
        commit_id: commit_oid,
        path: "src/app.rs".to_string(),
        is_binary: false,
        lines: vec![tigrs_git::BlameLine {
            line_number: 1,
            commit_id: commit_oid,
            short_commit_id: Arc::from("6363636"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("wrong lookalike file"),
            content: "WRONG".to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    let _ = crate::app::on_refresh_result(
        &mut app,
        crate::app::tasks::RefreshWorkerResponse {
            request_id: req_wrong,
            generation: 0,
            payload: crate::app::tasks::RefreshWorkerPayload::Blame {
                commit_oid,
                path: "src/app.rs".to_string(),
                result: Ok(Arc::new(wrong_res)),
                status_report: None,
                visible_height: 20,
            },
        },
    );
    assert!(
        app.views.blame().unwrap().is_loading(),
        "BUG-30: RefreshWorkerPayload::Blame for stripped lookalike `src/app.rs` must NOT apply to raw-path BlameView"
    );

    // Deliver a refresh payload for the exact raw path -> MUST apply and clear `is_loading`.
    let (req_right, _, _) = app.tasks.refresh_task.begin_request();
    let right_res = tigrs_git::BlameResult {
        commit_id: commit_oid,
        path: raw_path.clone(),
        is_binary: false,
        lines: vec![tigrs_git::BlameLine {
            line_number: 1,
            commit_id: commit_oid,
            short_commit_id: Arc::from("6363636"),
            author: Arc::from("Alice Developer"),
            author_date: Arc::from("2026-09-01"),
            summary: Arc::from("exact raw path"),
            content: "fn main() {}".to_string(),
            is_hunk_start: true,
            parent_commit_id: None,
            source_path: None,
            raw_source_path: None,
            source_line_number: 1,
        }],
    };
    let _ = crate::app::on_refresh_result(
        &mut app,
        crate::app::tasks::RefreshWorkerResponse {
            request_id: req_right,
            generation: 0,
            payload: crate::app::tasks::RefreshWorkerPayload::Blame {
                commit_oid,
                path: raw_path,
                result: Ok(Arc::new(right_res)),
                status_report: None,
                visible_height: 20,
            },
        },
    );
    assert!(
        !app.views.blame().unwrap().is_loading(),
        "BUG-30: RefreshWorkerPayload::Blame for exact raw path must clear is_loading"
    );
}

/// BUG-33: Read-Only Mode guard bypass in `is_path_inside_repo` / `canonicalize_existing_prefix`
/// via dangling symlinks or linked worktree `common_dir`.
#[test]
fn bug_33_read_only_guard_dangling_symlinks_and_worktree_common_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let run_git = |dir: &std::path::Path, args: &[&str]| {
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
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    run_git(&repo, &["init", "--initial-branch=main"]);
    run_git(&repo, &["config", "user.name", "Alice Developer"]);
    run_git(&repo, &["config", "user.email", "alice@example.com"]);
    std::fs::write(repo.join("README.md"), "hello\n").expect("write README");
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "init"]);

    // Part 1 (Unix): Dangling symlinks outside the repository pointing inside worktree or `.git`.
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let link_wt = outside.join("link_wt.toml");
        let target_wt = repo.join("injected.toml");
        std::os::unix::fs::symlink(&target_wt, &link_wt).expect("symlink wt");

        let link_sub = outside.join("link_sub.toml");
        let target_sub = repo.join("new_sub/injected.toml");
        std::os::unix::fs::symlink(&target_sub, &link_sub).expect("symlink sub");

        let link_git = outside.join("link_git.toml");
        let target_git = repo.join(".git/injected.toml");
        std::os::unix::fs::symlink(&target_git, &link_git).expect("symlink git");

        let link_rel = outside.join("link_rel.toml");
        let target_rel = repo.join("rel.toml");
        std::os::unix::fs::symlink("../repo/rel.toml", &link_rel).expect("symlink rel");

        let chain_b = outside.join("chain_b.toml");
        let target_chain = repo.join("chained.toml");
        std::os::unix::fs::symlink(&target_chain, &chain_b).expect("symlink chain_b");
        let chain_a = outside.join("chain_a.toml");
        std::os::unix::fs::symlink(&chain_b, &chain_a).expect("symlink chain_a");

        let eng = tigrs_git::GitEngine::open(Some(&repo)).expect("open repo");
        let mut app = AppState::with_engine_and_config(Some(eng), None);
        app.config.options.read_only = true;
        app.sync_read_only_state();

        for (label, link, target) in [
            ("worktree root", &link_wt, &target_wt),
            ("new subdir", &link_sub, &target_sub),
            (".git dir", &link_git, &target_git),
            ("relative target", &link_rel, &target_rel),
            ("2-hop chain", &chain_a, &target_chain),
        ] {
            assert!(
                app.is_path_inside_repo(link),
                "BUG-33 ({label}): dangling symlink `{}` pointing inside repo must be detected by is_path_inside_repo",
                link.display()
            );
            app.save_config_to_toml(Some(link.to_str().expect("utf8 link")), true);
            assert!(
                !target.exists(),
                "BUG-33 ({label}): save_config_to_toml in read-only mode must NOT create `{}`",
                target.display()
            );
        }
    }

    // Part 2: Linked worktree writing into shared main `common_dir` (`main_repo/.git/injected.toml`).
    let wt = tmp.path().join("linked_wt");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt.to_str().expect("utf8 wt"),
        ],
    );
    let wt_eng = tigrs_git::GitEngine::open(Some(&wt)).expect("open linked worktree");
    let mut wt_app = AppState::with_engine_and_config(Some(wt_eng), None);
    wt_app.config.options.read_only = true;
    wt_app.sync_read_only_state();

    let common_target = repo.join(".git/injected_from_wt.toml");
    assert!(
        wt_app.is_path_inside_repo(&common_target),
        "BUG-33 Part 2: linked worktree must classify main common_dir `{}` as inside repo",
        common_target.display()
    );
    wt_app.save_config_to_toml(Some(common_target.to_str().expect("utf8 target")), true);
    assert!(
        !common_target.exists(),
        "BUG-33 Part 2: save_config_to_toml in read-only linked worktree must NOT write into common_dir"
    );
}

/// BUG-34: Shell command injection (RCE) via unquoted `INTERNAL` macro expansion reaching
/// `/bin/sh -c` (`: : : !...`, `:%(prompt) %(file)`, `:%(file)`).
#[test]
fn bug_34_internal_command_macro_shell_injection_rce() {
    // Test A: Repeated colon/whitespace prefix (`: : : !echo %(file)`) must NOT be classified
    // as an internal non-shell command and must shell-quote `%(file)` before reaching handover.
    let mut app_a = AppState::default();
    app_a.config.options.read_only = false;
    app_a
        .views
        .set_status(StatusView::new(tigrs_git::StatusReport {
            staged: Vec::new(),
            unstaged: vec![tigrs_git::StatusItem::new(
                'M',
                StatusSection::Unstaged,
                "a; echo PWNED",
                None,
            )],
            untracked: Vec::new(),
            unmerged: Vec::new(),
            branch: "main".to_string(),
            head_commit: None,
        }));

    let action_a = Action::parse(": : : !echo %(file)").expect("parse : : : !echo %(file)");
    let Action::Run(ref cmd_a) = action_a else {
        panic!("expected Action::Run, got {action_a:?}");
    };
    assert!(
        !commands::is_internal_non_shell_command(cmd_a, &cmd_a.command),
        "BUG-34 Test A: `: : : !echo %(file)` must NOT be treated as an internal non-shell command"
    );
    let _ = execute_action(&mut app_a, &action_a, 20);
    let (handover_cmd, _) = app_a
        .ui
        .pending_handover
        .as_ref()
        .expect("BUG-34 Test A: expected pending_handover for shell command");
    assert_eq!(
        handover_cmd, "echo 'a; echo PWNED'",
        "BUG-34 Test A: `%(file)` must be safely single-quoted in handover command, got `{handover_cmd}`"
    );

    // Test B: Macro-leading internal binding `:%(prompt) %(file)` where interactive prompt injects
    // a shell command prefix must fail closed without reaching `pending_handover` or confirm modal.
    let action_b = Action::parse(":%(prompt) %(file)").expect("parse :%(prompt) %(file)");
    let Action::Run(ref cmd_b) = action_b else {
        panic!("expected Action::Run, got {action_b:?}");
    };
    for payload in ["!echo", "+echo", "@echo", ": !echo", "<?:!echo"] {
        app_a.ui.pending_handover = None;
        app_a.ui.status_message = None;
        app_a.modal = None;
        let _ = execute_action(&mut app_a, &action_b, 20);
        let (template, answers, run_cmd, saved_ctx) = match app_a.modal.take() {
            Some(ModalState::Prompt(p)) => match p.kind {
                PromptKind::InteractiveMacro {
                    template,
                    answers,
                    run_command,
                    context,
                    ..
                } => (template, answers, run_command, context),
                other => panic!("expected InteractiveMacro prompt, got {other:?}"),
            },
            other => panic!("expected Prompt modal for :%(prompt) %(file), got {other:?}"),
        };
        let _ = commands::handle_interactive_macro_submit(
            &mut app_a,
            &template,
            answers,
            payload,
            run_cmd.as_deref().or(Some(cmd_b)),
            saved_ctx,
        );
        assert!(
            app_a.ui.pending_handover.is_none(),
            "BUG-34 Test B (`{payload}`): unquoted internal macro expansion must NOT schedule shell handover: {:?}",
            app_a.ui.pending_handover
        );
        assert!(
            app_a.modal.is_none(),
            "BUG-34 Test B (`{payload}`): unquoted internal macro expansion must NOT open confirm modal: {:?}",
            app_a.modal
        );
        assert!(
            app_a
                .ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("blocked")),
            "BUG-34 Test B (`{payload}`): expected blocked status message, got {:?}",
            app_a.ui.status_message
        );
    }

    // Test C: Non-interactive `:%(file)` on repository filenames starting with `!` or `@`.
    let action_c = Action::parse(":%(file)").expect("parse :%(file)");
    for hostile_name in ["!echo PWNED", "@echo PWNED"] {
        let mut app_c = AppState::default();
        app_c.config.options.read_only = false;
        app_c
            .views
            .set_status(StatusView::new(tigrs_git::StatusReport {
                staged: Vec::new(),
                unstaged: vec![tigrs_git::StatusItem::new(
                    'M',
                    StatusSection::Unstaged,
                    hostile_name,
                    None,
                )],
                untracked: Vec::new(),
                unmerged: Vec::new(),
                branch: "main".to_string(),
                head_commit: None,
            }));
        let _ = execute_action(&mut app_c, &action_c, 20);
        assert!(
            app_c.ui.pending_handover.is_none(),
            "BUG-34 Test C (`{hostile_name}`): :%(file) must NOT execute filename as shell command"
        );
        assert!(
            app_c.modal.is_none(),
            "BUG-34 Test C (`{hostile_name}`): :%(file) must NOT open confirm modal"
        );
        assert!(
            app_c
                .ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("blocked")),
            "BUG-34 Test C (`{hostile_name}`): expected blocked status message, got {:?}",
            app_c.ui.status_message
        );
    }
}

/// BUG-35: `handle_status_revert` in `DiffView` bypasses the empty-diff guard and destroys
/// unseen worktree edits on an emptied typechange (`T`) diff.
#[cfg(unix)]
#[test]
fn bug_35_diff_view_status_revert_on_emptied_typechange_preserves_unseen_work() {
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
    std::fs::write(repo.join("f"), "v1\n").expect("write f");
    run_git(&["add", "f"]);
    run_git(&["commit", "-m", "commit regular file f"]);

    // Replace `f` in worktree with a symlink -> unstaged typechange (`'T'`).
    std::fs::remove_file(repo.join("f")).expect("remove regular f");
    std::os::unix::fs::symlink("target", repo.join("f")).expect("symlink f -> target");

    let eng = tigrs_git::GitEngine::open(Some(&repo)).expect("open repo");
    let item = tigrs_git::StatusItem::new('T', StatusSection::Unstaged, "f", None);
    let diff = eng
        .compute_status_item_diff(&item)
        .expect("compute typechange diff");
    assert!(
        !diff.files.is_empty(),
        "initial typechange diff must be non-empty"
    );

    let mut app = AppState::with_engine_and_config(Some(eng), None);
    let dv = app.create_status_diff_view(diff, item);
    app.views.set_diff(dv);
    assert_eq!(app.views.stack_len(), 1);

    // First revert: restores regular file `"v1\n"` and empties sole-view `DiffView`.
    let _ = execute_action(&mut app, &Action::StatusRevert, 20);
    assert_eq!(
        std::fs::read_to_string(repo.join("f")).expect("read restored f"),
        "v1\n"
    );
    assert!(
        app.views
            .diff()
            .expect("sole DiffView")
            .diff()
            .files
            .is_empty(),
        "sole-view DiffView should now hold an emptied diff"
    );

    // User edits `f` externally while sole-view DiffView still shows empty diff.
    std::fs::write(repo.join("f"), "UNSEEN_WORK\n").expect("write unseen work");

    // Second revert on emptied DiffView MUST refuse instead of wiping `UNSEEN_WORK\n`.
    let _ = execute_action(&mut app, &Action::StatusRevert, 20);
    assert_eq!(
        std::fs::read_to_string(repo.join("f")).expect("read f after 2nd revert"),
        "UNSEEN_WORK\n",
        "BUG-35: StatusRevert on emptied typechange DiffView must NOT destroy unseen worktree edits"
    );
    let expected_notice = crate::i18n::catalog(app.config.options.locale())
        .notices
        .no_diff_hunk_selected;
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(expected_notice),
        "BUG-35: expected no_diff_hunk_selected notice on emptied DiffView revert"
    );
}

/// BUG-36: Pressing `s` / `S` (`view-status`) when `StatusView` is the sole view on the stack
/// (`tigrs status`) abruptly quits the application.
#[test]
fn bug_36_view_status_sole_view_does_not_quit() {
    // Sole StatusView (`stack_len() == 1`) must stay open on `OpenView(Status)`, `'s'`, `'S'`.
    let mut app = AppState::default();
    app.views
        .set_status(StatusView::new(sample_status_report()));
    assert_eq!(app.views.stack_len(), 1);

    assert_eq!(
        execute_action(&mut app, &Action::OpenView(ViewKind::Status), 20),
        Flow::Continue,
        "BUG-36: Action::OpenView(ViewKind::Status) in sole StatusView must return Flow::Continue"
    );
    assert_eq!(app.active_view(), Some(ViewKind::Status));
    assert_eq!(app.views.stack_len(), 1);

    for ch in ['s', 'S'] {
        assert_eq!(
            handle_event(&key(KeyCode::Char(ch)), &mut app, 20),
            Flow::Continue,
            "BUG-36: pressing `{ch}` in sole StatusView must NOT quit"
        );
        assert_eq!(app.active_view(), Some(ViewKind::Status));
        assert_eq!(app.views.stack_len(), 1);
    }

    // Stacked `[Main, Status]` (`stack_len() == 2`) must still toggle back to `Main`.
    let mut stacked = app_with(5);
    stacked
        .views
        .set_status(StatusView::new(sample_status_report()));
    assert_eq!(stacked.views.stack_len(), 2);
    assert_eq!(
        handle_event(&key(KeyCode::Char('s')), &mut stacked, 20),
        Flow::Continue
    );
    assert_eq!(stacked.active_view(), Some(ViewKind::Main));
    assert_eq!(stacked.views.stack_len(), 1);
}
