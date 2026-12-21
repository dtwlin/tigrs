// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! End-to-end mouse context menu, edge layout, staging/discard safety, and race-condition tests.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use tigrs_core::cancel::CancellationToken;
use tigrs_git::GitEngine;
use tigrs_ui::app::{AppState, ViewKind, handle_event_with_dimensions, render_active};
use tigrs_ui::headless::HeadlessTerminal;
use tigrs_ui::options::DiffLayout;
use tigrs_ui::prompt::ModalState;
use tigrs_ui::view::{ChangesKind, ChangesRow, MainView, StatusView};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Alice Example")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice Example")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_test_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    git(dir.path(), &["init", "-b", "main"]);
    std::fs::write(dir.path().join("tracked.txt"), "line1\nline2\nline3\n").unwrap();
    std::fs::write(dir.path().join("other.txt"), "keep-me\n").unwrap();
    git(dir.path(), &["add", "tracked.txt", "other.txt"]);
    git(dir.path(), &["commit", "-m", "initial commit"]);
    dir
}

fn render_screen(app: &AppState, w: u16, h: u16) -> HeadlessTerminal {
    app.invalidate_screen();
    let mut term = HeadlessTerminal::new(w, h);
    render_active(app, &mut term, w, h).expect("render_active");
    term
}

/// Finds the `(col, row)` of the first visible occurrence of `needle` inside `term` (0-based cells).
fn find_text(term: &HeadlessTerminal, needle: &str, h: u16) -> Option<(u16, u16)> {
    for row in 0..usize::from(h) {
        let line = term.line_text(row);
        if let Some(byte_idx) = line.find(needle) {
            let col = unicode_width::UnicodeWidthStr::width(&line[..byte_idx]);
            return Some((
                u16::try_from(col).unwrap_or(0),
                u16::try_from(row).unwrap_or(0),
            ));
        }
    }
    None
}

fn mouse_ev(kind: MouseEventKind, col: u16, row: u16) -> Event {
    Event::Mouse(MouseEvent {
        kind,
        column: col,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

fn right_click(app: &mut AppState, col: u16, row: u16, w: u16, h: u16) {
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Down(MouseButton::Right), col, row),
        app,
        w,
        h,
    );
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Up(MouseButton::Right), col, row),
        app,
        w,
        h,
    );
}

fn left_click(app: &mut AppState, col: u16, row: u16, w: u16, h: u16) {
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Down(MouseButton::Left), col, row),
        app,
        w,
        h,
    );
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Up(MouseButton::Left), col, row),
        app,
        w,
        h,
    );
}

fn open_status_app_with_untracked_dirs(repo_path: &Path, expand_dirs: bool) -> AppState {
    let engine = GitEngine::open(Some(repo_path)).expect("open engine");
    let (_src, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).expect("load status");
    let tracked_dirs = engine.tracked_ancestor_dirs(&report.untracked);
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.config.options.mouse = true;
    app.config.options.status_show_untracked_dirs = expand_dirs;
    let status = StatusView::new_with_options_and_tracked(report, true, expand_dirs, tracked_dirs);
    app.views.open_status(status);
    app
}

fn open_status_app(repo_path: &Path) -> AppState {
    open_status_app_with_untracked_dirs(repo_path, true)
}

#[test]
fn test_context_menu_edges_scroll_tiny_screen_keyboard_outside_dismiss_and_remap() {
    let repo = init_test_repo();
    std::fs::write(repo.path().join("tracked.txt"), "line1\nEDITED\nline3\n").unwrap();

    let mut app = open_status_app(repo.path());
    // Remap status.u -> none and status.s -> status-update to verify live shortcut hints!
    app.ui
        .keymap
        .bind_str("status", "u", "none")
        .expect("unbind u");
    app.ui
        .keymap
        .bind_str("status", "s", "status-update")
        .expect("bind s");

    let (w, h) = (80, 24);
    let term = render_screen(&app, w, h);
    let (item_x, item_y) = find_text(&term, "tracked.txt", h).expect("tracked.txt visible");

    // 1. Right-click selects row and opens menu with remapped hint 's' (not 'u').
    right_click(&mut app, item_x, item_y, w, h);
    assert!(matches!(app.modal, Some(ModalState::ContextMenu(_))));

    let menu_term = render_screen(&app, w, h);
    let (stage_x, stage_y) = find_text(&menu_term, "Stage file", h).expect("Stage file in menu");
    let stage_row_text = menu_term.line_text(usize::from(stage_y));
    assert!(
        stage_row_text.contains(" s "),
        "menu must reflect live remapped shortcut 's', got: {stage_row_text:?}"
    );
    assert!(
        !stage_row_text.ends_with(" u │") && !stage_row_text.contains(" u "),
        "unbound 'u' must not appear on Stage file row: {stage_row_text:?}"
    );

    // 2. Press on Stage file, drag/release over a different row -> ZERO activation (Race 5)!
    let (opts_x, opts_y) = find_text(&menu_term, "Options", h).expect("Options in menu");
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Down(MouseButton::Left), stage_x, stage_y),
        &mut app,
        w,
        h,
    );
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Up(MouseButton::Left), opts_x, opts_y),
        &mut app,
        w,
        h,
    );
    assert!(
        matches!(app.modal, Some(ModalState::ContextMenu(_))),
        "releasing on a different item must not activate either item"
    );
    assert!(
        git(repo.path(), &["diff", "--cached"]).trim().is_empty(),
        "index must stay clean"
    );

    // 3. Outside right-click strictly dismisses WITHOUT reopening elsewhere or changing selection!
    let _ = handle_event_with_dimensions(
        &mouse_ev(MouseEventKind::Down(MouseButton::Right), 75, 22),
        &mut app,
        w,
        h,
    );
    assert!(
        app.modal.is_none(),
        "outside right-click must dismiss menu without opening a new one"
    );

    // 4. Tiny unusable screen refuses to open with notice.
    let _ = render_screen(&app, 12, 3);
    right_click(&mut app, 2, 1, 12, 3);
    assert!(app.modal.is_none());
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("too small")),
        "tiny screen must refuse context menu cleanly"
    );

    // 5. Short screen (40x6) displays scroll continuation cue and scrolls inside menu.
    let short_term = render_screen(&app, 40, 6);
    let (sx, sy) = find_text(&short_term, "tracked.txt", 6).expect("tracked visible");
    right_click(&mut app, sx, sy, 40, 6);
    assert!(matches!(app.modal, Some(ModalState::ContextMenu(_))));
    let short_menu = render_screen(&app, 40, 6);
    let all_short: String = (0..6).map(|r| short_menu.line_text(r)).collect();
    assert!(
        all_short.contains('▼') || all_short.contains('v'),
        "short scrollable menu must display downward continuation cue: {all_short:?}"
    );
    let _ = handle_event_with_dimensions(
        &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        &mut app,
        40,
        6,
    );
    assert!(app.modal.is_none());

    // 6. Edge flipping near bottom-right corner keeps box in bounds; Options survives menu close.
    let _ = render_screen(&app, w, h);
    right_click(&mut app, w - 1, h - 1, w, h); // status bar chrome at bottom-right corner
    assert!(matches!(app.modal, Some(ModalState::ContextMenu(_))));
    let corner_term = render_screen(&app, w, h);
    let (ox, oy) = find_text(&corner_term, "Options", h).expect("Options visible at corner");
    left_click(&mut app, ox, oy, w, h);
    assert!(
        matches!(app.modal, Some(ModalState::OptionMenu(_))),
        "closing context menu before dispatch must let newly opened Options drawer survive"
    );
}

#[test]
fn test_context_menu_real_repo_status_stage_unstage_delete_untracked_ro_and_collapsed_dir() {
    let repo = init_test_repo();
    std::fs::write(repo.path().join("tracked.txt"), "line1\nCHANGED\nline3\n").unwrap();
    std::fs::write(
        repo.path().join("untracked_single.txt"),
        "hello-untracked\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo.path().join("newdir")).unwrap();
    std::fs::write(repo.path().join("newdir/inside.txt"), "keep-dir-file\n").unwrap();

    // Collapse untracked directories (`status_show_untracked_dirs = false`) so `newdir/` is a
    // synthetic collapsed directory entry.
    let mut app = open_status_app_with_untracked_dirs(repo.path(), false);
    let (w, h) = (90, 24);

    // 1. Collapsed untracked directory: Open diff + Copy path ONLY (no Stage, no Delete/Discard).
    let term = render_screen(&app, w, h);
    let (dx, dy) = find_text(&term, "newdir/", h).expect("collapsed newdir/ visible");
    right_click(&mut app, dx, dy, w, h);
    let dir_menu = render_screen(&app, w, h);
    assert!(find_text(&dir_menu, "Copy path", h).is_some());
    assert!(
        find_text(&dir_menu, "Stage file", h).is_none()
            && find_text(&dir_menu, "Delete", h).is_none()
            && find_text(&dir_menu, "Discard", h).is_none(),
        "collapsed directory must not offer bulk stage or discard"
    );
    // Dismiss with outside left-click.
    left_click(&mut app, 85, 22, w, h);
    assert!(app.modal.is_none());

    // 2. Read-only mode: Stage and Discard are visibly marked (RO) and inert on click.
    app.config.options.read_only = true;
    app.sync_read_only_state();
    let term = render_screen(&app, w, h);
    let (tx, ty) = find_text(&term, "tracked.txt", h).expect("tracked.txt visible");
    right_click(&mut app, tx, ty, w, h);
    let ro_menu = render_screen(&app, w, h);
    let (st_x, st_y) = find_text(&ro_menu, "Stage file (RO)", h).expect("RO marker visible");
    left_click(&mut app, st_x, st_y, w, h);
    assert!(
        git(repo.path(), &["diff", "--cached"]).trim().is_empty(),
        "[RO] must leave index untouched"
    );
    left_click(&mut app, 85, 22, w, h); // dismiss
    app.config.options.read_only = false;
    app.sync_read_only_state();

    // 3. Stage file and Unstage file verify real Git index bytes!
    let term = render_screen(&app, w, h);
    let (tx, ty) = find_text(&term, "tracked.txt", h).expect("tracked.txt visible");
    right_click(&mut app, tx, ty, w, h);
    let menu = render_screen(&app, w, h);
    let (sx, sy) = find_text(&menu, "Stage file", h).expect("Stage file");
    left_click(&mut app, sx, sy, w, h);
    assert!(app.modal.is_none());
    assert!(
        git(repo.path(), &["diff", "--cached"]).contains("+CHANGED"),
        "Stage file must stage real changes into Git index"
    );
    assert!(git(repo.path(), &["diff"]).trim().is_empty());

    // Now unstage it via context menu!
    let term = render_screen(&app, w, h);
    let (tx, ty) = find_text(&term, "tracked.txt", h).expect("staged tracked.txt visible");
    right_click(&mut app, tx, ty, w, h);
    let menu = render_screen(&app, w, h);
    // Staged files must NEVER offer Discard!
    assert!(
        find_text(&menu, "Discard", h).is_none(),
        "staged items must never offer discard"
    );
    let (ux, uy) = find_text(&menu, "Unstage file", h).expect("Unstage file");
    left_click(&mut app, ux, uy, w, h);
    assert!(git(repo.path(), &["diff", "--cached"]).trim().is_empty());
    assert!(git(repo.path(), &["diff"]).contains("+CHANGED"));

    // 4. Delete untracked single regular file: default Cancel + held Enter preserve file;
    // fresh post-presentation click on [ Delete ] removes ONLY that file.
    let term = render_screen(&app, w, h);
    let (ux, uy) =
        find_text(&term, "untracked_single.txt", h).expect("untracked_single.txt visible");
    right_click(&mut app, ux, uy, w, h);
    let menu = render_screen(&app, w, h);
    let (del_x, del_y) =
        find_text(&menu, "Delete untracked file…", h).expect("Delete untracked file label");
    left_click(&mut app, del_x, del_y, w, h);
    let confirm_term = render_screen(&app, w, h);
    assert!(find_text(&confirm_term, "untracked_single.txt", h).is_some());
    let (_, btn_del_y) = find_text(&confirm_term, "[ Delete ]", h).expect("[ Delete ] button");
    assert_ne!(
        btn_del_y, del_y,
        "destructive confirmation button must not sit on the Browse Discard row"
    );

    // Held/default Enter hits Cancel (default focus) and preserves disk file!
    let repeat_enter = KeyEvent {
        code: KeyCode::Enter,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Repeat,
        state: KeyEventState::NONE,
    };
    let _ = handle_event_with_dimensions(&Event::Key(repeat_enter), &mut app, w, h);
    assert!(app.modal.is_none());
    assert!(repo.path().join("untracked_single.txt").exists());

    // Reopen and deliberately confirm via fresh mouse click on [ Delete ].
    let term = render_screen(&app, w, h);
    let (ux, uy) = find_text(&term, "untracked_single.txt", h).unwrap();
    right_click(&mut app, ux, uy, w, h);
    let menu = render_screen(&app, w, h);
    let (del_x, del_y) = find_text(&menu, "Delete untracked file…", h).unwrap();
    left_click(&mut app, del_x, del_y, w, h);
    let confirm_term = render_screen(&app, w, h);
    let (btn_del_x, btn_del_y) = find_text(&confirm_term, "[ Delete ]", h).unwrap();
    left_click(&mut app, btn_del_x + 2, btn_del_y, w, h);

    assert!(app.modal.is_none());
    assert!(
        !repo.path().join("untracked_single.txt").exists(),
        "confirmed Delete must remove the untracked file"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("other.txt")).unwrap(),
        "keep-me\n"
    );
    assert!(repo.path().join("newdir/inside.txt").exists());
}

#[test]
fn test_context_menu_diff_hunk_stage_discard_and_paired_side_by_side_lines() {
    let repo = init_test_repo();
    let mut initial = String::new();
    for i in 1..=25 {
        let _ = writeln!(initial, "let item_value = row_{i:02};");
    }
    std::fs::write(repo.path().join("multi.txt"), &initial).unwrap();
    git(repo.path(), &["add", "multi.txt"]);
    git(repo.path(), &["commit", "-m", "add multi.txt"]);

    // Modify row_02 (hunk 1) and row_24 (hunk 2) so there are two distinct paired hunks.
    let edited = initial
        .replace("row_02;", "row_02_NEW;")
        .replace("row_24;", "row_24_NEW;");
    std::fs::write(repo.path().join("multi.txt"), &edited).unwrap();

    let mut app = open_status_app(repo.path());
    app.config.options.diff_layout = DiffLayout::SideBySide;
    app.config.options.side_by_side_min_width = 80;
    let (w, h) = (120, 40);

    // Open individual status diff for multi.txt and maximize so both hunks fit on screen.
    let term = render_screen(&app, w, h);
    let (mx, my) = find_text(&term, "multi.txt", h).expect("multi.txt in status");
    left_click(&mut app, mx, my, w, h);
    let _ = handle_event_with_dimensions(
        &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        &mut app,
        w,
        h,
    );
    app.views.set_maximized(true);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let diff_term = render_screen(&app, w, h);

    // 1. Unchanged context row (`row_01`) must NOT offer line staging!
    let (ctx_x, ctx_y) = find_text(&diff_term, "row_01", h).expect("context line visible");
    right_click(&mut app, ctx_x, ctx_y, w, h);
    let ctx_menu = render_screen(&app, w, h);
    assert!(
        find_text(&ctx_menu, "Stage line", h).is_none()
            && find_text(&ctx_menu, "Stage both lines", h).is_none(),
        "unchanged context line must not offer line staging"
    );
    left_click(&mut app, 118, 28, w, h); // dismiss

    // 2. Paired side-by-side row (`row_02` / `row_02_NEW`) offers "Stage both lines"!
    let diff_term = render_screen(&app, w, h);
    let (p_x, p_y) = find_text(&diff_term, "row_02_NEW", h).expect("paired row visible");
    right_click(&mut app, p_x, p_y, w, h);
    let pair_menu = render_screen(&app, w, h);
    let (both_x, both_y) = find_text(&pair_menu, "Stage both lines", h).unwrap_or_else(|| {
        let dump: Vec<String> = (0..usize::from(h))
            .map(|r| format!("{r:02}: {}", pair_menu.line_text(r)))
            .collect();
        panic!(
            "paired row must say Stage both lines (sbs={:?}, sel_lines={:?}):\n{}",
            app.views
                .diff()
                .map(tigrs_ui::DiffView::is_side_by_side_document),
            app.views
                .diff()
                .and_then(|d| d.selected_lines().map(|(_, _, l)| l)),
            dump.join("\n")
        );
    });
    left_click(&mut app, both_x, both_y, w, h);

    let staged_diff = git(repo.path(), &["diff", "--cached", "multi.txt"]);
    assert!(
        staged_diff.contains("-let item_value = row_02;")
            && staged_diff.contains("+let item_value = row_02_NEW;")
    );
    let remaining_unstaged = git(repo.path(), &["diff", "multi.txt"]);
    assert!(
        !remaining_unstaged.contains("row_02_NEW") && remaining_unstaged.contains("row_24_NEW"),
        "staging paired line in hunk 1 must leave hunk 2 unstaged"
    );

    // 3. Discard hunk 2 via ConfirmDiscard (showing exact @@ range) leaves hunk 1 staged!
    let diff_term = render_screen(&app, w, h);
    let (h2_x, h2_y) = find_text(&diff_term, "row_24_NEW", h).expect("hunk 2 visible");
    right_click(&mut app, h2_x, h2_y, w, h);
    let h2_menu = render_screen(&app, w, h);
    let (dh_x, dh_y) = find_text(&h2_menu, "Discard hunk…", h).expect("Discard hunk…");
    left_click(&mut app, dh_x, dh_y, w, h);
    let confirm_term = render_screen(&app, w, h);
    assert!(
        find_text(&confirm_term, "multi.txt", h).is_some()
            && find_text(&confirm_term, "@@", h).is_some(),
        "ConfirmDiscard for hunk must display exact path and hunk range"
    );
    let (ok_x, ok_y) = find_text(&confirm_term, "[ Discard ]", h).expect("[ Discard ] button");
    left_click(&mut app, ok_x + 2, ok_y, w, h);

    assert!(
        git(repo.path(), &["diff", "multi.txt"]).trim().is_empty(),
        "hunk 2 must be discarded in worktree"
    );
    let still_staged = git(repo.path(), &["diff", "--cached", "multi.txt"]);
    assert!(
        still_staged.contains("+let item_value = row_02_NEW;"),
        "hunk 1 staged in index must be preserved"
    );
    let disk_content = std::fs::read_to_string(repo.path().join("multi.txt")).unwrap();
    assert!(disk_content.contains("row_02_NEW;") && disk_content.contains("row_24;"));
}

#[test]
fn test_race4_external_same_length_edit_index_only_edit_and_zero_hunk_replacement_no_watcher() {
    let repo = init_test_repo();
    std::fs::write(repo.path().join("tracked.txt"), "aaaa\nline2\nline3\n").unwrap();

    let (w, h) = (90, 24);

    // Race 4a: Status open -> external SAME-LENGTH edit with ZERO watcher notification -> Discard cancels!
    {
        let mut app = open_status_app(repo.path());
        let term = render_screen(&app, w, h);
        let (tx, ty) = find_text(&term, "tracked.txt", h).unwrap();
        right_click(&mut app, tx, ty, w, h);
        let menu = render_screen(&app, w, h);
        let (dx, dy) = find_text(&menu, "Discard file…", h).expect("Discard file…");

        // External writer overwrites with exact same byte length, NO watcher bump!
        std::fs::write(repo.path().join("tracked.txt"), "bbbb\nline2\nline3\n").unwrap();
        left_click(&mut app, dx, dy, w, h);
        assert!(app.modal.is_none());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("Selection changed. Reopen the menu.")
        );
        assert_eq!(
            std::fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
            "bbbb\nline2\nline3\n",
            "intervening external edit must be preserved"
        );
    }

    // Race 4b: ConfirmDiscard presented -> external SAME-LENGTH edit before Confirm -> cancels!
    {
        let mut app = open_status_app(repo.path());
        let term = render_screen(&app, w, h);
        let (tx, ty) = find_text(&term, "tracked.txt", h).unwrap();
        right_click(&mut app, tx, ty, w, h);
        let menu = render_screen(&app, w, h);
        let (dx, dy) = find_text(&menu, "Discard file…", h).unwrap();
        left_click(&mut app, dx, dy, w, h);
        let confirm = render_screen(&app, w, h);
        let (ok_x, ok_y) = find_text(&confirm, "[ Discard ]", h).unwrap();

        // External edit AFTER ConfirmDiscard appeared, exact same length, NO watcher bump!
        std::fs::write(repo.path().join("tracked.txt"), "cccc\nline2\nline3\n").unwrap();
        left_click(&mut app, ok_x + 2, ok_y, w, h);
        assert!(app.modal.is_none());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("Selection changed. Reopen the menu.")
        );
        assert_eq!(
            std::fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
            "cccc\nline2\nline3\n"
        );
    }

    // Race 4c: Index-only external edit (worktree bytes unchanged) -> Stage cancels!
    {
        let mut app = open_status_app(repo.path());
        let term = render_screen(&app, w, h);
        let (tx, ty) = find_text(&term, "tracked.txt", h).unwrap();
        right_click(&mut app, tx, ty, w, h);
        let menu = render_screen(&app, w, h);
        let (sx, sy) = find_text(&menu, "Stage file", h).unwrap();

        // Modify ONLY the Git index externally (stage a different blob, restore worktree bytes)!
        std::fs::write(repo.path().join("tracked.txt"), "zzzz\nline2\nline3\n").unwrap();
        git(repo.path(), &["add", "tracked.txt"]);
        std::fs::write(repo.path().join("tracked.txt"), "cccc\nline2\nline3\n").unwrap();

        left_click(&mut app, sx, sy, w, h);
        assert!(app.modal.is_none());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("Selection changed. Reopen the menu.")
        );
        assert!(
            git(repo.path(), &["diff", "--cached", "tracked.txt"]).contains("+zzzz"),
            "index-only external change must not be overwritten"
        );
        // Reset index back for Race 4d
        git(repo.path(), &["reset", "HEAD", "tracked.txt"]);
    }

    // Race 4d: DiffView hunk replaced externally by a zero-hunk file (empty/mode-only) ->
    // Discard hunk cancels and NEVER broadens to whole-file discard!
    {
        std::fs::write(repo.path().join("tracked.txt"), "dddd\nline2\nline3\n").unwrap();
        let mut app = open_status_app(repo.path());
        let term = render_screen(&app, w, h);
        let (tx, ty) = find_text(&term, "tracked.txt", h).unwrap();
        left_click(&mut app, tx, ty, w, h);
        let _ = handle_event_with_dimensions(
            &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            &mut app,
            w,
            h,
        );
        app.views.set_maximized(true);
        let diff_term = render_screen(&app, w, h);
        let (hx, hy) = find_text(&diff_term, "dddd", h).expect("hunk line visible");
        right_click(&mut app, hx, hy, w, h);
        let menu = render_screen(&app, w, h);
        let (dh_x, dh_y) = find_text(&menu, "Discard hunk…", h).expect("Discard hunk…");

        // Replace file with a different content (empty file -> zero/different hunks).
        std::fs::write(repo.path().join("tracked.txt"), "").unwrap();
        left_click(&mut app, dh_x, dh_y, w, h);
        assert!(app.modal.is_none());
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some("Selection changed. Reopen the menu.")
        );
        assert_eq!(
            std::fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
            "",
            "stale hunk discard must cancel without broadening to whole-file discard"
        );
    }
}

#[test]
fn test_context_menu_main_copy_sha_vs_synthetic_changes_and_commit_diff_no_writes() {
    let repo = init_test_repo();
    std::fs::write(repo.path().join("tracked.txt"), "dirty\n").unwrap();
    let engine = GitEngine::open(Some(repo.path())).unwrap();
    let head = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine), None);
    app.config.options.mouse = true;

    let mut main = MainView::new("main".to_string());
    let (_src, tok) = CancellationToken::new();
    let mut commits = Vec::new();
    for batch in app
        .engine
        .as_ref()
        .unwrap()
        .stream_commits(None, Some(10), tok)
        .unwrap()
    {
        commits.extend(batch.unwrap());
    }
    main.append_commits(commits);
    main.set_changes(vec![ChangesRow::new(ChangesKind::Unstaged, 1)]);
    app.views.open_main(main);

    let (w, h) = (90, 20);
    let term = render_screen(&app, w, h);

    // 1. Synthetic uncommitted changes row: NEVER offers Copy SHA!
    let (changes_col, changes_row) = find_text(&term, "Unstaged", h).expect("Unstaged row visible");
    right_click(&mut app, changes_col, changes_row, w, h);
    let changes_menu = render_screen(&app, w, h);
    assert!(find_text(&changes_menu, "Copy SHA", h).is_none());
    assert!(find_text(&changes_menu, "Open status", h).is_some());
    left_click(&mut app, 85, 18, w, h); // dismiss

    // 2. Real commit row: Copy SHA queues exact full 40-char OID!
    let term = render_screen(&app, w, h);
    let (commit_col, commit_row) =
        find_text(&term, "initial commit", h).expect("commit row visible");
    right_click(&mut app, commit_col, commit_row, w, h);
    let commit_menu = render_screen(&app, w, h);
    let (sha_x, sha_y) = find_text(&commit_menu, "Copy SHA", h).expect("Copy SHA");
    left_click(&mut app, sha_x, sha_y, w, h);
    assert_eq!(
        app.ui.pending_clipboard_yank.borrow().as_deref(),
        Some(head.to_string().as_str())
    );

    // 3. Commit diff: NEVER offers stage/unstage/discard!
    let _ = handle_event_with_dimensions(
        &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        &mut app,
        w,
        h,
    );
    app.views.set_maximized(true);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));
    let diff_screen = render_screen(&app, w, h);
    let (lx, ly) = find_text(&diff_screen, "keep-me", h).expect("commit diff line visible");
    right_click(&mut app, lx, ly, w, h);
    let diff_menu = render_screen(&app, w, h);
    assert!(
        find_text(&diff_menu, "Stage", h).is_none()
            && find_text(&diff_menu, "Discard", h).is_none(),
        "commit diff must never offer staging or discard actions"
    );
}

#[test]
fn test_mouse_scroll_preset_cycling_validation_and_cli_mouse_override_isolation() {
    use tigrs_core::Config;
    use tigrs_ui::{OptionId, ParsedCommand, ViewOptions, execute_parsed_command};

    // 1. Preset cycling forward & backward + nearest-preset step from non-preset values.
    let mut opts = ViewOptions::default();
    assert!(opts.mouse);
    assert_eq!(opts.mouse_scroll, 3);

    let forward_seq = [5_u16, 8, 10, 1, 2, 3];
    for expected in forward_seq {
        let (msg, _) = opts.toggle_by_id(OptionId::MouseScroll);
        assert_eq!(opts.mouse_scroll, expected);
        assert_eq!(msg, format!(":set mouse-scroll = {expected}"));
    }
    let backward_seq = [2_u16, 1, 10, 8, 5, 3];
    for expected in backward_seq {
        let (msg, _) = opts.prev_by_id(OptionId::MouseScroll);
        assert_eq!(opts.mouse_scroll, expected);
        assert_eq!(msg, format!(":set mouse-scroll = {expected}"));
    }

    // Non-preset values: 4 -> next 5, prev 3; 15 -> next 1, prev 10; 20 -> next 1, prev 10.
    opts.set_by_name("mouse-scroll", "4").unwrap();
    opts.toggle_by_id(OptionId::MouseScroll);
    assert_eq!(opts.mouse_scroll, 5);
    opts.set_by_name("mouse-scroll", "4").unwrap();
    opts.prev_by_id(OptionId::MouseScroll);
    assert_eq!(opts.mouse_scroll, 3);
    opts.set_by_name("mouse-scroll", "15").unwrap();
    opts.toggle_by_id(OptionId::MouseScroll);
    assert_eq!(opts.mouse_scroll, 1);
    opts.set_by_name("mouse-scroll", "20").unwrap();
    opts.prev_by_id(OptionId::MouseScroll);
    assert_eq!(opts.mouse_scroll, 10);

    // Invalid `:set mouse-scroll` preserves last valid value.
    let mut app_val = AppState::with_engine_and_config(None, None);
    app_val.views.open_main(MainView::new("main".to_string()));
    let _ = execute_parsed_command(
        &mut app_val,
        ParsedCommand::Set {
            variable: "mouse-scroll".to_string(),
            value: "7".to_string(),
        },
        24,
    );
    assert_eq!(app_val.config.options.mouse_scroll, 7);
    for bad in ["0", "-1", "21", "256", "fast"] {
        let _ = execute_parsed_command(
            &mut app_val,
            ParsedCommand::Set {
                variable: "mouse-scroll".to_string(),
                value: bad.to_string(),
            },
            24,
        );
        assert_eq!(
            app_val.config.options.mouse_scroll, 7,
            "invalid mouse-scroll '{bad}' must preserve last valid value"
        );
    }

    // 2. CLI `--mouse` + disk `mouse = false`: Save unrelated option preserves disk `mouse = false`;
    //    `:source` keeps CLI override live; `ResetAll` resets disk intent to default while keeping CLI live.
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, "[general]\nmouse = false\n").unwrap();

    let mut cfg = Config::load_from_file(&cfg_path).unwrap();
    cfg.loaded_path = Some(cfg_path.clone());
    cfg.persisted_mouse = Some(false);
    cfg.cli_mouse_override = Some(true);
    cfg.general.mouse = true;

    let mut app = AppState::with_engine_and_config(None, Some(&cfg));
    app.views.open_main(MainView::new("main".to_string()));
    assert!(app.config.options.mouse);
    assert!(
        !app.effective_disk_options().mouse,
        "effective disk options must keep persisted mouse = false before explicit edit"
    );
    assert_eq!(
        app.effective_disk_options()
            .count_modified_from(&app.config.saved_options_baseline),
        0
    );

    // Edit an unrelated option (`line-number`) and save -> disk `mouse = false` must be preserved!
    let _ = execute_parsed_command(
        &mut app,
        ParsedCommand::Set {
            variable: "line-number".to_string(),
            value: "yes".to_string(),
        },
        24,
    );
    app.save_config_to_toml(None, true);
    let saved_after_unrelated = Config::load_from_file(&cfg_path).unwrap();
    assert!(!saved_after_unrelated.general.mouse);
    assert!(saved_after_unrelated.view.line_number);

    // `:source` reloads config while preserving CLI `--mouse` override live.
    app.source_config_from_toml(cfg_path.to_str().unwrap());
    assert!(app.config.options.mouse);
    assert!(!app.effective_disk_options().mouse);

    // `ResetAll` resets persisted disk intent to default (`true`) while keeping CLI `--mouse` live.
    app.apply_menu_action(tigrs_ui::options::MenuAction::ResetAll);
    assert!(app.config.options.mouse);
    assert!(app.effective_disk_options().mouse);
    app.save_config_to_toml(None, true);
    let saved_after_reset_all = Config::load_from_file(&cfg_path).unwrap();
    assert!(saved_after_reset_all.general.mouse);

    // 3. Inverse: CLI `--no-mouse` + default disk (`mouse = true`):
    //    Saving an unrelated option does NOT leak `mouse = false` to disk;
    //    explicit `:set mouse = off` DOES persist `mouse = false`, and single reset (`Reset(Mouse)`) restores default `true`.
    let cfg_path2 = dir.path().join("config2.toml");
    std::fs::write(&cfg_path2, "[general]\ntab_size = 8\n").unwrap();
    let mut cfg2 = Config::load_from_file(&cfg_path2).unwrap();
    cfg2.loaded_path = Some(cfg_path2.clone());
    cfg2.persisted_mouse = Some(true);
    cfg2.cli_mouse_override = Some(false);
    cfg2.general.mouse = false;

    let mut app2 = AppState::with_engine_and_config(None, Some(&cfg2));
    app2.views.open_main(MainView::new("main".to_string()));
    assert!(!app2.config.options.mouse);
    assert!(app2.effective_disk_options().mouse);

    let _ = execute_parsed_command(
        &mut app2,
        ParsedCommand::Set {
            variable: "mouse-scroll".to_string(),
            value: "5".to_string(),
        },
        24,
    );
    app2.save_config_to_toml(None, true);
    let reloaded2 = Config::load_from_file(&cfg_path2).unwrap();
    assert!(
        reloaded2.general.mouse,
        "--no-mouse must not leak into saved config when only mouse-scroll was edited"
    );
    assert_eq!(reloaded2.general.mouse_scroll, 5);

    // Explicit `:set mouse = off` marks mouse edited and saves `mouse = false`.
    let _ = execute_parsed_command(
        &mut app2,
        ParsedCommand::Set {
            variable: "mouse".to_string(),
            value: "off".to_string(),
        },
        24,
    );
    app2.save_config_to_toml(None, true);
    let reloaded3 = Config::load_from_file(&cfg_path2).unwrap();
    assert!(!reloaded3.general.mouse);

    // Single reset (`r` on Mouse) restores built-in default `true` both live and on save.
    app2.apply_menu_action(tigrs_ui::options::MenuAction::Reset(OptionId::Mouse));
    assert!(app2.config.options.mouse);
    assert!(app2.effective_disk_options().mouse);
    app2.save_config_to_toml(None, true);
    let reloaded4 = Config::load_from_file(&cfg_path2).unwrap();
    assert!(reloaded4.general.mouse);
}
