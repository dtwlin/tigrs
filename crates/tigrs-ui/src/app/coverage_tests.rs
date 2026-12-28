// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Focused deterministic tests covering app orchestration, async worker refresh/log/blame
//! pipelines, post-editor reconciliation, split-diff synchronization, staging/revert flows,
//! interactive macro prompts, and overlay/OSC-52 rendering.

use super::*;
use crate::keymap::{Action, RunCommand, RunFlags};
use crate::view::{BlobSource, SelectedFileTarget};
use std::path::Path;
use std::process::Command;
use tigrs_git::{StatusSection, SyntheticDiffKind};

/// Runs `git` inside `dir` with isolated local author/committer identity (never relying
/// on host global/system git config).
fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Test Dev",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn make_temp_repo_with_history() -> (tempfile::TempDir, GitEngine) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init", "-b", "main"]);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "line1\nline2\nline3\nline4\n").unwrap();
    std::fs::write(root.join("README.md"), "# Project\ninitial\n").unwrap();
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "commit 1: initial"]);

    std::fs::write(
        root.join("src/lib.rs"),
        "line1\nline2_v2\nline3\nline4\nline5\n",
    )
    .unwrap();
    run_git(root, &["add", "src/lib.rs"]);
    run_git(root, &["commit", "-m", "commit 2: edit lib"]);

    std::fs::write(
        root.join("src/lib.rs"),
        "line1\nline2_v2\nline3_v3\nline4\nline5\n",
    )
    .unwrap();
    run_git(root, &["add", "src/lib.rs"]);
    run_git(root, &["commit", "-m", "commit 3: second edit"]);

    let engine = GitEngine::open(Some(root)).expect("open GitEngine");
    (tmp, engine)
}

#[test]
fn test_async_refresh_action_and_on_refresh_result_all_views_and_errors() {
    let (tmp, engine) = make_temp_repo_with_history();
    let root = tmp.path();

    // Create a stash so StashView refresh returns real data.
    std::fs::write(root.join("README.md"), "# Project\nstashed change\n").unwrap();
    run_git(root, &["stash", "push", "-m", "wip stash"]);

    // Create unstaged and untracked changes so status reconciliation has real entries.
    std::fs::write(root.join("README.md"), "# Project\nunstaged edit\n").unwrap();
    std::fs::write(root.join("untracked.txt"), "hello untracked\n").unwrap();

    let head_oid = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    let (tx, rx) = crossbeam_channel::bounded::<RefreshWorkerResponse>(16);
    app.tasks.refresh_task.tx = Some(tx);

    // Populate views that async Action::Refresh handles.
    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();
    app.views.open_main(MainView::new("main".to_string()));
    app.views.open_status(StatusView::new(report.clone()));
    app.views
        .open_refs(RefsView::new(engine.list_refs().unwrap()));
    app.views
        .open_stash(StashView::new(engine.list_stashes().unwrap()));
    app.views.open_reflog(ReflogView::new(
        "HEAD".to_string(),
        engine.read_reflog("HEAD").unwrap(),
    ));
    let wt_blob = Arc::new(engine.read_worktree_blob("README.md").unwrap());
    app.views
        .open_blob(BlobView::new(head_oid, wt_blob).with_source(BlobSource::Worktree));
    app.views.open_grep(GrepView::new(
        "line".to_string(),
        engine.grep("line").unwrap(),
    ));
    app.views.open_blame(BlameView::from_result(
        engine.blame_file(head_oid, "src/lib.rs").unwrap(),
    ));

    for view_kind in [
        ViewKind::Status,
        ViewKind::Refs,
        ViewKind::Stash,
        ViewKind::Reflog,
        ViewKind::Blob,
        ViewKind::Grep,
        ViewKind::Blame,
        ViewKind::Main,
    ] {
        app.views.focus_only(view_kind);
        let flow = actions::execute_action(&mut app, &Action::Refresh, 20);
        assert_eq!(flow, Flow::Continue);
        let resp = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("refresh response for {view_kind:?}: {e}"));
        assert!(
            on_refresh_result(&mut app, resp),
            "on_refresh_result should apply {view_kind:?} payload"
        );
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| !m.starts_with("Refresh failed:")),
            "unexpected failure toast for {view_kind:?}: {:?}",
            app.ui.status_message
        );
    }

    // Stale request_id is rejected without mutating status message.
    let stale_id = app.tasks.refresh_task.active_request_id.wrapping_sub(1);
    let cur_gen = engine.generation();
    assert!(!on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: stale_id,
            generation: cur_gen,
            payload: RefreshWorkerPayload::General {
                report: Ok(None),
                visible_height: 20,
            },
        },
    ));

    // Cancelled payload returns false; real error sets "Refresh failed: ..." toast.
    let active_id = app.tasks.refresh_task.active_request_id;
    assert!(!on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: active_id,
            generation: cur_gen,
            payload: RefreshWorkerPayload::Status {
                report: Err(tigrs_core::TigError::Cancelled),
                old_cursor: 0,
                visible_height: 20,
            },
        },
    ));
    assert!(on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: active_id,
            generation: cur_gen,
            payload: RefreshWorkerPayload::Refs {
                refs: Err(tigrs_core::TigError::Command("simulated".to_string())),
                status_report: None,
                visible_height: 20,
            },
        },
    ));
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Refresh failed: ") && m.contains("simulated"))
    );
}

#[test]
fn test_refresh_after_editor_reconciles_status_diff_sections_blame_blob_and_grep() {
    let (tmp, engine) = make_temp_repo_with_history();
    let root = tmp.path();
    let head_oid = engine.head_commit_id().unwrap();

    // Seed an unstaged modification on README.md
    std::fs::write(root.join("README.md"), "# Project\nfirst edit\n").unwrap();
    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();
    let readme_item = report.unstaged[0].clone();

    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.views.open_status(StatusView::new(report.clone()));
    // Open background GrepView (pattern matches README.md throughout) and worktree BlobView
    // so refresh_after_editor reloads them too.
    app.views.set_grep(GrepView::new(
        "Project".to_string(),
        engine.grep("Project").unwrap(),
    ));
    app.views.set_blob(
        BlobView::new(
            head_oid,
            Arc::new(engine.read_worktree_blob("README.md").unwrap()),
        )
        .with_source(BlobSource::Worktree),
    );

    // 1. Active DiffView on StatusItem: edit README.md externally and refresh_after_editor.
    let item_diff = engine.compute_status_item_diff(&readme_item).unwrap();
    let mut dv = DiffView::new_status(item_diff, readme_item.clone());
    dv.set_source_generation(Some(engine.generation()));
    app.views.open_diff(dv);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    std::fs::write(root.join("README.md"), "# Project\nsecond edit\n").unwrap();
    refresh_after_editor(&mut app, (100, 30));
    assert!(
        app.views.diff().is_some(),
        "still-dirty status item diff should stay open and reload"
    );
    let pat_second = crate::search::SearchPattern::new("second edit", Some(true));
    assert!(
        app.views
            .blob()
            .unwrap()
            .matches_search(1, &pat_second, tigrs_core::Locale::En),
        "background worktree BlobView should reload edited content"
    );

    // 2. Active DiffView on synthetic UnstagedSection: modify again, then revert to clean.
    let report_cur = engine.load_status(&tok).unwrap();
    let sec_diff = engine
        .compute_status_section_diff_cancellable(
            StatusSection::Unstaged,
            &report_cur.unstaged,
            &tok,
        )
        .unwrap();
    let sec_dv = app.create_diff_view(sec_diff);
    app.views.open_diff(sec_dv);
    std::fs::write(root.join("README.md"), "# Project\nthird edit\n").unwrap();
    refresh_after_editor(&mut app, (100, 30));
    assert_eq!(
        app.views
            .diff()
            .and_then(|d| d.diff().synthetic_kind.clone()),
        Some(SyntheticDiffKind::UnstagedSection)
    );

    // Clean working tree -> synthetic section diff closes cleanly.
    std::fs::write(root.join("README.md"), "# Project\ninitial\n").unwrap();
    refresh_after_editor(&mut app, (100, 30));
    assert!(
        app.views.diff().is_none_or(|d| d.diff().files.is_empty()),
        "cleaned synthetic section diff must close or clear"
    );

    // 3. Active BlobView, active BlameView, and active StatusView paths.
    std::fs::write(root.join("README.md"), "# Project\nblob edit\n").unwrap();
    app.views.open_blob(
        BlobView::new(
            head_oid,
            Arc::new(engine.read_worktree_blob("README.md").unwrap()),
        )
        .with_source(BlobSource::Worktree),
    );
    std::fs::write(root.join("README.md"), "# Project\nblob edit v2\n").unwrap();
    refresh_after_editor(&mut app, (100, 30));
    let pat_blob = crate::search::SearchPattern::new("blob edit v2", Some(true));
    assert!(
        app.views
            .blob()
            .unwrap()
            .matches_search(1, &pat_blob, tigrs_core::Locale::En)
    );

    app.views.open_blame(BlameView::from_result(
        engine.blame_file(head_oid, "src/lib.rs").unwrap(),
    ));
    refresh_after_editor(&mut app, (100, 30));
    assert_eq!(app.active_view(), Some(ViewKind::Blame));

    app.views.focus_only(ViewKind::Status);
    refresh_after_editor(&mut app, (100, 30));
    assert_eq!(app.views.status().unwrap().report().unstaged.len(), 1);
}

#[test]
fn test_rebuild_log_view_from_order_sync_and_async_worker_streaming() {
    let (tmp, _engine) = make_temp_repo_with_history();
    let root = tmp.path();
    // Add 3 more commits (total 6) so the async worker hits both first_batch (4) and final batch (2).
    for i in 4..=6 {
        std::fs::write(root.join("README.md"), format!("# Project\nrev {i}\n")).unwrap();
        run_git(root, &["add", "README.md"]);
        run_git(root, &["commit", "-m", &format!("commit {i}")]);
    }
    let engine = GitEngine::open(Some(root)).unwrap();
    let spec = tigrs_git::RevwalkSpec::default();

    // 1. Synchronous rebuild path (no log_task sender) preserving selected commit
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.rebuild_log_view_from_order(&engine, &spec);
    let sync_log = app.views.log().expect("sync log view created");
    assert_eq!(sync_log.commit_indices().len(), 6);
    let idx2 = sync_log.commit_indices()[2];
    app.views.log_mut().unwrap().set_cursor(idx2, 20);
    let target_oid = app
        .views
        .log()
        .unwrap()
        .selected_commit_id()
        .expect("selected commit at index 2");
    app.rebuild_log_view_from_order(&engine, &spec);
    assert_eq!(
        app.views.log().unwrap().selected_commit_id(),
        Some(target_oid),
        "sync rebuild must preserve previously selected commit"
    );

    // 2. Async worker streaming path (log_task sender attached)
    let (tx, rx) = crossbeam_channel::bounded::<LogWorkerResponse>(16);
    app.tasks.log_task.tx = Some(tx);
    app.rebuild_log_view_from_order(&engine, &spec);
    let mut total_diffs = 0usize;
    let mut batches = 0usize;
    loop {
        let resp = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("receive log worker batch");
        batches += 1;
        total_diffs += resp.diffs.len();
        if resp.is_final {
            break;
        }
    }
    assert_eq!(total_diffs, 6);
    assert!(
        batches >= 2,
        "6 commits should stream across first_batch(4) + final(2), got {batches}"
    );
}

#[test]
fn test_open_blame_and_blame_parent_back_navigation_sync_and_async() {
    let (_tmp, engine) = make_temp_repo_with_history();
    let head_oid = engine.head_commit_id().unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);

    // 1. Async open_blame path (with blame_task sender) + error on missing file
    let (tx, rx) = crossbeam_channel::bounded::<BlameWorkerResponse>(8);
    app.tasks.blame_task.tx = Some(tx);

    dispatch::open_blame(&mut app, head_oid, "does-not-exist.rs", 0, 20);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Failed to read file"))
    );

    dispatch::open_blame(&mut app, head_oid, "src/lib.rs", 2, 20);
    assert_eq!(app.active_view(), Some(ViewKind::Blame));
    let resp = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("async blame response");
    let initial_res = resp.result.expect("blame result ok");
    app.views
        .blame_mut()
        .unwrap()
        .apply_blame_result_with_options(initial_res, &app.config.options);
    // Move to line 3 (index 2, edited in commit 3, which has parent commit 2).
    app.views.blame_mut().unwrap().set_cursor(2, 20);
    assert!(
        app.views
            .blame()
            .unwrap()
            .selected_line()
            .and_then(|l| l.parent_commit_id)
            .is_some()
    );

    // 2. Async handle_parent spawns compute pool request with BlameNavKind::Parent
    actions::navigation::handle_parent(&mut app, 20);
    let parent_resp = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("async parent blame response");
    let (p_cid, p_path, p_cursor) = match parent_resp.nav {
        BlameNavKind::Parent {
            commit_id,
            path,
            cursor,
            ..
        } => (commit_id, path, cursor),
        other => panic!("expected Parent nav, got {other:?}"),
    };
    let parent_res = parent_resp.result.expect("parent blame ok");
    if let Some(b) = app.views.blame_mut() {
        b.navigate_to(p_cid, p_path, p_cursor);
        b.apply_blame_result_with_options(parent_res, &app.config.options);
        b.set_cursor(p_cursor, 20);
    }
    assert!(app.views.blame().unwrap().peek_history().is_some());

    // 3. Cached handle_back returns immediately to HEAD without spawning a worker
    actions::navigation::handle_back(&mut app, 20);
    assert_eq!(app.views.blame().unwrap().commit_oid(), head_oid);
    assert!(app.views.blame().unwrap().peek_history().is_none());

    // 4. Sync handle_parent / handle_back + boundary notices (start of history, root commit no parents)
    app.tasks.blame_task.tx = None;
    actions::navigation::handle_back(&mut app, 20); // at start of history -> notice
    assert_eq!(app.views.blame().unwrap().commit_oid(), head_oid);

    // Line 0 ("line1") originates from root commit 1 -> no parent_commit_id -> "no parents" notice
    app.views.blame_mut().unwrap().set_cursor(0, 20);
    actions::navigation::handle_parent(&mut app, 20);
    assert_eq!(app.views.blame().unwrap().commit_oid(), head_oid);

    // Line 2 ("line3_v3") has parent commit 2 -> sync handle_parent then sync handle_back
    app.views.blame_mut().unwrap().set_cursor(2, 20);
    actions::navigation::handle_parent(&mut app, 20);
    assert_ne!(app.views.blame().unwrap().commit_oid(), head_oid);
    actions::navigation::handle_back(&mut app, 20);
    assert_eq!(app.views.blame().unwrap().commit_oid(), head_oid);

    // 5. Tree handle_parent and handle_back from subdirectory back to root
    let sub_tree = engine.read_tree(head_oid, "src").unwrap();
    app.views.open_tree(TreeView::new(sub_tree));
    assert_eq!(app.views.tree().unwrap().current_path(), "src");
    actions::navigation::handle_parent(&mut app, 20);
    assert_eq!(app.views.tree().unwrap().current_path(), "");

    let sub_tree2 = engine.read_tree(head_oid, "src").unwrap();
    app.views.tree_mut().unwrap().set_listing(sub_tree2);
    actions::navigation::handle_back(&mut app, 20);
    assert_eq!(app.views.tree().unwrap().current_path(), "");
}

#[test]
fn test_sync_split_status_diff_and_reconcile_stale_diff_before_focus() {
    let (tmp, engine) = make_temp_repo_with_history();
    let root = tmp.path();

    // Create unstaged change + collapsed untracked directory
    std::fs::write(root.join("README.md"), "# Project\nchanged\n").unwrap();
    std::fs::create_dir_all(root.join("udir")).unwrap();
    std::fs::write(root.join("udir/a.txt"), "alpha\n").unwrap();
    std::fs::write(root.join("udir/b.txt"), "beta\n").unwrap();

    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.config.options.status_show_untracked_dirs = false;
    app.ui.last_terminal_size = Some((100, 30));

    let sv = StatusView::new_with_options(report.clone(), true, false);
    app.views.open_status(sv);

    // 1. Maximized synthetic UnstagedSection diff refreshed in place by sync_split_status_diff
    let sec_diff = engine
        .compute_status_section_diff_cancellable(StatusSection::Unstaged, &report.unstaged, &tok)
        .unwrap();
    let mut dv = app.create_diff_view(sec_diff);
    dv.set_source_generation(Some(0)); // stale generation
    app.views.open_diff(dv);
    app.views.toggle_maximized();
    assert!(app.views.is_maximized());
    assert_eq!(
        dispatch::sync_split_status_diff_if_open_force(&mut app, true),
        None
    );
    assert_eq!(
        app.views.diff().unwrap().source_generation(),
        Some(engine.generation())
    );

    // 2. Non-maximized split Status+Diff with cursor on StatusRow::Header preserves untracked dir scope
    app.views.toggle_maximized();
    app.views.cycle_next();
    assert_eq!(app.active_view(), Some(ViewKind::Status));
    let dir_diff = engine
        .compute_status_section_diff_cancellable(StatusSection::Untracked, &report.untracked, &tok)
        .unwrap();
    let mut dir_dv = app.create_diff_view(dir_diff);
    dir_dv.set_untracked_dir_prefix(Some(b"udir/".to_vec()));
    dir_dv.set_source_generation(Some(0));
    app.views.set_diff(dir_dv);
    // Row 0 in StatusView is a StatusRow::Header (selected_item() == None)
    app.views.status_mut().unwrap().set_cursor(0, 20);
    assert_eq!(
        dispatch::sync_split_status_diff_if_open_force(&mut app, true),
        None
    );
    assert_eq!(
        app.views.diff().unwrap().untracked_dir_prefix(),
        Some(b"udir/".as_slice())
    );

    // 3. Reconcile stale diff before focus (via handle_view_diff from StatusView)
    let readme_item = report.unstaged[0].clone();
    let item_diff = engine.compute_status_item_diff(&readme_item).unwrap();
    let mut stale_dv = DiffView::new_status(item_diff, readme_item);
    stale_dv.set_source_generation(Some(0));
    app.views.set_diff(stale_dv);
    // Clean README.md externally and force generation mismatch -> handle_view_diff clears stale diff
    std::fs::write(root.join("README.md"), "# Project\ninitial\n").unwrap();
    let _ = app.engine.as_mut().unwrap().purge_worktree_caches();
    actions::view_switch::handle_view_diff(&mut app, 20);
    // Stale item was cleaned, so DiffView was either replaced or cleared (never holds stale README edit)
    assert!(
        app.views
            .diff()
            .and_then(|d| d.status_item())
            .is_none_or(|it| it.path != "README.md")
    );
}

#[test]
fn test_staging_actions_collapsed_untracked_dir_hunks_lines_and_revert_guards() {
    let (tmp, engine) = make_temp_repo_with_history();
    let root = tmp.path();

    // Unstaged multi-line edit + zero-hunk empty untracked file + collapsed untracked directory
    std::fs::write(
        root.join("src/lib.rs"),
        "line1_changed\nline2_v2\nline3_v3\nline4\nline5_changed\n",
    )
    .unwrap();
    std::fs::write(root.join("empty.txt"), "").unwrap();
    std::fs::create_dir_all(root.join("dir_u")).unwrap();
    std::fs::write(root.join("dir_u/one.txt"), "one\n").unwrap();
    std::fs::write(root.join("dir_u/two.txt"), "two\n").unwrap();

    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();
    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.config.options.read_only = false;
    app.config.options.status_show_untracked_dirs = false;
    app.views
        .open_status(StatusView::new_with_options(report.clone(), true, false));

    // 1. Revert collapsed untracked directory in StatusView deletes both files inside dir_u/
    let dir_row = (0..app.views.status().unwrap().line_count())
        .find(|&i| {
            app.views.status_mut().unwrap().set_cursor(i, 20);
            app.views
                .status()
                .unwrap()
                .selected_item()
                .is_some_and(|it| it.path == "dir_u/")
        })
        .expect("find collapsed dir_u/ row");
    app.views.status_mut().unwrap().set_cursor(dir_row, 20);
    actions::staging::handle_status_revert(&mut app, 20);
    assert!(!root.join("dir_u/one.txt").exists());
    assert!(!root.join("dir_u/two.txt").exists());

    // 2. Stage collapsed untracked directory in StatusView
    std::fs::write(root.join("dir_u/three.txt"), "three\n").unwrap();
    let report2 = engine.load_status(&tok).unwrap();
    app.views.status_mut().unwrap().refresh(report2);
    let dir_row2 = (0..app.views.status().unwrap().line_count())
        .find(|&i| {
            app.views.status_mut().unwrap().set_cursor(i, 20);
            app.views
                .status()
                .unwrap()
                .selected_item()
                .is_some_and(|it| it.path == "dir_u/")
        })
        .expect("find dir_u/ row");
    app.views.status_mut().unwrap().set_cursor(dir_row2, 20);
    actions::staging::handle_status_update(&mut app, 20);
    assert!(
        app.views
            .status()
            .unwrap()
            .report()
            .staged
            .iter()
            .any(|it| it.path == "dir_u/three.txt")
    );

    // 3. Stage single line in DiffView, then unstage staged line in DiffView, then test blocked revert on Staged diff
    let report3 = engine.load_status(&tok).unwrap();
    let lib_item = report3
        .unstaged
        .iter()
        .find(|it| it.path == "src/lib.rs")
        .unwrap()
        .clone();
    let lib_diff = engine.compute_status_item_diff(&lib_item).unwrap();
    app.views
        .open_diff(DiffView::new_status(lib_diff, lib_item));
    let add_row = (0..app.views.diff().unwrap().line_count())
        .find(|&i| {
            app.views
                .diff()
                .unwrap()
                .line_text(i)
                .is_some_and(|t| t.contains("line1_changed"))
        })
        .expect("add row");
    app.views.diff_mut().unwrap().set_cursor(add_row, 20);
    actions::staging::handle_stage_update_line(&mut app, 20);

    // Open staged diff for src/lib.rs and unstage its hunk, plus check revert-staged-blocked notice
    let report4 = engine.load_status(&tok).unwrap();
    let staged_lib = report4
        .staged
        .iter()
        .find(|it| it.path == "src/lib.rs")
        .expect("src/lib.rs staged after line stage")
        .clone();
    let staged_diff = engine.compute_status_item_diff(&staged_lib).unwrap();
    app.views
        .open_diff(DiffView::new_status(staged_diff, staged_lib));
    actions::staging::handle_status_revert(&mut app, 20);
    assert!(app.ui.status_message.is_some());

    let staged_add_row = (0..app.views.diff().unwrap().line_count())
        .find(|&i| {
            app.views
                .diff()
                .unwrap()
                .line_text(i)
                .is_some_and(|t| t.contains("line1_changed"))
        })
        .expect("staged add row");
    app.views.diff_mut().unwrap().set_cursor(staged_add_row, 20);
    actions::staging::handle_stage_update_line(&mut app, 20);

    // 4. Revert untracked zero-hunk file (empty.txt) from DiffView
    let report5 = engine.load_status(&tok).unwrap();
    let empty_item = report5
        .untracked
        .iter()
        .find(|it| it.path == "empty.txt")
        .unwrap()
        .clone();
    let empty_diff = engine.compute_status_item_diff(&empty_item).unwrap();
    app.views
        .open_diff(DiffView::new_status(empty_diff, empty_item));
    actions::staging::handle_status_revert(&mut app, 20);
    assert!(!root.join("empty.txt").exists());

    // 5. Commit diff revert blocked + fold/unfold/shrink hunk context + Suspend + ShowVersion
    let head_oid = engine.head_commit_id().unwrap();
    let commit_diff = engine.compute_commit_diff(head_oid).unwrap();
    app.views.open_diff(app.create_diff_view(commit_diff));
    actions::staging::handle_status_revert(&mut app, 20);
    assert!(app.ui.status_message.is_some());

    actions::execute_action(&mut app, &Action::FoldAllFiles, 20);
    assert!(app.views.diff().unwrap().is_file_folded(0));
    actions::execute_action(&mut app, &Action::UnfoldAllFiles, 20);
    assert!(!app.views.diff().unwrap().is_file_folded(0));

    let hunk_row = app
        .views
        .diff()
        .unwrap()
        .document()
        .rows
        .iter()
        .position(|r| r.row_type == crate::diff::DiffLineType::HunkHeader)
        .expect("hunk header");
    app.views.diff_mut().unwrap().set_cursor(hunk_row, 20);
    actions::execute_action(&mut app, &Action::ExpandHunkContext, 20);
    actions::execute_action(&mut app, &Action::ShrinkHunkContext, 20);
    assert!(app.ui.status_message.is_some());

    actions::execute_action(&mut app, &Action::Suspend, 20);
    assert!(app.ui.pending_suspend);
    actions::execute_action(&mut app, &Action::ShowVersion, 20);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("tigrs"))
    );
}

#[test]
fn test_open_blob_interactive_macro_submit_render_overlays_and_task_target_helpers() {
    let (tmp, engine) = make_temp_repo_with_history();
    let root = tmp.path();
    let head_oid = engine.head_commit_id().unwrap();

    // Stage a pure 100% rename to exercise source_path fallback in open_blob_from_target.
    run_git(root, &["mv", "README.md", "README_RENAMED.md"]);
    let (_s, tok) = CancellationToken::new();
    let report = engine.load_status(&tok).unwrap();

    let mut app = AppState::with_engine_and_config(Some(engine.clone()), None);
    app.views.open_status(StatusView::new(report.clone()));
    let renamed_item = report
        .staged
        .iter()
        .find(|it| it.path == "README_RENAMED.md")
        .expect("renamed item")
        .clone();
    actions::view_switch::open_blob_from_target(
        &mut app,
        SelectedFileTarget::File {
            path: renamed_item.path.clone(),
            commit_id: None,
            blob_oid: None,
            line: Some(1),
            is_submodule: false,
            is_deleted: false,
        },
        Some(ViewKind::Status),
        20,
    );
    assert_eq!(app.active_view(), Some(ViewKind::Blob));
    assert_eq!(app.views.blob().unwrap().path(), "README_RENAMED.md");

    // Submodule target synthesizes "Subproject commit <oid>" blob content.
    actions::view_switch::open_blob_from_target(
        &mut app,
        SelectedFileTarget::File {
            path: "vendor/sub".to_string(),
            commit_id: Some(head_oid),
            blob_oid: Some(head_oid),
            line: None,
            is_submodule: true,
            is_deleted: false,
        },
        Some(ViewKind::Diff),
        20,
    );
    let pat_sub = crate::search::SearchPattern::new("Subproject commit", Some(true));
    assert!(
        app.views
            .blob()
            .unwrap()
            .matches_search(0, &pat_sub, tigrs_core::Locale::En)
    );

    // Interactive macro prompt chaining -> Confirm modal -> Render Confirm + OSC 52 yank + Monochrome
    let confirm_cmd = RunCommand {
        flags: RunFlags::CONFIRM | RunFlags::INTERNAL,
        command: "echo %(prompt First) %(prompt Second:)".to_string(),
    };
    assert_eq!(
        commands::handle_interactive_macro_submit(
            &mut app,
            &confirm_cmd.command,
            Vec::new(),
            "one",
            Some(&confirm_cmd),
            None,
        ),
        Flow::Continue
    );
    assert!(matches!(app.modal, Some(ModalState::Prompt(_))));
    assert_eq!(
        commands::handle_interactive_macro_submit(
            &mut app,
            &confirm_cmd.command,
            vec!["one".to_string()],
            "two",
            Some(&confirm_cmd),
            None,
        ),
        Flow::Continue
    );
    assert!(matches!(app.modal, Some(ModalState::Confirm(_))));

    // Render Confirm overlay + no_color Monochrome + OSC 52 clipboard payload (normal and 0x0)
    app.config.options.no_color = true;
    *app.ui.pending_clipboard_yank.borrow_mut() = Some("copied-sha".to_string());
    let mut out = Vec::new();
    render::render_active_direct(&app, &mut out, 80, 20).unwrap();
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("\x1b]52;c;"), "expected OSC 52 sequence");

    *app.ui.pending_clipboard_yank.borrow_mut() = Some("zero-size-yank".to_string());
    out.clear();
    render::render_active_direct(&app, &mut out, 0, 0).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("\x1b]52;c;"));

    // Read-only mode blocks shell RunCommand cleanly with read-only warning
    app.config.options.read_only = true;
    let shell_cmd = RunCommand {
        flags: RunFlags::default(),
        command: "!echo blocked".to_string(),
    };
    assert_eq!(
        commands::execute_run_command(&mut app, "!echo blocked", &shell_cmd),
        Flow::Continue
    );
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(crate::app::READ_ONLY_WARNING_MSG)
    );

    // Control characters in expanded shell command are rejected cleanly even when read_only = false
    app.config.options.read_only = false;
    assert_eq!(
        commands::execute_run_command(&mut app, "echo \x07evil", &shell_cmd),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Invalid command"))
    );

    // RunFlags::ECHO captures first stdout line into status_message
    let echo_cmd = RunCommand {
        flags: RunFlags::ECHO,
        command: "printf 'echoed-ok\\n'".to_string(),
    };
    assert_eq!(
        commands::execute_run_command(&mut app, "printf 'echoed-ok\\n'", &echo_cmd),
        Flow::Continue
    );
    assert_eq!(app.ui.status_message.as_deref(), Some("echoed-ok"));

    // RunFlags::EXIT on internal command returns Flow::Quit
    let exit_cmd = RunCommand {
        flags: RunFlags::INTERNAL | RunFlags::EXIT,
        command: "echo bye".to_string(),
    };
    assert_eq!(
        commands::execute_run_command(&mut app, "echo bye", &exit_cmd),
        Flow::Quit
    );

    // DiffRequestTarget helpers + ViewManager::diff_owner
    let t_commit = DiffRequestTarget::Commit(head_oid);
    assert_eq!(t_commit.commit_oid(), Some(head_oid));
    assert_eq!(t_commit.changes_kind(), None);
    assert!(t_commit.status_item().is_none());
    assert_eq!(t_commit, head_oid);

    let t_changes = DiffRequestTarget::Changes(ChangesKind::Unstaged);
    assert_eq!(t_changes.commit_oid(), None);
    assert_eq!(t_changes.changes_kind(), Some(ChangesKind::Unstaged));
    assert!(t_changes.status_item().is_none());

    let t_item = DiffRequestTarget::StatusItem(renamed_item.clone());
    assert_eq!(t_item.commit_oid(), None);
    assert_eq!(t_item.changes_kind(), None);
    assert_eq!(t_item.status_item(), Some(&renamed_item));

    assert_eq!(app.views.diff_owner(), None);
}

#[test]
fn test_terminal_lifecycle_mouse_capture_signals_and_handover_exit_guards() {
    use crate::editor::{EditTarget, EditorInvocation};
    use crate::tty::input::PacketInputReader;
    use crate::tty::{AppliedMouseCapture, MouseCaptureMode};

    let _sig_guard = crate::signal::SIGNAL_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let mut app = AppState::default();
    app.config.options.mouse = true;
    assert_eq!(
        desired_mouse_capture_mode(&app, false),
        MouseCaptureMode::Off
    );
    assert_eq!(
        desired_mouse_capture_mode(&app, true),
        MouseCaptureMode::ButtonsAndDrag
    );
    app.config.options.mouse = false;
    assert_eq!(
        desired_mouse_capture_mode(&app, true),
        MouseCaptureMode::Off
    );

    let mut tty = TtyController::new_inactive_for_test(false);
    let reader = PacketInputReader::new_dormant_for_test(MouseCaptureMode::ButtonsAndDrag);
    let mut needs_render = false;

    // Inactive TTY desires Off and reconciles a mismatched gate mode back to Off.
    reconcile_mouse_capture(&mut app, &mut tty, &reader, &mut needs_render);
    let (gate_mode, gate_epoch) = reader.gate().snapshot_mode_epoch();
    assert_eq!(gate_mode, MouseCaptureMode::Off);
    assert_eq!(app.ui.mouse.capture_epoch, gate_epoch);

    // Inactive TTY stays AppliedMouseCapture::Unknown because transition_to(active=false) is a
    // no-op without writing bytes. Setting capture_failed_mode suppresses reconciliation; clearing
    // it re-runs the Off disable branch, advancing the gate epoch by 1 and syncing capture_epoch.
    assert_eq!(tty.applied_mouse_mode(), AppliedMouseCapture::Unknown);
    app.ui.mouse.capture_epoch = gate_epoch.wrapping_add(5);
    app.ui.mouse.capture_failed_mode = Some(MouseCaptureMode::Off);
    reconcile_mouse_capture(&mut app, &mut tty, &reader, &mut needs_render);
    assert_eq!(app.ui.mouse.capture_epoch, gate_epoch.wrapping_add(5));
    assert_eq!(reader.gate().snapshot_mode_epoch().1, gate_epoch);
    app.ui.mouse.capture_failed_mode = None;
    reconcile_mouse_capture(&mut app, &mut tty, &reader, &mut needs_render);
    let (next_mode, next_epoch) = reader.gate().snapshot_mode_epoch();
    assert_eq!(next_mode, MouseCaptureMode::Off);
    assert_eq!(next_epoch, gate_epoch + 1);
    assert_eq!(app.ui.mouse.capture_epoch, next_epoch);

    // sync_input_gate_after_resume clears capture_failed_mode and resets hit_revision.
    app.ui.mouse.capture_failed_mode = Some(MouseCaptureMode::ButtonsAndDrag);
    reader.gate().set_hit_revision(42);
    sync_input_gate_after_resume(&mut app, &tty, &reader);
    assert!(app.ui.mouse.capture_failed_mode.is_none());
    assert_eq!(reader.gate().snapshot_mode_epoch().0, MouseCaptureMode::Off);

    let signals = SignalCoordinator::new().expect("signal coordinator");
    let (mut w, mut h) = (80u16, 24u16);
    assert_eq!(
        handle_signal(
            UiSignal::Resize,
            &mut app,
            &mut tty,
            &reader,
            &signals,
            &mut w,
            &mut h,
        )
        .unwrap(),
        Flow::Continue
    );
    assert_eq!(
        handle_signal(
            UiSignal::Quit,
            &mut app,
            &mut tty,
            &reader,
            &signals,
            &mut w,
            &mut h,
        )
        .unwrap(),
        Flow::Quit
    );

    // pending_handover with RunFlags::EXIT executes and disarms before reclaim (safe without TTY).
    let (cancel_src, cancel_tok) = CancellationToken::new();
    app.ui.pending_handover = Some((
        "true".to_string(),
        RunCommand {
            flags: RunFlags::EXIT,
            command: "true".to_string(),
        },
    ));
    let mut term = TerminalContext {
        tty: &mut tty,
        input_reader: &reader,
        signals: &signals,
    };
    assert_eq!(
        apply_post_action_side_effects(
            &mut app,
            &mut term,
            &cancel_src,
            (&mut w, &mut h),
            &mut needs_render,
        ),
        Flow::Quit
    );
    assert!(cancel_tok.is_cancelled());

    // pending_editor with pending_exit_after_editor disarms before reclaim and returns Flow::Quit.
    let (cancel_src2, cancel_tok2) = CancellationToken::new();
    app.ui.pending_exit_after_editor = true;
    app.ui.pending_editor = Some(EditorInvocation {
        command_line: "true".to_string(),
        target: EditTarget {
            path: "dummy.txt".to_string(),
            line: None,
            temp: false,
        },
        used_line_number: false,
    });
    assert_eq!(
        apply_post_action_side_effects(
            &mut app,
            &mut term,
            &cancel_src2,
            (&mut w, &mut h),
            &mut needs_render,
        ),
        Flow::Quit
    );
    assert!(cancel_tok2.is_cancelled());

    // Piped Pager with no engine refuses pending_editor cleanly without launching a child.
    let mut tty_piped = TtyController::new_inactive_for_test(true);
    let mut piped_term = TerminalContext {
        tty: &mut tty_piped,
        input_reader: &reader,
        signals: &signals,
    };
    app.views
        .open_pager(PagerView::new("stdin".to_string(), vec!["hi".to_string()]));
    app.ui.pending_editor = Some(EditorInvocation {
        command_line: "true".to_string(),
        target: EditTarget {
            path: "stdin".to_string(),
            line: None,
            temp: false,
        },
        used_line_number: false,
    });
    let (cancel_src3, cancel_tok3) = CancellationToken::new();
    assert_eq!(
        apply_post_action_side_effects(
            &mut app,
            &mut piped_term,
            &cancel_src3,
            (&mut w, &mut h),
            &mut needs_render,
        ),
        Flow::Continue
    );
    assert!(!cancel_tok3.is_cancelled());
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.edit_piped_mode)
    );
}

#[test]
fn test_tree_close_syncs_split_blob_and_navigation_blame_back_error_regressions() {
    use crate::headless::HeadlessTerminal;
    use crate::view::{BlameHistoryEntry, GrepMatch};
    use tigrs_git::{BlameResult, BlobContent, TreeEntry, TreeEntryKind, TreeListing};

    // Bug 2 regression: handle_view_close ascending from a subdir to a parent whose row 0 is a
    // file updates the open split BlobView via sync_split_tree_blob_if_open.
    let tree_tmp = tempfile::tempdir().expect("tempdir");
    let troot = tree_tmp.path();
    run_git(troot, &["init", "-b", "main"]);
    std::fs::write(troot.join("a_root.rs"), "fn root() {}\n").unwrap();
    run_git(troot, &["add", "."]);
    run_git(troot, &["commit", "-m", "root only"]);
    let teng = GitEngine::open(Some(troot)).expect("open tree repo");
    let thead = teng.head_commit_id().unwrap();
    let fake_blob_oid = tigrs_git::ObjectId::from_bytes_or_panic(&[7u8; 20]);
    let mut tapp = AppState::with_engine_and_config(Some(teng), None);
    tapp.views.open_tree(TreeView::new(TreeListing {
        commit_oid: thead,
        path: "sub".to_string(),
        parent_path: Some(String::new()),
        entries: vec![TreeEntry {
            name: "b.rs".to_string(),
            path: "sub/b.rs".to_string(),
            raw_path: None,
            kind: TreeEntryKind::Blob,
            mode: 0o100_644,
            oid: fake_blob_oid,
            size: Some(4),
        }],
    }));
    tapp.open_blob_view(
        BlobView::new(
            thead,
            BlobContent {
                oid: fake_blob_oid,
                path: "sub/b.rs".to_string(),
                size: 4,
                is_binary: false,
                lines: tigrs_core::LineBuffer::from(vec!["sub".to_string()]),
            },
        ),
        false,
    );
    tapp.views.cycle_next();
    assert_eq!(tapp.active_view(), Some(ViewKind::Tree));
    assert_eq!(tapp.split_views(), Some((ViewKind::Tree, ViewKind::Blob)));
    assert_eq!(tapp.views.blob().unwrap().path(), "sub/b.rs");
    assert_eq!(
        actions::view_switch::handle_view_close(&mut tapp),
        Flow::Continue
    );
    assert_eq!(tapp.views.tree().unwrap().current_path(), "");
    assert_eq!(tapp.views.blob().unwrap().path(), "a_root.rs");

    // Bug 3 regression + handle_back / handle_enter / on_blame_result / clipboard helpers.
    let (tmp, mut eng) = make_temp_repo_with_history();
    let root = tmp.path();
    let head_oid = eng.head_commit_id().unwrap();
    let real_blame = eng.blame_file(head_oid, "src/lib.rs").unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);

    // Sync handle_back with missing previous file reports "Cannot restore blame:" (not silent/parent).
    let mut bv = BlameView::from_result(BlameResult {
        commit_id: head_oid,
        path: "no_such_file.rs".to_string(),
        is_binary: false,
        lines: Vec::new(),
    });
    bv.navigate_to(head_oid, "src/lib.rs".to_string(), 0);
    bv.apply_blame_result_with_options(Arc::clone(&real_blame), &app.config.options);
    app.views.open_blame(bv);
    app.set_maximized(true);
    let _ = eng.purge_caches();
    assert_eq!(
        actions::navigation::handle_back(&mut app, 20),
        Flow::Continue
    );
    let mut term = HeadlessTerminal::new(120, 10);
    let _ = render_active(&app, &mut term, 120, 10);
    assert!(
        term.line_text(9).contains("Cannot restore blame:"),
        "expected restore error in status bar, got: {}",
        term.line_text(9)
    );

    // on_blame_result: stale request_id ignored, Parent, Back, and Err branches.
    let stale_req = app.tasks.blame_task.active_request_id.wrapping_add(99);
    assert!(!on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(head_oid),
            path: "src/lib.rs".to_string(),
            request_id: stale_req,
            nav: BlameNavKind::Initial,
            result: Ok(Arc::clone(&real_blame)),
        },
    ));
    let (req_p, _, _) = app.tasks.blame_task.begin_request();
    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(head_oid),
            path: "src/lib.rs".to_string(),
            request_id: req_p,
            nav: BlameNavKind::Parent {
                commit_id: head_oid,
                path: "src/lib.rs".to_string(),
                cursor: 0,
                visible_height: 20,
            },
            result: Ok(Arc::clone(&real_blame)),
        },
    ));
    let (req_b, _, _) = app.tasks.blame_task.begin_request();
    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(head_oid),
            path: "src/lib.rs".to_string(),
            request_id: req_b,
            nav: BlameNavKind::Back {
                prev_entry: BlameHistoryEntry {
                    commit_oid: head_oid,
                    path: "src/lib.rs".to_string(),
                    cursor_line: 0,
                    scroll_offset: 0,
                },
                visible_height: 20,
            },
            result: Ok(Arc::clone(&real_blame)),
        },
    ));
    let (req_e, _, _) = app.tasks.blame_task.begin_request();
    assert!(on_blame_result(
        &mut app,
        BlameWorkerResponse {
            commit_id: Some(head_oid),
            path: "src/lib.rs".to_string(),
            request_id: req_e,
            nav: BlameNavKind::Initial,
            result: Err(tigrs_core::TigError::Git("boom".to_string())),
        },
    ));
    let mut term_err = HeadlessTerminal::new(120, 10);
    let _ = render_active(&app, &mut term_err, 120, 10);
    assert!(term_err.line_text(9).contains("Blame error:"));

    // handle_enter on TreeView submodule (TreeEntryKind::Commit).
    let sub_oid = tigrs_git::ObjectId::from_bytes_or_panic(&[9u8; 20]);
    app.views.open_tree(TreeView::new(TreeListing {
        commit_oid: head_oid,
        path: String::new(),
        parent_path: None,
        entries: vec![TreeEntry {
            name: "ext".to_string(),
            path: "ext".to_string(),
            raw_path: None,
            kind: TreeEntryKind::Commit,
            mode: 0o160_000,
            oid: sub_oid,
            size: None,
        }],
    }));
    assert_eq!(
        actions::navigation::handle_enter(&mut app, 20),
        Flow::Continue
    );
    assert_eq!(app.views.blob().unwrap().path(), "ext");

    // handle_enter on GrepView: worktree-deleted file falls back to HEAD; missing-everywhere errors.
    std::fs::remove_file(root.join("README.md")).unwrap();
    app.views.open_grep(GrepView::new(
        "Project".to_string(),
        vec![
            GrepMatch {
                path: "README.md".to_string(),
                raw_path: None,
                line_num: 1,
                content: "# Project".to_string(),
            },
            GrepMatch {
                path: "missing_file.rs".to_string(),
                raw_path: None,
                line_num: 1,
                content: "nope".to_string(),
            },
        ],
    ));
    assert_eq!(
        actions::navigation::handle_enter(&mut app, 20),
        Flow::Continue
    );
    assert_eq!(app.views.blob().unwrap().path(), "README.md");
    app.views.cycle_next();
    app.views.grep_mut().unwrap().set_cursor(1, 20);
    assert_eq!(
        actions::navigation::handle_enter(&mut app, 20),
        Flow::Continue
    );
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Cannot open 'missing_file.rs':"))
    );

    // handle_enter on DiffView + clipboard copy truncation & empty selection.
    let cdiff = eng.compute_commit_diff(head_oid).unwrap();
    app.views.open_diff(DiffView::new(cdiff));
    let dlen = app.views.diff().unwrap().line_count();
    for i in 0..dlen {
        app.views.diff_mut().unwrap().set_cursor(i, 20);
        if app
            .views
            .diff()
            .unwrap()
            .selected_file_and_lineno()
            .is_some()
        {
            break;
        }
    }
    assert!(!actions::navigation::copy_diff_selection_to_clipboard(
        &mut app
    ));
    let big = "x".repeat(70_000);
    actions::navigation::queue_diff_clipboard_copy(&mut app, &big, Some(5));
    assert!(app.ui.pending_clipboard_yank.borrow().is_some());
    actions::navigation::queue_diff_clipboard_copy(&mut app, &big, Some(1));
    actions::navigation::queue_diff_clipboard_copy(&mut app, "a\nb", Some(2));
    actions::navigation::queue_diff_clipboard_copy(&mut app, "hi", None);
    let _ = actions::navigation::handle_enter(&mut app, 20);
}

#[test]
fn test_actions_sync_refresh_goto_head_and_read_only_guards() {
    use tigrs_git::StatusReport;

    let (tmp, eng) = make_temp_repo_with_history();
    let root = tmp.path();
    let head_oid = eng.head_commit_id().unwrap();
    std::fs::write(root.join("README.md"), "# Project\ndirty\n").unwrap();
    std::fs::write(root.join("src/lib.rs"), "staged\n").unwrap();
    run_git(root, &["add", "src/lib.rs"]);
    std::fs::write(root.join("new.txt"), "untracked\n").unwrap();

    let (_s, tok) = CancellationToken::new();
    let report = eng.load_status(&tok).unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let mut main = MainView::new("main".to_string());
    let cdiff = eng.compute_commit_diff(head_oid).unwrap();
    let parent_oid = cdiff.parent_ids[0];
    main.append_commits(vec![
        CommitSummary {
            id: head_oid,
            parents: smallvec::smallvec![parent_oid],
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 200,
            summary: Box::from("head"),
        },
        CommitSummary {
            id: parent_oid,
            parents: smallvec::SmallVec::new(),
            author_name: Arc::from("Alice Developer"),
            author_time_secs: 100,
            summary: Box::from("parent"),
        },
    ]);
    main.set_cursor(1, 20);
    app.views.open_main(main);
    assert_eq!(
        actions::execute_action(&mut app, &Action::GotoHead, 20),
        Flow::Continue
    );
    assert_eq!(app.views.main().unwrap().cursor(), 0);

    let mut lv = LogView::new("main");
    lv.fill_commit_diff(&cdiff, None);
    lv.fill_commit_diff(&eng.compute_commit_diff(parent_oid).unwrap(), None);
    lv.set_cursor(lv.line_count().saturating_sub(1), 20);
    app.views.open_log(lv);
    let _ = actions::execute_action(&mut app, &Action::GotoHead, 20);

    // Sync Action::Refresh across DiffView variants (status item, vanished item, 4 synthetic sections, commit diff).
    let readme_item = report
        .unstaged
        .iter()
        .find(|i| i.path == "README.md")
        .unwrap()
        .clone();
    app.views.open_diff(DiffView::new_status(
        eng.compute_status_item_diff(&readme_item).unwrap(),
        readme_item,
    ));
    let _ = actions::execute_action(&mut app, &Action::Refresh, 20);
    assert!(app.views.diff().is_some());

    let gone_item = StatusItem::new('M', StatusSection::Unstaged, "removed.txt", None);
    app.views
        .open_diff(DiffView::new_status((*cdiff).clone(), gone_item));
    let _ = actions::execute_action(&mut app, &Action::Refresh, 20);

    for (kind, excl_unmerged, prefix) in [
        (SyntheticDiffKind::UnstagedSection, true, None),
        (SyntheticDiffKind::StagedSection, false, None),
        (
            SyntheticDiffKind::UntrackedSection,
            false,
            Some(b"nope/".to_vec()),
        ),
        (SyntheticDiffKind::UnmergedSection, false, None),
    ] {
        let mut d = (*cdiff).clone();
        d.synthetic_kind = Some(kind);
        let mut dv = DiffView::new(d);
        dv.set_excludes_unmerged(excl_unmerged);
        if let Some(p) = prefix {
            dv.set_untracked_dir_prefix(Some(p));
        }
        app.views.open_diff(dv);
        let _ = actions::execute_action(&mut app, &Action::Refresh, 20);
    }
    app.views.open_diff(DiffView::new(Arc::clone(&cdiff)));
    let _ = actions::execute_action(&mut app, &Action::Refresh, 20);

    // Sync Action::Refresh across Status, Refs, Stash, Reflog, Blob, Blame, Grep (scoped/unscoped), Main.
    app.views.open_status(StatusView::new(report));
    app.views.open_refs(RefsView::new(eng.list_refs().unwrap()));
    app.views.open_stash(StashView::new(Vec::new()));
    app.views.open_reflog(ReflogView::new(
        "HEAD".to_string(),
        eng.read_reflog("HEAD").unwrap(),
    ));
    let wt_blob = Arc::new(eng.read_worktree_blob("README.md").unwrap());
    app.views
        .open_blob(BlobView::new(head_oid, wt_blob).with_source(BlobSource::Worktree));
    app.views.open_blame(BlameView::from_result(
        eng.blame_file(head_oid, "src/lib.rs").unwrap(),
    ));
    for scoped in [false, true] {
        app.views
            .open_grep(GrepView::new("dirty".to_string(), Vec::new()).with_scope_to_prefix(scoped));
        let _ = actions::execute_action(&mut app, &Action::Refresh, 20);
    }
    for kind in [
        ViewKind::Status,
        ViewKind::Refs,
        ViewKind::Stash,
        ViewKind::Reflog,
        ViewKind::Blob,
        ViewKind::Blame,
        ViewKind::Main,
    ] {
        app.push_view(kind);
        let _ = actions::execute_action(&mut app, &Action::Refresh, 20);
    }

    // Read-only and non-read-only action guards.
    app.config.options.read_only = true;
    for act in [
        Action::StageSplitChunk,
        Action::StatusMerge,
        Action::StatusRevert,
        Action::Edit,
    ] {
        app.ui.status_message = None;
        let _ = actions::execute_action(&mut app, &act, 20);
        assert_eq!(
            app.ui.status_message.as_deref(),
            Some(READ_ONLY_WARNING_MSG)
        );
    }
    app.config.options.read_only = false;
    let _ = actions::execute_action(&mut app, &Action::StageSplitChunk, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.chunk_cannot_split)
    );
    let _ = actions::execute_action(&mut app, &Action::StatusMerge, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.no_merge_tool)
    );
    let _ = actions::execute_action(&mut app, &Action::ToggleSortOrder, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.sorting_fixed)
    );

    // Bare repo & engine == None sync Refresh.
    let bare_tmp = tempfile::tempdir().expect("bare tmp");
    run_git(bare_tmp.path(), &["init", "--bare"]);
    let bare_eng = GitEngine::open(Some(bare_tmp.path())).expect("open bare");
    let mut bapp = AppState::with_engine_and_config(Some(bare_eng), None);
    bapp.views.open_main(MainView::new("main".to_string()));
    let _ = actions::execute_action(&mut bapp, &Action::Refresh, 20);
    let mut napp = AppState::default();
    napp.views
        .open_status(StatusView::new(StatusReport::default()));
    let _ = actions::execute_action(&mut napp, &Action::Refresh, 20);
}

#[test]
fn test_view_switch_maximize_build_blob_reconcile_diff_blame_and_stage() {
    use crate::app::actions::view_switch as vs;
    use crate::view::GrepMatch;
    use tigrs_git::{
        BlameResult, BlobContent, CommitDiff, DiffSummaryStats, FileChangeStatus, FileDiff,
        ObjectId, StatusReport, TreeEntry, TreeEntryKind, TreeListing,
    };

    let oid1 = ObjectId::from_bytes_or_panic(&[1u8; 20]);
    let oid2 = ObjectId::from_bytes_or_panic(&[2u8; 20]);
    let dummy_diff = |cid: ObjectId, parents: Vec<ObjectId>| CommitDiff {
        commit_id: cid,
        parent_ids: parents,
        author_name: Arc::from("Alice Developer"),
        author_email: Arc::from("alice@example.com"),
        author_date: String::new(),
        committer_name: Arc::from("Alice Developer"),
        committer_email: Arc::from("alice@example.com"),
        committer_date: String::new(),
        title: Arc::from("t"),
        body: None,
        files: Vec::new(),
        stats: DiffSummaryStats::default(),
        is_shallow: false,
        synthetic_kind: None,
    };
    let dummy_blob = |oid: ObjectId, path: &str| {
        Arc::new(BlobContent {
            oid,
            path: path.to_string(),
            size: 2,
            is_binary: false,
            lines: tigrs_core::LineBuffer::from(vec!["x".to_string()]),
        })
    };

    // Sole view -> no_split_to_maximize; no-engine view-switch handlers are clean no-ops.
    let mut empty = AppState::default();
    empty.views.open_help(HelpView::from_keymap_with_locale(
        &empty.ui.keymap,
        empty.locale(),
    ));
    let _ = vs::handle_maximize(&mut empty);
    assert_eq!(
        empty.ui.status_message.as_deref(),
        Some(empty.catalog().notices.no_split_to_maximize)
    );
    let _ = vs::handle_view_refs(&mut empty);
    let _ = vs::handle_view_stash(&mut empty);
    let _ = vs::handle_view_reflog(&mut empty);
    let _ = vs::handle_view_grep(&mut empty);
    let _ = vs::handle_view_main(&mut empty);
    let _ = vs::handle_view_tree(&mut empty);
    assert!(vs::build_blob_view_for_target(&empty, SelectedFileTarget::NotAFile, None).is_none());

    // Unmaximizing empty owner | Diff clears Diff, except loading BlameView.
    let mk_owner_diff = |owner: ViewKind| -> AppState {
        let mut a = AppState::default();
        match owner {
            ViewKind::Main => {
                let mut mv = MainView::new("main".to_string());
                mv.set_finished();
                a.views.open_main(mv);
            }
            ViewKind::Log => a.views.open_log(LogView::new("main")),
            ViewKind::Refs => a.views.open_refs(RefsView::new(Vec::new())),
            ViewKind::Stash => a.views.open_stash(StashView::new(Vec::new())),
            ViewKind::Reflog => a
                .views
                .open_reflog(ReflogView::new("HEAD".to_string(), Vec::new())),
            ViewKind::Blame => a.views.open_blame(BlameView::from_result(BlameResult {
                commit_id: oid1,
                path: "a.rs".to_string(),
                is_binary: false,
                lines: Vec::new(),
            })),
            _ => unreachable!(),
        }
        a.open_diff_view(DiffView::new(dummy_diff(oid1, Vec::new())), true);
        a
    };
    for owner in [
        ViewKind::Main,
        ViewKind::Log,
        ViewKind::Refs,
        ViewKind::Stash,
        ViewKind::Reflog,
        ViewKind::Blame,
    ] {
        let mut a = mk_owner_diff(owner);
        let _ = vs::handle_maximize(&mut a);
        assert!(
            a.views.diff().is_none(),
            "expected empty {owner:?} | Diff cleared"
        );
    }
    // While MainView is still loading (initial state), unmaximizing preserves Diff.
    let mut main_loading = AppState::default();
    main_loading
        .views
        .open_main(MainView::new("main".to_string()));
    main_loading.open_diff_view(DiffView::new(dummy_diff(oid1, Vec::new())), true);
    let _ = vs::handle_maximize(&mut main_loading);
    assert!(main_loading.views.diff().is_some());

    let mut bl_loading = mk_owner_diff(ViewKind::Blame);
    bl_loading
        .views
        .blame_mut()
        .unwrap()
        .navigate_to(oid2, "b.rs".to_string(), 0);
    let _ = vs::handle_maximize(&mut bl_loading);
    assert!(bl_loading.views.diff().is_some());

    // Unmaximizing Tree/Grep/Log/Blame | Blob (empty & diverged).
    let (tmp, mut eng) = make_temp_repo_with_history();
    let root = tmp.path();
    let head = eng.head_commit_id().unwrap();
    let mut tb = AppState::with_engine_and_config(Some(eng.clone()), None);
    tb.views.open_tree(TreeView::new(TreeListing {
        commit_oid: head,
        path: String::new(),
        parent_path: None,
        entries: vec![TreeEntry {
            name: "README.md".to_string(),
            path: "README.md".to_string(),
            raw_path: None,
            kind: TreeEntryKind::Blob,
            mode: 0o100_644,
            oid: oid1,
            size: Some(2),
        }],
    }));
    tb.open_blob_view(BlobView::new(head, dummy_blob(oid2, "other.md")), true);
    let _ = vs::handle_maximize(&mut tb);

    let mut gb = AppState::with_engine_and_config(Some(eng.clone()), None);
    gb.views
        .open_grep(GrepView::new("x".to_string(), Vec::new()));
    gb.open_blob_view(BlobView::new(head, dummy_blob(oid1, "README.md")), true);
    let _ = vs::handle_maximize(&mut gb);
    assert!(gb.views.blob().is_none());
    gb.views.open_grep(GrepView::new(
        "Project".to_string(),
        vec![GrepMatch {
            path: "README.md".to_string(),
            raw_path: None,
            line_num: 1,
            content: "# Project".to_string(),
        }],
    ));
    gb.open_blob_view(BlobView::new(head, dummy_blob(oid1, "other.md")), true);
    let _ = vs::handle_maximize(&mut gb);

    let mut lb = AppState::with_engine_and_config(Some(eng.clone()), None);
    lb.views.open_log(LogView::new("main"));
    lb.open_blob_view(BlobView::new(head, dummy_blob(oid1, "README.md")), true);
    let _ = vs::handle_maximize(&mut lb);
    assert!(lb.views.blob().is_none());

    // build_blob_view_for_target: submodule, Grep worktree vs deleted fallback, staged rename, unborn HEAD.
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    assert!(vs::build_blob_view_for_target(&app, SelectedFileTarget::NotAFile, None).is_none());
    let (sub_bv, _) = vs::build_blob_view_for_target(
        &app,
        SelectedFileTarget::File {
            path: "sub".to_string(),
            commit_id: Some(head),
            blob_oid: Some(oid1),
            line: Some(1),
            is_submodule: true,
            is_deleted: false,
        },
        None,
    )
    .expect("submodule blob");
    assert_eq!(sub_bv.path(), "sub");

    let (wt_bv, _) = vs::build_blob_view_for_target(
        &app,
        SelectedFileTarget::File {
            path: "README.md".to_string(),
            commit_id: Some(head),
            blob_oid: None,
            line: Some(1),
            is_submodule: false,
            is_deleted: false,
        },
        Some(ViewKind::Grep),
    )
    .expect("worktree blob");
    assert_eq!(wt_bv.source(), BlobSource::Worktree);

    let (del_bv, _) = vs::build_blob_view_for_target(
        &app,
        SelectedFileTarget::File {
            path: "README.md".to_string(),
            commit_id: Some(head),
            blob_oid: None,
            line: None,
            is_submodule: false,
            is_deleted: true,
        },
        None,
    )
    .expect("deleted commit blob");
    assert_eq!(del_bv.source(), BlobSource::CommitPath);

    std::fs::remove_file(root.join("README.md")).unwrap();
    let (fb_bv, _) = vs::build_blob_view_for_target(
        &app,
        SelectedFileTarget::File {
            path: "README.md".to_string(),
            commit_id: Some(head),
            blob_oid: Some(oid2), // bogus OID forces commit fallback
            line: None,
            is_submodule: false,
            is_deleted: false,
        },
        Some(ViewKind::Grep),
    )
    .expect("fallback commit blob");
    assert_eq!(fb_bv.source(), BlobSource::CommitPath);

    run_git(root, &["checkout", "--", "README.md"]);
    std::fs::write(root.join("src/lib.rs"), "staged_new\n").unwrap();
    run_git(root, &["add", "src/lib.rs"]);
    let staged_item = StatusItem::new('M', StatusSection::Staged, "src/lib.rs", None);
    app.views.open_diff(DiffView::new_status(
        eng.compute_status_item_diff(&staged_item).unwrap(),
        staged_item,
    ));
    let (st_bv, _) = vs::build_blob_view_for_target(
        &app,
        SelectedFileTarget::File {
            path: "src/lib.rs".to_string(),
            commit_id: Some(head),
            blob_oid: None,
            line: None,
            is_submodule: false,
            is_deleted: false,
        },
        Some(ViewKind::Diff),
    )
    .expect("staged blob");
    assert_eq!(st_bv.source(), BlobSource::IndexStaged);

    // Unborn HEAD repo: non-worktree returns None; worktree file returns Some.
    let ub_tmp = tempfile::tempdir().expect("unborn tmp");
    run_git(ub_tmp.path(), &["init", "-b", "main"]);
    std::fs::write(ub_tmp.path().join("u.txt"), "hello\n").unwrap();
    let ub_eng = GitEngine::open(Some(ub_tmp.path())).expect("open unborn");
    let ub_app = AppState::with_engine_and_config(Some(ub_eng), None);
    assert!(
        vs::build_blob_view_for_target(
            &ub_app,
            SelectedFileTarget::File {
                path: "u.txt".to_string(),
                commit_id: None,
                blob_oid: None,
                line: None,
                is_submodule: false,
                is_deleted: false,
            },
            None,
        )
        .is_none()
    );
    assert!(
        vs::build_blob_view_for_target(
            &ub_app,
            SelectedFileTarget::File {
                path: "u.txt".to_string(),
                commit_id: None,
                blob_oid: None,
                line: None,
                is_submodule: false,
                is_deleted: false,
            },
            Some(ViewKind::Grep),
        )
        .is_some()
    );

    // reconcile_stale_diff_before_focus via handle_view_stage / handle_view_diff from HelpView.
    let _ = eng.purge_caches();
    if let Some(dv) = app.views.diff_mut() {
        dv.set_source_generation(Some(0));
    }
    app.views.open_help(HelpView::from_keymap_with_locale(
        &app.ui.keymap,
        app.locale(),
    ));
    let _ = vs::handle_view_stage(&mut app, 20);
    assert_eq!(app.active_view(), Some(ViewKind::Diff));

    let mut vanished_dv = DiffView::new_status(
        dummy_diff(head, Vec::new()),
        StatusItem::new('M', StatusSection::Unstaged, "gone.rs", None),
    );
    vanished_dv.set_source_generation(Some(0));
    app.views.open_diff(vanished_dv);
    app.views.open_help(HelpView::from_keymap_with_locale(
        &app.ui.keymap,
        app.locale(),
    ));
    let _ = vs::handle_view_stage(&mut app, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.no_stage_content)
    );

    for kind in [
        SyntheticDiffKind::StagedSection,
        SyntheticDiffKind::UnstagedSection,
        SyntheticDiffKind::UntrackedSection,
        SyntheticDiffKind::UnmergedSection,
    ] {
        let mut d = dummy_diff(head, Vec::new());
        d.synthetic_kind = Some(kind);
        let mut dv = DiffView::new(d);
        dv.set_source_generation(Some(0));
        app.views.open_diff(dv);
        app.views.open_help(HelpView::from_keymap_with_locale(
            &app.ui.keymap,
            app.locale(),
        ));
        let _ = vs::handle_view_diff(&mut app, 20);
    }

    // handle_view_stage on commit Diff -> no_stage_content; handle_view_blame on deleted root file -> blame_no_parents.
    let mut del_root = dummy_diff(head, Vec::new());
    del_root.files.push(FileDiff {
        path: "src/lib.rs".to_string(),
        status: FileChangeStatus::Deleted,
        old_mode: Some(0o100_644),
        ..FileDiff::default()
    });
    app.views.open_diff(DiffView::new(del_root));
    let _ = vs::handle_view_stage(&mut app, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.no_stage_content)
    );
    let n = app.views.diff().unwrap().line_count();
    for i in 0..n {
        app.views.diff_mut().unwrap().set_cursor(i, 20);
        if matches!(
            app.views.diff().unwrap().selected_file_target(),
            Some(SelectedFileTarget::File {
                is_deleted: true,
                ..
            })
        ) {
            break;
        }
    }
    let _ = vs::handle_view_blame(&mut app, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.blame_no_parents)
    );

    // handle_view_blame on Main with no blame open -> no_file_chosen.
    app.views.open_main(MainView::new("main".to_string()));
    app.views.clear_view(ViewKind::Blame);
    let _ = vs::handle_view_blame(&mut app, 20);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(app.catalog().notices.no_file_chosen)
    );

    // handle_view_stage on Main changes row.
    app.set_changes_report(StatusReport {
        staged: vec![StatusItem::new(
            'M',
            StatusSection::Staged,
            "src/lib.rs",
            None,
        )],
        ..StatusReport::default()
    });
    let _ = app.apply_changes_rows();
    app.views.main_mut().unwrap().set_cursor(0, 20);
    let _ = vs::handle_view_stage(&mut app, 20);
}

#[test]
fn test_app_async_handlers_config_toml_modals_macros_events_and_paths() {
    use crate::app::ui_session::{
        DiffSelectionDrag, DividerDragState, PendingAmbiguous, SplitDragAxis,
    };
    use crate::diff::paint::{DiffCodeSelection, DiffSelectionPoint, DiffSelectionSide};
    use crate::options::{MenuAction, OptionMenuState};
    use crate::prompt::{ConfirmState, PromptState};
    use crossterm::event::KeyEvent;
    use tigrs_core::TigError;
    use tigrs_git::{ObjectId, StatusReport};

    let (tmp, eng) = make_temp_repo_with_history();
    let root = tmp.path();
    let head = eng.head_commit_id().unwrap();
    let cdiff = eng.compute_commit_diff(head).unwrap();
    let mut app = AppState::with_engine_and_config(Some(eng.clone()), None);
    let t0 = Instant::now();

    // 1. on_refresh_result: stale, gen mismatch, General(Ok(None)), 8 Cancelled, 8 Err, maximized_focused_diff.
    let repo_gen = eng.generation();
    let (r_ok, _, _) = app.tasks.refresh_task.begin_request();
    assert!(!on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: r_ok.wrapping_sub(1),
            generation: repo_gen,
            payload: RefreshWorkerPayload::General {
                report: Ok(None),
                visible_height: 20
            },
        },
    ));
    assert!(!on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: r_ok,
            generation: repo_gen.wrapping_add(1),
            payload: RefreshWorkerPayload::General {
                report: Ok(None),
                visible_height: 20
            },
        },
    ));
    assert!(on_refresh_result(
        &mut app,
        RefreshWorkerResponse {
            request_id: r_ok,
            generation: repo_gen,
            payload: RefreshWorkerPayload::General {
                report: Ok(None),
                visible_height: 20
            },
        },
    ));
    let cancel_payloads = || {
        vec![
            RefreshWorkerPayload::Status {
                report: Err(TigError::Cancelled),
                old_cursor: 0,
                visible_height: 20,
            },
            RefreshWorkerPayload::Refs {
                refs: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::Stash {
                stashes: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::Reflog {
                ref_name: "HEAD".to_string(),
                entries: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::Blob {
                commit_oid: head,
                path: "a".to_string(),
                source: BlobSource::CommitPath,
                blob: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::Grep {
                pattern: "x".to_string(),
                scope_to_prefix: false,
                matches: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::Blame {
                commit_oid: head,
                path: "a".to_string(),
                result: Err(TigError::Cancelled),
                status_report: None,
                visible_height: 20,
            },
            RefreshWorkerPayload::General {
                report: Err(TigError::Cancelled),
                visible_height: 20,
            },
        ]
    };
    for payload in cancel_payloads() {
        assert!(!on_refresh_result(
            &mut app,
            RefreshWorkerResponse {
                request_id: r_ok,
                generation: repo_gen,
                payload
            }
        ));
    }
    let err_payloads = vec![
        RefreshWorkerPayload::Status {
            report: Err(TigError::Git("e".to_string())),
            old_cursor: 0,
            visible_height: 20,
        },
        RefreshWorkerPayload::Refs {
            refs: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::Stash {
            stashes: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::Reflog {
            ref_name: "HEAD".to_string(),
            entries: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::Blob {
            commit_oid: head,
            path: "a".to_string(),
            source: BlobSource::CommitPath,
            blob: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::Grep {
            pattern: "x".to_string(),
            scope_to_prefix: false,
            matches: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::Blame {
            commit_oid: head,
            path: "a".to_string(),
            result: Err(TigError::Git("e".to_string())),
            status_report: None,
            visible_height: 20,
        },
        RefreshWorkerPayload::General {
            report: Err(TigError::Git("e".to_string())),
            visible_height: 20,
        },
    ];
    for payload in err_payloads {
        assert!(on_refresh_result(
            &mut app,
            RefreshWorkerResponse {
                request_id: r_ok,
                generation: repo_gen,
                payload
            }
        ));
        assert!(
            app.ui
                .status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Refresh failed:"))
        );
    }
    app.views.open_refs(RefsView::new(Vec::new()));
    app.views.open_stash(StashView::new(Vec::new()));
    app.views
        .open_reflog(ReflogView::new("HEAD".to_string(), Vec::new()));
    app.open_diff_view(DiffView::new(Arc::clone(&cdiff)), true);
    for sr in [None, Some(StatusReport::default())] {
        let _ = on_refresh_result(
            &mut app,
            RefreshWorkerResponse {
                request_id: r_ok,
                generation: repo_gen,
                payload: RefreshWorkerPayload::Refs {
                    refs: Ok(Vec::new()),
                    status_report: sr.clone(),
                    visible_height: 20,
                },
            },
        );
        let _ = on_refresh_result(
            &mut app,
            RefreshWorkerResponse {
                request_id: r_ok,
                generation: repo_gen,
                payload: RefreshWorkerPayload::Stash {
                    stashes: Ok(Vec::new()),
                    status_report: sr.clone(),
                    visible_height: 20,
                },
            },
        );
        let _ = on_refresh_result(
            &mut app,
            RefreshWorkerResponse {
                request_id: r_ok,
                generation: repo_gen,
                payload: RefreshWorkerPayload::Reflog {
                    ref_name: "HEAD".to_string(),
                    entries: Ok(Vec::new()),
                    status_report: sr,
                    visible_height: 20,
                },
            },
        );
    }

    // 2. on_changes_result_with_gen: scan_gen mismatch, Lean, show_changes=false, vanished item, maximized sections, buried dynamic.
    assert!(!on_changes_result_with_gen(
        &mut app,
        StatusReport::default(),
        Some(repo_gen.wrapping_add(1)),
        80,
        24
    ));
    app.config.options.memory_profile = tigrs_core::MemoryProfile::Lean;
    let _ = on_changes_result_with_gen(&mut app, StatusReport::default(), Some(repo_gen), 80, 24);
    app.config.options.memory_profile = tigrs_core::MemoryProfile::Balanced;
    app.config.options.show_changes = false;
    let _ = on_changes_result_with_gen(&mut app, StatusReport::default(), Some(repo_gen), 80, 24);
    app.config.options.show_changes = true;

    let item_a = StatusItem::new('M', StatusSection::Unstaged, "a.rs", None);
    let item_b = StatusItem::new('M', StatusSection::Unstaged, "b.rs", None);
    app.views.open_status(StatusView::new(StatusReport {
        unstaged: vec![item_a.clone()],
        ..StatusReport::default()
    }));
    app.open_diff_view(
        DiffView::new_status(Arc::clone(&cdiff), item_a.clone()),
        false,
    );
    assert!(on_changes_result_with_gen(
        &mut app,
        StatusReport {
            unstaged: vec![item_b.clone()],
            ..StatusReport::default()
        },
        Some(repo_gen),
        80,
        24
    ));
    app.open_diff_view(DiffView::new_status(Arc::clone(&cdiff), item_a), true);
    assert!(on_changes_result_with_gen(
        &mut app,
        StatusReport::default(),
        Some(repo_gen),
        80,
        24
    ));

    for (kind, prefix) in [
        (SyntheticDiffKind::StagedSection, None),
        (SyntheticDiffKind::UnstagedSection, None),
        (SyntheticDiffKind::UntrackedSection, None),
        (SyntheticDiffKind::UntrackedSection, Some(b"sub/".to_vec())),
        (SyntheticDiffKind::UnmergedSection, None),
    ] {
        let mut d = (*cdiff).clone();
        d.synthetic_kind = Some(kind);
        let mut dv = DiffView::new(d);
        dv.set_untracked_dir_prefix(prefix);
        app.open_diff_view(dv, true);
        assert!(on_changes_result_with_gen(
            &mut app,
            StatusReport::default(),
            Some(repo_gen),
            80,
            24
        ));
    }
    app.views.open_main(MainView::new("main".to_string()));
    let mut ud = (*cdiff).clone();
    ud.synthetic_kind = Some(SyntheticDiffKind::UnstagedSection);
    app.open_diff_view(DiffView::new(ud.clone()), true);
    let _ = on_changes_result_with_gen(
        &mut app,
        StatusReport {
            unstaged: vec![item_b],
            ..StatusReport::default()
        },
        Some(repo_gen),
        80,
        24,
    );
    app.views.open_help(HelpView::from_keymap_with_locale(
        &app.ui.keymap,
        app.locale(),
    ));
    app.views.set_diff(DiffView::new(ud));
    let _ = on_changes_result_with_gen(&mut app, StatusReport::default(), Some(repo_gen), 80, 24);

    // 3. on_diff_result_with_height: in_flight cleared on gen_mismatch, foreground Commit survives bump, prefetch rejected, StatusSection no cache pollution, superseded re-arm, Cancelled & Err.
    let (dtx, _drx) = bounded::<DiffWorkerResponse>(4);
    app.tasks.diff_task.tx = Some(dtx);
    app.views.open_diff(DiffView::new(Arc::clone(&cdiff)));
    let (did1, _, _) = app.tasks.diff_task.begin_request();
    app.tasks.in_flight_diff_request_id = Some(did1);
    assert!(!on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Changes(ChangesKind::Unstaged),
            render_key: None,
            is_prefetch: false,
            generation: repo_gen.wrapping_add(5),
            report_generation: None,
            request_id: did1,
            result: Ok(Arc::clone(&cdiff)),
            precomputed_view: None,
        },
        20,
    ));
    assert!(app.tasks.in_flight_diff_request_id.is_none());
    // Prefetch commit with mismatched gen rejected; foreground current commit accepted.
    assert!(!on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Commit(head),
            render_key: None,
            is_prefetch: true,
            generation: repo_gen.wrapping_add(5),
            report_generation: None,
            request_id: 0,
            result: Ok(Arc::clone(&cdiff)),
            precomputed_view: None,
        },
        20,
    ));
    let (did2, _, _) = app.tasks.diff_task.begin_request();
    assert!(on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Commit(head),
            render_key: None,
            is_prefetch: false,
            generation: repo_gen.wrapping_add(5),
            report_generation: None,
            request_id: did2,
            result: Ok(Arc::clone(&cdiff)),
            precomputed_view: None,
        },
        20,
    ));
    // StatusSection preserves excludes_unmerged & untracked_dir_prefix and does not populate changes_diff_cache.
    app.tasks.changes_diff_cache.clear();
    app.set_changes_report(StatusReport::default());
    let (did3, _, _) = app.tasks.diff_task.begin_request();
    assert!(on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::StatusSection {
                section: StatusSection::Unstaged,
                excludes_unmerged: true,
                untracked_dir_prefix: Some(b"dir/".to_vec()),
            },
            render_key: None,
            is_prefetch: false,
            generation: repo_gen,
            report_generation: Some(repo_gen),
            request_id: did3,
            result: Ok(Arc::clone(&cdiff)),
            precomputed_view: None,
        },
        20,
    ));
    assert!(app.views.diff().unwrap().excludes_unmerged());
    assert_eq!(
        app.views.diff().unwrap().untracked_dir_prefix(),
        Some(b"dir/".as_slice())
    );
    assert!(
        !app.tasks
            .changes_diff_cache
            .contains(&(ChangesKind::Unstaged, repo_gen))
    );
    // Superseded by landed report re-arms pending_diff_target.
    let (did4, _, _) = app.tasks.diff_task.begin_request();
    assert!(!on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Changes(ChangesKind::Staged),
            render_key: None,
            is_prefetch: false,
            generation: repo_gen,
            report_generation: Some(repo_gen.wrapping_sub(1)),
            request_id: did4,
            result: Ok(Arc::clone(&cdiff)),
            precomputed_view: None,
        },
        20,
    ));
    assert!(app.tasks.pending_diff_target.is_some());
    // Cancelled vs Err.
    let (did5, _, _) = app.tasks.diff_task.begin_request();
    assert!(!on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Commit(head),
            render_key: None,
            is_prefetch: false,
            generation: repo_gen,
            report_generation: None,
            request_id: did5,
            result: Err(TigError::Cancelled),
            precomputed_view: None,
        },
        20,
    ));
    assert!(on_diff_result_with_height(
        &mut app,
        DiffWorkerResponse {
            target: DiffRequestTarget::Commit(head),
            render_key: None,
            is_prefetch: false,
            generation: repo_gen,
            report_generation: None,
            request_id: did5,
            result: Err(TigError::Git("bad".to_string())),
            precomputed_view: None,
        },
        20,
    ));
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some("Failed to compute diff: Git error: bad")
    );

    // 4. on_log_batch (empty is_final, hidden) & on_grep_result (stale, Cancelled, Err).
    app.views.open_log(LogView::new("main"));
    app.views.open_help(HelpView::from_keymap_with_locale(
        &app.ui.keymap,
        app.locale(),
    ));
    let (lid, _, _) = app.tasks.log_task.begin_request();
    assert!(!on_log_batch(
        &mut app,
        LogWorkerResponse {
            request_id: lid,
            diffs: Vec::new(),
            is_final: true
        }
    ));
    let (gid, _, _) = app.tasks.grep_task.begin_request();
    assert!(!on_grep_result(
        &mut app,
        GrepWorkerResponse {
            pattern: "p".to_string(),
            request_id: gid.wrapping_sub(1),
            result: Ok(Vec::new())
        }
    ));
    assert!(!on_grep_result(
        &mut app,
        GrepWorkerResponse {
            pattern: "p".to_string(),
            request_id: gid,
            result: Err(TigError::Cancelled)
        }
    ));
    assert!(on_grep_result(
        &mut app,
        GrepWorkerResponse {
            pattern: "p".to_string(),
            request_id: gid,
            result: Err(TigError::Git("g".to_string()))
        }
    ));
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Grep failed:"))
    );

    // 5. flush_deferred_view_refresh & reload_history_sync (clears buried Log).
    app.ui.pending_diff_refresh = true;
    app.ui.pending_syntax_refresh = true;
    app.tasks.async_history_reload = false;
    app.tasks.pending_history_reload = true;
    app.flush_deferred_view_refresh();
    assert!(!app.ui.pending_diff_refresh);
    assert!(!app.ui.pending_syntax_refresh);

    // 6. flush_pending_ambiguous: modal, unexpired, scope mismatch, expired with trailing key into modal.
    app.modal = Some(ModalState::Prompt(PromptState::new(PromptKind::Command)));
    assert_eq!(flush_pending_ambiguous(&mut app, t0, 20), None);
    app.modal = None;
    let cur_scope = app.active_keymap_scope();
    app.ui.pending_ambiguous = Some(PendingAmbiguous {
        scope: cur_scope,
        action: Action::Search,
        prefix_len: 1,
        deadline: t0 + Duration::from_secs(5),
    });
    assert_eq!(flush_pending_ambiguous(&mut app, t0, 20), None);
    app.ui.pending_ambiguous = Some(PendingAmbiguous {
        scope: KeymapScope::Search,
        action: Action::Search,
        prefix_len: 1,
        deadline: t0,
    });
    assert_eq!(flush_pending_ambiguous(&mut app, t0, 20), None);
    app.ui
        .pending_keys
        .push(Key::new(KeyCode::Char('/'), KeyModifiers::NONE));
    app.ui
        .pending_keys
        .push(Key::new(KeyCode::Char('a'), KeyModifiers::NONE));
    app.ui.pending_ambiguous = Some(PendingAmbiguous {
        scope: cur_scope,
        action: Action::Search,
        prefix_len: 1,
        deadline: t0,
    });
    assert_eq!(
        flush_pending_ambiguous(&mut app, t0, 20),
        Some(Flow::Continue)
    );
    assert!(matches!(app.modal, Some(ModalState::Prompt(_))));
    app.modal = None;

    // 7. apply_modal_result + save_config_to_toml + source_config_from_toml.
    let cfg_tmp = tempfile::tempdir().expect("cfg tmp");
    let cfg_file = cfg_tmp.path().join("tigrs.toml");
    assert_eq!(
        apply_modal_result(&mut app, PromptResult::None, 20),
        Flow::Continue
    );
    app.modal = Some(ModalState::Confirm(ConfirmState::new(
        "q".to_string(),
        "true".to_string(),
        Arc::new(RunCommand {
            flags: RunFlags::default(),
            command: "true".to_string(),
        }),
    )));
    assert_eq!(
        apply_modal_result(&mut app, PromptResult::Confirm(false), 20),
        Flow::Continue
    );
    assert!(app.modal.is_none());
    app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
    assert_eq!(
        apply_modal_result(
            &mut app,
            PromptResult::OptionSelected(MenuAction::ResetDiffContext),
            20
        ),
        Flow::Continue
    );
    assert!(app.modal.is_none());
    app.modal = Some(ModalState::OptionMenu(OptionMenuState::new()));
    assert_eq!(
        apply_modal_result(
            &mut app,
            PromptResult::OptionChanged(MenuAction::ResetAll),
            20
        ),
        Flow::Continue
    );
    assert_eq!(
        apply_modal_result(
            &mut app,
            PromptResult::SaveConfig {
                path: Some(cfg_file.display().to_string()),
                minimal: false,
            },
            20,
        ),
        Flow::Continue
    );
    assert!(cfg_file.exists());
    assert_eq!(
        apply_modal_result(&mut app, PromptResult::Submit(String::new()), 20),
        Flow::Continue
    );
    app.modal = Some(ModalState::Confirm(ConfirmState::new(
        "q".to_string(),
        "true".to_string(),
        Arc::new(RunCommand {
            flags: RunFlags::default(),
            command: "true".to_string(),
        }),
    )));
    assert_eq!(
        apply_modal_result(&mut app, PromptResult::Submit(String::new()), 20),
        Flow::Continue
    );

    app.config.read_only_modified_in_session = true;
    app.config.mouse_modified_in_session = true;
    app.config.line_graphics_modified_in_session = true;
    app.config.file_filter_modified_in_session = true;
    app.config.rev_filter_modified_in_session = true;
    app.save_config_to_toml(Some(&cfg_file.display().to_string()), true);
    assert!(!app.config.read_only_modified_in_session);
    assert!(!app.config.mouse_modified_in_session);
    assert!(!app.config.line_graphics_modified_in_session);
    assert!(!app.config.file_filter_modified_in_session);
    assert!(!app.config.rev_filter_modified_in_session);

    // Saving onto a directory fails cleanly; read-only save inside repo is blocked.
    app.save_config_to_toml(Some(&cfg_tmp.path().display().to_string()), true);
    assert!(
        app.ui
            .status_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Failed to save config:"))
    );
    app.config.options.read_only = true;
    app.save_config_to_toml(Some(&root.join("inside.toml").display().to_string()), true);
    assert_eq!(
        app.ui.status_message.as_deref(),
        Some(READ_ONLY_WARNING_MSG)
    );
    app.config.options.read_only = false;

    // source_config_from_toml preserves CLI overrides and reports missing file errors.
    app.config.cli_read_only_override = Some(true);
    app.config.cli_mouse_override = Some(false);
    app.config.cli_file_filter_override = Some(true);
    app.config.cli_rev_filter_override = Some(false);
    app.source_config_from_toml(&cfg_file.display().to_string());
    assert!(app.config.options.read_only);
    assert!(!app.config.options.mouse);
    assert!(app.config.options.file_filter);
    assert!(!app.config.options.rev_filter);
    app.source_config_from_toml(&cfg_tmp.path().join("nope.toml").display().to_string());
    app.config.options.read_only = false;

    // 8. handle_event_outcome_impl: Release, Esc (divider drag, diff drag, pending_keys, code selection), Ctrl-C, FocusLost, Resize, FocusGained.
    app.views.open_diff(DiffView::new(Arc::clone(&cdiff)));
    let mut rel = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
    rel.kind = KeyEventKind::Release;
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Key(rel),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        ),
        EventOutcome::IGNORED
    );
    app.ui.mouse.divider_drag = Some(DividerDragState {
        axis: SplitDragAxis::Vertical,
        primary_kind: ViewKind::Main,
        secondary_kind: ViewKind::Diff,
        term_width: 80,
        term_height: 24,
        start_col: 40,
        start_row: 5,
        pressed_at: t0,
        origin_divider_pos: 40,
        initial_size: tigrs_core::SplitSize::Percent(50),
        candidate_size: tigrs_core::SplitSize::Percent(50),
        guide_pos: 40,
        guide_secondary_cells: 39,
        moved_axis: true,
    });
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        )
        .repaint,
        Repaint::Immediate
    );
    let doc_id = app.views.diff().unwrap().document_identity_hash();
    let pt = DiffSelectionPoint {
        row: 0,
        char_start: 0,
        char_end: 1,
        past_eol: false,
    };
    let sel = DiffCodeSelection {
        doc_identity: doc_id,
        is_fallback: false,
        side: DiffSelectionSide::Unified,
        code_only: true,
        line_mode: false,
        anchor: pt,
        active: pt,
    };
    app.views.diff_mut().unwrap().set_code_selection(Some(sel));
    app.ui.mouse.diff_selection_drag = Some(DiffSelectionDrag {
        pane: layout::PaneLayout {
            kind: ViewKind::Diff,
            x: 0,
            y: 0,
            width: 80,
            height: 24,
        },
        selection: sel,
        start_col: 1,
        start_row: 1,
        moved: true,
    });
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        )
        .repaint,
        Repaint::Immediate
    );
    app.ui
        .pending_keys
        .push(Key::new(KeyCode::Char('g'), KeyModifiers::NONE));
    let _ = handle_event_outcome_impl(
        &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        t0,
        1,
        None,
        None,
        None,
        &mut app,
        20,
        Some((80, 24)),
    );
    assert!(app.ui.pending_keys.is_empty());
    app.views.diff_mut().unwrap().set_code_selection(Some(sel));
    let _ = handle_event_outcome_impl(
        &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        t0,
        1,
        None,
        None,
        None,
        &mut app,
        20,
        Some((80, 24)),
    );
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        )
        .flow,
        Flow::Quit
    );
    assert_eq!(
        handle_event_outcome_impl(
            &Event::FocusLost,
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        ),
        EventOutcome::IGNORED
    );
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Resize(0, 0),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        )
        .repaint,
        Repaint::Immediate
    );
    assert_eq!(
        handle_event_outcome_impl(
            &Event::Resize(100, 30),
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        )
        .repaint,
        Repaint::Immediate
    );
    assert_eq!(
        handle_event_outcome_impl(
            &Event::FocusGained,
            t0,
            1,
            None,
            None,
            None,
            &mut app,
            20,
            Some((80, 24))
        ),
        EventOutcome::IGNORED
    );

    // 9. macro_context, is_path_inside_repo, and init_persistent_history (bound to temp path).
    app.views.open_help(HelpView::from_keymap_with_locale(
        &app.ui.keymap,
        app.locale(),
    ));
    assert_eq!(
        app.macro_context().commit.as_deref(),
        Some(head.to_string().as_str())
    );
    assert!(app.is_path_inside_repo(&root.join("src/lib.rs")));
    assert!(app.is_path_inside_repo(&root.join(".git/config")));
    assert!(!app.is_path_inside_repo(&cfg_tmp.path().join("outside.toml")));
    app.ui.history = HistoryManager::with_path(cfg_tmp.path().join("hist"), 10);
    app.init_persistent_history();
    assert!(!app.ui.history_dirty);
    let no_eng = AppState::default();
    assert!(!no_eng.is_path_inside_repo(Path::new("anything.toml")));
    assert_ne!(ObjectId::from_bytes_or_panic(&[0u8; 20]), head);
}
