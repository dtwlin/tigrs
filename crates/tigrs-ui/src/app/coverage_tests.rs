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
