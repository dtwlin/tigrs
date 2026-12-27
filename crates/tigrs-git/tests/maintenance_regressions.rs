// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Production maintenance regression tests for `tigrs-git` (`BUG-05`..`BUG-09`).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tempfile::TempDir;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::TigError;
use tigrs_git::GitEngine;

fn git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "user.useConfigOnly")
        .env("GIT_CONFIG_VALUE_0", "true")
        .env("GIT_AUTHOR_NAME", "Alice Developer")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice Developer")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .current_dir(dir);
    cmd
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir).args(args).output().expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_git_stdin(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> String {
    let mut child = git_cmd(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git");
    child
        .stdin
        .as_mut()
        .expect("stdin pipe")
        .write_all(stdin_bytes)
        .expect("write git stdin");
    let out = child.wait_with_output().expect("wait git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo_with_commit(dir: &Path) -> String {
    fs::create_dir_all(dir).expect("create repo dir");
    run_git(dir, &["init", "--initial-branch=main"]);
    run_git(dir, &["config", "user.name", "Alice Developer"]);
    run_git(dir, &["config", "user.email", "alice@example.com"]);
    fs::write(dir.join("a.txt"), "v1\n").expect("write a.txt");
    run_git(dir, &["add", "a.txt"]);
    run_git(dir, &["commit", "-m", "initial commit"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn loose_object_path(objects_dir: &Path, hex_oid: &str) -> PathBuf {
    objects_dir.join(&hex_oid[..2]).join(&hex_oid[2..])
}

#[cfg(unix)]
fn replace_with_fifo(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fifo parent dir");
    }
    if path.symlink_metadata().is_ok() {
        fs::remove_file(path).expect("remove existing file before mkfifo");
    }
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("spawn mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
fn unblock_fifo_after_timeout(path: &Path) {
    let p = path.to_path_buf();
    std::thread::spawn(move || {
        // Opening the FIFO for write unblocks any reader stuck in blocking `open(O_RDONLY)`,
        // then dropping the handle delivers EOF so the worker exits cleanly before tempdir drop.
        let _ = fs::OpenOptions::new().write(true).open(&p);
    });
    std::thread::sleep(Duration::from_millis(50));
}

/// Opens `GitEngine` on a worker thread, pauses so the caller can mutate on-disk repo state
/// (such as planting a FIFO), then runs `op` with a bounded timeout and FIFO unblocker on hang.
#[cfg(unix)]
fn run_after_open_with_fifo_guard<T, F>(
    repo_dir: &Path,
    fifo_path: &Path,
    timeout: Duration,
    mutate_after_open: impl FnOnce(),
    op: F,
) -> std::result::Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&mut GitEngine) -> T + Send + 'static,
{
    let repo_dir_owned = repo_dir.to_path_buf();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    std::thread::spawn(move || {
        let mut engine = GitEngine::open(Some(&repo_dir_owned)).expect("open GitEngine");
        let _ = ready_tx.send(());
        if go_rx.recv().is_err() {
            return;
        }
        let result = op(&mut engine);
        let _ = done_tx.send(result);
    });

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker failed to open GitEngine");
    mutate_after_open();
    let _ = go_tx.send(());

    match done_rx.recv_timeout(timeout) {
        Ok(val) => Ok(val),
        Err(err) => {
            unblock_fifo_after_timeout(fifo_path);
            Err(format!("timed out waiting for non-blocking guard ({err})"))
        }
    }
}

/// BUG-05: Zero-click startup infinite loop in `resolve_upstream_in_process` via self-referential
/// loose tag in `refs/remotes/origin/main` or configured `branch.main.merge`.
#[test]
fn bug_05_resolve_upstream_self_referential_tag_infinite_loop() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    let c1_hex = init_repo_with_commit(&repo);
    fs::write(repo.join("a.txt"), "v2\n").expect("write v2");
    run_git(&repo, &["add", "a.txt"]);
    run_git(&repo, &["commit", "-m", "second commit"]);
    let c2_hex = run_git(&repo, &["rev-parse", "HEAD"]);
    let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).expect("c1 oid");
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");

    // Plant a self-referential loose tag object at `cyc_hex`.
    let cyc_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cyc_payload = format!(
        "object {cyc_hex}\ntype tag\ntag loop\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\ncycle\n"
    );
    let actual_tag_hex = run_git_stdin(
        &repo,
        &["hash-object", "-w", "-t", "tag", "--stdin", "--literally"],
        cyc_payload.as_bytes(),
    );
    let src_obj = loose_object_path(&repo.join(".git/objects"), &actual_tag_hex);
    let dst_obj = loose_object_path(&repo.join(".git/objects"), cyc_hex);
    fs::create_dir_all(dst_obj.parent().expect("aa dir")).expect("mkdir aa");
    fs::copy(&src_obj, &dst_obj).expect("copy cyclic loose tag");

    // Case A: self-referential loose tag in `.git/refs/remotes/origin/main`.
    let origin_ref = repo.join(".git/refs/remotes/origin/main");
    fs::create_dir_all(origin_ref.parent().expect("origin dir")).expect("mkdir origin");
    fs::write(&origin_ref, format!("{cyc_hex}\n")).expect("write origin/main");

    let repo_a = repo.clone();
    let (tx_a, rx_a) = mpsc::channel();
    std::thread::spawn(move || {
        let engine = GitEngine::open(Some(&repo_a)).expect("open repo A");
        let _ = tx_a.send(engine.head_and_upstream_merge_base());
    });
    let res_a = rx_a
        .recv_timeout(Duration::from_secs(2))
        .expect("BUG-05 Case A: head_and_upstream_merge_base hung on cyclic origin/main tag");
    assert_eq!(
        res_a,
        (Some(c2_oid), None),
        "BUG-05 Case A: cyclic origin/main tag must return (Some(HEAD), None)"
    );

    // Case B: self-referential loose tag via `[branch "main"] remote = . / merge = refs/tags/loop`.
    fs::remove_file(&origin_ref).expect("remove origin/main");
    let loop_tag_ref = repo.join(".git/refs/tags/loop");
    fs::create_dir_all(loop_tag_ref.parent().expect("tags dir")).expect("mkdir tags");
    fs::write(&loop_tag_ref, format!("{cyc_hex}\n")).expect("write refs/tags/loop");
    run_git(&repo, &["config", "branch.main.remote", "."]);
    run_git(&repo, &["config", "branch.main.merge", "refs/tags/loop"]);

    let repo_b = repo.clone();
    let (tx_b, rx_b) = mpsc::channel();
    std::thread::spawn(move || {
        let engine = GitEngine::open(Some(&repo_b)).expect("open repo B");
        let _ = tx_b.send(engine.head_and_upstream_merge_base());
    });
    let res_b = rx_b
        .recv_timeout(Duration::from_secs(2))
        .expect("BUG-05 Case B: head_and_upstream_merge_base hung on cyclic branch.main.merge tag");
    assert_eq!(
        res_b,
        (Some(c2_oid), None),
        "BUG-05 Case B: cyclic branch.main.merge tag must return (Some(HEAD), None)"
    );

    // Case C: legitimate annotated tag pointing to ancestor commit `c1` still resolves merge-base.
    run_git(&repo, &["tag", "-a", "v1", "-m", "release v1", &c1_hex]);
    run_git(&repo, &["config", "branch.main.merge", "refs/tags/v1"]);
    let engine_c = GitEngine::open(Some(&repo)).expect("open repo C");
    assert_eq!(
        engine_c.head_and_upstream_merge_base(),
        (Some(c2_oid), Some(c1_oid)),
        "legitimate annotated tag upstream must still resolve merge-base"
    );
}

/// BUG-06: Blocking FIFO hang & discovery/worktree-anchor bypass in `CacheInvalidator::purge_caches`
/// and `reopen_worktree_repository`.
#[cfg(unix)]
#[test]
fn bug_06_purge_caches_fifo_hang_and_worktree_anchor_bypass() {
    let temp = TempDir::new().expect("tempdir");

    // Case 1: Normal repo + replace `.git/packed-refs` with FIFO.
    let repo1 = temp.path().join("repo_packed_refs_fifo");
    init_repo_with_commit(&repo1);
    let packed_refs = repo1.join(".git/packed-refs");
    let res1 = run_after_open_with_fifo_guard(
        &repo1,
        &packed_refs,
        Duration::from_secs(2),
        || replace_with_fifo(&packed_refs),
        |eng| eng.purge_worktree_caches().map_err(|e| format!("{e:?}")),
    );
    match res1 {
        Ok(Err(msg)) => assert!(
            msg.contains("Security"),
            "BUG-06 Case 1: expected TigError::Security, got {msg}"
        ),
        other => {
            panic!("BUG-06 Case 1 (.git/packed-refs FIFO): expected Security error, got {other:?}")
        }
    }

    // Case 2: Normal repo + replace `.git/config` with FIFO.
    let repo2 = temp.path().join("repo_config_fifo");
    init_repo_with_commit(&repo2);
    let git_config = repo2.join(".git/config");
    let res2 = run_after_open_with_fifo_guard(
        &repo2,
        &git_config,
        Duration::from_secs(2),
        || replace_with_fifo(&git_config),
        |eng| eng.purge_worktree_caches().map_err(|e| format!("{e:?}")),
    );
    match res2 {
        Ok(Err(msg)) => assert!(
            msg.contains("Security"),
            "BUG-06 Case 2: expected TigError::Security, got {msg}"
        ),
        other => panic!("BUG-06 Case 2 (.git/config FIFO): expected Security error, got {other:?}"),
    }

    // Case 3: Bare repo + replace `<bare>/config` with FIFO.
    let bare = temp.path().join("bare_repo.git");
    fs::create_dir_all(&bare).expect("mkdir bare");
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);
    let bare_config = bare.join("config");
    let res3 = run_after_open_with_fifo_guard(
        &bare,
        &bare_config,
        Duration::from_secs(2),
        || replace_with_fifo(&bare_config),
        |eng| eng.purge_caches().map_err(|e| format!("{e:?}")),
    );
    match res3 {
        Ok(Err(msg)) => assert!(
            msg.contains("Security"),
            "BUG-06 Case 3: expected TigError::Security, got {msg}"
        ),
        other => panic!("BUG-06 Case 3 (bare config FIFO): expected Security error, got {other:?}"),
    }

    // Case 4: Post-open `.git/commondir = .` + `.git/gitdir = <outside>/.git` worktree hijack.
    let repo4 = temp.path().join("repo_worktree_hijack");
    init_repo_with_commit(&repo4);
    let outside = temp.path().join("outside_victim");
    fs::create_dir_all(&outside).expect("mkdir outside");
    let mut engine4 = GitEngine::open(Some(&repo4)).expect("open repo4");
    fs::write(repo4.join(".git/commondir"), ".\n").expect("write commondir");
    fs::write(
        repo4.join(".git/gitdir"),
        format!("{}/.git\n", outside.display()),
    )
    .expect("write gitdir");
    let res4 = engine4.purge_worktree_caches();
    assert!(
        matches!(res4, Err(TigError::Security(_))),
        "BUG-06 Case 4: worktree hijack via post-open commondir+gitdir must fail closed with Security, got {res4:?}"
    );
    let outside_canon = outside.canonicalize().expect("canon outside");
    let active_wd = engine4
        .repository()
        .workdir()
        .and_then(|p| p.canonicalize().ok());
    assert_ne!(
        active_wd.as_deref(),
        Some(outside_canon.as_path()),
        "BUG-06 Case 4: repository workdir must not be redirected to outside directory"
    );
}

/// BUG-07: Blocking FIFO / split-index hang in `GitEngine::read_index_blob`.
#[cfg(unix)]
#[test]
fn bug_07_read_index_blob_fifo_hang() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo_with_commit(&repo);
    fs::write(repo.join("staged.txt"), "staged payload\n").expect("write staged.txt");
    run_git(&repo, &["add", "staged.txt"]);

    let index_path = repo.join(".git/index");
    let res = run_after_open_with_fifo_guard(
        &repo,
        &index_path,
        Duration::from_secs(2),
        || replace_with_fifo(&index_path),
        |eng| {
            eng.read_index_blob("staged.txt")
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
        },
    );
    match res {
        Ok(Err(msg)) => assert!(
            msg.contains("Security"),
            "BUG-07: expected TigError::Security on FIFO .git/index, got {msg}"
        ),
        other => panic!(
            "BUG-07: expected non-blocking Security error from read_index_blob, got {other:?}"
        ),
    }
}

/// BUG-08: Pre-DAG root-tree inflation & unguarded `first_parent` commit reads in `diff.rs`.
#[test]
fn bug_08_diff_oversized_first_parent_and_pre_dag_root_tree_fifo() {
    let temp = TempDir::new().expect("tempdir");

    // Part 1 (portable): Oversized `first_parent` commit (> 16 MiB) must be rejected by
    // `compute_commit_diff` via `peel_object_to_kind_bounded`.
    let repo_big = temp.path().join("repo_oversized_parent");
    init_repo_with_commit(&repo_big);
    let tree1 = run_git(&repo_big, &["rev-parse", "HEAD^{tree}"]);
    let big_msg = vec![b'A'; 17 * 1024 * 1024];
    let big_parent_hex = run_git_stdin(&repo_big, &["commit-tree", &tree1], &big_msg);
    let b2_hex = run_git_stdin(&repo_big, &["hash-object", "-w", "--stdin"], b"changed\n");
    let mut raw_tree2 = Vec::new();
    raw_tree2.extend_from_slice(b"100644 a.txt\0");
    raw_tree2.extend_from_slice(
        gix::ObjectId::from_hex(b2_hex.as_bytes())
            .expect("b2 oid")
            .as_bytes(),
    );
    let tree2 = run_git_stdin(
        &repo_big,
        &["hash-object", "-w", "-t", "tree", "--stdin"],
        &raw_tree2,
    );
    let child_hex = run_git(
        &repo_big,
        &["commit-tree", &tree2, "-p", &big_parent_hex, "-m", "child"],
    );
    run_git(&repo_big, &["update-ref", "refs/heads/main", &child_hex]);
    let child_oid = gix::ObjectId::from_hex(child_hex.as_bytes()).expect("child oid");

    let engine_big = GitEngine::open(Some(&repo_big)).expect("open oversized parent repo");
    let res_big = engine_big.compute_commit_diff(child_oid);
    assert!(
        matches!(res_big, Err(TigError::Security(_))),
        "BUG-08 Part 1: >16 MiB first_parent commit must return Err(TigError::Security), got {res_big:?}"
    );

    // Part 2 (Unix FIFO checks):
    #[cfg(unix)]
    {
        // Case A: FIFO replacing loose `first_parent` commit object.
        let repo_a = temp.path().join("repo_parent_fifo");
        let c1_hex = init_repo_with_commit(&repo_a);
        fs::write(repo_a.join("a.txt"), "v2\n").expect("write v2");
        run_git(&repo_a, &["add", "a.txt"]);
        run_git(&repo_a, &["commit", "-m", "second"]);
        let c2_hex = run_git(&repo_a, &["rev-parse", "HEAD"]);
        let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");
        let parent_obj = loose_object_path(&repo_a.join(".git/objects"), &c1_hex);
        let res_a = run_after_open_with_fifo_guard(
            &repo_a,
            &parent_obj,
            Duration::from_secs(2),
            || replace_with_fifo(&parent_obj),
            move |eng| {
                tigrs_git::diff::compute_commit_diff_cancellable(
                    eng.repository(),
                    c2_oid,
                    &CancellationToken::none(),
                )
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
            },
        );
        match res_a {
            Ok(Err(msg)) => assert!(
                msg.contains("Security"),
                "BUG-08 Case A: expected Security error on FIFO first_parent, got {msg}"
            ),
            other => {
                panic!("BUG-08 Case A (FIFO first_parent): expected Security error, got {other:?}")
            }
        }

        // Case B: FIFO replacing loose `new_tree` on non-empty commit.
        let repo_b = temp.path().join("repo_new_tree_fifo");
        init_repo_with_commit(&repo_b);
        fs::write(repo_b.join("a.txt"), "v2\n").expect("write v2");
        run_git(&repo_b, &["add", "a.txt"]);
        run_git(&repo_b, &["commit", "-m", "second"]);
        let c2_hex_b = run_git(&repo_b, &["rev-parse", "HEAD"]);
        let c2_tree_b = run_git(&repo_b, &["rev-parse", "HEAD^{tree}"]);
        let c2_oid_b = gix::ObjectId::from_hex(c2_hex_b.as_bytes()).expect("c2 oid b");
        let new_tree_obj = loose_object_path(&repo_b.join(".git/objects"), &c2_tree_b);
        let res_b = run_after_open_with_fifo_guard(
            &repo_b,
            &new_tree_obj,
            Duration::from_secs(2),
            || replace_with_fifo(&new_tree_obj),
            move |eng| {
                tigrs_git::diff::compute_commit_diff_cancellable(
                    eng.repository(),
                    c2_oid_b,
                    &CancellationToken::none(),
                )
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
            },
        );
        match res_b {
            Ok(Err(msg)) => assert!(
                msg.contains("Security"),
                "BUG-08 Case B: expected Security error on FIFO new_tree, got {msg}"
            ),
            other => {
                panic!("BUG-08 Case B (FIFO new_tree): expected Security error, got {other:?}")
            }
        }

        // Case C: FIFO replacing identical `tree` on an empty commit (`old_tree_id == new_tree_id`).
        let repo_c = temp.path().join("repo_empty_commit_tree_fifo");
        init_repo_with_commit(&repo_c);
        run_git(&repo_c, &["commit", "--allow-empty", "-m", "empty commit"]);
        let c2_hex_c = run_git(&repo_c, &["rev-parse", "HEAD"]);
        let shared_tree_c = run_git(&repo_c, &["rev-parse", "HEAD^{tree}"]);
        let c2_oid_c = gix::ObjectId::from_hex(c2_hex_c.as_bytes()).expect("c2 oid c");
        let shared_tree_obj = loose_object_path(&repo_c.join(".git/objects"), &shared_tree_c);
        let res_c = run_after_open_with_fifo_guard(
            &repo_c,
            &shared_tree_obj,
            Duration::from_secs(2),
            || replace_with_fifo(&shared_tree_obj),
            move |eng| {
                tigrs_git::diff::compute_commit_diff_cancellable(
                    eng.repository(),
                    c2_oid_c,
                    &CancellationToken::none(),
                )
                .map(|d| d.files.is_empty())
                .map_err(|e| format!("{e:?}"))
            },
        );
        assert_eq!(
            res_c,
            Ok(Ok(true)),
            "BUG-08 Case C: empty commit (old_tree == new_tree) must return Ok(empty) without opening tree"
        );

        // Case D: FIFO replacing `new_tree` in `resolve_parent_blame_path`.
        let repo_d = temp.path().join("repo_rename_blame_tree_fifo");
        let c1_hex_d = init_repo_with_commit(&repo_d);
        run_git(&repo_d, &["mv", "a.txt", "renamed.txt"]);
        run_git(&repo_d, &["commit", "-m", "rename file"]);
        let c2_hex_d = run_git(&repo_d, &["rev-parse", "HEAD"]);
        let c2_tree_d = run_git(&repo_d, &["rev-parse", "HEAD^{tree}"]);
        let c1_oid_d = gix::ObjectId::from_hex(c1_hex_d.as_bytes()).expect("c1 oid d");
        let c2_oid_d = gix::ObjectId::from_hex(c2_hex_d.as_bytes()).expect("c2 oid d");
        let new_tree_obj_d = loose_object_path(&repo_d.join(".git/objects"), &c2_tree_d);
        let res_d = run_after_open_with_fifo_guard(
            &repo_d,
            &new_tree_obj_d,
            Duration::from_secs(2),
            || replace_with_fifo(&new_tree_obj_d),
            move |eng| eng.resolve_parent_blame_path(c1_oid_d, c2_oid_d, "renamed.txt"),
        );
        assert_eq!(
            res_d,
            Ok("renamed.txt".to_string()),
            "BUG-08 Case D: resolve_parent_blame_path must not hang on FIFO new_tree"
        );
    }
}

/// Extends an existing valid loose Git object file into a sparse file exceeding
/// `MAX_LOOSE_OBJ_BYTES` (64 MiB) while preserving its valid leading zlib stream.
fn pad_loose_object_over_64mib(path: &Path) {
    let orig = fs::read(path).expect("read loose object");
    fs::remove_file(path).expect("remove read-only loose object");
    let mut f = fs::File::create(path).expect("recreate loose object");
    f.write_all(&orig).expect("write zlib payload");
    f.set_len(65 * 1024 * 1024)
        .expect("extend loose object past 64 MiB cap");
    f.flush().expect("flush loose object");
}

/// BUG-09: Missing non-blocking loose-object validation (`MAX_LOOSE_OBJ_BYTES` / alternate /
/// >256-item / modified / type-changed blobs) in `diff.rs`.
#[test]
fn bug_09_diff_modified_typechange_and_alternate_blob_validation() {
    let temp = TempDir::new().expect("tempdir");

    // Case 1: Modified blob exceeding `MAX_LOOSE_OBJ_BYTES` (64 MiB) bypasses rename pre-pass
    // and main diff loop validation.
    let repo1 = temp.path().join("repo_modified_blob_oversized");
    init_repo_with_commit(&repo1);
    fs::write(repo1.join("a.txt"), "v2 modified\n").expect("write v2");
    run_git(&repo1, &["add", "a.txt"]);
    run_git(&repo1, &["commit", "-m", "modify a.txt"]);
    let c2_hex1 = run_git(&repo1, &["rev-parse", "HEAD"]);
    let blob2_hex1 = run_git(&repo1, &["rev-parse", "HEAD:a.txt"]);
    let c2_oid1 = gix::ObjectId::from_hex(c2_hex1.as_bytes()).expect("c2 oid 1");
    let blob_obj1 = loose_object_path(&repo1.join(".git/objects"), &blob2_hex1);
    pad_loose_object_over_64mib(&blob_obj1);
    let eng1 = GitEngine::open(Some(&repo1)).expect("open repo1");
    let res1 = tigrs_git::diff::compute_commit_diff_cancellable(
        eng1.repository(),
        c2_oid1,
        &CancellationToken::none(),
    );
    assert!(
        matches!(res1, Err(TigError::Security(_))),
        "BUG-09 Case 1 (modified >64 MiB loose blob): expected Err(TigError::Security), got {res1:?}"
    );

    // Case 2: Type-changed blob (regular file -> symlink) exceeding `MAX_LOOSE_OBJ_BYTES`
    // in `whole_blob_hunks_checked`.
    #[cfg(unix)]
    {
        let repo2 = temp.path().join("repo_typechange_blob_oversized");
        init_repo_with_commit(&repo2);
        let blob1_hex2 = run_git(&repo2, &["rev-parse", "HEAD:a.txt"]);
        fs::remove_file(repo2.join("a.txt")).expect("remove regular a.txt");
        std::os::unix::fs::symlink("target.txt", repo2.join("a.txt")).expect("symlink a.txt");
        run_git(&repo2, &["add", "a.txt"]);
        run_git(&repo2, &["commit", "-m", "typechange a.txt to symlink"]);
        let c2_hex2 = run_git(&repo2, &["rev-parse", "HEAD"]);
        let c2_oid2 = gix::ObjectId::from_hex(c2_hex2.as_bytes()).expect("c2 oid 2");
        let old_blob_obj2 = loose_object_path(&repo2.join(".git/objects"), &blob1_hex2);
        pad_loose_object_over_64mib(&old_blob_obj2);
        let eng2 = GitEngine::open(Some(&repo2)).expect("open repo2");
        let res2 = tigrs_git::diff::compute_commit_diff_cancellable(
            eng2.repository(),
            c2_oid2,
            &CancellationToken::none(),
        );
        assert!(
            matches!(res2, Err(TigError::Security(_))),
            "BUG-09 Case 2 (type-changed >64 MiB loose blob): expected Err(TigError::Security), got {res2:?}"
        );
    }

    // Case 3: Alternate-dir added loose blob exceeding `MAX_LOOSE_OBJ_BYTES` (bypasses
    // `verify_loose_object_in_repo_nonblocking`, which ignores `objects/info/alternates`).
    let alt = temp.path().join("alt_repo");
    init_repo_with_commit(&alt);
    fs::write(alt.join("added.txt"), "alternate blob content\n").expect("write added.txt");
    run_git(&alt, &["add", "added.txt"]);
    run_git(&alt, &["commit", "-m", "add file in alt"]);
    let c2_hex3 = run_git(&alt, &["rev-parse", "HEAD"]);
    let added_blob_hex3 = run_git(&alt, &["rev-parse", "HEAD:added.txt"]);
    let c2_oid3 = gix::ObjectId::from_hex(c2_hex3.as_bytes()).expect("c2 oid 3");

    let main_repo = temp.path().join("main_using_alt");
    fs::create_dir_all(&main_repo).expect("mkdir main_repo");
    run_git(&main_repo, &["init", "--initial-branch=main"]);
    run_git(&main_repo, &["config", "user.name", "Alice Developer"]);
    run_git(&main_repo, &["config", "user.email", "alice@example.com"]);
    fs::create_dir_all(main_repo.join(".git/objects/info")).expect("mkdir objects/info");
    fs::write(
        main_repo.join(".git/objects/info/alternates"),
        format!("{}\n", alt.join(".git/objects").display()),
    )
    .expect("write alternates");
    fs::write(
        main_repo.join(".git/refs/heads/main"),
        format!("{c2_hex3}\n"),
    )
    .expect("write refs/heads/main");
    let alt_blob_obj = loose_object_path(&alt.join(".git/objects"), &added_blob_hex3);
    pad_loose_object_over_64mib(&alt_blob_obj);
    let eng3 = GitEngine::open(Some(&main_repo)).expect("open main_repo");
    let res3 = tigrs_git::diff::compute_commit_diff_cancellable(
        eng3.repository(),
        c2_oid3,
        &CancellationToken::none(),
    );
    assert!(
        matches!(res3, Err(TigError::Security(_))),
        "BUG-09 Case 3 (alternate >64 MiB loose blob): expected Err(TigError::Security), got {res3:?}"
    );

    // Case 4: >256 added blobs — the 260th blob skips the 256-item rename pre-pass and must still
    // be validated before `whole_blob_hunks_checked` / `change.diff`.
    let repo4 = temp.path().join("repo_over_256_adds");
    init_repo_with_commit(&repo4);
    for i in 0..260usize {
        fs::write(repo4.join(format!("f_{i:03}.txt")), format!("line {i}\n"))
            .expect("write added file");
    }
    run_git(&repo4, &["add", "."]);
    run_git(&repo4, &["commit", "-m", "add 260 files"]);
    let c2_hex4 = run_git(&repo4, &["rev-parse", "HEAD"]);
    let blob259_hex4 = run_git(&repo4, &["rev-parse", "HEAD:f_259.txt"]);
    let c2_oid4 = gix::ObjectId::from_hex(c2_hex4.as_bytes()).expect("c2 oid 4");
    let blob259_obj4 = loose_object_path(&repo4.join(".git/objects"), &blob259_hex4);
    pad_loose_object_over_64mib(&blob259_obj4);
    let eng4 = GitEngine::open(Some(&repo4)).expect("open repo4");
    let res4 = tigrs_git::diff::compute_commit_diff_cancellable(
        eng4.repository(),
        c2_oid4,
        &CancellationToken::none(),
    );
    assert!(
        matches!(res4, Err(TigError::Security(_))),
        "BUG-09 Case 4 (>256th added >64 MiB loose blob): expected Err(TigError::Security), got {res4:?}"
    );
}

/// BUG-43: Unbounded `git rev-parse` commit/tag inflation in reftable & nested submodule resolution.
#[test]
fn bug_43_reftable_and_nested_rev_parse_rejects_oversized_commit_and_tag() {
    let temp = TempDir::new().expect("tempdir");

    // Subtest A (portable across all Git 2.32+): 17 MiB packed commit and 17 MiB packed annotated
    // tag tested via `reftable::{resolve_head_state_via_cli, resolve_rev_via_cli}`.
    let repo_a = temp.path().join("reftable_cli_oversized");
    let normal_commit_hex = init_repo_with_commit(&repo_a);
    let tree_hex = run_git(&repo_a, &["rev-parse", "HEAD^{tree}"]);
    let big_msg = vec![b'A'; 17 * 1024 * 1024];
    let big_commit_hex = run_git_stdin(&repo_a, &["commit-tree", &tree_hex], &big_msg);
    run_git(&repo_a, &["update-ref", "refs/heads/main", &big_commit_hex]);

    let mut big_tag_payload = format!(
        "object {normal_commit_hex}\ntype commit\ntag bigtag\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\n"
    )
    .into_bytes();
    big_tag_payload.extend_from_slice(&big_msg);
    let big_tag_hex = run_git_stdin(
        &repo_a,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        &big_tag_payload,
    );
    run_git(&repo_a, &["update-ref", "refs/tags/bigtag", &big_tag_hex]);
    run_git(&repo_a, &["repack", "-ad"]);

    let res_head = tigrs_git::reftable::resolve_head_state_via_cli(&repo_a);
    assert!(
        matches!(res_head, Err(TigError::Security(_))),
        "BUG-43 Subtest A: resolve_head_state_via_cli must reject >16 MiB packed commit, got {res_head:?}"
    );
    for rev in ["HEAD^{commit}", "HEAD~0", "HEAD^0", "bigtag^{commit}"] {
        let res_rev = tigrs_git::reftable::resolve_rev_via_cli(&repo_a, rev);
        assert!(
            matches!(res_rev, Err(TigError::Security(_))),
            "BUG-43 Subtest A: resolve_rev_via_cli({rev:?}) must reject >16 MiB packed commit/tag, got {res_rev:?}"
        );
    }

    // Subtest B (portable across all Git 2.32+): nested submodule with bare-`\r` config forcing
    // `resolve_nested_head_oid_locked` and a >16 MiB packed `HEAD` commit staged via `stage_file`.
    let parent = temp.path().join("parent_with_nested_big");
    init_repo_with_commit(&parent);
    let sub = parent.join("sub");
    init_repo_with_commit(&sub);
    let sub_tree = run_git(&sub, &["rev-parse", "HEAD^{tree}"]);
    let sub_big_commit = run_git_stdin(&sub, &["commit-tree", &sub_tree], &big_msg);
    run_git(&sub, &["update-ref", "refs/heads/main", &sub_big_commit]);
    run_git(&sub, &["repack", "-ad"]);
    let mut sub_cfg = fs::read(sub.join(".git/config")).expect("read sub config");
    sub_cfg.extend_from_slice(b"\n[core]\r\tfilemode = true\n");
    fs::write(sub.join(".git/config"), sub_cfg).expect("write bare-CR sub config");

    let parent_engine = GitEngine::open(Some(&parent)).expect("open parent repo");
    let res_stage = parent_engine.stage_file("sub", None);
    assert!(
        matches!(res_stage, Err(TigError::Security(_))),
        "BUG-43 Subtest B: stage_file(\"sub\") on nested >16 MiB commit must fail closed with Security, got {res_stage:?}"
    );

    // Subtest C (gated on host `git` supporting `--ref-format=reftable`): `GitEngine::open` on a
    // reftable repo whose `HEAD` is a >16 MiB packed commit must fail closed with Security.
    let rt_probe = temp.path().join("reftable_probe");
    fs::create_dir_all(&rt_probe).expect("mkdir rt_probe");
    let reftable_supported = git_cmd(&rt_probe)
        .args(["init", "-b", "main", "--ref-format=reftable"])
        .output()
        .is_ok_and(|o| o.status.success());
    if reftable_supported {
        let rt_repo = temp.path().join("reftable_oversized_open");
        fs::create_dir_all(&rt_repo).expect("mkdir rt_repo");
        run_git(&rt_repo, &["init", "-b", "main", "--ref-format=reftable"]);
        run_git(&rt_repo, &["config", "user.name", "Alice Developer"]);
        run_git(&rt_repo, &["config", "user.email", "alice@example.com"]);
        fs::write(rt_repo.join("a.txt"), "hello\n").expect("write a.txt");
        run_git(&rt_repo, &["add", "a.txt"]);
        run_git(&rt_repo, &["commit", "-m", "initial"]);
        let rt_tree = run_git(&rt_repo, &["rev-parse", "HEAD^{tree}"]);
        let rt_big = run_git_stdin(&rt_repo, &["commit-tree", &rt_tree], &big_msg);
        run_git(&rt_repo, &["update-ref", "refs/heads/main", &rt_big]);
        run_git(&rt_repo, &["repack", "-ad"]);

        let res_open = GitEngine::open(Some(&rt_repo));
        assert!(
            matches!(res_open, Err(TigError::Security(_))),
            "BUG-43 Subtest C: GitEngine::open on reftable repo with >16 MiB packed HEAD must fail closed with Security"
        );
    }
}

/// BUG-44: `objects/info/alternates` bypasses `MAX_LOOSE_OBJ_BYTES` in `diff.rs` (`first_parent`)
/// and `engine.rs` (`read_index_blob`).
#[test]
fn bug_44_alternates_oversized_loose_commit_and_blob_rejected() {
    let temp = TempDir::new().expect("tempdir");

    // Set up alternate repo `alt/` with loose commits C1 -> C2 and an extra loose blob `B`.
    let alt = temp.path().join("alt_odb");
    let c1_hex = init_repo_with_commit(&alt);
    fs::write(alt.join("a.txt"), "v2 in alt\n").expect("write v2");
    run_git(&alt, &["add", "a.txt"]);
    run_git(&alt, &["commit", "-m", "second commit in alt"]);
    let c2_hex = run_git(&alt, &["rev-parse", "HEAD"]);
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");
    let blob_hex = run_git_stdin(&alt, &["hash-object", "-w", "--stdin"], b"alternate blob\n");

    // Pad C1 (loose commit) and B (loose blob) in `alt/.git/objects` over 64 MiB.
    let c1_obj = loose_object_path(&alt.join(".git/objects"), &c1_hex);
    let blob_obj = loose_object_path(&alt.join(".git/objects"), &blob_hex);
    pad_loose_object_over_64mib(&c1_obj);
    pad_loose_object_over_64mib(&blob_obj);

    // Create `main/` pointing `objects/info/alternates` at `alt/.git/objects`, keeping C1 and B
    // strictly inside `alt/.git/objects` (absent from `main/.git/objects`).
    let main_repo = temp.path().join("main_with_alt");
    fs::create_dir_all(&main_repo).expect("mkdir main_repo");
    run_git(&main_repo, &["init", "--initial-branch=main"]);
    run_git(&main_repo, &["config", "user.name", "Alice Developer"]);
    run_git(&main_repo, &["config", "user.email", "alice@example.com"]);
    fs::create_dir_all(main_repo.join(".git/objects/info")).expect("mkdir objects/info");
    fs::write(
        main_repo.join(".git/objects/info/alternates"),
        format!("{}\n", alt.join(".git/objects").display()),
    )
    .expect("write alternates");
    fs::write(
        main_repo.join(".git/refs/heads/main"),
        format!("{c2_hex}\n"),
    )
    .expect("write refs/heads/main");
    assert!(
        !loose_object_path(&main_repo.join(".git/objects"), &c1_hex).exists(),
        "C1 must reside only in alternate ODB"
    );
    assert!(
        !loose_object_path(&main_repo.join(".git/objects"), &blob_hex).exists(),
        "B must reside only in alternate ODB"
    );

    // Stage alternate blob `B` into `main` index.
    run_git(
        &main_repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob_hex},alt_blob.txt"),
        ],
    );

    let main_engine = GitEngine::open(Some(&main_repo)).expect("open main_repo");

    // Subtest A: `compute_commit_diff(c2)` must validate `first_parent` (C1) across alternates.
    let res_diff = main_engine.compute_commit_diff(c2_oid);
    assert!(
        matches!(res_diff, Err(TigError::Security(_))),
        "BUG-44 Subtest A: compute_commit_diff must reject >64 MiB loose first_parent in alternates, got {res_diff:?}"
    );

    // Subtest B: `read_index_blob("alt_blob.txt")` must validate index blob across alternates.
    let res_blob = main_engine.read_index_blob("alt_blob.txt");
    assert!(
        matches!(res_blob, Err(TigError::Security(_))),
        "BUG-44 Subtest B: read_index_blob must reject >64 MiB loose blob in alternates, got {res_blob:?}"
    );
}

/// BUG-51: `GitEngine::resolve_parent_blame_path` strips control/BiDi chars and performs lossy
/// UTF-8 conversion on rename sources, aliasing sibling files on parent jump.
#[test]
fn bug_51_resolve_parent_blame_path_preserves_raw_rename_source() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo_parent_blame_raw");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    run_git(&repo, &["init", "--initial-branch=main"]);
    run_git(&repo, &["config", "user.name", "Alice Developer"]);
    run_git(&repo, &["config", "user.email", "alice@example.com"]);

    // C1: commit clean sibling `src/old.rs`, ANSI-confusable `src/\x1b[31mold.rs`,
    // and (on Unix when supported by FS) non-UTF-8 `src/note_\x80.rs`.
    fs::write(repo.join("src/old.rs"), "CLEAN_OLD\n").expect("write clean old");
    fs::write(repo.join("src/\x1b[31mold.rs"), "ANSI_OLD\n").expect("write ansi old");

    #[cfg(unix)]
    let has_non_utf8 = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let p = repo.join("src").join(OsStr::from_bytes(b"note_\x80.rs"));
        fs::write(&p, "NONUTF8_OLD\n").is_ok()
    };

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "C1 initial files"]);
    let c1_hex = run_git(&repo, &["rev-parse", "HEAD"]);
    let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).expect("c1 oid");

    // C2: rename `src/\x1b[31mold.rs` -> `src/new_ansi.rs` (and non-UTF-8 file -> `src/new_nonutf8.rs`).
    run_git(&repo, &["mv", "src/\x1b[31mold.rs", "src/new_ansi.rs"]);

    #[cfg(unix)]
    if has_non_utf8 {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let status = git_cmd(&repo)
            .arg("mv")
            .arg(OsStr::from_bytes(b"src/note_\x80.rs"))
            .arg("src/new_nonutf8.rs")
            .status()
            .expect("git mv non-utf8");
        assert!(status.success(), "git mv non-utf8 source failed");
    }

    run_git(&repo, &["commit", "-m", "C2 rename confusable sources"]);
    let c2_hex = run_git(&repo, &["rev-parse", "HEAD"]);
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");

    let eng = GitEngine::open(Some(&repo)).expect("open repo");

    let resolved_ansi = eng.resolve_parent_blame_path(c1_oid, c2_oid, "src/new_ansi.rs");
    assert_eq!(
        resolved_ansi, "src/\x1b[31mold.rs",
        "BUG-51: resolve_parent_blame_path must return exact raw ANSI rename source, not stripped sibling `src/old.rs`"
    );

    #[cfg(unix)]
    if has_non_utf8 {
        let resolved_nonutf8 = eng.resolve_parent_blame_path(c1_oid, c2_oid, "src/new_nonutf8.rs");
        assert_ne!(
            resolved_nonutf8, "src/note_\u{FFFD}.rs",
            "BUG-51: resolve_parent_blame_path must NOT fabricate lossy UTF-8 path `src/note_\\u{{FFFD}}.rs`"
        );
        assert_eq!(
            resolved_nonutf8, "src/new_nonutf8.rs",
            "BUG-51: non-UTF-8 rename source must fall back cleanly to input path rather than lossy U+FFFD"
        );
    }
}

/// BUG-53: `peel_object_to_kind_bounded` checks only `common_dir`/`git_dir` loose objects and
/// ignores `objects/info/alternates`, bypassing `MAX_LOOSE_OBJ_BYTES` for alternate loose tags.
#[test]
fn bug_53_peel_object_to_kind_bounded_checks_alternate_loose_tag_cap() {
    let temp = TempDir::new().expect("tempdir");

    // Create alternate repo `alt/` with commit C1 and annotated tag `t_inner -> C1` (loose in `alt`).
    let alt = temp.path().join("alt_tag_odb");
    let c1_hex = init_repo_with_commit(&alt);
    let inner_tag_payload = format!(
        "object {c1_hex}\ntype commit\ntag t_inner\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\ninner tag\n"
    );
    let t_inner_hex = run_git_stdin(
        &alt,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        inner_tag_payload.as_bytes(),
    );

    // Create `main/` pointing `objects/info/alternates` at `alt/.git/objects` and outer tag
    // `t_outer -> t_inner` stored in `main/`.
    let main_repo = temp.path().join("main_outer_tag");
    fs::create_dir_all(&main_repo).expect("mkdir main_repo");
    run_git(&main_repo, &["init", "--initial-branch=main"]);
    run_git(&main_repo, &["config", "user.name", "Alice Developer"]);
    run_git(&main_repo, &["config", "user.email", "alice@example.com"]);
    fs::create_dir_all(main_repo.join(".git/objects/info")).expect("mkdir objects/info");
    fs::write(
        main_repo.join(".git/objects/info/alternates"),
        format!("{}\n", alt.join(".git/objects").display()),
    )
    .expect("write alternates");
    fs::write(
        main_repo.join(".git/refs/heads/main"),
        format!("{c1_hex}\n"),
    )
    .expect("write refs/heads/main");

    let outer_tag_payload = format!(
        "object {t_inner_hex}\ntype tag\ntag t_outer\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nouter tag\n"
    );
    let t_outer_hex = run_git_stdin(
        &main_repo,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        outer_tag_payload.as_bytes(),
    );
    run_git(
        &main_repo,
        &["update-ref", "refs/tags/t_outer", &t_outer_hex],
    );
    let t_outer_oid = gix::ObjectId::from_hex(t_outer_hex.as_bytes()).expect("t_outer oid");

    assert!(
        !loose_object_path(&main_repo.join(".git/objects"), &t_inner_hex).exists(),
        "t_inner must reside strictly in alternate ODB"
    );

    // Sparse-pad `t_inner`'s loose object file in `alt/.git/objects` past 64 MiB.
    let t_inner_obj = loose_object_path(&alt.join(".git/objects"), &t_inner_hex);
    pad_loose_object_over_64mib(&t_inner_obj);

    let eng = GitEngine::open(Some(&main_repo)).expect("open main_repo");

    let res_resolve = eng.resolve_commit("refs/tags/t_outer");
    assert!(
        matches!(res_resolve, Err(TigError::Security(_))),
        "BUG-53: resolve_commit(\"refs/tags/t_outer\") must reject >64 MiB loose tag in alternates, got {res_resolve:?}"
    );

    let res_diff = eng.compute_commit_diff(t_outer_oid);
    assert!(
        matches!(res_diff, Err(TigError::Security(_))),
        "BUG-53: compute_commit_diff(t_outer) must reject >64 MiB loose tag in alternates, got {res_diff:?}"
    );
}
