// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Coverage tests for `path_security::tree_dag`: header-first `cat-file` parsing and tag
//! peeling, cancellable locked `git` execution, `SHA-256` tree-DAG validation, `MERGE_HEAD`
//! and `git blame` history pre-validation, and generic ODB tree lookup / deleted-path / peel helpers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::{Result as TigResult, TigError};

use super::super::{
    io_helpers::{SHA1_EMPTY_TREE_HEX, SHA256_EMPTY_TREE_HEX},
    refs_and_objects::verify_objects_and_alternates_nonblocking,
    tree_dag::{
        MAX_SINGLE_TREE_OBJECT_BYTES, MAX_TREE_DAG_DEPTH, TreeDagMemo,
        collect_deleted_blob_paths_bounded, lookup_path_in_tree_nonblocking,
        open_hardened_fallback_odb, peel_oid_to_commit_bounded_with_odb,
        read_merge_head_hexes_nonblocking, resolve_commit_header_first,
        resolve_head_commit_and_tree_header_first, verify_blame_cli_history_tree_dags_nonblocking,
        verify_head_tree_dag_for_dir_nonblocking, verify_rev_base_header_bounded,
        verify_sha256_trees_dag_and_collect_gitlinks_nonblocking,
        verify_sha256_trees_dag_bounded_nonblocking,
        verify_sha256_trees_dag_bounded_nonblocking_with_cancel,
        verify_tree_diff_dag_bounded_with_odb,
    },
};

#[cfg(unix)]
use super::super::tree_dag::{
    resolve_commit_header_first_for_dir, run_locked_git_with_stdin_cancellable,
};

const SIXTEEN_MIB_PLUS_ONE: u64 = 16 * 1024 * 1024 + 1;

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
        .args(["-c", "maintenance.auto=false"])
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

fn init_repo(dir: &Path, extra_init_args: &[&str]) -> String {
    fs::create_dir_all(dir).expect("mkdir repo");
    let mut args = vec!["init", "--initial-branch=main"];
    args.extend_from_slice(extra_init_args);
    run_git(dir, &args);
    run_git(dir, &["config", "user.name", "Alice Developer"]);
    run_git(dir, &["config", "user.email", "alice@example.com"]);
    fs::write(dir.join("a.txt"), "hello world\n").expect("write a.txt");
    run_git(dir, &["add", "a.txt"]);
    run_git(dir, &["commit", "-m", "initial commit"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn encode_truncated_zlib_header(header_and_prefix: &[u8]) -> Vec<u8> {
    let len = u16::try_from(header_and_prefix.len()).expect("short header prefix");
    let nlen = !len;
    let mut out = Vec::with_capacity(7 + header_and_prefix.len());
    out.extend_from_slice(&[0x78, 0x01, 0x00]);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(header_and_prefix);
    out
}

fn write_loose_object_bytes(objects_dir: &Path, hex_oid: &str, bytes: &[u8]) {
    let dst = objects_dir.join(&hex_oid[..2]).join(&hex_oid[2..]);
    fs::create_dir_all(dst.parent().expect("loose fanout dir")).expect("mkdir fanout");
    if dst.symlink_metadata().is_ok() {
        fs::remove_file(&dst).expect("remove existing loose object");
    }
    fs::write(&dst, bytes).expect("write loose object");
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir fifo parent");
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

fn sha1_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(20)
}

fn sha1_oid(byte: u8) -> gix::ObjectId {
    gix::ObjectId::from_hex(sha1_hex(byte).as_bytes()).expect("sha1 oid")
}

fn encode_tree(entries: &[(&str, &str, gix::ObjectId)]) -> Vec<u8> {
    let mut raw = Vec::new();
    for &(mode, name, oid) in entries {
        raw.extend_from_slice(mode.as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(name.as_bytes());
        raw.push(0);
        raw.extend_from_slice(oid.as_bytes());
    }
    raw
}

struct MockObj {
    hdr_kind: gix::objs::Kind,
    hdr_size: u64,
    hash_kind: gix::hash::Kind,
    data_kind: gix::objs::Kind,
    data: Vec<u8>,
}

struct MockOdb {
    objects: HashMap<gix::ObjectId, MockObj>,
    fail_header: HashSet<gix::ObjectId>,
    fail_find: HashSet<gix::ObjectId>,
}

impl MockOdb {
    fn new() -> Self {
        Self {
            objects: HashMap::new(),
            fail_header: HashSet::new(),
            fail_find: HashSet::new(),
        }
    }

    fn insert(&mut self, oid: gix::ObjectId, kind: gix::objs::Kind, data: Vec<u8>) {
        let size = data.len() as u64;
        self.objects.insert(
            oid,
            MockObj {
                hdr_kind: kind,
                hdr_size: size,
                hash_kind: oid.kind(),
                data_kind: kind,
                data,
            },
        );
    }

    fn insert_with_header(
        &mut self,
        oid: gix::ObjectId,
        hdr_kind: gix::objs::Kind,
        hdr_size: u64,
        data_kind: gix::objs::Kind,
        data: Vec<u8>,
    ) {
        self.objects.insert(
            oid,
            MockObj {
                hdr_kind,
                hdr_size,
                hash_kind: oid.kind(),
                data_kind,
                data,
            },
        );
    }
}

impl gix::objs::FindHeader for MockOdb {
    fn try_header(&self, id: &gix::hash::oid) -> gix::Result<Option<gix::objs::Header>> {
        let oid = id.to_owned();
        if self.fail_header.contains(&oid) {
            return Err(gix::error::Message::new("mock header error".to_string()).into());
        }
        Ok(self.objects.get(&oid).map(|obj| gix::objs::Header {
            kind: obj.hdr_kind,
            size: obj.hdr_size,
        }))
    }
}

impl gix::objs::Find for MockOdb {
    fn try_find<'a>(
        &self,
        id: &gix::hash::oid,
        buffer: &'a mut Vec<u8>,
    ) -> gix::Result<Option<gix::objs::Data<'a>>> {
        let oid = id.to_owned();
        if self.fail_find.contains(&oid) {
            return Err(gix::error::Message::new("mock find error".to_string()).into());
        }
        Ok(self.objects.get(&oid).map(|obj| {
            buffer.clear();
            buffer.extend_from_slice(&obj.data);
            gix::objs::Data {
                kind: obj.data_kind,
                object_hash: obj.hash_kind,
                data: buffer.as_slice(),
            }
        }))
    }
}

#[test]
fn test_header_first_batch_check_and_tag_peel_matrix() {
    let empty_dirs: &[PathBuf] = &[];
    let commit_1 = sha1_hex(0x11);
    let tree_1 = sha1_hex(0x22);
    let blob_1 = sha1_hex(0x33);
    let tag_1 = sha1_hex(0x44);
    let tag_2 = sha1_hex(0x55);
    let sha256_upper = "AB".repeat(32);
    let sha256_lower = "ab".repeat(32);

    // Query control characters and empty query.
    for bad_query in ["HEAD\n", "HEAD\r", "HEAD\0"] {
        let res = resolve_commit_header_first(empty_dirs, bad_query, |_, _, _| {
            panic!("control-char query must fail before invoking git")
        });
        assert!(matches!(res, Err(TigError::Security(_))), "{bad_query:?}");
    }
    assert_eq!(
        resolve_commit_header_first(empty_dirs, "", |_, _, _| {
            panic!("empty query must return None without invoking git")
        })
        .expect("empty query"),
        None
    );

    // `parse_batch_check_single_line` malformed and boundary responses.
    for (raw, needle) in [
        (b"".to_vec(), "empty response"),
        (b"deadbeef commit 10\n".to_vec(), "invalid object id"),
        (
            format!("{} commit 10\n", "g".repeat(40)).into_bytes(),
            "invalid object id",
        ),
        (
            format!("{commit_1} commit nope\n").into_bytes(),
            "invalid size",
        ),
        (b"onlyone\n".to_vec(), "malformed response"),
        (b"a b c d\n".to_vec(), "malformed response"),
        (b"abc ambiguous\n".to_vec(), "ambiguous"),
    ] {
        let res = resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| Ok(raw.clone()));
        match res {
            Err(TigError::Security(msg)) => {
                assert!(msg.contains(needle), "expected `{needle}` in `{msg}`");
            }
            other => panic!("expected Security error `{needle}`, got {other:?}"),
        }
    }

    // Missing, non-commit, oversized commit, and valid uppercase SHA-256 commit folding.
    assert_eq!(
        resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| Ok(b"HEAD missing\n".to_vec()))
            .expect("missing"),
        None
    );
    assert_eq!(
        resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| {
            Ok(format!("{blob_1} blob 12\n").into_bytes())
        })
        .expect("blob"),
        None
    );
    assert_eq!(
        resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| {
            Ok(format!("{tree_1} tree 12\n").into_bytes())
        })
        .expect("tree"),
        None
    );
    assert!(matches!(
        resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| {
            Ok(format!("{commit_1} commit {SIXTEEN_MIB_PLUS_ONE}\n").into_bytes())
        }),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));
    assert_eq!(
        resolve_commit_header_first(empty_dirs, "HEAD", |_, _, _| {
            Ok(format!("{sha256_upper} commit 200\n").into_bytes())
        })
        .expect("sha256 commit"),
        Some(sha256_lower)
    );

    // Helper to replay a fixed response queue.
    let run_seq = |items: Vec<Vec<u8>>| {
        let mut queue: VecDeque<TigResult<Vec<u8>>> = items.into_iter().map(Ok).collect();
        move |_: &[&str], _: Option<&[u8]>, _: u64| -> TigResult<Vec<u8>> {
            queue.pop_front().expect("mock git response available")
        }
    };

    // Valid 2-hop tag peel -> commit.
    let peeled = resolve_commit_header_first(
        empty_dirs,
        "refs/tags/v2",
        run_seq(vec![
            format!("{tag_2} tag 80\n").into_bytes(),
            format!("{tag_2} tag 48\nobject {tag_1}\ntype tag\n").into_bytes(),
            format!("{tag_1} tag 80\n").into_bytes(),
            format!("{tag_1} tag 48\nobject {commit_1}\ntype commit\n").into_bytes(),
            format!("{commit_1} commit 120\n").into_bytes(),
        ]),
    )
    .expect("2-hop peel");
    assert_eq!(peeled.as_deref(), Some(commit_1.as_str()));

    // Self-referential tag cycle.
    let cyc = resolve_commit_header_first(
        empty_dirs,
        "refs/tags/cyc",
        run_seq(vec![
            format!("{tag_1} tag 80\n").into_bytes(),
            format!("{tag_1} tag 48\nobject {tag_1}\n").into_bytes(),
            format!("{tag_1} tag 80\n").into_bytes(),
        ]),
    );
    assert!(matches!(cyc, Err(TigError::Security(ref m)) if m.contains("cycle")));

    // Tag chain exceeding 16 hops.
    let mut deep_resps = vec![format!("{} tag 60\n", sha1_hex(0x60)).into_bytes()];
    for hop in 0u8..16 {
        let cur = sha1_hex(0x60 + hop);
        let nxt = sha1_hex(0x60 + hop + 1);
        deep_resps.push(format!("{cur} tag 48\nobject {nxt}\n").into_bytes());
        deep_resps.push(format!("{nxt} tag 60\n").into_bytes());
    }
    let deep = resolve_commit_header_first(empty_dirs, "refs/tags/deep", run_seq(deep_resps));
    assert!(matches!(deep, Err(TigError::Security(ref m)) if m.contains("peel depth")));

    // Oversized tag, malformed batch response, missing `object ` header, invalid/missing/ambiguous target.
    assert!(matches!(
        resolve_commit_header_first(
            empty_dirs,
            "t",
            run_seq(vec![format!("{tag_1} tag {SIXTEEN_MIB_PLUS_ONE}\n").into_bytes()]),
        ),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));
    for (batch_payload, needle) in [
        (b"no-newline".to_vec(), "malformed batch response"),
        (
            format!("{tag_1} tag 10\ntype commit\n").into_bytes(),
            "missing target object header",
        ),
        (
            format!("{tag_1} tag 10\nobject notanoid\n").into_bytes(),
            "invalid target object id",
        ),
    ] {
        let err = resolve_commit_header_first(
            empty_dirs,
            "t",
            run_seq(vec![
                format!("{tag_1} tag 40\n").into_bytes(),
                batch_payload,
            ]),
        );
        assert!(
            matches!(err, Err(TigError::Security(ref m)) if m.contains(needle)),
            "{needle}"
        );
    }
    assert_eq!(
        resolve_commit_header_first(
            empty_dirs,
            "t",
            run_seq(vec![
                format!("{tag_1} tag 40\n").into_bytes(),
                format!("{tag_1} tag 48\nobject {commit_1}\n").into_bytes(),
                format!("{commit_1} missing\n").into_bytes(),
            ]),
        )
        .expect("missing tag target"),
        None
    );
    assert!(matches!(
        resolve_commit_header_first(
            empty_dirs,
            "t",
            run_seq(vec![
                format!("{tag_1} tag 40\n").into_bytes(),
                format!("{tag_1} tag 48\nobject {commit_1}\n").into_bytes(),
                format!("{commit_1} ambiguous\n").into_bytes(),
            ]),
        ),
        Err(TigError::Security(ref m)) if m.contains("ambiguous")
    ));

    // `verify_rev_base_header_bounded`: missing, oversized commit/tree, oversized blob allowed, valid.
    verify_rev_base_header_bounded(
        empty_dirs,
        "missing",
        run_seq(vec![b"missing missing\n".to_vec()]),
    )
    .expect("missing base");
    assert!(matches!(
        verify_rev_base_header_bounded(
            empty_dirs,
            "bigc",
            run_seq(vec![
                format!("{commit_1} commit {SIXTEEN_MIB_PLUS_ONE}\n").into_bytes()
            ]),
        ),
        Err(TigError::Security(_))
    ));
    let tree_over = MAX_SINGLE_TREE_OBJECT_BYTES + 1;
    assert!(matches!(
        verify_rev_base_header_bounded(
            empty_dirs,
            "bigt",
            run_seq(vec![format!("{tree_1} tree {tree_over}\n").into_bytes()]),
        ),
        Err(TigError::Security(_))
    ));
    verify_rev_base_header_bounded(
        empty_dirs,
        "bigb",
        run_seq(vec![format!("{blob_1} blob {tree_over}\n").into_bytes()]),
    )
    .expect("oversized blob allowed for rev base");
    verify_rev_base_header_bounded(
        empty_dirs,
        "okt",
        run_seq(vec![format!("{tree_1} tree 512\n").into_bytes()]),
    )
    .expect("valid tree base");

    // `resolve_head_commit_and_tree_header_first`: unborn, bad rev-list, empty tree shortcuts,
    // missing tree, ambiguous tree, wrong kind, oversized tree, valid tree.
    assert!(
        resolve_head_commit_and_tree_header_first(
            empty_dirs,
            run_seq(vec![b"HEAD missing\n".to_vec()]),
        )
        .expect("unborn")
        .is_none()
    );
    for bad_rl in [
        format!("commit {commit_1}\n").into_bytes(),
        format!("commit {commit_1}\nnot-a-tree-oid\n").into_bytes(),
    ] {
        assert!(matches!(
            resolve_head_commit_and_tree_header_first(
                empty_dirs,
                run_seq(vec![format!("{commit_1} commit 100\n").into_bytes(), bad_rl]),
            ),
            Err(TigError::Security(ref m)) if m.contains("unexpected tree id")
        ));
    }
    for empty_hex in [SHA1_EMPTY_TREE_HEX, SHA256_EMPTY_TREE_HEX] {
        let verified = resolve_head_commit_and_tree_header_first(
            empty_dirs,
            run_seq(vec![
                format!("{commit_1} commit 100\n").into_bytes(),
                format!("commit {commit_1}\n{empty_hex}\n").into_bytes(),
            ]),
        )
        .expect("empty tree shortcut")
        .expect("some verified");
        assert!(verified.tree_present);
        assert_eq!(verified.tree_hex, empty_hex);
    }
    let missing_tree = resolve_head_commit_and_tree_header_first(
        empty_dirs,
        run_seq(vec![
            format!("{commit_1} commit 100\n").into_bytes(),
            format!("commit {commit_1}\n{tree_1}\n").into_bytes(),
            format!("{tree_1} missing\n").into_bytes(),
        ]),
    )
    .expect("missing tree")
    .expect("some verified");
    assert!(!missing_tree.tree_present);
    for (tree_resp, needle) in [
        (format!("{tree_1} ambiguous\n").into_bytes(), "ambiguous"),
        (
            format!("{tree_1} blob 10\n").into_bytes(),
            "unexpected kind",
        ),
        (
            format!("{tree_1} tree {tree_over}\n").into_bytes(),
            "exceeds maximum safe size",
        ),
    ] {
        let res = resolve_head_commit_and_tree_header_first(
            empty_dirs,
            run_seq(vec![
                format!("{commit_1} commit 100\n").into_bytes(),
                format!("commit {commit_1}\n{tree_1}\n").into_bytes(),
                tree_resp,
            ]),
        );
        assert!(
            matches!(res, Err(TigError::Security(ref m)) if m.contains(needle)),
            "{needle}"
        );
    }
    let ok_tree = resolve_head_commit_and_tree_header_first(
        empty_dirs,
        run_seq(vec![
            format!("{commit_1} commit 100\n").into_bytes(),
            format!("commit {commit_1}\n{tree_1}\n").into_bytes(),
            format!("{tree_1} tree 64\n").into_bytes(),
        ]),
    )
    .expect("valid tree")
    .expect("some verified");
    assert_eq!(ok_tree.commit_hex, commit_1);
    assert_eq!(ok_tree.tree_hex, tree_1);
    assert!(ok_tree.tree_present);
}

#[cfg(unix)]
#[test]
fn test_run_locked_git_with_stdin_cancellable_and_non_git_dir() {
    let temp = TempDir::new().expect("tempdir");

    // Non-git directory returns `TigError::Git`.
    let non_git =
        resolve_commit_header_first_for_dir(temp.path(), "HEAD", &CancellationToken::none());
    assert!(matches!(non_git, Err(TigError::Git(ref m)) if m.contains("Not a git repository")));

    // Pre-cancelled token returns immediately without spawning.
    let (src_pre, tok_pre) = CancellationToken::new();
    src_pre.cancel();
    let res_pre = run_locked_git_with_stdin_cancellable(
        Command::new(temp.path().join("does_not_exist")),
        None,
        64,
        &tok_pre,
    );
    assert!(matches!(res_pre, Err(TigError::Cancelled)));

    // Missing executable fails to spawn with Security error.
    let res_spawn = run_locked_git_with_stdin_cancellable(
        Command::new(temp.path().join("does_not_exist")),
        None,
        64,
        &CancellationToken::none(),
    );
    assert!(matches!(res_spawn, Err(TigError::Security(ref m)) if m.contains("Failed to spawn")));

    // Happy path with stdin forwarding.
    let out = run_locked_git_with_stdin_cancellable(
        Command::new("cat"),
        Some(b"hello stdin\n"),
        64,
        &CancellationToken::none(),
    )
    .expect("cat stdin");
    assert_eq!(out, b"hello stdin\n");

    // Non-zero exit status.
    let res_false = run_locked_git_with_stdin_cancellable(
        Command::new("false"),
        None,
        64,
        &CancellationToken::none(),
    );
    assert!(
        matches!(res_false, Err(TigError::Security(ref m)) if m.contains("failed with status"))
    );

    // Output exceeding `max_bytes` is rejected.
    let mut big_cmd = Command::new("sh");
    big_cmd.args(["-c", "printf '0123456789abcdef'"]);
    let res_big =
        run_locked_git_with_stdin_cancellable(big_cmd, None, 8, &CancellationToken::none());
    assert!(matches!(
        res_big,
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));

    // Mid-flight cancellation kills and reaps the child process group.
    let (src_mid, tok_mid) = CancellationToken::new();
    let mut sleep_cmd = Command::new("sh");
    sleep_cmd.args(["-c", "exec sleep 30"]);
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(40));
        src_mid.cancel();
    });
    let res_mid = run_locked_git_with_stdin_cancellable(sleep_cmd, None, 64, &tok_mid);
    handle.join().expect("cancel thread");
    assert!(matches!(res_mid, Err(TigError::Cancelled)));
}

#[test]
fn test_sha256_tree_dag_parser_and_bounds() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("sha256_repo");
    init_repo(&repo, &["--object-format=sha256"]);
    let git_dir = repo.join(".git");
    let obj_dirs =
        verify_objects_and_alternates_nonblocking(&git_dir, &git_dir).expect("verify objects");

    // Empty root list succeeds without spawning.
    verify_sha256_trees_dag_bounded_nonblocking(&git_dir, &git_dir, &obj_dirs, &[], true)
        .expect("empty roots");

    // Pre-cancelled token aborts via `with_cancel`.
    let (src, tok) = CancellationToken::new();
    src.cancel();
    let head_tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);
    let cancel_res = verify_sha256_trees_dag_bounded_nonblocking_with_cancel(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[head_tree.as_str()],
        true,
        &tok,
    );
    assert!(matches!(cancel_res, Err(TigError::Cancelled)));

    // Uppercase `SHA256_EMPTY_TREE_HEX` root shortcut + duplicate root memo hit.
    let upper_empty = SHA256_EMPTY_TREE_HEX.to_ascii_uppercase();
    verify_sha256_trees_dag_bounded_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[upper_empty.as_str(), upper_empty.as_str()],
        true,
    )
    .expect("empty sha256 tree shortcut");

    // Missing root: strict vs permissive, and non-tree blob root.
    let missing_hex = "99".repeat(32);
    assert!(matches!(
        verify_sha256_trees_dag_bounded_nonblocking(
            &git_dir,
            &git_dir,
            &obj_dirs,
            &[missing_hex.as_str()],
            true,
        ),
        Err(TigError::Security(ref m)) if m.contains("missing in ODB")
    ));
    verify_sha256_trees_dag_bounded_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[missing_hex.as_str()],
        false,
    )
    .expect("missing root ignored when not required");
    let blob_hex = run_git(&repo, &["rev-parse", "HEAD:a.txt"]);
    verify_sha256_trees_dag_bounded_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[blob_hex.as_str()],
        true,
    )
    .expect("blob root ignored");

    // Tree with `SHA256_EMPTY_TREE_HEX` child entry.
    let empty_tree_oid =
        gix::ObjectId::from_hex(SHA256_EMPTY_TREE_HEX.as_bytes()).expect("empty sha256 oid");
    let mut with_empty_child = b"40000 empty\0".to_vec();
    with_empty_child.extend_from_slice(empty_tree_oid.as_bytes());
    let with_empty_hex = run_git_stdin(
        &repo,
        &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &with_empty_child,
    );
    verify_sha256_trees_dag_bounded_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[with_empty_hex.as_str()],
        true,
    )
    .expect("empty child tree");

    // Oversized SHA-256 tree header via truncated loose zlib object.
    let over_hex = "88".repeat(32);
    write_loose_object_bytes(
        &git_dir.join("objects"),
        &over_hex,
        &encode_truncated_zlib_header(b"tree 1073741824\0x"),
    );
    assert!(matches!(
        verify_sha256_trees_dag_bounded_nonblocking(
            &git_dir,
            &git_dir,
            &obj_dirs,
            &[over_hex.as_str()],
            true,
        ),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));

    // Malformed raw SHA-256 tree payloads.
    let z32 = [0x11u8; 32];
    let make_entry = |mode: &[u8], name: &[u8], oid: &[u8]| -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(mode);
        v.push(b' ');
        v.extend_from_slice(name);
        v.push(0);
        v.extend_from_slice(oid);
        v
    };
    let mut unsorted = make_entry(b"100644", b"b", &z32);
    unsorted.extend_from_slice(&make_entry(b"100644", b"a", &z32));
    let mut dup_same = make_entry(b"100644", b"a", &z32);
    dup_same.extend_from_slice(&make_entry(b"100644", b"a", &z32));
    let mut dup_file_dir = make_entry(b"100644", b"foo", &z32);
    dup_file_dir.extend_from_slice(&make_entry(b"40000", b"foo", &z32));

    let malformed_cases: Vec<(Vec<u8>, &str)> = vec![
        (b"100644nospace".to_vec(), "malformed entry"),
        (make_entry(b"100999", b"a", &z32), "invalid mode"),
        (make_entry(b"01000644", b"a", &z32), "invalid mode"),
        (make_entry(b"", b"a", &z32), "invalid mode"),
        (b"100644 nonul".to_vec(), "truncated entry"),
        (make_entry(b"100644", b"", &z32), "invalid filename"),
        (make_entry(b"100644", b"a/b", &z32), "invalid filename"),
        (make_entry(b"100644", b".", &z32), "invalid filename"),
        (make_entry(b"100644", b"..", &z32), "invalid filename"),
        (
            make_entry(b"100644", b"short", &[0x11u8; 16]),
            "truncated OID",
        ),
        (unsorted, "unsorted or duplicate"),
        (dup_same, "unsorted or duplicate"),
        (dup_file_dir, "duplicate entry filename"),
    ];
    for (raw, needle) in malformed_cases {
        let bad_hex = run_git_stdin(
            &repo,
            &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
            &raw,
        );
        let res = verify_sha256_trees_dag_bounded_nonblocking(
            &git_dir,
            &git_dir,
            &obj_dirs,
            &[bad_hex.as_str()],
            true,
        );
        match res {
            Err(TigError::Security(msg)) => {
                assert!(msg.contains(needle), "expected `{needle}` in `{msg}`");
            }
            other => panic!("expected Security `{needle}`, got {other:?}"),
        }
    }

    // Diamond memo hit and `max_gitlinks` cap enforcement (leaf and memoized merge).
    let mut leaf_raw = make_entry(b"160000", b"g1", &[0x21u8; 32]);
    leaf_raw.extend_from_slice(&make_entry(b"160000", b"g2", &[0x22u8; 32]));
    let leaf_hex = run_git_stdin(
        &repo,
        &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &leaf_raw,
    );
    let leaf_oid = gix::ObjectId::from_hex(leaf_hex.as_bytes()).expect("leaf oid");
    let mut parent_raw = make_entry(b"40000", b"d1", leaf_oid.as_bytes());
    parent_raw.extend_from_slice(&make_entry(b"40000", b"d2", leaf_oid.as_bytes()));
    let parent_hex = run_git_stdin(
        &repo,
        &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &parent_raw,
    );
    assert!(matches!(
        verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
            &git_dir,
            &git_dir,
            &obj_dirs,
            &[leaf_hex.as_str()],
            true,
            1,
        ),
        Err(TigError::Security(ref m)) if m.contains("maximum safe gitlink count")
    ));
    assert!(matches!(
        verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
            &git_dir,
            &git_dir,
            &obj_dirs,
            &[parent_hex.as_str()],
            true,
            3,
        ),
        Err(TigError::Security(ref m)) if m.contains("maximum safe gitlink count")
    ));
    let collected_map = verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[parent_hex.as_str()],
        true,
        4,
    )
    .expect("diamond gitlinks within cap");
    let paths = collected_map.get(&parent_hex).expect("parent gitlinks");
    assert_eq!(paths.len(), 4);
    assert!(paths.contains(&b"d1/g1".to_vec()));
    assert!(paths.contains(&b"d2/g2".to_vec()));
}

#[test]
fn test_merge_head_and_sha256_and_sha1_blame_cli_history_validation() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `read_merge_head_hexes_nonblocking` matrix.
    let mh_dir = temp.path().join("mh");
    fs::create_dir_all(&mh_dir).expect("mkdir mh");
    assert!(
        read_merge_head_hexes_nonblocking(&mh_dir)
            .expect("missing")
            .is_empty()
    );

    let upper_40 = "AA".repeat(20);
    let upper_64 = "BB".repeat(32);
    fs::write(
        mh_dir.join("MERGE_HEAD"),
        format!("\n{upper_40} ignored\r\n{upper_64}\tbranch 'side'\n\n"),
    )
    .expect("write MERGE_HEAD");
    assert_eq!(
        read_merge_head_hexes_nonblocking(&mh_dir).expect("valid"),
        vec!["aa".repeat(20), "bb".repeat(32)]
    );

    fs::write(mh_dir.join("MERGE_HEAD"), b"\xff\xfe\n").expect("write non-utf8");
    assert!(matches!(
        read_merge_head_hexes_nonblocking(&mh_dir),
        Err(TigError::Security(ref m)) if m.contains("non-UTF-8")
    ));

    fs::write(mh_dir.join("MERGE_HEAD"), "deadbeef\n").expect("write short hex");
    assert!(matches!(
        read_merge_head_hexes_nonblocking(&mh_dir),
        Err(TigError::Security(ref m)) if m.contains("invalid object id")
    ));

    let many = (0u8..65).fold(String::new(), |mut acc, idx| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "{}", sha1_hex(idx));
        acc
    });
    fs::write(mh_dir.join("MERGE_HEAD"), many).expect("write 65 parents");
    assert!(matches!(
        read_merge_head_hexes_nonblocking(&mh_dir),
        Err(TigError::Security(ref m)) if m.contains("maximum safe parent count")
    ));

    #[cfg(unix)]
    {
        mkfifo(&mh_dir.join("MERGE_HEAD"));
        assert!(matches!(
            read_merge_head_hexes_nonblocking(&mh_dir),
            Err(TigError::Security(_))
        ));
    }

    // 2. Non-git directory and pre-cancelled token.
    let cancel = CancellationToken::none();
    let plain = temp.path().join("plain");
    fs::create_dir_all(&plain).expect("mkdir plain");
    verify_blame_cli_history_tree_dags_nonblocking(&plain, None, "a.txt", &cancel)
        .expect("non-git ok");
    let (src, tok) = CancellationToken::new();
    src.cancel();
    assert!(matches!(
        verify_blame_cli_history_tree_dags_nonblocking(&plain, None, "a.txt", &tok),
        Err(TigError::Cancelled)
    ));

    // 3. SHA-256 repo with bare-`\r` config forcing locked CLI fallback in both
    //    `verify_head_tree_dag_for_dir_nonblocking` and `verify_blame_cli_history_tree_dags_nonblocking`.
    let r256 = temp.path().join("sha256_blame");
    init_repo(&r256, &["--object-format=sha256"]);
    fs::create_dir_all(r256.join("sub")).expect("mkdir sub");
    fs::write(r256.join("sub/b.txt"), "v1\n").expect("write b.txt");
    run_git(&r256, &["add", "sub/b.txt"]);
    run_git(&r256, &["commit", "-m", "add sub/b.txt"]);
    run_git(&r256, &["checkout", "-b", "side"]);
    fs::write(r256.join("sub/b.txt"), "v2\n").expect("write b.txt v2");
    run_git(&r256, &["add", "sub/b.txt"]);
    run_git(&r256, &["commit", "-m", "side edit"]);
    let side_hex = run_git(&r256, &["rev-parse", "HEAD"]);
    run_git(&r256, &["checkout", "main"]);

    let mut cfg = fs::read(r256.join(".git/config")).expect("read config");
    cfg.extend_from_slice(b"\n[core]\r\tfilemode = true\n");
    fs::write(r256.join(".git/config"), cfg).expect("write bare-CR config");

    verify_head_tree_dag_for_dir_nonblocking(&r256, &cancel).expect("sha256 head tree dag");
    verify_blame_cli_history_tree_dags_nonblocking(&r256, None, "a.txt", &cancel)
        .expect("sha256 blame root");

    fs::write(r256.join(".git/MERGE_HEAD"), format!("{side_hex}\n")).expect("write MERGE_HEAD");
    verify_blame_cli_history_tree_dags_nonblocking(&r256.join("sub"), None, "b.txt", &cancel)
        .expect("sha256 blame subdir with valid MERGE_HEAD");

    // 40-hex SHA-1 OID in SHA-256 `MERGE_HEAD` fails closed.
    fs::write(
        r256.join(".git/MERGE_HEAD"),
        format!("{}\n", sha1_hex(0x42)),
    )
    .expect("write sha1 MERGE_HEAD");
    assert!(matches!(
        verify_blame_cli_history_tree_dags_nonblocking(&r256, None, "a.txt", &cancel),
        Err(TigError::Security(ref m)) if m.contains("invalid hash")
    ));
    fs::remove_file(r256.join(".git/MERGE_HEAD")).expect("rm MERGE_HEAD");

    // 4. SHA-1 repo with `MERGE_HEAD`, `shallow`, and non-commit `commit_oid`.
    let r1 = temp.path().join("sha1_blame");
    let c1_hex = init_repo(&r1, &[]);
    run_git(&r1, &["checkout", "-b", "side"]);
    fs::write(r1.join("a.txt"), "side\n").expect("write side a.txt");
    run_git(&r1, &["add", "a.txt"]);
    run_git(&r1, &["commit", "-m", "side"]);
    let s1_hex = run_git(&r1, &["rev-parse", "HEAD"]);
    run_git(&r1, &["checkout", "main"]);
    fs::write(r1.join(".git/MERGE_HEAD"), format!("{s1_hex}\n")).expect("write sha1 MERGE_HEAD");
    fs::write(r1.join(".git/shallow"), format!("{c1_hex}\n")).expect("write shallow");
    verify_blame_cli_history_tree_dags_nonblocking(&r1, None, "a.txt", &cancel)
        .expect("sha1 blame with MERGE_HEAD and shallow");

    let blob_oid = gix::ObjectId::from_hex(run_git(&r1, &["rev-parse", "HEAD:a.txt"]).as_bytes())
        .expect("blob oid");
    verify_blame_cli_history_tree_dags_nonblocking(&r1, Some(blob_oid), "a.txt", &cancel)
        .expect("non-commit oid ok");
}

#[test]
fn test_mock_odb_lookup_deleted_paths_peel_and_tree_diff() {
    let empty_dirs: &[PathBuf] = &[];
    let all_false = [false; 256];
    let all_true = [true; 256];
    let cancel = CancellationToken::none();
    let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);

    let mut odb = MockOdb::new();
    let blob_a = sha1_oid(0x01);
    let blob_b = sha1_oid(0x02);
    let blob_c = sha1_oid(0x03);
    odb.insert(blob_a, gix::objs::Kind::Blob, b"a".to_vec());
    odb.insert(blob_b, gix::objs::Kind::Blob, b"b".to_vec());
    odb.insert(blob_c, gix::objs::Kind::Blob, b"c".to_vec());

    let sub_lhs = sha1_oid(0x10);
    let sub_rhs = sha1_oid(0x11);
    let sub_del = sha1_oid(0x12);
    let sub_same = sha1_oid(0x13);
    odb.insert(
        sub_lhs,
        gix::objs::Kind::Tree,
        encode_tree(&[
            ("100644", "gone.txt", blob_a),
            ("100644", "keep.txt", blob_b),
        ]),
    );
    odb.insert(
        sub_rhs,
        gix::objs::Kind::Tree,
        encode_tree(&[
            ("100644", "keep.txt", blob_b),
            ("100644", "new.txt", blob_c),
        ]),
    );
    odb.insert(
        sub_del,
        gix::objs::Kind::Tree,
        encode_tree(&[("100644", "deep.txt", blob_a)]),
    );
    odb.insert(
        sub_same,
        gix::objs::Kind::Tree,
        encode_tree(&[("100644", "same.txt", blob_b)]),
    );

    let root_lhs = sha1_oid(0x20);
    let root_rhs = sha1_oid(0x21);
    odb.insert(
        root_lhs,
        gix::objs::Kind::Tree,
        encode_tree(&[
            ("40000", "del_dir", sub_del),
            ("100644", "drop_first", blob_a),
            ("40000", "same_dir", sub_same),
            ("40000", "sub", sub_lhs),
            ("100644", "swap", blob_a),
            ("40000", "swap_to_file", sub_del),
            ("100644", "tail_drop", blob_b),
        ]),
    );
    odb.insert(
        root_rhs,
        gix::objs::Kind::Tree,
        encode_tree(&[
            ("100644", "added_only", blob_c),
            ("40000", "same_dir", sub_same),
            ("40000", "sub", sub_rhs),
            ("40000", "swap", sub_same),
            ("100644", "swap_to_file", blob_b),
        ]),
    );

    let bad_tree = sha1_oid(0x30);
    odb.insert(bad_tree, gix::objs::Kind::Tree, b"malformed".to_vec());
    let over_tree = sha1_oid(0x31);
    odb.insert_with_header(
        over_tree,
        gix::objs::Kind::Tree,
        MAX_SINGLE_TREE_OBJECT_BYTES + 1,
        gix::objs::Kind::Tree,
        Vec::new(),
    );
    let mismatch_tree = sha1_oid(0x32);
    odb.insert_with_header(
        mismatch_tree,
        gix::objs::Kind::Tree,
        4,
        gix::objs::Kind::Blob,
        b"blob".to_vec(),
    );

    // 1. `lookup_path_in_tree_nonblocking`.
    assert_eq!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, root_lhs, b"")
            .expect("empty path"),
        None
    );
    let too_deep = vec!["a"; MAX_TREE_DAG_DEPTH + 1].join("/");
    assert_eq!(
        lookup_path_in_tree_nonblocking(
            &odb,
            empty_dirs,
            &all_false,
            root_lhs,
            too_deep.as_bytes(),
        )
        .expect("too deep"),
        None
    );
    assert_eq!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, sha1_oid(0xfe), b"a")
            .expect("missing root"),
        None
    );
    assert_eq!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, blob_a, b"a")
            .expect("blob root"),
        None
    );
    assert!(matches!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, over_tree, b"a"),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));
    assert_eq!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, mismatch_tree, b"a")
            .expect("kind mismatch"),
        None
    );
    assert!(matches!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, bad_tree, b"a"),
        Err(TigError::Security(ref m)) if m.contains("malformed entry")
    ));
    assert_eq!(
        lookup_path_in_tree_nonblocking(
            &odb,
            empty_dirs,
            &all_false,
            root_lhs,
            b"drop_first/child",
        )
        .expect("non-tree intermediate"),
        None
    );
    assert_eq!(
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_false, root_lhs, b"sub/nope")
            .expect("missing leaf"),
        None
    );
    let (mode, found_oid) =
        lookup_path_in_tree_nonblocking(&odb, empty_dirs, &all_true, root_lhs, b"sub/gone.txt")
            .expect("valid lookup")
            .expect("found");
    assert!(mode.is_blob());
    assert_eq!(found_oid, blob_a);

    // 2. `collect_deleted_blob_paths_bounded`.
    assert_eq!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, root_lhs, root_lhs, 32, &cancel)
            .expect("same"),
        Some(Vec::new())
    );
    assert_eq!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, empty_tree, root_rhs, 32, &cancel)
            .expect("empty lhs"),
        Some(Vec::new())
    );
    let (src, tok) = CancellationToken::new();
    src.cancel();
    assert!(matches!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, root_lhs, root_rhs, 32, &tok),
        Err(TigError::Cancelled)
    ));
    assert!(matches!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, over_tree, root_rhs, 32, &cancel),
        Err(TigError::Security(_))
    ));
    assert!(matches!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, bad_tree, root_rhs, 32, &cancel),
        Err(TigError::Security(_))
    ));
    assert_eq!(
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, root_lhs, root_rhs, 2, &cancel)
            .expect("over max_paths"),
        None
    );
    let mut deleted =
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, root_lhs, root_rhs, 32, &cancel)
            .expect("deleted paths")
            .expect("within cap");
    deleted.sort();
    assert_eq!(
        deleted,
        vec![
            b"del_dir/deep.txt".to_vec(),
            b"drop_first".to_vec(),
            b"sub/gone.txt".to_vec(),
            b"swap".to_vec(),
            b"swap_to_file/deep.txt".to_vec(),
            b"tail_drop".to_vec(),
        ]
    );
    let all_from_missing_rhs =
        collect_deleted_blob_paths_bounded(&odb, empty_dirs, sub_del, sha1_oid(0xfd), 8, &cancel)
            .expect("missing rhs")
            .expect("some");
    assert_eq!(all_from_missing_rhs, vec![b"deep.txt".to_vec()]);

    // 3. `peel_oid_to_commit_bounded_with_odb`.
    let commit_ok = sha1_oid(0x40);
    let commit_big = sha1_oid(0x41);
    let tag_ok = sha1_oid(0x42);
    let tag_big = sha1_oid(0x43);
    let tag_bad = sha1_oid(0x44);
    let tag_mismatch = sha1_oid(0x45);
    let tag_cycle = sha1_oid(0x46);
    let err_hdr = sha1_oid(0x47);
    let err_find = sha1_oid(0x48);
    odb.insert(commit_ok, gix::objs::Kind::Commit, b"tree 0000\n".to_vec());
    odb.insert_with_header(
        commit_big,
        gix::objs::Kind::Commit,
        SIXTEEN_MIB_PLUS_ONE,
        gix::objs::Kind::Commit,
        Vec::new(),
    );
    odb.insert(
        tag_ok,
        gix::objs::Kind::Tag,
        format!("object {}\ntype commit\ntag v1\n", sha1_hex(0x40)).into_bytes(),
    );
    odb.insert_with_header(
        tag_big,
        gix::objs::Kind::Tag,
        SIXTEEN_MIB_PLUS_ONE,
        gix::objs::Kind::Tag,
        Vec::new(),
    );
    odb.insert(tag_bad, gix::objs::Kind::Tag, b"not-a-tag".to_vec());
    odb.insert_with_header(
        tag_mismatch,
        gix::objs::Kind::Tag,
        4,
        gix::objs::Kind::Blob,
        b"blob".to_vec(),
    );
    odb.insert(
        tag_cycle,
        gix::objs::Kind::Tag,
        format!("object {}\ntype tag\ntag c\n", sha1_hex(0x46)).into_bytes(),
    );
    odb.insert(err_find, gix::objs::Kind::Tag, b"x".to_vec());
    odb.fail_header.insert(err_hdr);
    odb.fail_find.insert(err_find);

    for hop in 0u8..17 {
        let cur = sha1_oid(0x70 + hop);
        let nxt = sha1_hex(0x70 + hop + 1);
        odb.insert(
            cur,
            gix::objs::Kind::Tag,
            format!("object {nxt}\ntype tag\ntag d{hop}\n").into_bytes(),
        );
    }

    assert_eq!(
        peel_oid_to_commit_bounded_with_odb(&odb, empty_dirs, sha1_oid(0xfc)).expect("missing"),
        None
    );
    assert_eq!(
        peel_oid_to_commit_bounded_with_odb(&odb, empty_dirs, blob_a).expect("blob"),
        None
    );
    assert_eq!(
        peel_oid_to_commit_bounded_with_odb(&odb, empty_dirs, tag_mismatch).expect("mismatch"),
        None
    );
    assert_eq!(
        peel_oid_to_commit_bounded_with_odb(&odb, empty_dirs, tag_ok).expect("peel ok"),
        Some(commit_ok)
    );
    for (oid, needle) in [
        (err_hdr, "header could not be read"),
        (commit_big, "exceeds maximum safe size"),
        (tag_big, "exceeds maximum safe size"),
        (err_find, "could not be decoded"),
        (tag_bad, "is malformed"),
        (tag_cycle, "cycle"),
        (sha1_oid(0x70), "peel depth"),
    ] {
        let res = peel_oid_to_commit_bounded_with_odb(&odb, empty_dirs, oid);
        assert!(
            matches!(res, Err(TigError::Security(ref m)) if m.contains(needle)),
            "{needle}"
        );
    }

    // 4. `verify_tree_diff_dag_bounded_with_odb` header/find/cumulative-byte checks + fallback ODB.
    let mut memo = TreeDagMemo::new();
    let mut cum = 0u64;
    assert!(matches!(
        verify_tree_diff_dag_bounded_with_odb(
            &odb,
            None,
            None,
            None,
            Some(err_hdr),
            &mut memo,
            &mut cum,
            &cancel,
        ),
        Err(TigError::Security(_))
    ));
    let err_tree_find = sha1_oid(0x49);
    odb.insert(err_tree_find, gix::objs::Kind::Tree, Vec::new());
    odb.fail_find.insert(err_tree_find);
    assert!(matches!(
        verify_tree_diff_dag_bounded_with_odb(
            &odb,
            None,
            None,
            None,
            Some(err_tree_find),
            &mut memo,
            &mut cum,
            &cancel,
        ),
        Err(TigError::Security(_))
    ));
    verify_tree_diff_dag_bounded_with_odb(
        &odb,
        None,
        None,
        None,
        Some(blob_a),
        &mut memo,
        &mut cum,
        &cancel,
    )
    .expect("non-tree ok");
    verify_tree_diff_dag_bounded_with_odb(
        &odb,
        None,
        None,
        None,
        Some(mismatch_tree),
        &mut memo,
        &mut cum,
        &cancel,
    )
    .expect("kind mismatch ok");
    assert!(matches!(
        verify_tree_diff_dag_bounded_with_odb(
            &odb,
            None,
            None,
            None,
            Some(over_tree),
            &mut memo,
            &mut cum,
            &cancel,
        ),
        Err(TigError::Security(_))
    ));
    let chunk_60m = 60 * 1024 * 1024;
    let t_60m = sha1_oid(0x4a);
    odb.insert_with_header(
        t_60m,
        gix::objs::Kind::Tree,
        chunk_60m,
        gix::objs::Kind::Tree,
        Vec::new(),
    );
    let mut big_cum = 220 * 1024 * 1024;
    assert!(matches!(
        verify_tree_diff_dag_bounded_with_odb(
            &odb, None, None, None, Some(t_60m), &mut TreeDagMemo::new(), &mut big_cum, &cancel,
        ),
        Err(TigError::Security(ref m)) if m.contains("cumulative tree object bytes")
    ));

    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("odb_repo");
    init_repo(&repo, &[]);
    let _ = open_hardened_fallback_odb(&repo.join(".git/objects"), gix::hash::Kind::Sha1)
        .expect("open hardened fallback odb");
}
