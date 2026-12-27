// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Production maintenance regression tests for `tigrs-git::path_security` (`BUG-10`..`BUG-18`).

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tigrs_core::cancel::CancellationToken;
use tigrs_core::error::TigError;

use super::super::{
    command::{build_repo_config_sanitization, safe_git_command, safe_git_command_metadata_only},
    git_discovery::verify_discovery_metadata_nonblocking,
    index_guard::verify_git_index_and_shared_indexes_nonblocking,
    refs_and_objects::{
        resolve_head_commit_oid_nonblocking, verify_objects_and_alternates_nonblocking,
        verify_single_ref_spec_nonblocking,
    },
    tree_dag::{
        verify_head_tree_dag_for_dir_nonblocking,
        verify_sha256_trees_dag_and_collect_gitlinks_nonblocking,
    },
    worktree_guard::{resolve_nested_head_oid_locked, verify_nested_git_nonblocking},
};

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

fn write_raw_tree(dir: &Path, entries: &[(&str, &str, &str)]) -> String {
    let mut raw = Vec::new();
    for &(mode, name, hex_oid) in entries {
        raw.extend_from_slice(mode.as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(name.as_bytes());
        raw.push(0);
        let oid = gix::ObjectId::from_hex(hex_oid.as_bytes()).expect("hex oid");
        raw.extend_from_slice(oid.as_bytes());
    }
    run_git_stdin(dir, &["hash-object", "-w", "-t", "tree", "--stdin"], &raw)
}

/// Encodes a minimal truncated zlib stream (single non-final stored deflate block) so
/// `git cat-file --batch-check` parses the declared object header size without full inflation.
fn encode_truncated_zlib_header(header_and_prefix: &[u8]) -> Vec<u8> {
    let len = u16::try_from(header_and_prefix.len()).expect("short header prefix");
    let nlen = !len;
    let mut out = Vec::with_capacity(7 + header_and_prefix.len());
    out.extend_from_slice(&[0x78, 0x01]); // zlib header (deflate, 32K window)
    out.push(0x00); // BFINAL=0, BTYPE=00 (uncompressed stored block)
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

#[cfg(unix)]
fn unblock_fifo(path: &Path) {
    let p = path.to_path_buf();
    std::thread::spawn(move || {
        let _ = fs::OpenOptions::new().write(true).open(&p);
    });
    std::thread::sleep(Duration::from_millis(50));
}

#[cfg(unix)]
fn run_bounded_with_fifo<T, F>(
    fifo_path: &Path,
    timeout: Duration,
    f: F,
) -> std::result::Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(val) => Ok(val),
        Err(err) => {
            unblock_fifo(fifo_path);
            Err(format!("timed out ({err})"))
        }
    }
}

/// BUG-10: NUL-byte subsection truncation (`[include "path\0"]`) bypasses
/// `verify_config_includes_nonblocking`.
#[test]
fn bug_10_nul_subsection_truncation_config_include() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("sha256_nul_include");
    init_repo(&repo, &["--object-format=sha256"]);

    // Place the FIFO outside `.git/` so top-level `.git` metadata scans cannot mask the
    // `[include "path\0"]` parser bypass in `verify_config_includes_nonblocking`.
    #[cfg(unix)]
    mkfifo(&temp.path().join("trap_fifo"));

    let mut cfg = fs::read(repo.join(".git/config")).expect("read .git/config");
    cfg.extend_from_slice(b"\n[include \"path\x00\"]\n\tx = ../../trap_fifo\n");
    fs::write(repo.join(".git/config"), cfg).expect("write .git/config");

    let start = std::time::Instant::now();
    let res = verify_discovery_metadata_nonblocking(&repo);
    assert!(
        start.elapsed() < std::time::Duration::from_millis(500),
        "BUG-10: verify_discovery_metadata_nonblocking took {:?}",
        start.elapsed()
    );
    match res {
        Err(TigError::Security(msg)) => assert!(
            msg.contains("NUL"),
            "BUG-10: expected Security error mentioning NUL, got `{msg}`"
        ),
        other => panic!(
            "BUG-10: expected Err(TigError::Security) mentioning NUL for [include \"path\\0\"], got {other:?}"
        ),
    }
}

/// BUG-11: Missing `override_budget_exceeded` checks in `verify_nested_git_path_nonblocking`
/// and `resolve_nested_head_oid_locked`.
#[cfg(unix)]
#[test]
fn bug_11_nested_repo_override_budget_exceeded_bypass() {
    let temp = TempDir::new().expect("tempdir");
    let sub = temp.path().join("nested_sub");
    init_repo(&sub, &[]);

    // Place the FIFO outside `sub/.git/` so only config include scanning can discover it.
    let fifo = temp.path().join("trap_fifo");
    mkfifo(&fifo);

    let mut cfg = fs::read(sub.join(".git/config")).expect("read nested .git/config");
    cfg.push(b'\n');
    for i in 0..1_300usize {
        use std::fmt::Write as _;
        let mut hdr = String::new();
        let _ = writeln!(
            hdr,
            "[http \"https://u{i}.example.com/\"]\n\tsslVerify = true"
        );
        cfg.extend_from_slice(hdr.as_bytes());
    }
    cfg.extend_from_slice(b"[include]\n\tpath = ../../trap_fifo\n");
    fs::write(sub.join(".git/config"), cfg).expect("write oversized nested config");

    let t0 = Instant::now();
    let res_verify = verify_nested_git_nonblocking(&sub);
    assert!(
        matches!(res_verify, Err(TigError::Security(_))),
        "BUG-11: verify_nested_git_nonblocking must fail closed on override_budget_exceeded, got {res_verify:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "BUG-11: verify_nested_git_nonblocking took {:?}",
        t0.elapsed()
    );

    let sub_owned = sub.clone();
    let t1 = Instant::now();
    let res_head = run_bounded_with_fifo(&fifo, Duration::from_secs(2), move || {
        resolve_nested_head_oid_locked(&sub_owned).map_err(|e| format!("{e:?}"))
    });
    match res_head {
        Ok(Err(msg)) => assert!(
            msg.contains("Security"),
            "BUG-11: resolve_nested_head_oid_locked must return Security error, got {msg}"
        ),
        other => panic!(
            "BUG-11: resolve_nested_head_oid_locked must fail closed without spawning git on FIFO, got {other:?}"
        ),
    }
    assert!(
        t1.elapsed() < Duration::from_secs(1),
        "BUG-11: resolve_nested_head_oid_locked took {:?}",
        t1.elapsed()
    );
}

/// BUG-12: False-positive `TigError::Security` rejecting legitimate subdirectories containing
/// ordinary files named `HEAD` and `config`.
#[test]
fn bug_12_legitimate_subdir_with_head_and_config_false_positive() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("legit_repo");
    init_repo(&repo, &[]);

    let sub = repo.join("sub");
    fs::create_dir_all(&sub).expect("mkdir sub");
    fs::write(sub.join("HEAD"), "not a git head\n").expect("write sub/HEAD");
    fs::write(sub.join("config"), b"app\x00binary\n[ \"multi\nline\" ]\n")
        .expect("write sub/config");

    assert!(
        crate::discovery::discover_repository(Some(&sub)).is_ok(),
        "BUG-12: discover_repository must open enclosing repo cleanly from subdir containing HEAD + binary config"
    );
    assert!(
        safe_git_command(&sub).is_ok(),
        "BUG-12: safe_git_command must succeed from subdir containing HEAD + binary config"
    );
    assert!(
        safe_git_command_metadata_only(&sub).is_ok(),
        "BUG-12: safe_git_command_metadata_only must succeed from subdir containing HEAD + binary config"
    );

    // Non-regression security checks: hostile decoy dirs MUST still fail closed.
    #[cfg(unix)]
    {
        let decoy_commondir = temp.path().join("decoy_commondir");
        fs::create_dir_all(&decoy_commondir).expect("mkdir decoy_commondir");
        fs::write(decoy_commondir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        fs::write(decoy_commondir.join("commondir"), ".\n").expect("write commondir");
        mkfifo(&decoy_commondir.join("gitdir"));
        let res_decoy1 = verify_discovery_metadata_nonblocking(&decoy_commondir);
        assert!(
            matches!(res_decoy1, Err(TigError::Security(_))),
            "BUG-12 non-regression: decoy dir with HEAD + commondir + FIFO gitdir must fail closed, got {res_decoy1:?}"
        );

        let bare_decoy = temp.path().join("bare_decoy");
        fs::create_dir_all(bare_decoy.join("objects")).expect("mkdir objects");
        fs::create_dir_all(bare_decoy.join("refs")).expect("mkdir refs");
        fs::write(bare_decoy.join("HEAD"), "not a git head\n").expect("write garbage HEAD");
        mkfifo(&bare_decoy.join("config"));
        let res_decoy2 = verify_discovery_metadata_nonblocking(&bare_decoy);
        assert!(
            matches!(res_decoy2, Err(TigError::Security(_))),
            "BUG-12 non-regression: bare dir with objects/ + refs/ + FIFO config must fail closed, got {res_decoy2:?}"
        );
    }
}

/// BUG-13: `commondir` parser differential bypasses SHA-256 index guards (`gix` SIGSEGV/OOM)
/// and sparse-tree DAG bomb validation.
#[test]
fn bug_13_commondir_parser_differential_sha256_index_and_sparse_dag() {
    let temp = TempDir::new().expect("tempdir");

    // Vector A: SHA-256 linked worktree with trailing-space `commondir = "../.. \n"` and valid
    // SHA-256 V2 index containing 1 entry (`oid[20..22] = [0x0f, 0x00]`) + depth-300 TREE extension.
    let main_sha256 = temp.path().join("sha256_main");
    init_repo(&main_sha256, &["--object-format=sha256"]);
    let wt_dir = temp.path().join("sha256_wt");
    run_git(
        &main_sha256,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_dir.to_str().expect("utf8 wt path"),
        ],
    );
    let wt_git_dir = main_sha256.join(".git/worktrees/sha256_wt");
    assert!(
        wt_git_dir.is_dir(),
        "expected linked worktree gitdir at {}",
        wt_git_dir.display()
    );
    fs::write(wt_git_dir.join("commondir"), b"../.. \n").expect("write trailing-space commondir");

    // Craft a valid SHA-256 V2 index with 1 entry + depth-300 TREE extension:
    // - Under hash_len=32: entry 0 has fixed_len=74 + name "a" (1) + 5 NUL pads = 80 bytes -> hits TREE!
    // - Under erroneous hash_len=20: oid[20..22]=[0x0f, 0x00] is read as flags=0x0f00 (path_len=3840),
    //   which exceeds body.len() and skips the TREE extension completely!
    let mut tree_ext = Vec::new();
    for i in 0..300usize {
        let name = if i == 0 {
            String::new()
        } else {
            format!("d{i}")
        };
        tree_ext.extend_from_slice(name.as_bytes());
        tree_ext.push(0);
        tree_ext.extend_from_slice(b"-1 1\n");
    }
    tree_ext.extend_from_slice(b"leaf\0-1 0\n");

    let mut idx = Vec::new();
    idx.extend_from_slice(b"DIRC");
    idx.extend_from_slice(&2u32.to_be_bytes()); // version 2
    idx.extend_from_slice(&1u32.to_be_bytes()); // 1 entry
    // Entry 0: 40 bytes stat/mode (mode = 0o100644 at offset 24..28)
    let mut stat_hdr = [0u8; 40];
    stat_hdr[24..28].copy_from_slice(&0o100_644u32.to_be_bytes());
    idx.extend_from_slice(&stat_hdr);
    // 32-byte SHA-256 OID with bytes 20..22 = [0x0f, 0x00]
    let mut oid32 = [0x11u8; 32];
    oid32[20] = 0x0f;
    oid32[21] = 0x00;
    idx.extend_from_slice(&oid32);
    // 2-byte flags: name length = 1 ("a")
    idx.extend_from_slice(&1u16.to_be_bytes());
    // Name "a" + 5 NUL padding bytes (total entry = 74 + 1 + 5 = 80 bytes, multiple of 8)
    idx.extend_from_slice(b"a\0\0\0\0\0");
    // Depth-300 TREE extension
    idx.extend_from_slice(b"TREE");
    idx.extend_from_slice(&(tree_ext.len() as u32).to_be_bytes());
    idx.extend_from_slice(&tree_ext);
    // 32-byte SHA-256 checksum trailer
    idx.extend_from_slice(&[0x22u8; 32]);
    fs::write(wt_git_dir.join("index"), &idx).expect("write sha256 index");

    let res_a = verify_git_index_and_shared_indexes_nonblocking(&wt_git_dir);
    assert!(
        matches!(res_a, Err(TigError::Security(_))),
        "BUG-13 Vector A: SHA-256 linked worktree with `commondir = \"../.. \\n\"` must reject depth-300 TREE index, got {res_a:?}"
    );

    // Vector B: SHA-1 repo with 30-level exponential binary tree-DAG bomb in sparse-index `040000`
    // entry + `.git/commondir = ".\0junk\n"`.
    let repo_b = temp.path().join("sha1_nul_commondir_sparse_bomb");
    init_repo(&repo_b, &[]);
    let blob_oid = run_git_stdin(&repo_b, &["hash-object", "-w", "--stdin"], b"x\n");
    let mut bomb_tree = write_raw_tree(&repo_b, &[("100644", "f", &blob_oid)]);
    for _ in 0..30 {
        bomb_tree = write_raw_tree(
            &repo_b,
            &[("40000", "a", &bomb_tree), ("40000", "b", &bomb_tree)],
        );
    }
    run_git(
        &repo_b,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &repo_b,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{bomb_tree},bomb"),
        ],
    );
    fs::write(repo_b.join(".git/commondir"), b".\0junk\n").expect("write NUL commondir");

    let res_b = verify_git_index_and_shared_indexes_nonblocking(&repo_b.join(".git"));
    assert!(
        matches!(res_b, Err(TigError::Security(_))),
        "BUG-13 Vector B: `.git/commondir = \".\\0junk\\n\"` must not bypass sparse-index tree-DAG bomb validation, got {res_b:?}"
    );
}

/// BUG-14: ANSI-C octal `\000` escape in `objects/info/alternates` bypasses alternate validation.
#[test]
fn bug_14_alternates_ansi_c_octal_nul_escape_bypass() {
    let temp = TempDir::new().expect("tempdir");
    let alt = temp.path().join("alt");
    init_repo(&alt, &[]);
    #[cfg(unix)]
    mkfifo(&alt.join(".git/objects/info/packs"));

    let main_repo = temp.path().join("main");
    init_repo(&main_repo, &[]);
    fs::create_dir_all(main_repo.join(".git/objects/info")).expect("mkdir objects/info");
    fs::write(
        main_repo.join(".git/objects/info/alternates"),
        b"\"../../../alt/.git/objects\\000junk\"\n",
    )
    .expect("write alternates");

    let res =
        verify_objects_and_alternates_nonblocking(&main_repo.join(".git"), &main_repo.join(".git"));
    assert!(
        res.is_err(),
        "BUG-14: ANSI-C octal \\000 escape in objects/info/alternates must fail closed, got {res:?}"
    );
}

/// BUG-15: Missing `core.precomposeUnicode` handling in `resolve_head_raw_oid_nonblocking`
/// breaks legitimate macOS/NFC `packed-refs` and permits Linux NFD/NFC split-brain attacks.
#[test]
fn bug_15_precompose_unicode_head_resolution_and_split_brain() {
    let temp = TempDir::new().expect("tempdir");

    // Case 1: Legitimate macOS/NFC `packed-refs` with NFD symbolic `HEAD` under
    // `core.precomposeUnicode = true`.
    let repo1 = temp.path().join("precompose_packed_nfc");
    let c1_hex = init_repo(&repo1, &[]);
    let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).expect("c1 oid");
    run_git(&repo1, &["config", "core.precomposeUnicode", "true"]);
    let _ = fs::remove_file(repo1.join(".git/refs/heads/main"));
    let mut packed = Vec::new();
    packed.extend_from_slice(c1_hex.as_bytes());
    packed.extend_from_slice(b" refs/heads/caf\xc3\xa9\n"); // NFC "café"
    fs::write(repo1.join(".git/packed-refs"), &packed).expect("write packed-refs");
    fs::write(repo1.join(".git/HEAD"), b"ref: refs/heads/cafe\xcc\x81\n") // NFD "cafe\u{0301}"
        .expect("write NFD HEAD");

    let gix_repo1 = gix::open(&repo1).expect("open repo1 via gix");
    let obj_dirs1 =
        verify_objects_and_alternates_nonblocking(gix_repo1.git_dir(), gix_repo1.common_dir())
            .expect("verify objects 1");
    let res1 = resolve_head_commit_oid_nonblocking(&gix_repo1, &obj_dirs1);
    assert_eq!(
        res1.ok(),
        Some(Some(c1_oid)),
        "BUG-15 Case 1: core.precomposeUnicode=true must resolve NFD HEAD against NFC packed-refs"
    );

    // Case 2: Split-brain attack (distinct loose NFC vs loose NFD refs + empty packed-refs).
    // Gate on the host filesystem actually preserving distinct NFC and NFD directory entries
    // (normalization-insensitive macOS APFS/HFS+ merges them into one inode).
    let repo2 = temp.path().join("precompose_split_brain");
    let c1_hex2 = init_repo(&repo2, &[]);
    fs::write(repo2.join("a.txt"), "second commit\n").expect("write second");
    run_git(&repo2, &["add", "a.txt"]);
    run_git(&repo2, &["commit", "-m", "second"]);
    let c2_hex2 = run_git(&repo2, &["rev-parse", "HEAD"]);
    assert_ne!(c1_hex2, c2_hex2);
    run_git(&repo2, &["config", "core.precomposeUnicode", "true"]);
    fs::write(repo2.join(".git/packed-refs"), b"").expect("write empty packed-refs");

    let heads_dir = repo2.join(".git/refs/heads");
    let nfc_path = heads_dir.join("caf\u{00e9}");
    let nfd_path = heads_dir.join("cafe\u{0301}");
    fs::write(&nfc_path, format!("{c1_hex2}\n")).expect("write loose NFC ref");
    fs::write(&nfd_path, format!("{c2_hex2}\n")).expect("write loose NFD ref");

    let composed_contents = fs::read_to_string(&nfc_path).expect("read NFC ref");
    let decomposed_contents = fs::read_to_string(&nfd_path).expect("read NFD ref");
    if composed_contents.trim() != decomposed_contents.trim() {
        fs::write(repo2.join(".git/HEAD"), b"ref: refs/heads/cafe\xcc\x81\n")
            .expect("write NFD HEAD");
        let gix_repo2 = gix::open(&repo2).expect("open repo2 via gix");
        let obj_dirs2 =
            verify_objects_and_alternates_nonblocking(gix_repo2.git_dir(), gix_repo2.common_dir())
                .expect("verify objects 2");
        let res2 = resolve_head_commit_oid_nonblocking(&gix_repo2, &obj_dirs2);
        assert!(
            matches!(res2, Err(TigError::Security(_))),
            "BUG-15 Case 2: split-brain distinct loose NFC/NFD refs under precomposeUnicode=true must fail closed, got {res2:?}"
        );
    }
}

/// BUG-16: Wildcard refspec exemption of `objects/`, `modules/`, `lfs/` allows `@{u}`/`@{push}`
/// FIFO deadlock.
#[cfg(unix)]
#[test]
fn bug_16_wildcard_refspec_lfs_objects_fifo_deadlock() {
    let temp = TempDir::new().expect("tempdir");

    for (case_name, branch_name, fifo_rel) in [
        ("lfs_trap", "lfs/trap", ".git/lfs/trap"),
        ("objects_trap", "objects/trap", ".git/objects/trap"),
    ] {
        let repo = temp.path().join(case_name);
        init_repo(&repo, &[]);
        run_git(&repo, &["checkout", "-b", branch_name]);
        run_git(&repo, &["config", "remote.origin.fetch", "+refs/heads/*:*"]);
        run_git(
            &repo,
            &["config", &format!("branch.{branch_name}.remote"), "origin"],
        );
        run_git(
            &repo,
            &[
                "config",
                &format!("branch.{branch_name}.merge"),
                &format!("refs/heads/{branch_name}"),
            ],
        );
        mkfifo(&repo.join(fifo_rel));

        let git_dir = repo.join(".git");
        let res_u = verify_single_ref_spec_nonblocking(&git_dir, &git_dir, "@{u}");
        assert!(
            matches!(res_u, Err(TigError::Security(_))),
            "BUG-16 ({case_name}): verify_single_ref_spec_nonblocking(\"@{{u}}\") must reject FIFO `{fifo_rel}`, got {res_u:?}"
        );

        let named_spec = format!("{branch_name}@{{u}}");
        let res_named = verify_single_ref_spec_nonblocking(&git_dir, &git_dir, &named_spec);
        assert!(
            matches!(res_named, Err(TigError::Security(_))),
            "BUG-16 ({case_name}): verify_single_ref_spec_nonblocking(\"{named_spec}\") must reject FIFO `{fifo_rel}`, got {res_named:?}"
        );
    }
}

/// Helper running the BUG-17 oversized `HEAD` commit & `HEAD^{tree}` header assertions against
/// any repository configured to take the locked C Git CLI fallback (bare-`\r` or reftable).
fn assert_bug_17_oversized_head_and_tree(repo_commit: &Path, repo_tree: &Path, label: &str) {
    let cancel = CancellationToken::none();

    // Case A: Truncated loose commit declaring `commit 1073741824\0...` (1 GiB).
    let fake_commit_zlib = encode_truncated_zlib_header(b"commit 1073741824\0tree ");
    if repo_commit.join(".git/reftable").is_dir() {
        // Reftable's `git update-ref` validates the target object, so overwrite the existing
        // loose commit object that `HEAD` already points to in the reftable.
        let head_hex = run_git(repo_commit, &["rev-parse", "HEAD"]);
        write_loose_object_bytes(
            &repo_commit.join(".git/objects"),
            &head_hex,
            &fake_commit_zlib,
        );
    } else {
        let fake_commit_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        write_loose_object_bytes(
            &repo_commit.join(".git/objects"),
            fake_commit_hex,
            &fake_commit_zlib,
        );
        fs::write(
            repo_commit.join(".git/HEAD"),
            format!("{fake_commit_hex}\n"),
        )
        .expect("write detached HEAD");
    }

    let res_dag_a = verify_head_tree_dag_for_dir_nonblocking(repo_commit, &cancel);
    match res_dag_a {
        Err(TigError::Security(msg)) => assert!(
            msg.contains("exceeds maximum safe size"),
            "BUG-17 ({label} commit DAG): expected `exceeds maximum safe size`, got `{msg}`"
        ),
        other => panic!(
            "BUG-17 ({label} commit DAG): expected Err(TigError::Security) mentioning `exceeds maximum safe size`, got {other:?}"
        ),
    }
    let res_san_a = build_repo_config_sanitization(repo_commit);
    match res_san_a {
        Err(TigError::Security(msg)) => assert!(
            msg.contains("exceeds maximum safe size"),
            "BUG-17 ({label} commit sanitization): expected `exceeds maximum safe size`, got `{msg}`"
        ),
        other => panic!(
            "BUG-17 ({label} commit sanitization): expected Err(TigError::Security) mentioning `exceeds maximum safe size`, got {other:?}"
        ),
    }

    // Case B: Valid small commit pointing to a truncated loose tree declaring `tree 1073741824\0...`.
    let fake_tree_hex = "cccccccccccccccccccccccccccccccccccccccc";
    let fake_tree_zlib = encode_truncated_zlib_header(b"tree 1073741824\x00100644 a\0");
    write_loose_object_bytes(
        &repo_tree.join(".git/objects"),
        fake_tree_hex,
        &fake_tree_zlib,
    );
    let commit_payload = format!(
        "tree {fake_tree_hex}\nauthor Alice Developer <alice@example.com> 1700000000 +0000\ncommitter Alice Developer <alice@example.com> 1700000000 +0000\n\npoint to oversized tree\n"
    );
    let valid_commit_hex = run_git_stdin(
        repo_tree,
        &[
            "hash-object",
            "-w",
            "-t",
            "commit",
            "--stdin",
            "--literally",
        ],
        commit_payload.as_bytes(),
    );
    if repo_tree.join(".git/reftable").is_dir() {
        run_git(
            repo_tree,
            &["update-ref", "--no-deref", "HEAD", &valid_commit_hex],
        );
    } else {
        fs::write(repo_tree.join(".git/HEAD"), format!("{valid_commit_hex}\n"))
            .expect("write detached HEAD for tree case");
    }

    let res_dag_b = verify_head_tree_dag_for_dir_nonblocking(repo_tree, &cancel);
    match res_dag_b {
        Err(TigError::Security(msg)) => assert!(
            msg.contains("exceeds maximum safe size"),
            "BUG-17 ({label} tree DAG): expected `exceeds maximum safe size`, got `{msg}`"
        ),
        other => panic!(
            "BUG-17 ({label} tree DAG): expected Err(TigError::Security) mentioning `exceeds maximum safe size`, got {other:?}"
        ),
    }
    let res_san_b = build_repo_config_sanitization(repo_tree);
    match res_san_b {
        Err(TigError::Security(msg)) => assert!(
            msg.contains("exceeds maximum safe size"),
            "BUG-17 ({label} tree sanitization): expected `exceeds maximum safe size`, got `{msg}`"
        ),
        other => panic!(
            "BUG-17 ({label} tree sanitization): expected Err(TigError::Security) mentioning `exceeds maximum safe size`, got {other:?}"
        ),
    }
}

/// BUG-17: Unbounded zlib-bomb decompression of `HEAD` commit & `HEAD^{tree}` before header-size
/// checks on bare-`\r` (all Git 2.32+) and reftable (Git 2.45+) repositories.
#[test]
fn bug_17_unbounded_head_commit_and_tree_decompression_reftable_and_bare_cr() {
    let temp = TempDir::new().expect("tempdir");

    // Unconditional portable test (Git 2.32+): files-backend with C-valid bare-`\r` config
    // forcing `gix::open_opts` to fail and routing through the locked C Git CLI fallback.
    let cr_commit = temp.path().join("bare_cr_commit");
    init_repo(&cr_commit, &[]);
    let mut cfg1 = fs::read(cr_commit.join(".git/config")).expect("read config");
    cfg1.extend_from_slice(b"\n[core]\r\tfilemode = true\n");
    fs::write(cr_commit.join(".git/config"), cfg1).expect("write bare-CR config");

    let cr_tree = temp.path().join("bare_cr_tree");
    init_repo(&cr_tree, &[]);
    let mut cfg2 = fs::read(cr_tree.join(".git/config")).expect("read config");
    cfg2.extend_from_slice(b"\n[core]\r\tfilemode = true\n");
    fs::write(cr_tree.join(".git/config"), cfg2).expect("write bare-CR config");

    assert_bug_17_oversized_head_and_tree(&cr_commit, &cr_tree, "bare-CR");

    // Conditional reftable variant (runs whenever host `git` supports `--ref-format=reftable`).
    let rt_probe = temp.path().join("reftable_probe");
    fs::create_dir_all(&rt_probe).expect("mkdir rt_probe");
    let probe_ok = git_cmd(&rt_probe)
        .args(["init", "-b", "main", "--ref-format=reftable"])
        .output()
        .is_ok_and(|o| o.status.success());
    if probe_ok {
        let rt_commit = temp.path().join("reftable_commit");
        init_repo(&rt_commit, &["--ref-format=reftable"]);
        let rt_tree = temp.path().join("reftable_tree");
        init_repo(&rt_tree, &["--ref-format=reftable"]);
        assert_bug_17_oversized_head_and_tree(&rt_commit, &rt_tree, "reftable");
    }
}

/// BUG-18: `verify_sha256_trees_dag_bounded_inner` misses non-canonical gitlink modes
/// (`160755`, `140000`).
#[test]
fn bug_18_sha256_non_canonical_gitlink_modes() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("sha256_noncanon_gitlink");
    init_repo(&repo, &["--object-format=sha256"]);

    let fake_oid_a = [0x11u8; 32];
    let fake_oid_b = [0x22u8; 32];
    let mut raw_tree = Vec::new();
    raw_tree.extend_from_slice(b"160755 sub_a\0");
    raw_tree.extend_from_slice(&fake_oid_a);
    raw_tree.extend_from_slice(b"140000 sub_b\0");
    raw_tree.extend_from_slice(&fake_oid_b);
    let tree_hex = run_git_stdin(
        &repo,
        &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &raw_tree,
    );

    let git_dir = repo.join(".git");
    let obj_dirs =
        verify_objects_and_alternates_nonblocking(&git_dir, &git_dir).expect("verify objects");
    let map = verify_sha256_trees_dag_and_collect_gitlinks_nonblocking(
        &git_dir,
        &git_dir,
        &obj_dirs,
        &[tree_hex.as_str()],
        true,
        128,
    )
    .expect("sha256 tree dag with non-canonical gitlinks");

    let collected = map.get(&tree_hex).cloned().unwrap_or_default();
    assert!(
        collected.contains(&b"sub_a".to_vec()),
        "BUG-18: non-canonical gitlink mode 160755 (`sub_a`) must be collected, got {collected:?}"
    );
    assert!(
        collected.contains(&b"sub_b".to_vec()),
        "BUG-18: non-canonical gitlink mode 140000 (`sub_b`) must be collected, got {collected:?}"
    );
}
