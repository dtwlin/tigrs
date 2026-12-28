// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Coverage tests for `path_security::worktree_guard`: case-insensitive index directory/file
//! collision guards, `.git/modules` `lfs/` scanning, related git-dir validation, status
//! prerequisite checks (nested submodule depth and oversized `.gitmodules`), and locked nested
//! `HEAD` resolution.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use tempfile::TempDir;
use tigrs_core::error::TigError;

use super::super::{
    io_helpers::MAX_CONFIG_FILE_BYTES,
    refs_and_objects::verify_objects_and_alternates_nonblocking,
    worktree_guard::{
        resolve_nested_head_oid_locked, verify_index_icase_dir_collision_safe,
        verify_modules_dir_nonblocking, verify_related_git_dir_nonblocking,
        verify_status_prerequisites_nonblocking,
    },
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

fn init_empty_repo(dir: &Path, extra_init_args: &[&str]) {
    fs::create_dir_all(dir).expect("mkdir repo");
    let mut args = vec!["init", "--initial-branch=main"];
    args.extend_from_slice(extra_init_args);
    run_git(dir, &args);
    run_git(dir, &["config", "user.name", "Alice Developer"]);
    run_git(dir, &["config", "user.email", "alice@example.com"]);
}

fn init_repo(dir: &Path, extra_init_args: &[&str]) -> String {
    init_empty_repo(dir, extra_init_args);
    fs::write(dir.join("a.txt"), "hello\n").expect("write a.txt");
    run_git(dir, &["add", "a.txt"]);
    run_git(dir, &["commit", "-m", "initial commit"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn open_isolated(path: &Path) -> gix::Repository {
    gix::open_opts(path, crate::discovery::isolated_hardened_open_options()).expect("open repo")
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
        fs::remove_file(path).expect("remove existing path before mkfifo");
    }
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("spawn mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
fn symlink(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).expect("mkdir symlink parent");
    }
    if dst.symlink_metadata().is_ok() {
        fs::remove_file(dst).expect("remove existing path before symlink");
    }
    std::os::unix::fs::symlink(src, dst).expect("create symlink");
}

fn sha1_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(20)
}

#[test]
fn test_verify_index_icase_dir_collision_safe_matrix() {
    let temp = TempDir::new().expect("tempdir");
    let repo_dir = temp.path().join("icase_repo");
    init_repo(&repo_dir, &[]);
    let blob = run_git(&repo_dir, &["rev-parse", "HEAD:a.txt"]);
    let commit = sha1_hex(0x11);

    // Stage-0 `160000 Sub` + `100644 sub`: allowed when `core.ignoreCase = false`, blocked when `true`.
    run_git(&repo_dir, &["read-tree", "--empty"]);
    run_git_stdin(
        &repo_dir,
        &["update-index", "--index-info"],
        format!("160000 {commit} 0\tSub\n100644 {blob} 0\tsub\n").as_bytes(),
    );
    run_git(&repo_dir, &["config", "core.ignoreCase", "false"]);
    let repo_off = open_isolated(&repo_dir);
    let idx_off = repo_off.open_index().expect("open index");
    verify_index_icase_dir_collision_safe(&repo_off, &idx_off).expect("ignoreCase=false ok");

    run_git(&repo_dir, &["config", "core.ignoreCase", "true"]);
    let repo_on = open_isolated(&repo_dir);
    let idx_on = repo_on.open_index().expect("open index");
    assert!(matches!(
        verify_index_icase_dir_collision_safe(&repo_on, &idx_on),
        Err(TigError::Security(_))
    ));

    // Nested `dir/Sub` + `dir/sub` is not top-level and remains allowed.
    run_git(&repo_dir, &["read-tree", "--empty"]);
    run_git_stdin(
        &repo_dir,
        &["update-index", "--index-info"],
        format!("160000 {commit} 0\tdir/Sub\n100644 {blob} 0\tdir/sub\n").as_bytes(),
    );
    let idx_nested = repo_on.open_index().expect("open nested index");
    verify_index_icase_dir_collision_safe(&repo_on, &idx_nested).expect("nested ok");

    // Unmerged stage-2 `160000 Mod` + stage-3 `100644 mod` returns `TigError::Git` (CLI fallback).
    run_git(&repo_dir, &["read-tree", "--empty"]);
    run_git_stdin(
        &repo_dir,
        &["update-index", "--index-info"],
        format!("160000 {commit} 2\tMod\n100644 {blob} 3\tmod\n").as_bytes(),
    );
    let idx_unmerged = repo_on.open_index().expect("open unmerged index");
    assert!(matches!(
        verify_index_icase_dir_collision_safe(&repo_on, &idx_unmerged),
        Err(TigError::Git(_))
    ));

    // Non-colliding top-level gitlink and file succeed.
    run_git(&repo_dir, &["read-tree", "--empty"]);
    run_git_stdin(
        &repo_dir,
        &["update-index", "--index-info"],
        format!("160000 {commit} 0\tSubA\n100644 {blob} 0\tfile_b\n").as_bytes(),
    );
    let idx_clean = repo_on.open_index().expect("open clean index");
    verify_index_icase_dir_collision_safe(&repo_on, &idx_clean).expect("non-colliding ok");
}

#[test]
fn test_verify_modules_dir_nonblocking_lfs_and_hidden_gitdir() {
    let temp = TempDir::new().expect("tempdir");
    let host_gd = temp.path().join("host.git");
    fs::create_dir_all(host_gd.join("modules")).expect("mkdir modules");

    let seed_sub = temp.path().join("seed_sub");
    init_repo(&seed_sub, &[]);
    let mod_sub = host_gd.join("modules/sub");
    fs::rename(seed_sub.join(".git"), &mod_sub).expect("move sub .git into modules");

    let lfs_blob = mod_sub.join("lfs/objects/aa/bb/blob");
    fs::create_dir_all(lfs_blob.parent().expect("lfs parent")).expect("mkdir lfs objects");
    fs::write(&lfs_blob, "payload").expect("write lfs blob");
    let large_lfs_blob = fs::File::create(mod_sub.join("lfs/objects/aa/bb/large_blob"))
        .expect("create sparse large lfs blob");
    large_lfs_blob
        .set_len(MAX_CONFIG_FILE_BYTES + 1)
        .expect("set sparse lfs length");
    drop(large_lfs_blob);
    verify_modules_dir_nonblocking(&host_gd, &host_gd).expect("valid lfs object ok");

    let hidden_mod = mod_sub.join("lfs/hidden_mod");
    fs::create_dir_all(hidden_mod.join("objects")).expect("mkdir hidden objects");
    fs::create_dir_all(hidden_mod.join("refs")).expect("mkdir hidden refs");
    fs::write(hidden_mod.join("HEAD"), "ref: refs/heads/main\n").expect("write hidden HEAD");
    fs::write(hidden_mod.join("config"), "[core]\n\tbare = true\n").expect("write hidden config");
    verify_modules_dir_nonblocking(&host_gd, &host_gd).expect("valid hidden gitdir ok");

    #[cfg(unix)]
    {
        let hidden_cfg = hidden_mod.join("config");
        mkfifo(&hidden_cfg);
        assert!(matches!(
            verify_modules_dir_nonblocking(&host_gd, &host_gd),
            Err(TigError::Security(_))
        ));
        fs::remove_file(&hidden_cfg).expect("rm fifo config");
        fs::write(&hidden_cfg, "[core]\n\tbare = true\n").expect("restore config");

        let trap = mod_sub.join("lfs/trap");
        symlink(Path::new("/dev/stdin"), &trap);
        assert!(matches!(
            verify_modules_dir_nonblocking(&host_gd, &host_gd),
            Err(TigError::Security(_))
        ));
        fs::remove_file(&trap).expect("rm trap");
    }

    // 10 nested dirs under `lfs/` exceed `ldepth > 8` even when `lfs/objects/` exists.
    let mut cur = mod_sub.join("lfs/deep");
    for idx in 0..10usize {
        cur = cur.join(format!("d{idx}"));
    }
    fs::create_dir_all(&cur).expect("mkdir deep lfs");
    let lfs_depth_res = verify_modules_dir_nonblocking(&host_gd, &host_gd);
    assert!(
        matches!(lfs_depth_res, Err(TigError::Security(ref m)) if m.contains("lfs directory exceeds maximum safe depth/count")),
        "expected lfs depth/count error, got {lfs_depth_res:?}"
    );

    // An `lfs/` directory containing Git ODB `objects/info/alternates` must still fall through
    // to full nested git-directory validation rather than entering the dedicated `lfs` probe.
    #[cfg(unix)]
    {
        let fake_host = temp.path().join("fake_lfs_host.git");
        let fake_mod = fake_host.join("modules/sub");
        let seed_fake = temp.path().join("seed_fake");
        init_repo(&seed_fake, &[]);
        fs::create_dir_all(fake_host.join("modules")).expect("mkdir fake modules");
        fs::rename(seed_fake.join(".git"), &fake_mod).expect("move fake .git");
        let alt = fake_mod.join("lfs/objects/info/alternates");
        fs::create_dir_all(alt.parent().expect("alternates parent")).expect("mkdir objects/info");
        fs::write(&alt, "/dev/stdin\n").expect("write magic alternates");
        assert!(matches!(
            verify_modules_dir_nonblocking(&fake_host, &fake_host),
            Err(TigError::Security(_))
        ));
    }
}

#[test]
fn test_verify_related_git_dir_status_prerequisites_and_nested_head() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `verify_related_git_dir_nonblocking`.
    #[cfg(unix)]
    assert!(matches!(
        verify_related_git_dir_nonblocking(Path::new("/dev/stdin"), None),
        Err(TigError::Security(_))
    ));

    let main_repo = temp.path().join("main_repo");
    init_repo(&main_repo, &[]);
    let linked_wt = temp.path().join("linked_wt");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            linked_wt.to_str().expect("utf8"),
        ],
    );
    let wt_gd = main_repo.join(".git/worktrees/linked_wt");
    fs::write(wt_gd.join("config.worktree"), "[core]\n\tfilemode = true\n")
        .expect("write config.worktree");
    verify_related_git_dir_nonblocking(&wt_gd, Some(&linked_wt)).expect("valid linked worktree ok");

    #[cfg(unix)]
    {
        let main_cfg = main_repo.join(".git/config");
        let saved_cfg = fs::read(&main_cfg).expect("read main config");
        mkfifo(&main_cfg);
        assert!(matches!(
            verify_related_git_dir_nonblocking(&wt_gd, Some(&linked_wt)),
            Err(TigError::Security(_))
        ));
        fs::remove_file(&main_cfg).expect("rm fifo main config");
        fs::write(&main_cfg, saved_cfg).expect("restore main config");

        let wt_gitignore = linked_wt.join(".gitignore");
        mkfifo(&wt_gitignore);
        assert!(matches!(
            verify_related_git_dir_nonblocking(&wt_gd, Some(&linked_wt)),
            Err(TigError::Security(_))
        ));
        fs::remove_file(&wt_gitignore).expect("rm fifo gitignore");

        let wt_commondir = wt_gd.join("commondir");
        let saved_cd = fs::read(&wt_commondir).expect("read commondir");
        mkfifo(&wt_commondir);
        assert!(matches!(
            verify_related_git_dir_nonblocking(&wt_gd, Some(&linked_wt)),
            Err(TigError::Security(_))
        ));
        fs::remove_file(&wt_commondir).expect("rm fifo commondir");
        fs::write(&wt_commondir, saved_cd).expect("restore commondir");
    }

    // 2. `verify_status_prerequisites_nonblocking`: nested 2-level OK, 10-level depth > 8 ERR.
    let chain_root = temp.path().join("chain_root");
    init_repo(&chain_root, &[]);
    let sub1 = chain_root.join("sub1");
    let sub1_head = init_repo(&sub1, &[]);
    run_git(
        &chain_root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub1_head},sub1"),
        ],
    );
    let sub2 = sub1.join("sub2");
    let dummy_commit = sha1_hex(0x22);
    init_empty_repo(&sub2, &[]);
    run_git(
        &sub1,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{dummy_commit},sub2"),
        ],
    );
    let chain_repo = open_isolated(&chain_root);
    let chain_idx = chain_repo.open_index().expect("open chain index");
    let chain_obj =
        verify_objects_and_alternates_nonblocking(chain_repo.git_dir(), chain_repo.common_dir())
            .expect("chain obj dirs");
    verify_status_prerequisites_nonblocking(&chain_repo, &chain_idx, &chain_obj)
        .expect("2-level nested submodule ok");

    // Extend chain to 10 nested submodules (`sub1` depth 0 .. `sub10` depth 9 > 8).
    let mut parent = sub2;
    for level in 3..=10usize {
        let name = format!("sub{level}");
        let child = parent.join(&name);
        init_empty_repo(&child, &[]);
        run_git(
            &parent,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{dummy_commit},{name}"),
            ],
        );
        parent = child;
    }
    assert!(matches!(
        verify_status_prerequisites_nonblocking(&chain_repo, &chain_idx, &chain_obj),
        Err(TigError::Security(ref m)) if m.contains("depth/count")
    ));

    // Oversized `HEAD:.gitmodules` and oversized index-only `.gitmodules`.
    let gm_repo_dir = temp.path().join("gm_repo");
    init_repo(&gm_repo_dir, &[]);
    fs::write(gm_repo_dir.join(".gitmodules"), "[submodule \"x\"]\n").expect("write .gitmodules");
    run_git(&gm_repo_dir, &["add", ".gitmodules"]);
    run_git(&gm_repo_dir, &["commit", "-m", "add .gitmodules"]);
    let head_gm_oid = run_git(&gm_repo_dir, &["rev-parse", "HEAD:.gitmodules"]);
    let gm_gd = gm_repo_dir.join(".git");
    let saved_gm_obj = fs::read(
        gm_gd
            .join("objects")
            .join(&head_gm_oid[..2])
            .join(&head_gm_oid[2..]),
    )
    .expect("read loose gitmodules");
    write_loose_object_bytes(
        &gm_gd.join("objects"),
        &head_gm_oid,
        &encode_truncated_zlib_header(b"blob 9999999\0x"),
    );
    let gm_repo = open_isolated(&gm_repo_dir);
    let gm_idx = gm_repo.open_index().expect("open gm index");
    let gm_obj = verify_objects_and_alternates_nonblocking(&gm_gd, &gm_gd).expect("gm obj dirs");
    assert!(matches!(
        verify_status_prerequisites_nonblocking(&gm_repo, &gm_idx, &gm_obj),
        Err(TigError::Security(ref m)) if m.contains("HEAD:.gitmodules")
    ));
    write_loose_object_bytes(&gm_gd.join("objects"), &head_gm_oid, &saved_gm_obj);

    run_git(&gm_repo_dir, &["rm", "--cached", ".gitmodules"]);
    run_git(&gm_repo_dir, &["commit", "-m", "remove .gitmodules"]);
    let idx_gm_oid = run_git_stdin(
        &gm_repo_dir,
        &["hash-object", "-w", "--stdin"],
        b"[submodule \"y\"]\n",
    );
    run_git(
        &gm_repo_dir,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{idx_gm_oid},.gitmodules"),
        ],
    );
    write_loose_object_bytes(
        &gm_gd.join("objects"),
        &idx_gm_oid,
        &encode_truncated_zlib_header(b"blob 9999999\0x"),
    );
    let gm_repo2 = open_isolated(&gm_repo_dir);
    let gm_idx2 = gm_repo2.open_index().expect("open gm index 2");
    assert!(matches!(
        verify_status_prerequisites_nonblocking(&gm_repo2, &gm_idx2, &gm_obj),
        Err(TigError::Security(ref m)) if m.contains("index .gitmodules")
    ));

    // 3. `resolve_nested_head_oid_locked`: unborn, detached blob, annotated tag, SHA-256.
    let unborn = temp.path().join("nested_unborn");
    init_empty_repo(&unborn, &[]);
    assert!(matches!(
        resolve_nested_head_oid_locked(&unborn),
        Err(TigError::Git(_))
    ));

    let nested = temp.path().join("nested_sha1");
    let c1_hex = init_repo(&nested, &[]);
    let blob_hex = run_git(&nested, &["rev-parse", "HEAD:a.txt"]);
    run_git(&nested, &["tag", "-a", "v1", "-m", "release v1"]);
    let tag_hex = run_git(&nested, &["rev-parse", "v1"]);

    fs::write(nested.join(".git/HEAD"), format!("{blob_hex}\n")).expect("write blob HEAD");
    assert!(matches!(
        resolve_nested_head_oid_locked(&nested),
        Err(TigError::Git(_))
    ));

    fs::write(nested.join(".git/HEAD"), format!("{tag_hex}\n")).expect("write tag HEAD");
    assert_eq!(
        resolve_nested_head_oid_locked(&nested).expect("peel annotated tag"),
        c1_hex
    );

    let nested_256 = temp.path().join("nested_sha256");
    let c256_hex = init_repo(&nested_256, &["--object-format=sha256"]);
    assert_eq!(
        resolve_nested_head_oid_locked(&nested_256).expect("sha256 head"),
        c256_hex
    );
}
