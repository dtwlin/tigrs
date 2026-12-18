// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Hardening regression tests covering rounds 27 through 31.

#[allow(unused_imports)]
use std::path::{Component, Path, PathBuf};
#[allow(unused_imports)]
use tigrs_core::error::{Result, TigError};

#[allow(unused_imports)]
use super::super::{
    MAX_GIT_CONFIG_OVERRIDES, command::*, config_scanner::*, git_discovery::*, index_guard::*,
    io_helpers::*, paths::*, refs_and_objects::*, submodule_probe::*, tree_dag::*,
    worktree_guard::*,
};

#[cfg(unix)]
#[test]
fn test_round27_p0_remotes_cycle_mailmap_grep_threads_and_tree_dag_bomb() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let mkfifo = |p: &Path| {
        let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
        assert!(status.success(), "mkfifo {} failed", p.display());
    };
    let init_repo = |dir: &Path, ref_fmt: &str| {
        std::fs::create_dir_all(dir).unwrap();
        run_git(
            dir,
            &[
                "init",
                &format!("--ref-format={ref_fmt}"),
                "--initial-branch=main",
            ],
        );
        std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(
            dir,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
    };
    let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
        let mut raw = Vec::new();
        for &(mode, name, hex_oid) in entries {
            raw.extend_from_slice(mode.as_bytes());
            raw.push(b' ');
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            let oid = gix::ObjectId::from_hex(hex_oid.as_bytes()).unwrap();
            raw.extend_from_slice(oid.as_bytes());
        }
        run_git_stdin(dir, &["hash-object", "-w", "-t", "tree", "--stdin"], &raw)
    };
    let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
        let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
        for _ in 0..levels {
            cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
        }
        (cur, blob_oid)
    };

    // 1. R27 P0-1: `.git/remotes/` symlink-cycle exponential BFS must not OOM or hang.
    let r1 = temp.path().join("r27_p0_1_remotes_cycle");
    init_repo(&r1, "files");
    let remotes_dir = r1.join(".git/remotes");
    std::fs::create_dir_all(&remotes_dir).unwrap();
    std::fs::write(
        remotes_dir.join("origin"),
        "URL: https://example.com/repo.git\nPull: refs/heads/main:refs/remotes/origin/main\n",
    )
    .unwrap();
    for i in 0..8 {
        std::os::unix::fs::symlink(".", remotes_dir.join(format!("s{i}"))).unwrap();
    }
    let t0 = std::time::Instant::now();
    let cancel = tigrs_core::CancellationToken::none();
    assert!(
        build_repo_config_sanitization(&r1).is_ok(),
        "R27 P0-1a: self-referential symlinks in .git/remotes/ must deduplicate cleanly"
    );
    assert!(
        crate::discovery::discover_repository(Some(&r1)).is_ok(),
        "R27 P0-1a: discover_repository must handle .git/remotes/ symlink cycle cleanly"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "R27 P0-1a: .git/remotes/ symlink cycle took {:?}",
        t0.elapsed()
    );
    // Real nested subdir with Pull: FIFO must still be caught.
    std::fs::create_dir_all(r1.join(".git/hooks")).unwrap();
    mkfifo(&r1.join(".git/hooks/r27_rem_fifo"));
    std::fs::create_dir_all(remotes_dir.join("sub")).unwrap();
    std::fs::write(
        remotes_dir.join("sub/evil"),
        "URL: https://example.com/repo.git\nPull: hooks/r27_rem_fifo:refs/remotes/origin/x\n",
    )
    .unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r1),
            Err(TigError::Security(_))
        ),
        "R27 P0-1b: nested .git/remotes/sub/evil Pull: FIFO must still fail closed"
    );
    std::fs::remove_dir_all(remotes_dir.join("sub")).unwrap();
    // >256 real distinct directories must hit directory cap.
    for i in 0..257 {
        std::fs::create_dir_all(remotes_dir.join(format!("d{i:03}"))).unwrap();
    }
    assert!(
        verify_legacy_remotes_dir_refspecs_nonblocking(
            &r1.join(".git"),
            &r1.join(".git"),
            &r1.join(".git"),
        )
        .is_err(),
        "R27 P0-1c: >256 real dirs in .git/remotes/ must hit MAX_LEGACY_REMOTE_DIRS cap"
    );

    // 2. R27 P0-2: Worktree `.mailmap` FIFO + PLAN_CACHE invalidation + `[mailmap] blob` FIFO.
    let r2 = temp.path().join("r27_p0_2_mailmap");
    init_repo(&r2, "files");
    let r2_head = gix::ObjectId::from_hex(run_git(&r2, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
    // Warm PLAN_CACHE on clean repo first.
    assert!(safe_git_command(&r2).is_ok());
    // Plant direct worktree `.mailmap` FIFO with zero config.
    mkfifo(&r2.join(".mailmap"));
    let t2 = std::time::Instant::now();
    assert!(
        matches!(safe_git_command(&r2), Err(TigError::Security(_))),
        "R27 P0-2a: safe_git_command must invalidate PLAN_CACHE and reject worktree .mailmap FIFO"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r2), Some(r2_head), "a.txt"),
            Err(TigError::Security(_))
        ),
        "R27 P0-2b: compute_blame_via_cli(Some(head)) must fail closed on worktree .mailmap FIFO"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r2), None, "a.txt"),
            Err(TigError::Security(_))
        ),
        "R27 P0-2c: compute_blame_via_cli(None) must fail closed on worktree .mailmap FIFO"
    );
    let eng_mm = crate::engine::GitEngine::open(Some(&r2)).expect("open .mailmap FIFO repo");
    assert!(
        matches!(eng_mm.load_status(&cancel), Err(TigError::Security(_))),
        "R27 P0-2d: load_status must fail closed on worktree .mailmap FIFO"
    );
    assert!(
        matches!(eng_mm.list_stashes(), Err(TigError::Security(_))),
        "R27 P0-2d: list_stashes must fail closed on worktree .mailmap FIFO"
    );
    assert!(
        t2.elapsed() < std::time::Duration::from_secs(2),
        "R27 P0-2: worktree .mailmap FIFO checks took {:?}",
        t2.elapsed()
    );
    // Remove worktree `.mailmap` FIFO and test `[mailmap] blob = hooks/mm_blob_fifo`.
    std::fs::remove_file(r2.join(".mailmap")).unwrap();
    std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
    mkfifo(&r2.join(".git/hooks/mm_blob_fifo"));
    let mut cfg2 = std::fs::read_to_string(r2.join(".git/config")).unwrap();
    cfg2.push_str("\n[mailmap]\n\tblob = hooks/mm_blob_fifo\n");
    std::fs::write(r2.join(".git/config"), cfg2).unwrap();
    let t2b = std::time::Instant::now();
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).expect("mailmap.blob neutralized");
    assert!(eng2.list_stashes().is_ok());
    assert!(eng2.read_reflog("HEAD").is_ok());
    assert!(crate::blame::compute_blame_via_cli(Some(&r2), Some(r2_head), "a.txt").is_ok());
    let log_g_out = safe_git_command(&r2)
        .unwrap()
        .args(["log", "-g", "-n", "1"])
        .output()
        .unwrap();
    assert!(
        log_g_out.status.success(),
        "R27 P0-2e: git log -g must succeed with neutralized mailmap.blob"
    );
    assert!(
        t2b.elapsed() < std::time::Duration::from_secs(2),
        "R27 P0-2e: neutralized mailmap.blob took {:?}",
        t2b.elapsed()
    );

    // 3. R27 P0-3: `[grep] threads = 100000000` must be neutralized to 1 thread (no OOM).
    let r3 = temp.path().join("r27_p0_3_grep_threads");
    init_repo(&r3, "files");
    let mut cfg3 = std::fs::read_to_string(r3.join(".git/config")).unwrap();
    cfg3.push_str("\n[grep]\n\tthreads = 100000000\n\tfallbackToNoIndex = true\n");
    std::fs::write(r3.join(".git/config"), cfg3).unwrap();
    let t3 = std::time::Instant::now();
    let matches = crate::grep::run_git_grep("hello", Some(&r3))
        .expect("R27 P0-3: run_git_grep must neutralize grep.threads=100000000");
    assert_eq!(matches.len(), 1);
    assert!(
        t3.elapsed() < std::time::Duration::from_secs(2),
        "R27 P0-3: run_git_grep took {:?}",
        t3.elapsed()
    );

    // 4. R27 P0-4: <5 KiB valid 28-level binary tree DAG bomb across status, diff, blame,
    //    reftable, corrupt-index fallback, and nested submodule.
    let r4 = temp.path().join("r27_p0_4_tree_bomb");
    init_repo(&r4, "files");
    let c0_hex = run_git(&r4, &["rev-parse", "HEAD"]);
    let (t27_hex, blob_hex) = build_binary_tree_bomb(&r4, 27);
    let c1_hex = run_git(&r4, &["commit-tree", &t27_hex, "-m", "root tree bomb"]);
    let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).unwrap();
    run_git(&r4, &["update-ref", "refs/heads/main", &c1_hex]);
    // Clear `.git/index` so index does NOT match `HEAD^{tree}`.
    let _ = std::fs::remove_file(r4.join(".git/index"));

    let t4a = std::time::Instant::now();
    let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open tree-bomb repo");
    assert!(
        matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
        "R27 P0-4a: load_status (gix) must fail closed on 28-level tree DAG bomb"
    );
    assert!(
        matches!(eng4.compute_commit_diff(c1_oid), Err(TigError::Security(_))),
        "R27 P0-4b: compute_commit_diff (root bomb) must fail closed on 28-level tree DAG bomb"
    );
    // Corrupt `.git/index` so `scan_status_gix` errors and exercises Tier-2 CLI fallback guard.
    std::fs::write(r4.join(".git/index"), b"DIRC\x00\x00\x00\x02CORRUPT").unwrap();
    assert!(
        matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
        "R27 P0-4c: load_status (corrupt-index CLI fallback) must fail closed on tree DAG bomb"
    );
    let _ = std::fs::remove_file(r4.join(".git/index"));
    assert!(
        t4a.elapsed() < std::time::Duration::from_secs(3),
        "R27 P0-4a-c took {:?}",
        t4a.elapsed()
    );

    // Child commit C2 on top of C0 adding `bomb: T_27` + new file `target.txt` (triggers
    // `tree_diff_with_rewrites` in `gix::blame::file`).
    let target_blob = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"hello world\n");
    let c2_tree = write_raw_tree(
        &r4,
        &[
            ("100644", "a.txt", &blob_hex),
            ("40000", "bomb", &t27_hex),
            ("100644", "target.txt", &target_blob),
        ],
    );
    let c2_hex = run_git(
        &r4,
        &[
            "commit-tree",
            &c2_tree,
            "-p",
            &c0_hex,
            "-m",
            "add bomb and target",
        ],
    );
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
    let t4d = std::time::Instant::now();
    assert!(
        matches!(eng4.compute_commit_diff(c2_oid), Err(TigError::Security(_))),
        "R27 P0-4d: compute_commit_diff (non-root added bomb) must fail closed"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng4.repository(),
                Some(&r4),
                c2_oid,
                "target.txt",
                &tigrs_core::CancellationToken::none(),
            ),
            Err(TigError::Security(_))
        ),
        "R27 P0-4e: compute_blame_cancellable must fail closed on tree DAG bomb without CLI fallback"
    );
    assert!(
        t4d.elapsed() < std::time::Duration::from_secs(5),
        "R27 P0-4d-e took {:?}",
        t4d.elapsed()
    );
    // Eviction bypass test: 305 distinct dummy trees before `zzz_a: T_26, zzz_b: T_26`.
    let (t26_hex, _) = build_binary_tree_bomb(&r4, 26);
    let mut wrap_entries: Vec<(String, String, String)> = Vec::new();
    for i in 0..305 {
        let b = run_git_stdin(
            &r4,
            &["hash-object", "-w", "--stdin"],
            format!("dummy-{i}\n").as_bytes(),
        );
        let dt = write_raw_tree(&r4, &[("100644", "d", &b)]);
        wrap_entries.push(("40000".to_string(), format!("d_{i:03}"), dt));
    }
    wrap_entries.push(("100644".to_string(), "target2.txt".to_string(), target_blob));
    wrap_entries.push(("40000".to_string(), "zzz_a".to_string(), t26_hex.clone()));
    wrap_entries.push(("40000".to_string(), "zzz_b".to_string(), t26_hex));
    let wrap_refs: Vec<(&str, &str, &str)> = wrap_entries
        .iter()
        .map(|(m, n, o)| (m.as_str(), n.as_str(), o.as_str()))
        .collect();
    let c3_tree = write_raw_tree(&r4, &wrap_refs);
    let c3_hex = run_git(
        &r4,
        &[
            "commit-tree",
            &c3_tree,
            "-p",
            &c0_hex,
            "-m",
            "305 dummy dirs + bomb",
        ],
    );
    let c3_oid = gix::ObjectId::from_hex(c3_hex.as_bytes()).unwrap();
    let t4f = std::time::Instant::now();
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng4.repository(),
                Some(&r4),
                c3_oid,
                "target2.txt",
                &tigrs_core::CancellationToken::none(),
            ),
            Err(TigError::Security(_))
        ),
        "R27 P0-4f: blame tree-DAG guard must not be bypassed by 305 leading dummy dirs"
    );
    assert!(
        t4f.elapsed() < std::time::Duration::from_secs(5),
        "R27 P0-4f took {:?}",
        t4f.elapsed()
    );

    // Reftable repo with tree DAG bomb in HEAD (both blob-leaf and empty-tree DAG bombs).
    let r4_ref = temp.path().join("r27_p0_4_reftable");
    init_repo(&r4_ref, "reftable");
    let (rt_t27, _) = build_binary_tree_bomb(&r4_ref, 27);
    let rt_c1 = run_git(&r4_ref, &["commit-tree", &rt_t27, "-m", "reftable bomb"]);
    // Also build a 28-level empty-tree DAG bomb (produces 0 bytes of `ls-tree -r` output!).
    let mut empty_cur = run_git_stdin(
        &r4_ref,
        &["hash-object", "-w", "-t", "tree", "--stdin"],
        b"",
    );
    for _ in 0..27 {
        empty_cur = write_raw_tree(
            &r4_ref,
            &[("40000", "a", &empty_cur), ("40000", "b", &empty_cur)],
        );
    }
    let rt_empty_c = run_git(&r4_ref, &["commit-tree", &empty_cur, "-m", "empty bomb"]);
    // Open while clean, then point HEAD to blob-leaf and empty-tree DAG bombs.
    // `GitEngine::open` uses metadata-only ref resolution (parity with `files`-format repos) so it
    // opens promptly without expanding `HEAD^{tree}`, while full-scope `safe_git_command`,
    // `load_status`, and `compute_commit_diff` must all fail closed on both bombs.
    let eng_rt_clean = crate::engine::GitEngine::open(Some(&r4_ref)).expect("open clean rt");
    run_git(&r4_ref, &["update-ref", "refs/heads/main", &rt_c1]);
    let t4g = std::time::Instant::now();
    let eng_rt_bomb = crate::engine::GitEngine::open(Some(&r4_ref))
        .expect("open reftable repo with tree DAG bomb without expanding HEAD^{tree}");
    let rt_c1_oid = gix::ObjectId::from_hex(rt_c1.as_bytes()).unwrap();
    assert!(
        matches!(safe_git_command(&r4_ref), Err(TigError::Security(_))),
        "R27 P0-4g: full-scope safe_git_command on reftable repo must fail closed on tree DAG bomb"
    );
    assert!(
        matches!(
            eng_rt_clean.load_status(&cancel),
            Err(TigError::Security(_))
        ),
        "R27 P0-4g: load_status on reftable repo must fail closed on tree DAG bomb"
    );
    assert!(
        matches!(eng_rt_bomb.load_status(&cancel), Err(TigError::Security(_))),
        "R27 P0-4g: freshly opened reftable load_status must fail closed on tree DAG bomb"
    );
    assert!(
        matches!(
            eng_rt_bomb.compute_commit_diff(rt_c1_oid),
            Err(TigError::Security(_))
        ),
        "R27 P0-4g: reftable compute_commit_diff must fail closed on tree DAG bomb"
    );
    run_git(&r4_ref, &["update-ref", "refs/heads/main", &rt_empty_c]);
    let eng_rt_empty = crate::engine::GitEngine::open(Some(&r4_ref))
        .expect("open reftable repo with empty-tree DAG bomb without expanding HEAD^{tree}");
    assert!(
        matches!(safe_git_command(&r4_ref), Err(TigError::Security(_))),
        "R27 P0-4g: full-scope safe_git_command on reftable repo must fail closed on 28-level empty-tree DAG bomb"
    );
    assert!(
        matches!(
            eng_rt_empty.load_status(&cancel),
            Err(TigError::Security(_))
        ),
        "R27 P0-4g: reftable load_status must fail closed on 28-level empty-tree DAG bomb"
    );
    assert!(
        t4g.elapsed() < std::time::Duration::from_secs(2),
        "R27 P0-4g took {:?}",
        t4g.elapsed()
    );

    // Nested submodule with tree DAG bomb in its HEAD.
    let r4_parent = temp.path().join("r27_p0_4_sub_parent");
    init_repo(&r4_parent, "files");
    let sub_dir = r4_parent.join("submod");
    init_repo(&sub_dir, "files");
    let (sub_t27, _) = build_binary_tree_bomb(&sub_dir, 27);
    let sub_c1 = run_git(&sub_dir, &["commit-tree", &sub_t27, "-m", "sub bomb"]);
    run_git(&sub_dir, &["update-ref", "refs/heads/main", &sub_c1]);
    run_git(
        &r4_parent,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_c1},submod"),
        ],
    );
    let eng_parent = crate::engine::GitEngine::open(Some(&r4_parent)).expect("open parent");
    assert!(
        matches!(eng_parent.load_status(&cancel), Err(TigError::Security(_))),
        "R27 P0-4h: load_status must fail closed on nested submodule tree DAG bomb"
    );
}

#[cfg(unix)]
#[test]
fn test_round28_p0_malformed_tree_diff_head_blame_sparse_into_tree_renamelimit_and_modules_bfs() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let cancel = tigrs_core::CancellationToken::none();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let init_repo = |dir: &Path| {
        std::fs::create_dir_all(dir).unwrap();
        run_git(
            dir,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(
            dir,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
    };
    let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
        let mut raw = Vec::new();
        for &(mode, name, hex_oid) in entries {
            raw.extend_from_slice(mode.as_bytes());
            raw.push(b' ');
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            for pair in hex_oid.as_bytes().as_chunks::<2>().0 {
                let s = std::str::from_utf8(pair).unwrap();
                raw.push(u8::from_str_radix(s, 16).unwrap());
            }
        }
        run_git_stdin(
            dir,
            &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
            &raw,
        )
    };
    let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
        let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
        for _ in 0..levels {
            cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
        }
        (cur, blob_oid)
    };

    // 1. R28 P0-1: Trailing malformed entry after Entry 1 bomb must fail CLOSED (not Ok(None)).
    let r1 = temp.path().join("r28_p0_1_malformed_tree");
    init_repo(&r1);
    let (t27_r1, _) = build_binary_tree_bomb(&r1, 27);
    let mut malformed_raw = Vec::new();
    malformed_raw.extend_from_slice(b"40000 bomb\0");
    malformed_raw.extend_from_slice(
        gix::ObjectId::from_hex(t27_r1.as_bytes())
            .unwrap()
            .as_bytes(),
    );
    // Trailing truncated entry with no NUL/OID:
    malformed_raw.extend_from_slice(b"100644 z");
    let malformed_tree_hex = run_git_stdin(
        &r1,
        &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
        &malformed_raw,
    );
    let c_mal_hex = run_git(
        &r1,
        &["commit-tree", &malformed_tree_hex, "-m", "malformed"],
    );
    let c_mal_oid = gix::ObjectId::from_hex(c_mal_hex.as_bytes()).unwrap();
    run_git(&r1, &["update-ref", "refs/heads/main", &c_mal_hex]);
    let _ = std::fs::remove_file(r1.join(".git/index"));
    let t1 = std::time::Instant::now();
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).expect("open malformed tree repo");
    assert!(
        matches!(eng1.load_status(&cancel), Err(TigError::Security(_))),
        "R28 P0-1a: load_status must fail closed on tree bomb with trailing malformed entry"
    );
    assert!(
        matches!(
            eng1.compute_commit_diff(c_mal_oid),
            Err(TigError::Security(_))
        ),
        "R28 P0-1b: compute_commit_diff must fail closed on tree bomb with trailing malformed entry"
    );
    assert!(
        matches!(safe_git_command(&r1), Err(TigError::Security(_))),
        "R28 P0-1c: safe_git_command must fail closed on tree bomb with trailing malformed entry"
    );
    assert!(
        t1.elapsed() < std::time::Duration::from_secs(2),
        "R28 P0-1 took {:?}",
        t1.elapsed()
    );

    // 2. R28 P0-2: `compute_commit_diff` must use `for_each_to_obtain_tree_with_cache` and
    //    never inflate `HEAD^{tree}` when `.git/index` is missing.
    let r2 = temp.path().join("r28_p0_2_diff_head");
    init_repo(&r2);
    std::fs::write(r2.join("a.txt"), "hello world v2\n").unwrap();
    run_git(&r2, &["add", "a.txt"]);
    run_git(
        &r2,
        &[
            "-c",
            "user.name=Alice Developer",
            "-c",
            "user.email=alice@example.com",
            "commit",
            "-m",
            "second clean commit",
        ],
    );
    let clean_c1_oid =
        gix::ObjectId::from_hex(run_git(&r2, &["rev-parse", "HEAD"]).as_bytes()).unwrap();
    let (t27_r2, b_r2) = build_binary_tree_bomb(&r2, 27);
    let head_bomb_hex = run_git(&r2, &["commit-tree", &t27_r2, "-m", "head bomb"]);
    let note_child_tree = write_raw_tree(
        &r2,
        &[("40000", "bomb", &t27_r2), ("100644", "note.txt", &b_r2)],
    );
    let wrap_parent_tree = write_raw_tree(&r2, &[("40000", "bomb", &t27_r2)]);
    let wrap_parent_hex = run_git(&r2, &["commit-tree", &wrap_parent_tree, "-m", "wrap bomb"]);
    let note_child_hex = run_git(
        &r2,
        &[
            "commit-tree",
            &note_child_tree,
            "-p",
            &wrap_parent_hex,
            "-m",
            "add note alongside unchanged bomb",
        ],
    );
    let note_child_oid = gix::ObjectId::from_hex(note_child_hex.as_bytes()).unwrap();
    // Point HEAD at T_27 and remove `.git/index`!
    run_git(&r2, &["update-ref", "refs/heads/main", &head_bomb_hex]);
    let _ = std::fs::remove_file(r2.join(".git/index"));
    let t2 = std::time::Instant::now();
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).expect("open r2");
    assert!(
        eng2.compute_commit_diff(clean_c1_oid).is_ok(),
        "R28 P0-2a: diffing clean commit must not inflate indexless HEAD tree bomb"
    );
    assert!(
        eng2.compute_commit_diff(note_child_oid).is_ok(),
        "R28 P0-2b: diffing commit with unchanged bomb must not inflate HEAD tree bomb"
    );
    assert!(
        t2.elapsed() < std::time::Duration::from_secs(2),
        "R28 P0-2 took {:?}",
        t2.elapsed()
    );

    // 3. R28 P0-3: Blame non-repeated deep chain, commit-graph ancestor bomb, corrupt
    //    commit-graph, direct `compute_blame_via_cli` ancestor/rename/merge bombs.
    let r3 = temp.path().join("r28_p0_3_blame");
    init_repo(&r3);
    let r3_c0 = run_git(&r3, &["rev-parse", "HEAD"]);
    let b_line1 = run_git_stdin(&r3, &["hash-object", "-w", "--stdin"], b"line 1\n");
    let b_line2 = run_git_stdin(&r3, &["hash-object", "-w", "--stdin"], b"line 1\nline 2\n");
    // 3a: Non-repeated 270-level deep chain (depth > 256, zero repeated tree OIDs!).
    let long_dir = "d".repeat(120);
    let mut chain_cur = write_raw_tree(&r3, &[("100644", "leaf.txt", &b_line1)]);
    for idx in 0..270 {
        let dirname = format!("{long_dir}_{idx:03}");
        chain_cur = write_raw_tree(&r3, &[("40000", &dirname, &chain_cur)]);
    }
    let deep_tree = write_raw_tree(
        &r3,
        &[
            ("40000", "deep", &chain_cur),
            ("100644", "target_deep.txt", &b_line1),
        ],
    );
    let c_deep_hex = run_git(
        &r3,
        &[
            "commit-tree",
            &deep_tree,
            "-p",
            &r3_c0,
            "-m",
            "non-repeated deep chain",
        ],
    );
    let c_deep_oid = gix::ObjectId::from_hex(c_deep_hex.as_bytes()).unwrap();
    let eng3 = crate::engine::GitEngine::open(Some(&r3)).expect("open r3");
    let t3a = std::time::Instant::now();
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng3.repository(),
                Some(&r3),
                c_deep_oid,
                "target_deep.txt",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R28 P0-3a: blame must fail closed on non-repeated 270-level deep tree chain"
    );
    assert!(
        t3a.elapsed() < std::time::Duration::from_secs(2),
        "R28 P0-3a took {:?}",
        t3a.elapsed()
    );

    // 3b & 3c: Ancestor bomb + commit-graph + corrupt commit-graph + direct CLI + rename + merge.
    let (t27_r3, _) = build_binary_tree_bomb(&r3, 27);
    let t_c1 = write_raw_tree(
        &r3,
        &[("40000", "bomb", &t27_r3), ("100644", "old.txt", &b_line1)],
    );
    let c1_hex = run_git(
        &r3,
        &[
            "commit-tree",
            &t_c1,
            "-p",
            &r3_c0,
            "-m",
            "c1 adds bomb + old.txt",
        ],
    );
    let t_c2 = write_raw_tree(
        &r3,
        &[("40000", "bomb", &t27_r3), ("100644", "old.txt", &b_line2)],
    );
    let c2_hex = run_git(
        &r3,
        &[
            "commit-tree",
            &t_c2,
            "-p",
            &c1_hex,
            "-m",
            "c2 edits old.txt (bomb unchanged)",
        ],
    );
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).unwrap();
    let t_c2_ren = write_raw_tree(
        &r3,
        &[("40000", "bomb", &t27_r3), ("100644", "new.txt", &b_line2)],
    );
    let c2_ren_hex = run_git(
        &r3,
        &[
            "commit-tree",
            &t_c2_ren,
            "-p",
            &c1_hex,
            "-m",
            "c2 renames old.txt -> new.txt",
        ],
    );
    let c2_ren_oid = gix::ObjectId::from_hex(c2_ren_hex.as_bytes()).unwrap();
    // Merge commit: parent 1 has old.txt (modified), parent 2 lacks old.txt and has bomb.
    let merge_left_tree = write_raw_tree(&r3, &[("100644", "old.txt", &b_line1)]);
    let p1_hex = run_git(
        &r3,
        &["commit-tree", &merge_left_tree, "-p", &r3_c0, "-m", "p1"],
    );
    let merge_right_tree = write_raw_tree(&r3, &[("40000", "bomb", &t27_r3)]);
    let p2_hex = run_git(
        &r3,
        &["commit-tree", &merge_right_tree, "-p", &r3_c0, "-m", "p2"],
    );
    let t_merge = write_raw_tree(&r3, &[("100644", "old.txt", &b_line2)]);
    let c_merge_hex = run_git(
        &r3,
        &[
            "commit-tree",
            &t_merge,
            "-p",
            &p1_hex,
            "-p",
            &p2_hex,
            "-m",
            "merge",
        ],
    );
    let c_merge_oid = gix::ObjectId::from_hex(c_merge_hex.as_bytes()).unwrap();

    // Write a real commit-graph covering all these commits!
    run_git(&r3, &["update-ref", "refs/heads/cg_c2", &c2_hex]);
    run_git(&r3, &["update-ref", "refs/heads/cg_ren", &c2_ren_hex]);
    run_git(&r3, &["update-ref", "refs/heads/cg_merge", &c_merge_hex]);
    run_git(&r3, &["commit-graph", "write", "--reachable"]);
    let eng3_cg = crate::engine::GitEngine::open(Some(&r3)).expect("open r3 with cg");
    let t3b = std::time::Instant::now();
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng3_cg.repository(),
                Some(&r3),
                c2_oid,
                "old.txt",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R28 P0-3b: blame with commit-graph must catch ancestor tree bomb"
    );
    // Corrupt commit-graph (7 bytes) must NOT silently bypass into unguarded CLI!
    let cg_path = r3.join(".git/objects/info/commit-graph");
    let _ = std::fs::remove_file(&cg_path);
    std::fs::write(&cg_path, b"CGPH\x00\x00\x00").unwrap();
    let eng3_bad_cg = crate::engine::GitEngine::open(Some(&r3)).expect("open r3 bad cg");
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng3_bad_cg.repository(),
                Some(&r3),
                c2_oid,
                "old.txt",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R28 P0-3c1: corrupt commit-graph must stay guarded and catch ancestor bomb"
    );
    // Direct public `compute_blame_via_cli` on ancestor bomb, rename chain, and merge parent 2:
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r3), Some(c2_oid), "old.txt"),
            Err(TigError::Security(_))
        ),
        "R28 P0-3c2: direct compute_blame_via_cli must catch ancestor bomb"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r3), Some(c2_ren_oid), "new.txt"),
            Err(TigError::Security(_))
        ),
        "R28 P0-3c3: direct compute_blame_via_cli must follow rename and catch ancestor bomb"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r3), Some(c_merge_oid), "old.txt"),
            Err(TigError::Security(_))
        ),
        "R28 P0-3c4: direct compute_blame_via_cli must catch merge second-parent bomb"
    );
    assert!(
        t3b.elapsed() < std::time::Duration::from_secs(4),
        "R28 P0-3b-c took {:?}",
        t3b.elapsed()
    );

    // 4. R28 P0-4: 15-level binary DAG over 2,000-blob leaf (32,768 tree visits < 65,536,
    //    65.5M expanded blobs > 2M cap) in HEAD AND in sparse-index `040000`.
    let r4 = temp.path().join("r28_p0_4_blob_leaf_bomb");
    init_repo(&r4);
    let leaf_blob = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"z\n");
    let leaf_names: Vec<String> = (0..2_000).map(|i| format!("b_{i:04}")).collect();
    let leaf_entries: Vec<(&str, &str, &str)> = leaf_names
        .iter()
        .map(|n| ("100644", n.as_str(), leaf_blob.as_str()))
        .collect();
    let mut t15 = write_raw_tree(&r4, &leaf_entries);
    for _ in 0..15 {
        t15 = write_raw_tree(&r4, &[("40000", "a", &t15), ("40000", "b", &t15)]);
    }
    let c_t15 = run_git(
        &r4,
        &["commit-tree", &t15, "-m", "15-level 2000-blob leaf bomb"],
    );
    let r4_clean_head = run_git(&r4, &["rev-parse", "HEAD"]);
    run_git(&r4, &["update-ref", "refs/heads/main", &c_t15]);
    let t4 = std::time::Instant::now();
    assert!(
        matches!(safe_git_command(&r4), Err(TigError::Security(_))),
        "R28 P0-4a: safe_git_command must reject 15-level + 2k-blob bomb in HEAD"
    );
    assert!(
        matches!(
            crate::status::compute_status_section_diff_cancellable(
                &r4,
                crate::status::StatusSection::Staged,
                &[],
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R28 P0-4b: compute_status_section_diff(Staged) must reject HEAD blob-leaf bomb"
    );
    // Restore clean HEAD, open an engine before planting the sparse-index bomb (to test
    // post-open `load_status`), then put T_15 into a sparse-index `040000` entry!
    run_git(&r4, &["update-ref", "refs/heads/main", &r4_clean_head]);
    let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open clean r4");
    run_git(
        &r4,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r4,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{t15},sdir"),
        ],
    );
    assert!(
        matches!(safe_git_command(&r4), Err(TigError::Security(_))),
        "R28 P0-4c: safe_git_command must reject sparse-index 040000 blob-leaf bomb"
    );
    assert!(
        matches!(
            crate::engine::GitEngine::open(Some(&r4)),
            Err(TigError::Security(_))
        ),
        "R29 P0-2: GitEngine::open must immediately reject sparse-index 040000 bomb"
    );
    assert!(
        matches!(eng4.load_status(&cancel), Err(TigError::Security(_))),
        "R28 P0-4d: load_status must reject sparse-index 040000 blob-leaf bomb"
    );
    assert!(
        matches!(
            crate::grep::run_git_grep("hello", Some(&r4)),
            Err(TigError::Security(_))
        ),
        "R28 P0-4e: run_git_grep must reject sparse-index 040000 blob-leaf bomb"
    );
    assert!(
        t4.elapsed() < std::time::Duration::from_secs(4),
        "R28 P0-4 took {:?}",
        t4.elapsed()
    );

    // 5. R28 P0-5: `tree.rs` `.into_tree()` must return Err (never panic) when `40000` points
    //    at a blob OID.
    let r5 = temp.path().join("r28_p0_5_type_mismatch");
    init_repo(&r5);
    let b5 = run_git_stdin(&r5, &["hash-object", "-w", "--stdin"], b"not a tree\n");
    let bad_tree = write_raw_tree(&r5, &[("40000", "sub", &b5)]);
    let c5_hex = run_git(&r5, &["commit-tree", &bad_tree, "-m", "40000 blob"]);
    let c5_oid = gix::ObjectId::from_hex(c5_hex.as_bytes()).unwrap();
    let eng5 = crate::engine::GitEngine::open(Some(&r5)).expect("open r5");
    assert!(
        matches!(
            crate::tree::read_tree_at_path(eng5.repository(), c5_oid, "sub"),
            Err(TigError::Git(_))
        ),
        "R28 P0-5: read_tree_at_path must return Err (never panic) on 40000->blob mismatch"
    );

    // 6. R28 P0-6 & P1-1: `diff.renameLimit=0` / `status.renameLimit=0` / `checkout.workers=64`
    //    must be overridden in both `gix` and `safe_git_command`.
    let r6 = temp.path().join("r28_p0_6_rename_limit");
    init_repo(&r6);
    let mut cfg6 = std::fs::read_to_string(r6.join(".git/config")).unwrap();
    cfg6.push_str(
        "\n[diff]\n\trenameLimit = 0\n[status]\n\trenameLimit = 0\n[merge]\n\trenameLimit = 0\n[checkout]\n\tworkers = 64\n",
    );
    std::fs::write(r6.join(".git/config"), cfg6).unwrap();
    let (gix_r6, _) = crate::discovery::discover_repository(Some(&r6)).expect("discover r6");
    assert_eq!(
        gix_r6.config_snapshot().integer("diff.renameLimit"),
        Some(1000),
        "R28 P0-6a: gix must override untrusted diff.renameLimit=0 to 1000"
    );
    assert_eq!(
        gix_r6.config_snapshot().integer("status.renameLimit"),
        Some(1000),
        "R28 P0-6b: gix must override untrusted status.renameLimit=0 to 1000"
    );
    let plan6 = build_repo_config_sanitization(&r6).expect("sanitization r6");
    for (k, v) in [
        ("diff.renameLimit", "1000"),
        ("status.renameLimit", "1000"),
        ("merge.renameLimit", "1000"),
        ("checkout.workers", "1"),
    ] {
        assert!(
            plan6
                .env_config_pairs
                .iter()
                .any(|(ek, ev)| ek == k && ev == v),
            "R28 P0-6/P1-1: expected {k}={v} in GIT_CONFIG_COUNT overrides"
        );
    }

    // 7. R28 P0-7 & P2-1: `.git/modules/sub/refs/` self-referential symlink cycle BFS must
    //    deduplicate in O(N) without queue OOM, and `format_relative_date` must not overflow.
    let r7 = temp.path().join("r28_p0_7_modules_bfs");
    init_repo(&r7);
    let sub_mod = r7.join(".git/modules/sub");
    std::fs::create_dir_all(sub_mod.join("objects")).unwrap();
    std::fs::create_dir_all(sub_mod.join("refs/heads")).unwrap();
    std::fs::create_dir_all(sub_mod.join("logs")).unwrap();
    std::fs::write(sub_mod.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        sub_mod.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    for i in 0..256 {
        std::os::unix::fs::symlink(".", sub_mod.join("refs").join(format!("s{i:03}"))).unwrap();
        std::os::unix::fs::symlink(".", r7.join(".git/modules").join(format!("m{i:03}"))).unwrap();
    }
    let t7 = std::time::Instant::now();
    assert!(
        verify_modules_dir_nonblocking(&r7.join(".git"), &r7.join(".git")).is_ok(),
        "R28 P0-7a: verify_modules_dir_nonblocking must deduplicate symlink cycles cleanly"
    );
    assert!(
        build_repo_config_sanitization(&r7).is_ok(),
        "R28 P0-7b: build_repo_config_sanitization must deduplicate modules symlink cycles cleanly"
    );
    assert!(
        t7.elapsed() < std::time::Duration::from_secs(2),
        "R28 P0-7 took {:?}",
        t7.elapsed()
    );
    // P2-1 saturating_sub check:
    let _ = crate::types::format_relative_date(i64::MIN + 1, 100);
}

#[cfg(unix)]
#[test]
fn test_round29_p0_blame_sparse_hashlen_unsorted_midx_peel_modules_and_revlist() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let cancel = tigrs_core::CancellationToken::none();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let init_repo = |dir: &Path, extra_init: &[&str]| {
        std::fs::create_dir_all(dir).unwrap();
        let mut init_args = vec!["init", "--ref-format=files", "--initial-branch=main"];
        init_args.extend_from_slice(extra_init);
        run_git(dir, &init_args);
        std::fs::write(dir.join("a.txt"), "hello world\n").unwrap();
        run_git(dir, &["add", "a.txt"]);
        run_git(
            dir,
            &[
                "-c",
                "user.name=Alice Developer",
                "-c",
                "user.email=alice@example.com",
                "commit",
                "-m",
                "init",
            ],
        );
    };
    let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
        let mut raw = Vec::new();
        for &(mode, name, hex_oid) in entries {
            raw.extend_from_slice(mode.as_bytes());
            raw.push(b' ');
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            for pair in hex_oid.as_bytes().as_chunks::<2>().0 {
                let s = std::str::from_utf8(pair).unwrap();
                raw.push(u8::from_str_radix(s, 16).unwrap());
            }
        }
        run_git_stdin(
            dir,
            &["hash-object", "-w", "-t", "tree", "--stdin", "--literally"],
            &raw,
        )
    };
    let build_binary_tree_bomb = |dir: &Path, levels: usize| -> (String, String) {
        let blob_oid = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(dir, &[("100644", "f", &blob_oid)]);
        for _ in 0..levels {
            cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
        }
        (cur, blob_oid)
    };

    // 1. R29 P0-1a/b/c: CLI blame history guard covers 040000 dir in parent, worktree
    //    rename chain into ancestor history, and annotated tag OIDs.
    let r1 = temp.path().join("r29_p0_1_blame");
    init_repo(&r1, &[]);
    let (t27_r1, _) = build_binary_tree_bomb(&r1, 27);
    let b_content = run_git_stdin(&r1, &["hash-object", "-w", "--stdin"], b"line A\nline B\n");
    // 1a: Parent P has directory `foo/` (T_27!) + `old.txt`; child C replaces `foo/` with blob `foo`.
    let p_dir_tree = write_raw_tree(
        &r1,
        &[("40000", "foo", &t27_r1), ("100644", "old.txt", &b_content)],
    );
    let p_dir_c = run_git(
        &r1,
        &["commit-tree", &p_dir_tree, "-m", "parent with dir foo"],
    );
    let c_file_tree = write_raw_tree(&r1, &[("100644", "foo", &b_content)]);
    let c_file_c = run_git(
        &r1,
        &[
            "commit-tree",
            &c_file_tree,
            "-p",
            &p_dir_c,
            "-m",
            "replace dir foo with blob",
        ],
    );
    let c_file_oid = gix::ObjectId::from_hex(c_file_c.as_bytes()).unwrap();
    let t1 = std::time::Instant::now();
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r1), Some(c_file_oid), "foo"),
            Err(TigError::Security(_))
        ),
        "R29 P0-1a: compute_blame_via_cli must treat 040000 dir at cur_path in parent as rename/bomb"
    );
    // 1c: Annotated tag pointing to `c_file_c` while HEAD stays clean.
    let tag_body = format!(
        "object {c_file_c}\ntype commit\ntag v1\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nannotated tag\n"
    );
    let tag_hex = run_git_stdin(
        &r1,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        tag_body.as_bytes(),
    );
    let tag_oid = gix::ObjectId::from_hex(tag_hex.as_bytes()).unwrap();
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).expect("open r1");
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng1.repository(),
                Some(&r1),
                tag_oid,
                "foo",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R29 P0-1c: compute_blame_cancellable must peel annotated tag and reject bomb"
    );
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r1), Some(tag_oid), "foo"),
            Err(TigError::Security(_))
        ),
        "R29 P0-1c: compute_blame_via_cli must peel annotated tag and reject bomb"
    );
    assert!(
        t1.elapsed() < std::time::Duration::from_secs(3),
        "R29 P0-1a/1c took {:?}",
        t1.elapsed()
    );

    // 1b: Worktree blame (`commit_oid == None`) rename chain `P(old+bomb) -> C1(mid) -> C2(HEAD+unrelated)`
    //     with worktree `git mv mid.txt new.txt`.
    let r1b = temp.path().join("r29_p0_1b_wt_rename");
    init_repo(&r1b, &[]);
    let (t27_r1b, _) = build_binary_tree_bomb(&r1b, 27);
    let b_mid = run_git_stdin(
        &r1b,
        &["hash-object", "-w", "--stdin"],
        b"track me\nline 2\n",
    );
    let b_unrel = run_git_stdin(&r1b, &["hash-object", "-w", "--stdin"], b"unrelated\n");
    let t_p = write_raw_tree(
        &r1b,
        &[("40000", "bomb", &t27_r1b), ("100644", "old.txt", &b_mid)],
    );
    let c_p = run_git(&r1b, &["commit-tree", &t_p, "-m", "P with bomb"]);
    let t_c1 = write_raw_tree(&r1b, &[("100644", "mid.txt", &b_mid)]);
    let c_c1 = run_git(&r1b, &["commit-tree", &t_c1, "-p", &c_p, "-m", "C1 rename"]);
    let t_c2 = write_raw_tree(
        &r1b,
        &[
            ("100644", "mid.txt", &b_mid),
            ("100644", "unrelated.txt", &b_unrel),
        ],
    );
    let c_c2 = run_git(
        &r1b,
        &["commit-tree", &t_c2, "-p", &c_c1, "-m", "C2 clean head"],
    );
    run_git(&r1b, &["update-ref", "refs/heads/main", &c_c2]);
    run_git(&r1b, &["reset", "--hard", "HEAD"]);
    run_git(&r1b, &["mv", "mid.txt", "new.txt"]);
    let t1b = std::time::Instant::now();
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r1b), None, "new.txt"),
            Err(TigError::Security(_))
        ),
        "R29 P0-1b: worktree blame on renamed file must validate ancestor history"
    );
    assert!(
        t1b.elapsed() < std::time::Duration::from_secs(3),
        "R29 P0-1b took {:?}",
        t1b.elapsed()
    );

    // 2. R29 P0-2: SHA-256 repo AND bare-`\r` SHA-1 repo with sparse-index `040000` bomb
    //    and matching directory on disk must fail closed BEFORE C Git `ensure_full_index()`.
    let r2_sha256 = temp.path().join("r29_p0_2_sha256_sparse");
    init_repo(&r2_sha256, &["--object-format=sha256"]);
    let (t27_256, _) = build_binary_tree_bomb(&r2_sha256, 27);
    run_git(
        &r2_sha256,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r2_sha256,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{t27_256},sdir"),
        ],
    );
    std::fs::create_dir_all(r2_sha256.join("sdir")).unwrap();
    let t2 = std::time::Instant::now();
    assert!(
        matches!(
            verify_git_index_and_shared_indexes_nonblocking(&r2_sha256.join(".git")),
            Err(TigError::Security(_))
        ),
        "R29 P0-2a: SHA-256 sparse-index 040000 bomb must fail closed in pure-Rust index validator"
    );
    assert!(
        matches!(safe_git_command(&r2_sha256), Err(TigError::Security(_))),
        "R29 P0-2b: safe_git_command on SHA-256 sparse-index bomb must fail closed"
    );
    let r2_cr = temp.path().join("r29_p0_2_cr_sparse");
    init_repo(&r2_cr, &[]);
    let (t27_cr, _) = build_binary_tree_bomb(&r2_cr, 27);
    run_git(
        &r2_cr,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r2_cr,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{t27_cr},sdir"),
        ],
    );
    std::fs::create_dir_all(r2_cr.join("sdir")).unwrap();
    let mut cfg_cr = std::fs::read(r2_cr.join(".git/config")).unwrap();
    cfg_cr.extend_from_slice(b"\n[x]\r\ty = 1\n");
    std::fs::write(r2_cr.join(".git/config"), cfg_cr).unwrap();
    assert!(
        matches!(safe_git_command(&r2_cr), Err(TigError::Security(_))),
        "R29 P0-2c: bare-CR SHA-1 sparse-index 040000 bomb must fail closed before C Git"
    );
    assert!(
        t2.elapsed() < std::time::Duration::from_secs(3),
        "R29 P0-2 took {:?}",
        t2.elapsed()
    );

    // 3. R29 P0-3: Linked worktree stray `<git_dir>/config` and bare-`\r` comment cannot
    //    spoof `detect_git_dir_hash_len` to 32 and bypass `TREE` stack-overflow check.
    let r3_main = temp.path().join("r29_p0_3_main");
    let r3_wt = temp.path().join("r29_p0_3_wt");
    init_repo(&r3_main, &[]);
    run_git(
        &r3_main,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            r3_wt.to_str().unwrap(),
        ],
    );
    let wt_git_dir = r3_main.join(".git/worktrees/r29_p0_3_wt");
    // Plant stray SHA-256 config in linked worktree's git_dir (ignored by Git & gix!).
    std::fs::write(
        wt_git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
    )
    .unwrap();
    assert_eq!(
        detect_git_dir_hash_len(Some(&wt_git_dir)).unwrap(),
        20,
        "R29 P0-3a: linked worktree must use common_dir/config, ignoring stray git_dir/config"
    );
    // Bare-CR config with `# objectformat sha256` comment must also stay 20.
    let r3_comment = temp.path().join("r29_p0_3_comment");
    init_repo(&r3_comment, &[]);
    std::fs::write(
        r3_comment.join(".git/config"),
        b"[core]\r\trepositoryformatversion = 1\n# objectformat sha256\n",
    )
    .unwrap();
    assert_eq!(
        detect_git_dir_hash_len(Some(&r3_comment.join(".git"))).unwrap(),
        20,
        "R29 P0-3b: bare-CR config comment must not spoof SHA-256 hash_len"
    );
    // Inline `[section] key = val` + backslash continuation + bare `\r` must detect SHA-256 (32).
    assert!(
        detect_sha256_in_c_config_bytes(
            b"[core]\rbare = false\n[core] repositoryformatversion = 1\n[extensions] objectformat = \\\n\tsha256\n"
        ),
        "R29 P0-3c: inline bare-CR + continuation SHA-256 config must be detected"
    );
    // Bare-`\r` config `[include] path = <fifo>` must fail closed non-blockingly!
    #[cfg(unix)]
    {
        let r3_fifo_repo = temp.path().join("r29_p0_3_bare_cr_include_fifo");
        init_repo(&r3_fifo_repo, &[]);
        let fifo_path = r3_fifo_repo.join(".git/inc_fifo");
        let mk_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo");
        assert!(mk_status.success());
        std::fs::write(
            r3_fifo_repo.join(".git/config"),
            b"[core]\rbare = false\n[include]\n\tpath = inc_fifo\n",
        )
        .unwrap();
        let t_fifo = std::time::Instant::now();
        let res_fifo = verify_discovery_metadata_nonblocking(&r3_fifo_repo);
        assert!(
            res_fifo.is_err(),
            "bare-CR config [include] FIFO must fail closed in verify_discovery_metadata_nonblocking"
        );
        assert!(
            t_fifo.elapsed() < std::time::Duration::from_secs(3),
            "bare-CR [include] FIFO check took {:?}",
            t_fifo.elapsed()
        );
    }
    // Craft a 0-entry SHA-1 index with a depth-300 TREE extension in linked worktree.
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
    let mut idx_bytes = Vec::new();
    idx_bytes.extend_from_slice(b"DIRC");
    idx_bytes.extend_from_slice(&2u32.to_be_bytes());
    idx_bytes.extend_from_slice(&0u32.to_be_bytes());
    idx_bytes.extend_from_slice(b"TREE");
    idx_bytes.extend_from_slice(&(tree_ext.len() as u32).to_be_bytes());
    idx_bytes.extend_from_slice(&tree_ext);
    idx_bytes.extend_from_slice(&[0x11u8; 20]);
    std::fs::write(wt_git_dir.join("index"), &idx_bytes).unwrap();
    assert!(
        verify_index_binary_nonblocking(&wt_git_dir.join("index"), false).is_err(),
        "R29 P0-3c: linked worktree index TREE depth-300 must be rejected despite stray sha256 config"
    );

    // 4. R29 P0-4: Unsorted tree object must fail closed with Security (never unreachable! panic).
    let r4 = temp.path().join("r29_p0_4_unsorted_tree");
    init_repo(&r4, &[]);
    let mut b_lo = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"alpha 111\n");
    let mut b_hi = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"omega 999\n");
    if b_lo > b_hi {
        std::mem::swap(&mut b_lo, &mut b_hi);
    }
    let b_z = run_git_stdin(&r4, &["hash-object", "-w", "--stdin"], b"z-content\n");
    let parent_tree_r4 = write_raw_tree(&r4, &[("100644", "a", &b_lo), ("100644", "z", &b_z)]);
    let parent_commit_r4 = run_git(
        &r4,
        &["commit-tree", &parent_tree_r4, "-m", "sorted parent"],
    );
    // Deliberately UNSORTED child tree: "z" before "a"!
    let child_tree_r4 = write_raw_tree(&r4, &[("100644", "z", &b_z), ("100644", "a", &b_hi)]);
    let child_commit_r4 = run_git(
        &r4,
        &[
            "commit-tree",
            &child_tree_r4,
            "-p",
            &parent_commit_r4,
            "-m",
            "unsorted child",
        ],
    );
    let child_commit_r4_oid = gix::ObjectId::from_hex(child_commit_r4.as_bytes()).unwrap();
    let eng4 = crate::engine::GitEngine::open(Some(&r4)).expect("open r4");
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng4.repository(),
                Some(&r4),
                child_commit_r4_oid,
                "a",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R29 P0-4: unsorted tree must return TigError::Security (never panic in gix-blame)"
    );

    // 5. R29 P0-5: Lying MIDX + `core.multiPackIndex=false` + bare `\r` cannot mask packed bomb.
    let r5 = temp.path().join("r29_p0_5_midx_mask");
    init_repo(&r5, &[]);
    let (t27_r5, _) = build_binary_tree_bomb(&r5, 27);
    let packed_bomb_commit = run_git(&r5, &["commit-tree", &t27_r5, "-m", "packed bomb"]);
    run_git(&r5, &["update-ref", "refs/heads/main", &packed_bomb_commit]);
    run_git(&r5, &["repack", "-ad"]);
    let pack_dir = r5.join(".git/objects/pack");
    let idx_name = std::fs::read_dir(&pack_dir)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("idx"))
        })
        .expect("pack idx");
    // Write a syntactically valid MIDX whose PNAM lists `idx_name` while OIDL has 0 objects!
    let mut pnam = idx_name.into_bytes();
    pnam.push(0);
    while pnam.len() % 4 != 0 {
        pnam.push(0);
    }
    let header_and_toc: u64 = 12 + 5 * 12; // 4 chunks + sentinel
    let off_pnam = header_and_toc;
    let off_fanout = off_pnam + pnam.len() as u64;
    let off_oid_list = off_fanout + 1024;
    let off_offsets = off_oid_list;
    let off_end = off_offsets;
    let mut midx = Vec::new();
    midx.extend_from_slice(b"MIDX");
    midx.push(1); // version
    midx.push(1); // SHA-1
    midx.push(4); // 4 chunks
    midx.push(0); // 0 base files
    midx.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
    for (cid, off) in [
        (b"PNAM", off_pnam),
        (b"OIDF", off_fanout),
        (b"OIDL", off_oid_list),
        (b"OOFF", off_offsets),
        (b"\0\0\0\0", off_end),
    ] {
        midx.extend_from_slice(cid);
        midx.extend_from_slice(&off.to_be_bytes());
    }
    midx.extend_from_slice(&pnam);
    midx.extend_from_slice(&[0u8; 1024]); // empty OIDF fanout
    midx.extend_from_slice(&[0x22u8; 20]); // checksum trailer
    std::fs::write(pack_dir.join("multi-pack-index"), &midx).unwrap();
    let mut cfg5 = std::fs::read(r5.join(".git/config")).unwrap();
    cfg5.extend_from_slice(b"\n[core]\r\tmultiPackIndex = false\n");
    std::fs::write(r5.join(".git/config"), cfg5).unwrap();
    assert!(
        matches!(safe_git_command(&r5), Err(TigError::Security(_))),
        "R29 P0-5: lying MIDX with core.multiPackIndex=false + bare-CR must not mask packed tree bomb"
    );

    // 6. R29 P0-6: Self-referential cyclic tag + malformed commit `HEAD^{tree}` must never
    //    infinite-loop or panic.
    let r6 = temp.path().join("r29_p0_6_peel_cycle");
    init_repo(&r6, &[]);
    // Write a self-referential loose tag object directly at a fixed synthetic OID by hashing
    // the payload via `git hash-object --literally` and moving the zlib object to `cyc_oid`.
    let cyc_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cyc_oid = gix::ObjectId::from_hex(cyc_hex.as_bytes()).unwrap();
    let cyc_payload = format!(
        "object {cyc_hex}\ntype tag\ntag loop\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\ncycle\n"
    );
    let actual_tag_hex = run_git_stdin(
        &r6,
        &["hash-object", "-w", "-t", "tag", "--stdin", "--literally"],
        cyc_payload.as_bytes(),
    );
    let src_loose = r6
        .join(".git/objects")
        .join(&actual_tag_hex[..2])
        .join(&actual_tag_hex[2..]);
    let loose_dir = r6.join(".git/objects/aa");
    std::fs::create_dir_all(&loose_dir).unwrap();
    std::fs::copy(&src_loose, loose_dir.join(&cyc_hex[2..])).unwrap();
    std::fs::create_dir_all(r6.join(".git/refs/tags")).unwrap();
    std::fs::write(r6.join(".git/refs/tags/loop"), format!("{cyc_hex}\n")).unwrap();
    let eng6 = crate::engine::GitEngine::open(Some(&r6)).expect("open r6");
    let t6 = std::time::Instant::now();
    assert!(
        matches!(
            peel_object_to_kind_bounded(eng6.repository(), cyc_oid, gix::objs::Kind::Commit),
            Err(TigError::Security(_))
        ),
        "R29 P0-6a: peel_object_to_kind_bounded must detect self-referential tag cycle"
    );
    assert!(
        matches!(
            eng6.parse_rev_args(&["loop".to_string()]),
            Err(TigError::Security(_))
        ),
        "R29 P0-6b: parse_rev_args must reject cyclic tag without hanging"
    );
    assert!(
        eng6.resolve_revision("loop^{commit}").is_err(),
        "R29 P0-6c: resolve_revision(loop^{{commit}}) must fail cleanly without hanging"
    );
    assert!(
        matches!(
            crate::tree::read_tree_at_path(eng6.repository(), cyc_oid, ""),
            Err(TigError::Security(_))
        ),
        "R29 P0-6d: read_tree_at_path must reject cyclic tag"
    );
    assert!(
        matches!(
            crate::tree::read_blob_at_commit_path(eng6.repository(), cyc_oid, "a.txt"),
            Err(TigError::Security(_))
        ),
        "R29 P0-6e: read_blob_at_commit_path must reject cyclic tag"
    );
    assert!(
        !crate::revwalk::commit_modifies_pathspecs(
            eng6.repository(),
            cyc_oid,
            &[],
            &["a.txt".to_string()],
        ),
        "R29 P0-6f: commit_modifies_pathspecs must not hang on cyclic tag"
    );
    // Malformed commit (missing `tree ` header) peeled via `resolve_revision("HEAD^{tree}")`
    // must fail cleanly instead of panicking with `.expect("valid commit")`.
    let bad_commit_hex = run_git_stdin(
        &r6,
        &[
            "hash-object",
            "-w",
            "-t",
            "commit",
            "--stdin",
            "--literally",
        ],
        b"author Alice <alice@example.com> 1700000000 +0000\n\nno tree line\n",
    );
    let bad_commit_oid = gix::ObjectId::from_hex(bad_commit_hex.as_bytes()).unwrap();
    assert!(
        peel_object_to_kind_bounded(eng6.repository(), bad_commit_oid, gix::objs::Kind::Tree)
            .is_err(),
        "R29 P0-6g: peel_object_to_kind_bounded must return Err (never panic) on malformed commit"
    );
    std::fs::write(
        r6.join(".git/refs/heads/badcommit"),
        format!("{bad_commit_hex}\n"),
    )
    .unwrap();
    assert!(
        eng6.resolve_revision("badcommit^{tree}").is_err(),
        "R29 P0-6h: resolve_revision(badcommit^{{tree}}) must return Err (never panic)"
    );
    assert!(
        t6.elapsed() < std::time::Duration::from_secs(2),
        "R29 P0-6 took {:?}",
        t6.elapsed()
    );

    // 7. R29 P0-7: `verify_modules_dir_nonblocking` must deduplicate BEFORE invoking
    //    `verify_related_git_dir_nonblocking` so 500 symlinks to one module don't amplify I/O.
    let r7 = temp.path().join("r29_p0_7_modules_dedup");
    init_repo(&r7, &[]);
    let sub_mod = r7.join(".git/modules/sub");
    std::fs::create_dir_all(sub_mod.join("objects")).unwrap();
    std::fs::create_dir_all(sub_mod.join("refs/heads")).unwrap();
    std::fs::create_dir_all(sub_mod.join("logs")).unwrap();
    std::fs::write(sub_mod.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        sub_mod.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    for i in 0..500 {
        std::os::unix::fs::symlink("sub", r7.join(".git/modules").join(format!("link_{i:03}")))
            .unwrap();
        std::os::unix::fs::symlink("..", sub_mod.join("refs").join(format!("back_{i:03}")))
            .unwrap();
    }
    let t7 = std::time::Instant::now();
    assert!(
        verify_modules_dir_nonblocking(&r7.join(".git"), &r7.join(".git")).is_ok(),
        "R29 P0-7: verify_modules_dir_nonblocking must dedup symlinked module gitdirs before validating"
    );
    assert!(
        t7.elapsed() < std::time::Duration::from_secs(2),
        "R29 P0-7 took {:?}",
        t7.elapsed()
    );

    // 8. R29 P0-8: `count_commits_for_spec` with pathspecs must NOT expand ancestor tree-DAG bombs.
    let r8 = temp.path().join("r29_p0_8_revlist_count");
    init_repo(&r8, &[]);
    let rev_base = run_git(&r8, &["rev-parse", "HEAD"]);
    let (t27_r8, _) = build_binary_tree_bomb(&r8, 27);
    let b_f1 = run_git_stdin(&r8, &["hash-object", "-w", "--stdin"], b"v1\n");
    let b_f2 = run_git_stdin(&r8, &["hash-object", "-w", "--stdin"], b"v2\n");
    let t_r8_c1 = write_raw_tree(
        &r8,
        &[("40000", "bomb", &t27_r8), ("100644", "file.txt", &b_f1)],
    );
    let rev_add_bomb = run_git(
        &r8,
        &["commit-tree", &t_r8_c1, "-p", &rev_base, "-m", "add bomb"],
    );
    let t_r8_c2 = write_raw_tree(&r8, &[("100644", "file.txt", &b_f2)]);
    let rev_del_bomb = run_git(
        &r8,
        &[
            "commit-tree",
            &t_r8_c2,
            "-p",
            &rev_add_bomb,
            "-m",
            "delete bomb, edit file",
        ],
    );
    run_git(&r8, &["update-ref", "refs/heads/main", &rev_del_bomb]);
    let rev_del_bomb_oid = gix::ObjectId::from_hex(rev_del_bomb.as_bytes()).unwrap();
    let eng8 = crate::engine::GitEngine::open(Some(&r8)).expect("open r8");
    let t8 = std::time::Instant::now();
    for (ps, expected) in [(".", 3usize), ("file.txt", 2usize), ("bomb", 2usize)] {
        let spec = crate::RevwalkSpec {
            included: vec![rev_del_bomb_oid],
            excluded: Vec::new(),
            pathspecs: vec![ps.to_string()],
            display_title: ps.to_string(),
            order: tigrs_core::CommitOrder::default(),
        };
        assert_eq!(
            eng8.count_commits_for_spec(&spec).expect("engine count"),
            expected,
            "R29 P0-8: GitEngine::count_commits_for_spec({ps}) must match without expanding T_27"
        );
        assert_eq!(
            crate::revwalk::count_commits_for_spec(&r8, &spec).expect("revwalk count"),
            expected,
            "R29 P0-8: revwalk::count_commits_for_spec({ps}) must match without expanding T_27"
        );
    }
    assert!(
        t8.elapsed() < std::time::Duration::from_secs(2),
        "R29 P0-8 took {:?}",
        t8.elapsed()
    );
}

#[test]
#[allow(clippy::similar_names)]
fn test_round30_p0_icase_rename_oom_diff_amp_midx_dup_disambig_sha256_fifo_hexver_and_blame() {
    use std::io::Write as _;

    let temp = tempfile::tempdir().unwrap();
    let cancel = tigrs_core::CancellationToken::none();

    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], input: &[u8]| -> String {
        let mut child = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn git stdin");
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let init_repo = |dir: &Path, extra_init_args: &[&str]| {
        std::fs::create_dir_all(dir).unwrap();
        let mut init_args = vec!["init", "--initial-branch=main"];
        init_args.extend_from_slice(extra_init_args);
        run_git(dir, &init_args);
        run_git(dir, &["config", "user.name", "Alice Developer"]);
        run_git(dir, &["config", "user.email", "alice@example.com"]);
        std::fs::write(dir.join("seed.txt"), "seed\n").unwrap();
        run_git(dir, &["add", "seed.txt"]);
        run_git(dir, &["commit", "-m", "init"]);
    };
    let decode_hex = |hex: &str| -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
        let mut payload = Vec::new();
        for &(mode, name, hex) in entries {
            payload.extend_from_slice(mode.as_bytes());
            payload.push(b' ');
            payload.extend_from_slice(name.as_bytes());
            payload.push(0);
            payload.extend_from_slice(&decode_hex(hex));
        }
        run_git_stdin(
            dir,
            &["hash-object", "-w", "-t", "tree", "--literally", "--stdin"],
            &payload,
        )
    };
    let build_binary_tree_bomb = |dir: &Path, levels: usize| -> String {
        let leaf = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(dir, &[("100644", "a", &leaf), ("100644", "b", &leaf)]);
        for _ in 1..levels {
            cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
        }
        cur
    };

    // 1. R30 P0-1: `core.ignoreCase = true` + top-level `160000 foo` + colliding `100644 Foo`
    //    must fail closed with `TigError::Security` (never panic in `gix-dir` `.expect("dir")`).
    let repo_icase = temp.path().join("r30_p0_1_icase_panic");
    init_repo(&repo_icase, &[]);
    run_git(&repo_icase, &["config", "core.ignoreCase", "true"]);
    let head_hex_icase = run_git(&repo_icase, &["rev-parse", "HEAD"]);
    let blob_foo = run_git_stdin(&repo_icase, &["hash-object", "-w", "--stdin"], b"hi\n");
    std::fs::write(repo_icase.join("Foo"), "hi\n").unwrap();
    run_git(
        &repo_icase,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_hex_icase},foo"),
        ],
    );
    run_git(
        &repo_icase,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob_foo},Foo"),
        ],
    );
    let eng_icase = crate::engine::GitEngine::open(Some(&repo_icase)).expect("open icase");
    assert!(
        matches!(eng_icase.load_status(&cancel), Err(TigError::Security(_))),
        "R30 P0-1: core.ignoreCase=true + colliding top-level gitlink/file must return Security"
    );

    // 2. R30 P0-2: Unique-basename rename-similarity bomb (>256 pairs of ~120 KiB blobs)
    //    must complete swiftly and cleanly in load_status, compute_commit_diff, and blame_file.
    let repo_ren = temp.path().join("r30_p0_2_rename_bomb");
    init_repo(&repo_ren, &[]);
    let mut blob_a_bytes = Vec::with_capacity(120 * 1024);
    for line_i in 0..3000usize {
        let s = format!("rename-bomb-line-{line_i:05}-payload-padding-abcdef0123456789\n");
        blob_a_bytes.extend_from_slice(s.as_bytes());
    }
    let mut blob_b_bytes = blob_a_bytes.clone();
    blob_b_bytes[0] = b'R';
    let blob_a_hex = run_git_stdin(&repo_ren, &["hash-object", "-w", "--stdin"], &blob_a_bytes);
    let blob_b_hex = run_git_stdin(&repo_ren, &["hash-object", "-w", "--stdin"], &blob_b_bytes);
    let mut dir_a_entries: Vec<(String, String)> = Vec::new();
    let mut dir_b_entries: Vec<(String, String)> = Vec::new();
    for idx in 0..300usize {
        dir_a_entries.push((format!("f{idx:04}.txt"), blob_a_hex.clone()));
        dir_b_entries.push((format!("f{idx:04}.txt"), blob_b_hex.clone()));
    }
    let dir_a_refs: Vec<(&str, &str, &str)> = dir_a_entries
        .iter()
        .map(|(n, h)| ("100644", n.as_str(), h.as_str()))
        .collect();
    let dir_b_refs: Vec<(&str, &str, &str)> = dir_b_entries
        .iter()
        .map(|(n, h)| ("100644", n.as_str(), h.as_str()))
        .collect();
    let sub_a_tree = write_raw_tree(&repo_ren, &dir_a_refs);
    let sub_b_tree = write_raw_tree(&repo_ren, &dir_b_refs);
    let root_a_tree = write_raw_tree(&repo_ren, &[("40000", "a", &sub_a_tree)]);
    let root_b_tree = write_raw_tree(&repo_ren, &[("40000", "b", &sub_b_tree)]);
    let commit_ren_a = run_git(&repo_ren, &["commit-tree", &root_a_tree, "-m", "add 300 a"]);
    let commit_ren_b = run_git(
        &repo_ren,
        &[
            "commit-tree",
            &root_b_tree,
            "-p",
            &commit_ren_a,
            "-m",
            "rename 300 a->b",
        ],
    );
    // Stage `root_b_tree` against HEAD `commit_ren_a` for status test.
    run_git(&repo_ren, &["update-ref", "refs/heads/main", &commit_ren_a]);
    run_git(&repo_ren, &["read-tree", &root_b_tree]);
    let eng_ren = crate::engine::GitEngine::open(Some(&repo_ren)).expect("open ren");
    let start_ren = std::time::Instant::now();
    let st_ren = eng_ren.load_status(&cancel).expect("bounded status");
    assert_eq!(st_ren.staged.len(), 600);
    let commit_ren_b_oid = gix::ObjectId::from_hex(commit_ren_b.as_bytes()).unwrap();
    let diff_ren = crate::diff::compute_commit_diff_cancellable(
        eng_ren.repository(),
        commit_ren_b_oid,
        &cancel,
    )
    .expect("bounded commit diff");
    assert_eq!(diff_ren.files.len(), 600);
    let blame_ren = crate::blame::compute_blame_cancellable(
        eng_ren.repository(),
        Some(&repo_ren),
        commit_ren_b_oid,
        "b/f0000.txt",
        &cancel,
    )
    .expect("bounded blame");
    assert_eq!(blame_ren.lines.len(), 3000);
    assert!(
        start_ren.elapsed() < std::time::Duration::from_secs(4),
        "R30 P0-2 rename bomb took {:?}",
        start_ren.elapsed()
    );

    // 3. R30 P0-3: Shared-blob multi-entry diff memory amplification & 2M-newline blob
    //    must stay strictly bounded in both `compute_commit_diff_cancellable` and untracked diff.
    let repo_amp = temp.path().join("r30_p0_3_diff_amp");
    init_repo(&repo_amp, &[]);
    let nl_blob_bytes = vec![b'\n'; 250_000];
    let nl_blob_hex = run_git_stdin(&repo_amp, &["hash-object", "-w", "--stdin"], &nl_blob_bytes);
    let mut medium_text = Vec::with_capacity(50_000 * 10);
    for line_j in 0..50_000usize {
        medium_text.extend_from_slice(format!("L{line_j:05}abc\n").as_bytes());
    }
    let med_blob_hex = run_git_stdin(&repo_amp, &["hash-object", "-w", "--stdin"], &medium_text);
    let mut amp_entries: Vec<(String, String)> = vec![("aaa_many_nl.txt".to_string(), nl_blob_hex)];
    for idx in 0..20usize {
        amp_entries.push((format!("dup_{idx:02}.txt"), med_blob_hex.clone()));
    }
    amp_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let amp_refs: Vec<(&str, &str, &str)> = amp_entries
        .iter()
        .map(|(n, h)| ("100644", n.as_str(), h.as_str()))
        .collect();
    let amp_tree = write_raw_tree(&repo_amp, &amp_refs);
    let amp_commit = run_git(&repo_amp, &["commit-tree", &amp_tree, "-m", "amp"]);
    let amp_oid = gix::ObjectId::from_hex(amp_commit.as_bytes()).unwrap();
    let eng_amp = crate::engine::GitEngine::open(Some(&repo_amp)).expect("open amp");
    let start_amp = std::time::Instant::now();
    let diff_amp =
        crate::diff::compute_commit_diff_cancellable(eng_amp.repository(), amp_oid, &cancel)
            .expect("bounded amp diff");
    let nl_file = diff_amp
        .files
        .iter()
        .find(|f| f.path == "aaa_many_nl.txt")
        .expect("aaa_many_nl entry");
    assert!(
        nl_file.is_binary && nl_file.hunks.is_empty(),
        "R30 P0-3a: >100k-line single blob must be skipped as binary without splitting"
    );
    let total_retained_lines: usize = diff_amp
        .files
        .iter()
        .flat_map(|f| &f.hunks)
        .map(|h| h.lines.len())
        .sum();
    assert!(
        total_retained_lines <= 200_000,
        "R30 P0-3b: cumulative CommitDiff hunk lines ({total_retained_lines}) must stay <= 200_000"
    );
    // Untracked section cumulative budget check
    let mut untracked_items = Vec::new();
    for idx in 0..6usize {
        let fname = format!("untracked_{idx}.txt");
        std::fs::write(repo_amp.join(&fname), &medium_text).unwrap();
        untracked_items.push(crate::status::StatusItem::from_raw_bytes(
            '?',
            crate::status::StatusSection::Untracked,
            fname.into_bytes(),
            None,
        ));
    }
    let untracked_diff = crate::status::compute_status_section_diff_cancellable(
        &repo_amp,
        crate::status::StatusSection::Untracked,
        &untracked_items,
        &cancel,
    )
    .expect("bounded untracked diff");
    let untracked_retained_lines: usize = untracked_diff
        .files
        .iter()
        .flat_map(|f| &f.hunks)
        .map(|h| h.lines.len())
        .sum();
    assert!(
        untracked_retained_lines <= 200_000,
        "R30 P0-3c: cumulative untracked diff lines ({untracked_retained_lines}) must stay <= 200_000"
    );
    assert!(
        start_amp.elapsed() < std::time::Duration::from_secs(4),
        "R30 P0-3 took {:?}",
        start_amp.elapsed()
    );

    // 4. R30 P0-4: All consumers (`harden_open_options`, `guard_related_repository`,
    //    `safe_git_command`) must pin `core.multiPackIndex=false` and `core.disambiguate=none`
    //    so an inverse lying MIDX cannot redirect consumers to a packed tree-DAG bomb.
    let repo_midx = temp.path().join("r30_p0_4_inverse_midx");
    init_repo(&repo_midx, &[]);
    let eng_midx = crate::engine::GitEngine::open(Some(&repo_midx)).expect("open midx");
    assert_eq!(
        eng_midx
            .repository()
            .config_snapshot()
            .boolean("core.multiPackIndex"),
        Some(false),
        "R30 P0-4a: harden_open_options must disable core.multiPackIndex"
    );
    assert_eq!(
        eng_midx
            .repository()
            .config_snapshot()
            .string("core.disambiguate")
            .as_deref()
            .map(AsRef::<[u8]>::as_ref),
        Some(b"none".as_slice()),
        "R30 P0-6a: harden_open_options must pin core.disambiguate=none"
    );
    let plan_midx = get_or_build_repo_sanitization_plan(&repo_midx).expect("plan midx");
    assert!(
        plan_midx
            .env_config_pairs
            .iter()
            .any(|(k, v)| k == "core.multiPackIndex" && v == "false"),
        "R30 P0-4b: safe_git_command plan must pin core.multiPackIndex=false"
    );
    assert!(
        plan_midx
            .env_config_pairs
            .iter()
            .any(|(k, v)| k == "core.disambiguate" && v == "none"),
        "R30 P0-6b: safe_git_command plan must pin core.disambiguate=none"
    );

    // 5. R30 P0-5: Duplicate file+dir tree entries (`100644 a` + `040000 a`, including
    //    interleaved `100644 a-b`) must fail `verify_tree_entries_sorted` and blame cleanly.
    let repo_dup = temp.path().join("r30_p0_5_dup_file_dir_tree");
    init_repo(&repo_dup, &[]);
    let blob_old = run_git_stdin(&repo_dup, &["hash-object", "-w", "--stdin"], b"orig\n");
    let blob_dum = run_git_stdin(&repo_dup, &["hash-object", "-w", "--stdin"], b"dummy\n");
    let empty_tree_hex = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let sub_ac = write_raw_tree(&repo_dup, &[("100644", "b", &blob_old)]);
    let sub_ap = write_raw_tree(
        &repo_dup,
        &[("100644", "b", &blob_old), ("40000", "b", empty_tree_hex)],
    );
    let tree_parent_dup = write_raw_tree(
        &repo_dup,
        &[
            ("100644", "a", &blob_dum),
            ("100644", "a-b", &blob_dum),
            ("40000", "a", &sub_ap),
        ],
    );
    let tree_child_dup = write_raw_tree(&repo_dup, &[("40000", "a", &sub_ac)]);
    let commit_p_dup = run_git(&repo_dup, &["commit-tree", &tree_parent_dup, "-m", "dup p"]);
    let commit_c_dup = run_git(
        &repo_dup,
        &[
            "commit-tree",
            &tree_child_dup,
            "-p",
            &commit_p_dup,
            "-m",
            "child",
        ],
    );
    let commit_c_dup_oid = gix::ObjectId::from_hex(commit_c_dup.as_bytes()).unwrap();
    let eng_dup = crate::engine::GitEngine::open(Some(&repo_dup)).expect("open dup");
    assert!(
        matches!(
            crate::blame::compute_blame_cancellable(
                eng_dup.repository(),
                Some(&repo_dup),
                commit_c_dup_oid,
                "a/b",
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R30 P0-5: duplicate file+dir tree entries must return Security (never unreachable! panic)"
    );

    // 6. R30 P0-6: Untrusted `core.disambiguate = treeish` and `..` range revspec must not
    //    trigger `gix::Object::peel_to_kind` infinite loop or `.expect("valid commit")` panic.
    let repo_dis = temp.path().join("r30_p0_6_disambiguate");
    init_repo(&repo_dis, &[]);
    run_git(&repo_dis, &["config", "core.disambiguate", "treeish"]);
    let head_dis = run_git(&repo_dis, &["rev-parse", "HEAD"]);
    // Malformed commit missing `tree` header
    let bad_commit_hex = run_git_stdin(
        &repo_dis,
        &["hash-object", "-w", "-t", "commit", "--literally", "--stdin"],
        b"author Alice Developer <alice@example.com> 1700000000 +0000\ncommitter Alice Developer <alice@example.com> 1700000000 +0000\n\nbad\n",
    );
    // Self-referential cyclic tag stored at a chosen loose object OID (gix does not re-hash
    // loose objects on read, so a self-pointing tag triggers peel_to_kind's infinite loop
    // unless `core.disambiguate=none` and `..` CLI routing guard it).
    let cyclic_hex = "11223344556677889900aabbccddeeff11223344";
    let cyclic_body = format!(
        "object {cyclic_hex}\ntype tag\ntag selfloop\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nloop\n"
    );
    let written_tag_hex = run_git_stdin(
        &repo_dis,
        &["hash-object", "-w", "-t", "tag", "--literally", "--stdin"],
        cyclic_body.as_bytes(),
    );
    let src_obj = repo_dis
        .join(".git/objects")
        .join(&written_tag_hex[..2])
        .join(&written_tag_hex[2..]);
    let cyclic_dir = repo_dis.join(".git/objects").join(&cyclic_hex[..2]);
    std::fs::create_dir_all(&cyclic_dir).unwrap();
    std::fs::copy(&src_obj, cyclic_dir.join(&cyclic_hex[2..])).unwrap();
    let eng_dis = crate::engine::GitEngine::open(Some(&repo_dis)).expect("open dis");
    let start_dis = std::time::Instant::now();
    // Resolving malformed commit prefix & cyclic tag prefix with `core.disambiguate = treeish`
    // must NOT panic or hang!
    let resolved_bad = eng_dis.resolve_revision(&bad_commit_hex[..12]);
    assert!(
        resolved_bad.is_ok(),
        "R30 P0-6c: resolving malformed commit prefix with core.disambiguate=treeish must succeed without peeling/panicking: {resolved_bad:?}"
    );
    let resolved_cyc = eng_dis.resolve_revision(&cyclic_hex[..12]);
    assert!(
        resolved_cyc.is_ok(),
        "R30 P0-6d: resolving cyclic tag prefix with core.disambiguate=treeish must succeed without infinite loop: {resolved_cyc:?}"
    );
    // Range operator `..` must route via CLI (never gix `rev_parse_single` -> `peel_to_kind`).
    let range_res = eng_dis.resolve_revision(&format!("{}..HEAD", &cyclic_hex[..12]));
    assert!(
        range_res.is_err(),
        "R30 P0-6e: range revspec with cyclic tag must terminate cleanly via CLI --verify"
    );
    let _ = head_dis;
    assert!(
        start_dis.elapsed() < std::time::Duration::from_secs(3),
        "R30 P0-6 took {:?}",
        start_dis.elapsed()
    );

    // 7. R30 P0-7: SHA-256 repo with `040000` sparse-index entry + FIFO at `.git/packed-refs`
    //    must fail closed non-blockingly in <2s (never hang in `cat-file --batch-check`).
    #[cfg(unix)]
    {
        let repo_s256_fifo = temp.path().join("r30_p0_7_sha256_packed_refs_fifo");
        init_repo(&repo_s256_fifo, &["--object-format=sha256"]);
        let s256_leaf = run_git_stdin(&repo_s256_fifo, &["hash-object", "-w", "--stdin"], b"ok\n");
        let s256_sub = write_raw_tree(&repo_s256_fifo, &[("100644", "x", &s256_leaf)]);
        run_git(
            &repo_s256_fifo,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        run_git(
            &repo_s256_fifo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("040000,{s256_sub},sdir"),
            ],
        );
        let packed_refs_fifo = repo_s256_fifo.join(".git/packed-refs");
        let _ = std::fs::remove_file(&packed_refs_fifo);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&packed_refs_fifo)
                .status()
                .expect("mkfifo")
                .success()
        );
        let start_fifo = std::time::Instant::now();
        assert!(
            matches!(
                verify_discovery_metadata_nonblocking(&repo_s256_fifo),
                Err(TigError::Security(_))
            ),
            "R30 P0-7a: SHA-256 sparse-index + packed-refs FIFO must fail closed in verify_discovery_metadata_nonblocking"
        );
        assert!(
            matches!(
                verify_git_index_and_shared_indexes_nonblocking(&repo_s256_fifo.join(".git")),
                Err(TigError::Security(_))
            ),
            "R30 P0-7b: direct verify_git_index_and_shared_indexes_nonblocking must reject packed-refs FIFO before cat-file"
        );
        assert!(
            start_fifo.elapsed() < std::time::Duration::from_secs(3),
            "R30 P0-7 took {:?}",
            start_fifo.elapsed()
        );
    }

    // 8. R30 P0-8: Hex/unit-suffix `repositoryformatversion = 0x1` / `1k` with bare `\r`
    //    must still detect SHA-256 hash_len=32, set SHA-256 empty tree hash, and catch bombs.
    let repo_hexver = temp.path().join("r30_p0_8_hex_format_version");
    init_repo(&repo_hexver, &["--object-format=sha256"]);
    let bomb_s256_hexver = build_binary_tree_bomb(&repo_hexver, 27);
    run_git(
        &repo_hexver,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &repo_hexver,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{bomb_s256_hexver},sdir"),
        ],
    );
    std::fs::write(
        repo_hexver.join(".git/config"),
        b"[core]\r\trepositoryformatversion = 0x1\n\tfilemode = true\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n",
    )
    .unwrap();
    assert_eq!(
        detect_git_dir_hash_len(Some(&repo_hexver.join(".git"))).unwrap(),
        32,
        "R30 P0-8a: bare-CR repositoryformatversion = 0x1 must detect hash_len = 32"
    );
    assert!(
        detect_sha256_in_c_config_bytes(
            b"[core]\r\trepositoryformatversion = 1k\n[extensions]\n\tobjectformat = sha256\n"
        ),
        "R30 P0-8b: repositoryformatversion = 1k must detect SHA-256"
    );
    assert!(
        matches!(
            verify_git_index_and_shared_indexes_nonblocking(&repo_hexver.join(".git")),
            Err(TigError::Security(_))
        ),
        "R30 P0-8c: SHA-256 sparse-index bomb under bare-CR 0x1 config must fail closed"
    );
    // Verify scanner also picks SHA-256 empty tree hash on benign 0x1 repo.
    let repo_hexver_ok = temp.path().join("r30_p0_8_hex_ok");
    init_repo(&repo_hexver_ok, &["--object-format=sha256"]);
    std::fs::write(
        repo_hexver_ok.join(".git/config"),
        b"[core]\n\trepositoryformatversion = 0x1\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n",
    )
    .unwrap();
    let plan_hexver = get_or_build_repo_sanitization_plan(&repo_hexver_ok).expect("plan 0x1");
    assert_eq!(
        plan_hexver.empty_tree_hash, SHA256_EMPTY_TREE_HEX,
        "R30 P0-8d: ConfigSanitizationScanner must select SHA-256 empty tree hash for repositoryformatversion = 0x1"
    );

    // 9. R30 P0-9: (a) Worktree blame where HEAD has `040000 foo` replaced by regular file `foo`
    //    renamed from ancestor whose parent holds T_27; (b) SHA-256 repo with ancestor T_27 bomb.
    let repo_bl9a = temp.path().join("r30_p0_9a_blame_dir_head");
    init_repo(&repo_bl9a, &[]);
    let bomb_9a = build_binary_tree_bomb(&repo_bl9a, 27);
    let tracked_blob = run_git_stdin(
        &repo_bl9a,
        &["hash-object", "-w", "--stdin"],
        b"unique blame line 1\nunique blame line 2\nunique blame line 3\n",
    );
    let dummy_inner = run_git_stdin(&repo_bl9a, &["hash-object", "-w", "--stdin"], b"d\n");
    let clean_foo_dir = write_raw_tree(&repo_bl9a, &[("100644", "inner", &dummy_inner)]);
    let tree_p_9a = write_raw_tree(
        &repo_bl9a,
        &[
            ("40000", "bomb", &bomb_9a),
            ("100644", "origin.txt", &tracked_blob),
        ],
    );
    let commit_p_9a = run_git(&repo_bl9a, &["commit-tree", &tree_p_9a, "-m", "p bomb"]);
    let tree_c1_9a = write_raw_tree(
        &repo_bl9a,
        &[
            ("40000", "foo", &clean_foo_dir),
            ("100644", "mid.txt", &tracked_blob),
        ],
    );
    let commit_c1_9a = run_git(
        &repo_bl9a,
        &["commit-tree", &tree_c1_9a, "-p", &commit_p_9a, "-m", "c1"],
    );
    let tree_c2_9a = write_raw_tree(&repo_bl9a, &[("40000", "foo", &clean_foo_dir)]);
    let commit_c2_9a = run_git(
        &repo_bl9a,
        &["commit-tree", &tree_c2_9a, "-p", &commit_c1_9a, "-m", "c2"],
    );
    run_git(
        &repo_bl9a,
        &["update-ref", "refs/heads/main", &commit_c2_9a],
    );
    let _ = std::fs::remove_dir_all(repo_bl9a.join("foo"));
    std::fs::write(
        repo_bl9a.join("foo"),
        "unique blame line 1\nunique blame line 2\nunique blame line 3\n",
    )
    .unwrap();
    let start_9 = std::time::Instant::now();
    assert!(
        matches!(
            verify_blame_cli_history_tree_dags_nonblocking(&repo_bl9a, None, "foo", &cancel),
            Err(TigError::Security(_))
        ),
        "R30 P0-9a: worktree file replacing HEAD 040000 directory must validate ancestor bomb"
    );

    let repo_bl9b = temp.path().join("r30_p0_9b_sha256_blame");
    init_repo(&repo_bl9b, &["--object-format=sha256"]);
    let bomb_9b = build_binary_tree_bomb(&repo_bl9b, 27);
    let file_9b = run_git_stdin(&repo_bl9b, &["hash-object", "-w", "--stdin"], b"hello\n");
    // Omit `a.txt` from the parent tree so blaming `a.txt` triggers rename detection across
    // the parent tree containing `bomb/` (exercising the native `gix` SHA-256 DAG validator).
    let tree_p_9b = write_raw_tree(&repo_bl9b, &[("40000", "bomb", &bomb_9b)]);
    let commit_p_9b = run_git(&repo_bl9b, &["commit-tree", &tree_p_9b, "-m", "s256 bomb"]);
    let tree_c_9b = write_raw_tree(&repo_bl9b, &[("100644", "a.txt", &file_9b)]);
    let commit_c_9b = run_git(
        &repo_bl9b,
        &[
            "commit-tree",
            &tree_c_9b,
            "-p",
            &commit_p_9b,
            "-m",
            "s256 clean head",
        ],
    );
    run_git(&repo_bl9b, &["update-ref", "refs/heads/main", &commit_c_9b]);
    std::fs::write(repo_bl9b.join("a.txt"), "hello\n").unwrap();
    assert!(
        matches!(
            verify_blame_cli_history_tree_dags_nonblocking(&repo_bl9b, None, "a.txt", &cancel),
            Err(TigError::Security(_))
        ),
        "R30 P0-9b: SHA-256 CLI blame pre-check must validate ancestor bomb instead of failing open"
    );
    assert!(
        start_9.elapsed() < std::time::Duration::from_secs(4),
        "R30 P0-9 took {:?}",
        start_9.elapsed()
    );
}

#[test]
#[allow(clippy::similar_names)]
fn test_round31_p0_int_ws_grafts_merge_head_commit_graph_shallow_head_dag_cli_rename_and_raw_lines()
{
    use std::io::Write as _;

    let temp = tempfile::tempdir().unwrap();
    let cancel = tigrs_core::CancellationToken::none();

    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], input: &[u8]| -> String {
        let mut child = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn git stdin");
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let init_repo = |dir: &Path, extra_init_args: &[&str]| {
        std::fs::create_dir_all(dir).unwrap();
        let mut init_args = vec!["init", "--initial-branch=main"];
        init_args.extend_from_slice(extra_init_args);
        run_git(dir, &init_args);
        run_git(dir, &["config", "user.name", "Alice Developer"]);
        run_git(dir, &["config", "user.email", "alice@example.com"]);
        std::fs::write(dir.join("seed.txt"), "seed\n").unwrap();
        run_git(dir, &["add", "seed.txt"]);
        run_git(dir, &["commit", "-m", "init"]);
    };
    let decode_hex = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let write_raw_tree = |dir: &Path, entries: &[(&str, &str, &str)]| -> String {
        let mut payload = Vec::new();
        for &(mode, name, hex) in entries {
            payload.extend_from_slice(mode.as_bytes());
            payload.push(b' ');
            payload.extend_from_slice(name.as_bytes());
            payload.push(0);
            payload.extend_from_slice(&decode_hex(hex));
        }
        run_git_stdin(
            dir,
            &["hash-object", "-w", "-t", "tree", "--literally", "--stdin"],
            &payload,
        )
    };
    let build_binary_tree_bomb = |dir: &Path, levels: usize| -> String {
        let leaf = run_git_stdin(dir, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut cur = write_raw_tree(dir, &[("100644", "a", &leaf), ("100644", "b", &leaf)]);
        for _ in 1..levels {
            cur = write_raw_tree(dir, &[("40000", "a", &cur), ("40000", "b", &cur)]);
        }
        cur
    };

    // 1. R31 P0-1: Leading C isspace() (`" 1"`, `"\n1"`, `\x0b1`, `\x0c1`) in
    //    `core.repositoryformatversion` must detect SHA-256 hash_len=32 and empty tree hash.
    for (idx, cfg_bytes) in [
        b"[core]\n\trepositoryformatversion = \" 1\"\n[extensions]\n\tobjectformat = sha256\n"
            .as_slice(),
        b"[core]\n\trepositoryformatversion = \"\\n1\"\n[extensions]\n\tobjectformat = sha256\n"
            .as_slice(),
        b"[core]\n\trepositoryformatversion = \x0b1\n[extensions]\n\tobjectformat = sha256\n"
            .as_slice(),
        b"[core]\r\trepositoryformatversion = \x0c1\n[extensions]\n\tobjectformat = sha256\n"
            .as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let r_ws = temp.path().join(format!("r31_p0_1_ws_{idx}"));
        init_repo(&r_ws, &["--object-format=sha256"]);
        std::fs::write(r_ws.join(".git/config"), cfg_bytes).unwrap();
        assert_eq!(
            detect_git_dir_hash_len(Some(&r_ws.join(".git"))).unwrap(),
            32,
            "R31 P0-1a[{idx}]: leading C isspace() repositoryformatversion must detect hash_len=32"
        );
        let plan = get_or_build_repo_sanitization_plan(&r_ws).expect("plan ws");
        assert_eq!(
            plan.empty_tree_hash, SHA256_EMPTY_TREE_HEX,
            "R31 P0-1b[{idx}]: scanner must select SHA-256 empty tree hash"
        );
    }
    assert_eq!(parse_git_config_int("1 "), None);

    // 2. R31 P0-2: `.git/info/grafts` FIFO fails closed non-blockingly AND regular grafts
    //    file is ignored by `safe_git_command` (`GIT_GRAFT_FILE=/dev/null`).
    let r_graft = temp.path().join("r31_p0_2_grafts");
    init_repo(&r_graft, &[]);
    let head_graft = run_git(&r_graft, &["rev-parse", "HEAD"]);
    let bomb_graft = build_binary_tree_bomb(&r_graft, 27);
    let commit_bomb_graft = run_git(&r_graft, &["commit-tree", &bomb_graft, "-m", "graft bomb"]);
    std::fs::create_dir_all(r_graft.join(".git/info")).unwrap();
    std::fs::write(
        r_graft.join(".git/info/grafts"),
        format!("{head_graft} {commit_bomb_graft}\n"),
    )
    .unwrap();
    let mut rl_graft = safe_git_command(&r_graft).expect("safe cmd graft");
    rl_graft.args(["rev-list", "--count", "HEAD"]);
    let rl_graft_out = rl_graft.output().expect("rev-list graft");
    assert_eq!(
        String::from_utf8_lossy(&rl_graft_out.stdout).trim(),
        "1",
        "R31 P0-2a: safe_git_command must ignore .git/info/grafts via GIT_GRAFT_FILE=/dev/null"
    );
    #[cfg(unix)]
    {
        let grafts_path = r_graft.join(".git/info/grafts");
        std::fs::remove_file(&grafts_path).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&grafts_path)
                .status()
                .expect("mkfifo")
                .success()
        );
        let t_g = std::time::Instant::now();
        assert!(
            matches!(
                verify_discovery_metadata_nonblocking(&r_graft),
                Err(TigError::Security(_))
            ),
            "R31 P0-2b: FIFO at .git/info/grafts must fail closed in discovery"
        );
        assert!(
            t_g.elapsed() < std::time::Duration::from_secs(2),
            "R31 P0-2 FIFO took {:?}",
            t_g.elapsed()
        );
    }

    // 3. R31 P0-3: `.git/MERGE_HEAD` pointing to a T_27 bomb commit must fail closed on
    //    worktree CLI blame pre-check on BOTH SHA-1 and SHA-256 repositories.
    for (label, extra_args) in [
        ("sha1", &[][..]),
        ("sha256", &["--object-format=sha256"][..]),
    ] {
        let r_mh = temp.path().join(format!("r31_p0_3_merge_head_{label}"));
        init_repo(&r_mh, extra_args);
        let bomb_mh = build_binary_tree_bomb(&r_mh, 27);
        let c_bomb_mh = run_git(&r_mh, &["commit-tree", &bomb_mh, "-m", "mh bomb"]);
        std::fs::write(r_mh.join(".git/MERGE_HEAD"), format!("{c_bomb_mh}\n")).unwrap();
        let t_mh = std::time::Instant::now();
        assert!(
            matches!(
                verify_blame_cli_history_tree_dags_nonblocking(&r_mh, None, "seed.txt", &cancel),
                Err(TigError::Security(_))
            ),
            "R31 P0-3 ({label}): worktree CLI blame must reject T_27 bomb reachable via MERGE_HEAD"
        );
        assert!(
            t_mh.elapsed() < std::time::Duration::from_secs(3),
            "R31 P0-3 ({label}) took {:?}",
            t_mh.elapsed()
        );
    }

    // 4. R31 P0-4: `core.commitGraph=false` must be pinned across `gix` and `safe_git_command`.
    let r_cg = temp.path().join("r31_p0_4_commit_graph");
    init_repo(&r_cg, &[]);
    run_git(&r_cg, &["config", "core.commitGraph", "true"]);
    let eng_cg = crate::engine::GitEngine::open(Some(&r_cg)).expect("open cg");
    assert_eq!(
        eng_cg
            .repository()
            .config_snapshot()
            .boolean("core.commitGraph"),
        Some(false),
        "R31 P0-4a: harden_open_options must pin core.commitGraph=false"
    );
    let plan_cg = get_or_build_repo_sanitization_plan(&r_cg).expect("plan cg");
    assert!(
        plan_cg
            .env_config_pairs
            .iter()
            .any(|(k, v)| k == "core.commitGraph" && v == "false"),
        "R31 P0-4b: safe_git_command must pin core.commitGraph=false"
    );

    // 5. R31 P0-5: `.git/shallow` listing HEAD must NOT skip HEAD^{tree} DAG validation on
    //    worktree CLI blame (`commit_oid == None`).
    let r_sh = temp.path().join("r31_p0_5_shallow_head_blame");
    init_repo(&r_sh, &[]);
    let bomb_sh = build_binary_tree_bomb(&r_sh, 27);
    let c_bomb_sh = run_git(&r_sh, &["commit-tree", &bomb_sh, "-m", "shallow bomb head"]);
    run_git(&r_sh, &["update-ref", "refs/heads/main", &c_bomb_sh]);
    std::fs::write(r_sh.join(".git/shallow"), format!("{c_bomb_sh}\n")).unwrap();
    std::fs::write(r_sh.join("new.txt"), "brand new\n").unwrap();
    let t_sh = std::time::Instant::now();
    assert!(
        matches!(
            verify_blame_cli_history_tree_dags_nonblocking(&r_sh, None, "new.txt", &cancel),
            Err(TigError::Security(_))
        ),
        "R31 P0-5: shallow HEAD must still validate HEAD^{{tree}} DAG on worktree blame"
    );
    assert!(
        t_sh.elapsed() < std::time::Duration::from_secs(3),
        "R31 P0-5 took {:?}",
        t_sh.elapsed()
    );

    // 6. R31 P0-6: Reftable annotated-tag HEAD peeling + staged diff / unstage on T_27 HEAD.
    let r_rt = temp.path().join("r31_p0_6a_reftable_tag_head");
    init_repo(&r_rt, &["--ref-format=reftable"]);
    let clean_c_rt = run_git(&r_rt, &["rev-parse", "HEAD"]);
    let clean_tag_rt = run_git_stdin(
        &r_rt,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        format!(
            "object {clean_c_rt}\ntype commit\ntag v0\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nclean tag\n"
        )
        .as_bytes(),
    );
    run_git(&r_rt, &["update-ref", "refs/tags/v0", &clean_tag_rt]);
    run_git(&r_rt, &["symbolic-ref", "HEAD", "refs/tags/v0"]);
    let hs_rt = crate::reftable::resolve_head_state_via_cli(&r_rt).expect("resolve rt head");
    assert_eq!(
        hs_rt.commit.map(|id| id.to_hex().to_string()).as_deref(),
        Some(clean_c_rt.as_str()),
        "R31 P0-6a: resolve_head_state_via_cli must peel annotated-tag HEAD to commit"
    );
    // Now open engine before planting T_27 bomb tag so we verify post-open load_status,
    // staged section/item diffs, and unstage_file all fail closed on T_27 HEAD^{tree}.
    let eng_rt = crate::engine::GitEngine::open(Some(&r_rt)).expect("open rt");
    let bomb_rt = build_binary_tree_bomb(&r_rt, 27);
    let c_bomb_rt = run_git(&r_rt, &["commit-tree", &bomb_rt, "-m", "rt bomb"]);
    let tag_rt = run_git_stdin(
        &r_rt,
        &["hash-object", "-w", "-t", "tag", "--stdin"],
        format!(
            "object {c_bomb_rt}\ntype commit\ntag v1\ntagger Alice Developer <alice@example.com> 1700000000 +0000\n\nbomb tag\n"
        )
        .as_bytes(),
    );
    run_git(&r_rt, &["update-ref", "refs/tags/v1", &tag_rt]);
    run_git(&r_rt, &["symbolic-ref", "HEAD", "refs/tags/v1"]);
    let t_rt = std::time::Instant::now();
    assert!(
        matches!(eng_rt.load_status(&cancel), Err(TigError::Security(_))),
        "R31 P0-6b: reftable annotated-tag HEAD with T_27 must fail closed in load_status"
    );
    assert!(
        matches!(
            crate::status::compute_status_section_diff_cancellable(
                &r_rt,
                crate::status::StatusSection::Staged,
                &[],
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R31 P0-6c: Staged section diff must validate HEAD^{{tree}} DAG"
    );
    assert!(
        matches!(
            crate::status::compute_status_item_diff_cancellable(
                &r_rt,
                &crate::status::StatusItem::new(
                    'M',
                    crate::status::StatusSection::Staged,
                    "seed.txt",
                    None,
                ),
                &cancel,
            ),
            Err(TigError::Security(_))
        ),
        "R31 P0-6d: Staged item diff must validate HEAD^{{tree}} DAG"
    );
    assert!(
        matches!(
            crate::stage::unstage_file(&r_rt, "seed.txt", None),
            Err(TigError::Security(_))
        ),
        "R31 P0-6e: unstage_file must validate HEAD^{{tree}} DAG"
    );
    assert!(
        t_rt.elapsed() < std::time::Duration::from_secs(4),
        "R31 P0-6 took {:?}",
        t_rt.elapsed()
    );

    // 7. R31 P0-7: CLI status/diff rename-similarity bomb (>256 pairs of ~120 KiB near-identical
    //    blobs) completes swiftly with exact-OID folding, and run_command_cancellable kills
    //    >50 MiB stdout producers immediately without draining.
    let r_cli_ren = temp.path().join("r31_p0_7_cli_rename_bomb");
    init_repo(&r_cli_ren, &[]);
    let mut payload_one = Vec::with_capacity(120 * 1024);
    for line_k in 0..3000usize {
        payload_one
            .extend_from_slice(format!("cli-ren-line-{line_k:05}-padding-0123456789\n").as_bytes());
    }
    let mut payload_two = payload_one.clone();
    payload_two[0] = b'Z';
    let oid_one = run_git_stdin(&r_cli_ren, &["hash-object", "-w", "--stdin"], &payload_one);
    let oid_two = run_git_stdin(&r_cli_ren, &["hash-object", "-w", "--stdin"], &payload_two);
    let exact_oid = run_git_stdin(
        &r_cli_ren,
        &["hash-object", "-w", "--stdin"],
        b"exact-rename-content\n",
    );
    let mut entries_old: Vec<(String, String)> =
        vec![("exact_old.txt".to_string(), exact_oid.clone())];
    let mut entries_new: Vec<(String, String)> = vec![("exact_new.txt".to_string(), exact_oid)];
    for idx in 0..270usize {
        entries_old.push((format!("f{idx:04}.txt"), oid_one.clone()));
        entries_new.push((format!("f{idx:04}.txt"), oid_two.clone()));
    }
    entries_old.sort_by(|a, b| a.0.cmp(&b.0));
    entries_new.sort_by(|a, b| a.0.cmp(&b.0));
    let old_refs: Vec<(&str, &str, &str)> = entries_old
        .iter()
        .map(|(n, h)| ("100644", n.as_str(), h.as_str()))
        .collect();
    let new_refs: Vec<(&str, &str, &str)> = entries_new
        .iter()
        .map(|(n, h)| ("100644", n.as_str(), h.as_str()))
        .collect();
    let sub_old = write_raw_tree(&r_cli_ren, &old_refs);
    let sub_new = write_raw_tree(&r_cli_ren, &new_refs);
    let root_old = write_raw_tree(&r_cli_ren, &[("40000", "a", &sub_old)]);
    let root_new = write_raw_tree(&r_cli_ren, &[("40000", "b", &sub_new)]);
    let c_old = run_git(&r_cli_ren, &["commit-tree", &root_old, "-m", "old"]);
    run_git(&r_cli_ren, &["update-ref", "refs/heads/main", &c_old]);
    run_git(&r_cli_ren, &["read-tree", &root_new]);
    let t_cli = std::time::Instant::now();
    let (cli_staged, _, _, _) =
        crate::status::scan_status_cli(&r_cli_ren, &cancel).expect("bounded scan_status_cli");
    assert!(
        cli_staged.iter().any(|it| it.status_code == 'R'
            && it.path == "b/exact_new.txt"
            && it.old_path.as_deref() == Some("a/exact_old.txt")),
        "R31 P0-7a: exact-OID staged rename must still fold to 'R' when similarity is skipped"
    );
    let cli_diff = crate::status::compute_status_section_diff_cancellable(
        &r_cli_ren,
        crate::status::StatusSection::Staged,
        &cli_staged,
        &cancel,
    );
    // Either succeeds swiftly with -M100% or fails closed cleanly on >50 MiB stdout cap.
    assert!(
        cli_diff.is_ok() || matches!(cli_diff, Err(TigError::Security(_))),
        "R31 P0-7b: Staged section diff must complete cleanly or hit 50 MiB cap: {cli_diff:?}"
    );
    assert!(
        t_cli.elapsed() < std::time::Duration::from_secs(5),
        "R31 P0-7 CLI rename bomb took {:?}",
        t_cli.elapsed()
    );

    // 8. R31 P0-8: 200k-newline blob / worktree file must be rejected by `read_blob_raw_lines`
    //    and `read_worktree_raw_lines` without allocating `Vec<Arc<str>>`.
    let r_raw = temp.path().join("r31_p0_8_raw_lines_amp");
    init_repo(&r_raw, &[]);
    let big_nl = vec![b'\n'; 200_000];
    let big_nl_hex = run_git_stdin(&r_raw, &["hash-object", "-w", "--stdin"], &big_nl);
    let big_nl_oid = gix::ObjectId::from_hex(big_nl_hex.as_bytes()).unwrap();
    std::fs::write(r_raw.join("big_nl.txt"), &big_nl).unwrap();
    let eng_raw = crate::engine::GitEngine::open(Some(&r_raw)).expect("open raw");
    let t_raw = std::time::Instant::now();
    let blob_lines =
        crate::tree::read_blob_raw_lines(eng_raw.repository(), big_nl_oid).expect("blob lines");
    assert!(
        blob_lines.is_empty(),
        "R31 P0-8a: read_blob_raw_lines must reject >100k-line blobs without allocating"
    );
    let wt_lines = crate::tree::read_worktree_raw_lines(&r_raw, "big_nl.txt").expect("wt lines");
    assert!(
        wt_lines.is_empty(),
        "R31 P0-8b: read_worktree_raw_lines must reject >100k-line worktree files without allocating"
    );
    assert!(
        t_raw.elapsed() < std::time::Duration::from_secs(2),
        "R31 P0-8 took {:?}",
        t_raw.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn test_round18_strip_ambient_git_repo_env_and_linked_worktree_tree_dag() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let run_git_stdin = |dir: &Path, args: &[&str], stdin_bytes: &[u8]| -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git stdin");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    let main_repo = temp.path().join("main_repo");
    std::fs::create_dir_all(&main_repo).unwrap();
    run_git(&main_repo, &["init", "-b", "main"]);
    std::fs::write(main_repo.join("main.txt"), "main content\n").unwrap();
    run_git(&main_repo, &["add", "main.txt"]);
    run_git(&main_repo, &["commit", "-m", "main initial"]);

    // 1. Git P0-1: `safe_git_command` must explicitly remove ambient Git repo override env vars.
    let cmd = safe_git_command(&main_repo).expect("safe_git_command");
    let env_map: std::collections::HashMap<std::ffi::OsString, Option<std::ffi::OsString>> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
        .collect();
    for forbidden in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_SHALLOW_FILE",
        "GIT_NAMESPACE",
        "GIT_REPLACE_REF_BASE",
        "GIT_CEILING_DIRECTORIES",
    ] {
        assert_eq!(
            env_map.get(std::ffi::OsStr::new(forbidden)),
            Some(&None),
            "safe_git_command must explicitly env_remove {forbidden}"
        );
    }

    // 2. Git P1-2: Linked worktree tree-DAG verification uses per-worktree `git_dir` (for HEAD)
    //    and shared `common_dir` (for objects/).
    let wt_dir = temp.path().join("linked_wt");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt_branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    std::fs::write(wt_dir.join("wt_only.txt"), "worktree file\n").unwrap();
    run_git(&wt_dir, &["add", "wt_only.txt"]);
    run_git(&wt_dir, &["commit", "-m", "worktree commit"]);
    let wt_head = run_git(&wt_dir, &["rev-parse", "HEAD"]);
    let wt_oid = gix::ObjectId::from_hex(wt_head.as_bytes()).unwrap();
    let (_cs, cancel) = tigrs_core::cancel::CancellationToken::new();

    verify_head_tree_dag_for_dir_nonblocking(&wt_dir, &cancel)
        .expect("linked worktree with clean HEAD must pass tree-DAG check using common objects/");
    verify_blame_cli_history_tree_dags_nonblocking(&wt_dir, None, "wt_only.txt", &cancel).expect(
        "linked worktree blame history DAG check must resolve HEAD via per-worktree git_dir",
    );
    verify_blame_cli_history_tree_dags_nonblocking(&wt_dir, Some(wt_oid), "wt_only.txt", &cancel)
        .expect(
            "linked worktree blame history DAG check must resolve explicit OID via common objects/",
        );

    // Now build an over-deep (>256-level) tree bomb ONLY on `wt_branch`'s HEAD while `main`'s HEAD
    // stays shallow. Because `verify_head_tree_dag_for_dir_nonblocking` reads `wt`'s per-worktree
    // HEAD (not `common_dir/HEAD`), it must reject `wt_dir` while still accepting `main_repo`.
    let blob_hex = run_git_stdin(&wt_dir, &["hash-object", "-w", "--stdin"], b"leaf\n");
    let mut tree_hex = run_git_stdin(
        &wt_dir,
        &["mktree"],
        format!("100644 blob {blob_hex}\tleaf.txt\n").as_bytes(),
    );
    for _ in 0..300 {
        let entry = format!("040000 tree {tree_hex}\td\n");
        tree_hex = run_git_stdin(&wt_dir, &["mktree"], entry.as_bytes());
    }
    let bomb_commit = run_git(&wt_dir, &["commit-tree", &tree_hex, "-m", "wt deep bomb"]);
    run_git(
        &wt_dir,
        &["update-ref", "refs/heads/wt_branch", &bomb_commit],
    );

    assert!(
        verify_head_tree_dag_for_dir_nonblocking(&main_repo, &cancel).is_ok(),
        "main_repo HEAD is still shallow and must pass"
    );
    let wt_res = verify_head_tree_dag_for_dir_nonblocking(&wt_dir, &cancel);
    assert!(
        matches!(wt_res, Err(TigError::Security(_))),
        "linked worktree must inspect per-worktree HEAD and reject deep tree bomb, got: {wt_res:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_round19_pathspec_env_strip_submodule_linked_worktree_and_subdir_pin() {
    use std::process::Command;

    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. Git P0-1: `safe_git_command` must strip incompatible ambient pathspec env vars.
    let sub_origin = temp.path().join("sub_origin");
    std::fs::create_dir_all(sub_origin.join("nested")).unwrap();
    run_git(&sub_origin, &["init", "-b", "main"]);
    std::fs::write(
        sub_origin.join("nested/inner.txt"),
        "SUBMOD_NEEDLE_R19 line\n",
    )
    .unwrap();
    run_git(&sub_origin, &["add", "."]);
    run_git(&sub_origin, &["commit", "-m", "sub initial"]);

    let cmd = safe_git_command(&sub_origin).expect("safe_git_command");
    let env_map: std::collections::HashMap<std::ffi::OsString, Option<std::ffi::OsString>> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
        .collect();
    for var in [
        "GIT_GLOB_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
    ] {
        assert_eq!(
            env_map.get(std::ffi::OsStr::new(var)),
            Some(&None),
            "safe_git_command must env_remove {var}"
        );
    }

    // 2. Git P0-2: Opening a linked worktree of a submodule (whose common_dir/config sets
    //    `core.worktree = ../../../mysub`) must succeed!
    let super_repo = temp.path().join("super_repo");
    std::fs::create_dir_all(&super_repo).unwrap();
    run_git(&super_repo, &["init", "-b", "main"]);
    run_git(
        &super_repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "mysub",
        ],
    );
    run_git(&super_repo, &["commit", "-m", "add submodule"]);

    let mysub = super_repo.join("mysub");
    let sub_wt = temp.path().join("sub_linked_wt");
    run_git(
        &mysub,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            sub_wt.to_str().unwrap(),
        ],
    );

    let wt_eng = crate::engine::GitEngine::open(Some(&sub_wt))
        .expect("opening linked worktree of a submodule must succeed");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    let st = wt_eng
        .load_status(&tok)
        .expect("status on submodule linked worktree");
    assert_eq!(st.branch, "wt-branch");

    // 3. Git P1-2: Subdirectory callers of `run_git_grep` / `compute_blame_via_cli` inside a
    //    submodule must pin `GIT_WORK_TREE` to the submodule root, NOT the subdirectory.
    let nested_dir = mysub.join("nested");
    let matches = crate::grep::run_git_grep("SUBMOD_NEEDLE_R19", Some(&nested_dir))
        .expect("run_git_grep from submodule subdir");
    assert_eq!(
        matches.len(),
        1,
        "run_git_grep from submodule subdir must find inner.txt"
    );
    let blame = crate::blame::compute_blame_via_cli(Some(&nested_dir), None, "inner.txt")
        .expect("compute_blame_via_cli from submodule subdir");
    assert_eq!(blame.lines.len(), 1);
}

#[cfg(unix)]
#[test]
fn test_round23_p0_7_to_p0_17_non_security_correctness_regressions() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. P0-7 + P0-8: Root ref whitelist + large FETCH_HEAD (>8 MiB without `ref:` prefix) +
    //    wildcard refspec `*:*` skipping `lfs/`/`COMMIT_EDITMSG` while still catching `hooks/trap` FIFO.
    let repo_dir = temp.path().join("r23_root_refs");
    std::fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    std::fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    run_git(&repo_dir, &["add", "a.txt"]);
    run_git(&repo_dir, &["commit", "-m", "init"]);

    assert!(is_git_root_ref_name(std::ffi::OsStr::new("HEAD")));
    assert!(is_git_root_ref_name(std::ffi::OsStr::new("FETCH_HEAD")));
    assert!(is_git_root_ref_name(std::ffi::OsStr::new(
        "BISECT_EXPECTED_REV"
    )));
    assert!(!is_git_root_ref_name(std::ffi::OsStr::new(
        "COMMIT_EDITMSG"
    )));
    assert!(!is_git_root_ref_name(std::ffi::OsStr::new(
        "RANDOM_ROOT_NOTE"
    )));

    // >8 MiB FETCH_HEAD (non-symref) must not trip discovery/status.
    let mut big_fetch = std::fs::File::create(repo_dir.join(".git/FETCH_HEAD")).unwrap();
    let line =
        b"0123456789abcdef0123456789abcdef01234567\t\tbranch 'b' of https://example.com/r.git\n";
    let needed = (8 * 1024 * 1024 / line.len()) + 32;
    for _ in 0..needed {
        big_fetch.write_all(line).unwrap();
    }
    drop(big_fetch);

    let eng = crate::engine::GitEngine::open(Some(&repo_dir))
        .expect("P0-7: >8 MiB non-symref FETCH_HEAD must succeed");
    let (_cs, tok) = tigrs_core::cancel::CancellationToken::new();
    eng.load_status(&tok)
        .expect("P0-7: status with >8 MiB non-symref FETCH_HEAD");

    // Wildcard refspec `*:*` with FIFO inside `.git/lfs/` and `.git/COMMIT_EDITMSG` passes;
    // FIFO inside `.git/hooks/trap` still fails closed (`R24 P0-5c`).
    std::fs::create_dir_all(repo_dir.join(".git/lfs/tmp")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(repo_dir.join(".git/lfs/tmp/pipe"))
            .status()
            .unwrap()
            .success()
    );
    let _ = std::fs::remove_file(repo_dir.join(".git/COMMIT_EDITMSG"));
    let mut big_msg = Vec::with_capacity(9 * 1024 * 1024);
    big_msg.extend_from_slice(b"ref: /dev/zero\n");
    big_msg.resize(9 * 1024 * 1024, b'x');
    std::fs::write(repo_dir.join(".git/COMMIT_EDITMSG"), &big_msg).unwrap();
    let cfg_path = repo_dir.join(".git/config");
    let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(
        &cfg_path,
        format!("{orig_cfg}\n[remote \"origin\"]\n\tfetch = +refs/heads/*:*\n"),
    )
    .unwrap();
    assert!(
        build_repo_config_sanitization(&repo_dir).is_ok(),
        "P0-7/P0-8: wildcard *:* must ignore .git/lfs/ and .git/COMMIT_EDITMSG"
    );
    let hooks_trap = repo_dir.join(".git/hooks/trap");
    assert!(
        Command::new("mkfifo")
            .arg(&hooks_trap)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&repo_dir),
            Err(TigError::Security(_))
        ),
        "R24 P0-5c regression check: hooks/trap FIFO must still fail closed"
    );
    let _ = std::fs::remove_file(&hooks_trap);
    let _ = std::fs::remove_file(repo_dir.join(".git/lfs/tmp/pipe"));
    let _ = std::fs::remove_file(repo_dir.join(".git/COMMIT_EDITMSG"));
    let _ = std::fs::remove_file(repo_dir.join(".git/FETCH_HEAD"));
    std::fs::write(&cfg_path, &orig_cfg).unwrap();

    // 2. P0-10: Bare/non-repo CWD with adversarial `.gitmodules` symlink must not fail opening `repo_dir`.
    let non_repo_dir = temp.path().join("non_repo_adversarial");
    std::fs::create_dir_all(&non_repo_dir).unwrap();
    std::os::unix::fs::symlink("/proc/self/environ", non_repo_dir.join(".gitmodules")).unwrap();
    let bare_dir = temp.path().join("bare.git");
    run_git(temp.path(), &["init", "--bare", "bare.git"]);
    let bare_cmd = safe_git_command(&bare_dir).and_then(|mut cmd| {
        cmd.args(["rev-parse", "--git-dir"])
            .output()
            .map_err(TigError::Io)
    });
    assert!(
        bare_cmd.is_ok_and(|o| o.status.success()),
        "P0-10: bare repo must not crawl non-repo worktree metadata"
    );
    assert!(
        discover_git_metadata_dirs(&non_repo_dir).is_empty(),
        "P0-10: non-repo dir with symlinked .gitmodules must remain empty"
    );

    // 3. P0-11 + P0-12: >256 dirs under `.git/modules/` + `.git/modules/sub/lfs/objects/` + POSIX `\` path in index.
    for i in 0..300 {
        std::fs::create_dir_all(repo_dir.join(format!(".git/modules/m_{i}"))).unwrap();
    }
    std::fs::create_dir_all(repo_dir.join(".git/modules/m_0/lfs/objects")).unwrap();
    std::fs::write(
        repo_dir.join(".git/modules/m_0/lfs/objects/blob"),
        b"lfs_ok",
    )
    .unwrap();
    let backslash_rel = "back\\slash.txt";
    std::fs::write(repo_dir.join(backslash_rel), "bs\n").unwrap();
    run_git(&repo_dir, &["add", "--", backslash_rel]);
    run_git(&repo_dir, &["commit", "-m", "backslash path"]);
    let eng2 = crate::engine::GitEngine::open(Some(&repo_dir)).expect(
        "P0-11/P0-12: >256 modules + sub/lfs + POSIX backslash index entry must open cleanly",
    );
    assert!(eng2.load_status(&tok).is_ok());

    // 4. P0-13: Partial clone with promisor pack tolerates missing `.gitmodules` / promisor objects.
    let partial_dir = temp.path().join("r23_partial");
    std::fs::create_dir_all(&partial_dir).unwrap();
    run_git(&partial_dir, &["init", "-b", "main"]);
    std::fs::write(partial_dir.join("f.txt"), "ok\n").unwrap();
    run_git(&partial_dir, &["add", "f.txt"]);
    run_git(&partial_dir, &["commit", "-m", "init partial"]);
    run_git(
        &partial_dir,
        &["config", "extensions.partialclone", "origin"],
    );
    run_git(&partial_dir, &["config", "remote.origin.promisor", "true"]);
    std::fs::create_dir_all(partial_dir.join(".git/objects/pack")).unwrap();
    std::fs::write(
        partial_dir
            .join(".git/objects/pack/pack-0000000000000000000000000000000000000000.promisor"),
        b"",
    )
    .unwrap();
    assert!(
        crate::engine::GitEngine::open(Some(&partial_dir)).is_ok(),
        "P0-13: partial clone repo must open cleanly"
    );

    // 5. P0-14: Shared-tree diamond DAG of depth 90 completes fast via memoization.
    let dag_dir = temp.path().join("r23_diamond_memo");
    std::fs::create_dir_all(&dag_dir).unwrap();
    run_git(&dag_dir, &["init", "-b", "main"]);
    let mut cur_tree = {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"leaf\n").unwrap();
        let out = child.wait_with_output().unwrap();
        let blob_oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(format!("100644 blob {blob_oid}\tleaf.txt\n").as_bytes())
            .unwrap();
        String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    // Build a 16-level shared diamond (<2M logical entries) beneath an 80-level chain (depth 96 > old 64 cap).
    for lvl in 0..16 {
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(
                format!(
                    "040000 tree {cur_tree}\tleft_{lvl}\n040000 tree {cur_tree}\tright_{lvl}\n"
                )
                .as_bytes(),
            )
            .unwrap();
        cur_tree = String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string();
    }
    for lvl in 0..80 {
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(format!("040000 tree {cur_tree}\tnest_{lvl}\n").as_bytes())
            .unwrap();
        cur_tree = String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string();
    }
    let gm_blob = {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.com/sub.git\n")
            .unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let dag_root_with_gm = {
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&dag_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(
                format!("100644 blob {gm_blob}\t.gitmodules\n040000 tree {cur_tree}\tdiamond\n")
                    .as_bytes(),
            )
            .unwrap();
        String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let dag_head_oid = run_git(
        &dag_dir,
        &["commit-tree", &dag_root_with_gm, "-m", "dag head"],
    );
    run_git(&dag_dir, &["update-ref", "refs/heads/main", &dag_head_oid]);
    let t0 = std::time::Instant::now();
    build_repo_config_sanitization(&dag_dir)
        .expect("P0-14: 90-level shared diamond DAG must finish fast via memoization");
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "90-level diamond took {:?}",
        t0.elapsed()
    );

    // 6. P0-16: Path-scoped MERGE_HEAD tolerates unrelated wide/deep sibling tree bomb (>256 depth)
    //    when blaming `innocent.txt` (absent from MERGE_HEAD tree).
    let mh_dir = temp.path().join("r23_merge_head_scope");
    std::fs::create_dir_all(&mh_dir).unwrap();
    run_git(&mh_dir, &["init", "-b", "main"]);
    let mh_leaf = {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&mh_dir)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"bomb\n").unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let mut bomb_tree = {
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&mh_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(format!("100644 blob {mh_leaf}\tbomb.txt\n").as_bytes())
            .unwrap();
        String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    for lvl in 0..270 {
        let mut mt = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&mh_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        mt.stdin
            .take()
            .unwrap()
            .write_all(format!("040000 tree {bomb_tree}\tbomb_{lvl}\n").as_bytes())
            .unwrap();
        bomb_tree = String::from_utf8(mt.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string();
    }
    let main_oid = run_git(
        &mh_dir,
        &["commit-tree", &bomb_tree, "-m", "dag merge head"],
    );
    std::fs::write(mh_dir.join("innocent.txt"), "hi\n").unwrap();
    run_git(&mh_dir, &["add", "innocent.txt"]);
    run_git(&mh_dir, &["commit", "-m", "head"]);
    std::fs::write(mh_dir.join(".git/MERGE_HEAD"), format!("{main_oid}\n")).unwrap();
    let blame_innocent = crate::blame::compute_blame_cancellable(
        &gix::open(&mh_dir).unwrap(),
        Some(&mh_dir),
        gix::open(&mh_dir).unwrap().head_id().unwrap().detach(),
        "innocent.txt",
        &tok,
    );
    assert!(
        blame_innocent.is_ok(),
        "P0-16: path-scoped MERGE_HEAD without blamed path must allow blame on innocent.txt: {:?}",
        blame_innocent.err()
    );

    // 7. P0-17: SHA-256 repo blame & cat-file validation succeed cleanly.
    let s256_dir = temp.path().join("r23_sha256");
    std::fs::create_dir_all(&s256_dir).unwrap();
    run_git(&s256_dir, &["init", "--object-format=sha256", "-b", "main"]);
    std::fs::write(s256_dir.join("src.rs"), "line 1\nline 2\n").unwrap();
    run_git(&s256_dir, &["add", "src.rs"]);
    run_git(&s256_dir, &["commit", "-m", "init 256"]);
    verify_blame_cli_history_tree_dags_nonblocking(&s256_dir, None, "src.rs", &tok)
        .expect("P0-17: sha256 pre-check must succeed");
    let res256 = crate::blame::compute_blame_via_cli(Some(&s256_dir), None, "src.rs")
        .expect("P0-17: sha256 blame must succeed");
    assert_eq!(res256.lines.len(), 2);
}

#[test]
fn test_extensions_partial_clone_detected_in_primary_config_and_allows_missing_promisor_tree() {
    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. Primary `.git/config` with `[extensions] partialClone = origin` (and NO
    //    `remote.origin.promisor` / `partialCloneFilter` / `.promisor` packfile).
    let repo_dir = temp.path().join("partial_ext_repo");
    std::fs::create_dir_all(repo_dir.join("sub")).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    std::fs::write(repo_dir.join("root.txt"), "hello\n").unwrap();
    std::fs::write(repo_dir.join("sub/nested.txt"), "nested\n").unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "initial"]);

    // Enable `extensions.partialClone = origin` in `.git/config` without promisor remote keys.
    run_git(&repo_dir, &["config", "core.repositoryformatversion", "1"]);
    run_git(&repo_dir, &["config", "extensions.partialClone", "origin"]);

    // Verify `ConfigSanitizationScanner::has_partial_clone_config()` returns `true`.
    let mut scanner = ConfigSanitizationScanner::default();
    let git_dir = repo_dir.join(".git");
    scanner.scan_git_dir(&git_dir, &repo_dir, true, false);
    assert!(
        scanner.has_partial_clone_config(),
        "primary .git/config `[extensions] partialClone = origin` must be detected"
    );

    // Delete the loose `sub` tree object to simulate an unfetched promisor tree (with no
    // `.promisor` packfile present), and verify `safe_git_command` still succeeds.
    let sub_tree_oid = run_git(&repo_dir, &["rev-parse", "HEAD:sub"]);
    let loose_sub = git_dir
        .join("objects")
        .join(&sub_tree_oid[..2])
        .join(&sub_tree_oid[2..]);
    std::fs::remove_file(&loose_sub).expect("remove loose sub tree object");

    let safe_cmd = safe_git_command(&repo_dir);
    assert!(
        safe_cmd.is_ok(),
        "safe_git_command must allow missing promisor tree when extensions.partialClone is set: {:?}",
        safe_cmd.err()
    );

    // 2. `[extensions] partialClone = origin` ONLY inside an `[includeIf]` target (never
    //    eligible for repo-format keys) must NOT trigger `has_partial_clone_config()`.
    let inc_repo = temp.path().join("include_if_ext_repo");
    std::fs::create_dir_all(&inc_repo).unwrap();
    run_git(&inc_repo, &["init", "-b", "main"]);
    let inc_cfg = inc_repo.join(".git/ext_inc.cfg");
    std::fs::write(&inc_cfg, "[extensions]\n\tpartialClone = origin\n").unwrap();
    let mut cfg_text = std::fs::read_to_string(inc_repo.join(".git/config")).unwrap();
    cfg_text.push_str("[includeIf \"gitdir:.\"]\n\tpath = ext_inc.cfg\n");
    std::fs::write(inc_repo.join(".git/config"), cfg_text).unwrap();

    let mut inc_scanner = ConfigSanitizationScanner::default();
    inc_scanner.scan_git_dir(&inc_repo.join(".git"), &inc_repo, true, false);
    assert!(
        !inc_scanner.has_partial_clone_config(),
        "[extensions] partialClone inside [includeIf] must not set allow_repo_format"
    );

    // 3. Reftable AND SHA-256 partial clones with unfetched promisor subtrees under
    //    `HEAD^{tree}` must succeed through `probe_index_and_head_via_locked_git` instead
    //    of failing closed on `git ls-tree -r -z` under `GIT_NO_LAZY_FETCH=1`.
    for (label, extra_init_args) in [
        ("partial_reftable", &["--ref-format=reftable"][..]),
        ("partial_sha256", &["--object-format=sha256"][..]),
    ] {
        let p_dir = temp.path().join(label);
        std::fs::create_dir_all(p_dir.join("sub")).unwrap();
        let mut init_args = vec!["init", "-b", "main"];
        init_args.extend_from_slice(extra_init_args);
        run_git(&p_dir, &init_args);
        std::fs::write(p_dir.join("root.txt"), "hello\n").unwrap();
        std::fs::write(p_dir.join("sub/nested.txt"), "nested\n").unwrap();
        run_git(&p_dir, &["add", "."]);
        run_git(&p_dir, &["commit", "-m", "initial"]);

        run_git(&p_dir, &["config", "core.repositoryformatversion", "1"]);
        run_git(&p_dir, &["config", "extensions.partialClone", "origin"]);

        let sub_oid = run_git(&p_dir, &["rev-parse", "HEAD:sub"]);
        let loose_sub_obj = p_dir
            .join(".git/objects")
            .join(&sub_oid[..2])
            .join(&sub_oid[2..]);
        std::fs::remove_file(&loose_sub_obj).expect("remove loose sub tree object");

        let res = safe_git_command(&p_dir);
        assert!(
            res.is_ok(),
            "{label}: safe_git_command must allow missing promisor subtree under HEAD: {:?}",
            res.err()
        );
    }
}
