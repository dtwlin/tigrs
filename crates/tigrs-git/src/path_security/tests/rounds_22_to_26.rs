// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Hardening regression tests covering rounds 22 through 26.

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
fn test_round22_symref_escape_ieot_differential_and_self_ref_sharedindex() {
    let temp = tempfile::TempDir::new().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "gc.auto=0"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mkfifo = |path: &Path| {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed at {}", path.display());
    };
    let append_index_entry = |buf: &mut Vec<u8>, entry_path: &[u8]| {
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
        buf.extend_from_slice(&0u32.to_be_bytes()); // dev
        buf.extend_from_slice(&0u32.to_be_bytes()); // ino
        buf.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
        buf.extend_from_slice(&0u32.to_be_bytes()); // uid
        buf.extend_from_slice(&0u32.to_be_bytes()); // gid
        buf.extend_from_slice(&5u32.to_be_bytes()); // size
        buf.extend_from_slice(&[0x22u8; 20]); // sha1
        let flags = (entry_path.len().min(0x0fff)) as u16;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(entry_path);
        let entry_len = 62 + entry_path.len();
        let pad = 8 - (entry_len % 8);
        buf.extend(std::iter::repeat_n(0u8, pad));
    };
    let sha1_of = |data: &[u8]| -> [u8; 20] {
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(data);
        let d = hasher.try_finalize().unwrap();
        let mut out = [0u8; 20];
        out.copy_from_slice(d.as_bytes());
        out
    };

    // 1. P0-1: Loose-ref / stash symrefs pointing to unvalidated `.git/` subdirs, symlinked
    //    dirs (`.git/devlink -> /dev`), `.git/worktrees/<wt>/HEAD`, and DWIM `.git/tags/`.
    let r1 = temp.path().join("r22_p0_1_symrefs");
    std::fs::create_dir_all(&r1).unwrap();
    run_git(
        &r1,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
    run_git(&r1, &["add", "a.txt"]);
    run_git(
        &r1,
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
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

    // 1a. Symref into `.git/hooks/trap` FIFO
    let hooks_trap = r1.join(".git/hooks/trap");
    std::fs::create_dir_all(r1.join(".git/hooks")).unwrap();
    mkfifo(&hooks_trap);
    let ref_trap = r1.join(".git/refs/heads/trap");
    std::fs::write(&ref_trap, "ref: hooks/trap\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r1)),
            Err(TigError::Security(_))
        ),
        "R22 P0-1a: symref to hooks/trap FIFO must fail closed in discover_repository"
    );
    assert!(
        matches!(eng1.list_refs(), Err(TigError::Security(_))),
        "R22 P0-1b: symref to hooks/trap FIFO must fail closed in list_refs"
    );
    assert!(
        matches!(eng1.resolve_revision("trap"), Err(TigError::Security(_))),
        "R22 P0-1c: symref to hooks/trap FIFO must fail closed in resolve_revision"
    );
    std::fs::remove_file(&ref_trap).unwrap();
    // Direct lookup of `hooks/trap` must also fail closed!
    assert!(
        matches!(
            eng1.resolve_revision("hooks/trap"),
            Err(TigError::Security(_))
        ),
        "R22 P0-1d: direct resolve_revision(hooks/trap) must fail closed"
    );
    std::fs::remove_file(&hooks_trap).unwrap();

    // 1b. Symref into `.git/devlink -> /dev` (`ref: devlink/zero`)
    let devlink = r1.join(".git/devlink");
    std::os::unix::fs::symlink("/dev", &devlink).unwrap();
    let stash_ref = r1.join(".git/refs/stash");
    std::fs::write(&stash_ref, "ref: devlink/zero\n").unwrap();
    assert!(
        matches!(eng1.list_stashes(), Err(TigError::Security(_))),
        "R22 P0-1e: stash symref to devlink/zero must fail closed in list_stashes"
    );
    std::fs::remove_file(&stash_ref).unwrap();
    assert!(
        matches!(
            eng1.resolve_revision("devlink/zero"),
            Err(TigError::Security(_))
        ),
        "R22 P0-1f: direct resolve_revision(devlink/zero) must fail closed"
    );
    std::fs::remove_file(&devlink).unwrap();

    // 1c. `.git/worktrees/evil/HEAD` FIFO (both via symref and direct `read_reflog`)
    let wt_evil = r1.join(".git/worktrees/evil");
    std::fs::create_dir_all(&wt_evil).unwrap();
    mkfifo(&wt_evil.join("HEAD"));
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r1)),
            Err(TigError::Security(_))
        ),
        "R22 P0-1g: .git/worktrees/evil/HEAD FIFO must fail closed in discover_repository"
    );
    assert!(
        matches!(
            eng1.read_reflog("worktrees/evil/HEAD"),
            Err(TigError::Security(_))
        ),
        "R22 P0-1h: .git/worktrees/evil/HEAD FIFO must fail closed in read_reflog"
    );
    std::fs::remove_dir_all(r1.join(".git/worktrees")).unwrap();

    // 1d. DWIM `.git/tags/dwim_trap` FIFO
    std::fs::create_dir_all(r1.join(".git/tags")).unwrap();
    mkfifo(&r1.join(".git/tags/dwim_trap"));
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r1)),
            Err(TigError::Security(_))
        ),
        "R22 P0-1i: .git/tags/dwim_trap FIFO must fail closed in discover_repository"
    );
    std::fs::remove_dir_all(r1.join(".git/tags")).unwrap();

    // 2. P0-2: Crafted v2 `.git/index` with `EOIE` + `IEOT` hiding Entry 0 (`../outside_secret.txt`)
    //    plus `[index] threads = 4` in `.git/config`, and OOB `IEOT` offset panic check.
    std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET\n").unwrap();
    let r2 = temp.path().join("r22_p0_2_ieot_bypass");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(
        &r2,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r2.join("a.txt"), "safe\n").unwrap();
    // Force multi-threaded config in untrusted repo `.git/config` — must be overridden by `index.threads=1`.
    run_git(&r2, &["config", "index.threads", "4"]);
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();

    let build_ieot_index = |ieot_offset: u32, hide_entry0: bool| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DIRC");
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&2u32.to_be_bytes()); // num_entries = 2
        append_index_entry(
            &mut buf,
            if hide_entry0 {
                b"../outside_secret.txt"
            } else {
                b"a.txt"
            },
        );
        let off1 = buf.len() as u32;
        append_index_entry(&mut buf, b"b.txt");

        let ext_start = buf.len() as u32;
        // IEOT extension: version=1 (4B) + 1 chunk (offset: 4B, count: 4B)
        let mut ieot_payload = Vec::new();
        ieot_payload.extend_from_slice(&1u32.to_be_bytes());
        ieot_payload.extend_from_slice(&if hide_entry0 { off1 } else { ieot_offset }.to_be_bytes());
        ieot_payload.extend_from_slice(&1u32.to_be_bytes());
        let mut ext_buf = Vec::new();
        ext_buf.extend_from_slice(b"IEOT");
        ext_buf.extend_from_slice(&(ieot_payload.len() as u32).to_be_bytes());
        ext_buf.extend_from_slice(&ieot_payload);
        let ext_hash = sha1_of(&ext_buf);
        buf.extend_from_slice(&ext_buf);

        // EOIE extension: offset (4B) + sha1(preceding extensions) (20B)
        buf.extend_from_slice(b"EOIE");
        buf.extend_from_slice(&24u32.to_be_bytes());
        buf.extend_from_slice(&ext_start.to_be_bytes());
        buf.extend_from_slice(&ext_hash);

        let trailer = sha1_of(&buf);
        buf.extend_from_slice(&trailer);
        buf
    };

    // 2a. Hidden Entry 0 (`../outside_secret.txt`) must NOT be skipped by `IEOT`!
    std::fs::write(r2.join(".git/index"), build_ieot_index(0, true)).unwrap();
    assert!(
        matches!(
            eng2.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R22 P0-2a: EOIE+IEOT must not hide ../outside_secret.txt from load_status"
    );
    assert!(
        matches!(
            eng2.compute_status_section_diff(crate::status::StatusSection::Unstaged, &[]),
            Err(TigError::Security(_))
        ),
        "R22 P0-2b: EOIE+IEOT must not hide ../outside_secret.txt from compute_status_section_diff"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R22 P0-2c: EOIE+IEOT must not hide ../outside_secret.txt from build_repo_config_sanitization"
    );

    // 2b. OOB `IEOT` offset (`0x00FF_FFFF`) must NOT panic!
    std::fs::write(r2.join(".git/index"), build_ieot_index(0x00FF_FFFF, false)).unwrap();
    assert!(
        eng2.load_status(&tigrs_core::CancellationToken::none())
            .is_ok(),
        "R22 P0-2d: OOB IEOT offset must not panic when index.threads=1"
    );

    // 3. P1-1: Self-referential split-index `sharedindex.*` must fail closed cleanly (no stack overflow!).
    let r3 = temp.path().join("r22_p1_1_self_ref_sharedindex");
    std::fs::create_dir_all(&r3).unwrap();
    run_git(
        &r3,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    let eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();

    let target_oid = [0x11u8; 20];
    let target_hex = "1111111111111111111111111111111111111111";
    let build_link_index = |null_trailer: bool| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DIRC");
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(b"link");
        buf.extend_from_slice(&20u32.to_be_bytes());
        buf.extend_from_slice(&target_oid);
        if null_trailer {
            buf.extend_from_slice(&[0u8; 20]);
        } else {
            let trailer = sha1_of(&buf);
            buf.extend_from_slice(&trailer);
        }
        buf
    };
    std::fs::write(r3.join(".git/index"), build_link_index(false)).unwrap();
    std::fs::write(
        r3.join(format!(".git/sharedindex.{target_hex}")),
        build_link_index(true),
    )
    .unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r3)),
            Err(TigError::Security(_))
        ),
        "R22 P1-1a: self-referential null-checksum sharedindex must fail closed in discover_repository"
    );
    assert!(
        matches!(
            eng3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R22 P1-1b: self-referential sharedindex must fail closed in load_status"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&r3),
            Err(TigError::Security(_))
        ),
        "R22 P1-1c: self-referential sharedindex must fail closed in build_repo_config_sanitization"
    );

    // Also verify a valid-checksum `sharedindex.<sha1>` containing a nested `link` extension fails closed!
    let valid_nested_shared = build_link_index(false);
    let valid_sha_hex =
        gix::ObjectId::from_bytes_or_panic(&valid_nested_shared[valid_nested_shared.len() - 20..])
            .to_hex()
            .to_string();
    let valid_shared_path = r3.join(format!(".git/sharedindex.{valid_sha_hex}"));
    std::fs::write(&valid_shared_path, &valid_nested_shared).unwrap();
    assert!(
        verify_index_binary_nonblocking(&valid_shared_path, true).is_err(),
        "R22 P1-1d: valid-checksum sharedindex with nested link extension must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn test_round23_reverse_ieot_cr_symref_revspec_and_index_ext_bombs() {
    let temp = tempfile::TempDir::new().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "gc.auto=0"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mkfifo = |path: &Path| {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed at {}", path.display());
    };
    let sha1_of = |data: &[u8]| -> [u8; 20] {
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(data);
        let d = hasher.try_finalize().unwrap();
        let mut out = [0u8; 20];
        out.copy_from_slice(d.as_bytes());
        out
    };
    let append_v2_entry = |buf: &mut Vec<u8>, entry_path: &[u8], oid: &[u8; 20]| {
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
        buf.extend_from_slice(&0u32.to_be_bytes()); // dev
        buf.extend_from_slice(&0u32.to_be_bytes()); // ino
        buf.extend_from_slice(&0o100_644u32.to_be_bytes()); // mode
        buf.extend_from_slice(&0u32.to_be_bytes()); // uid
        buf.extend_from_slice(&0u32.to_be_bytes()); // gid
        buf.extend_from_slice(&5u32.to_be_bytes()); // size
        buf.extend_from_slice(oid);
        let flags = (entry_path.len().min(0x0fff)) as u16;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(entry_path);
        let entry_len = 62 + entry_path.len();
        let pad = 8 - (entry_len % 8);
        buf.extend(std::iter::repeat_n(0u8, pad));
    };

    // 1. P0-1: Reverse `EOIE` + `IEOT` parser differential (`gix` single-threaded vs C `git`
    //    multi-threaded) hiding `../outside_secret.txt` inside an `XXXX` extension.
    std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET_R23\n").unwrap();
    let r1 = temp.path().join("r23_p0_1_reverse_ieot");
    std::fs::create_dir_all(&r1).unwrap();
    run_git(
        &r1,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r1.join("a.txt"), "benign\n").unwrap();
    run_git(&r1, &["add", "a.txt"]);
    run_git(
        &r1,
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
    run_git(&r1, &["config", "index.threads", "4"]);
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

    // Get blob OID for `a.txt` so `git diff` can hash/diff cleanly.
    let blob_hex = String::from_utf8(
        std::process::Command::new("git")
            .args(["rev-parse", "HEAD:a.txt"])
            .current_dir(&r1)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let blob_oid = gix::ObjectId::from_hex(blob_hex.trim().as_bytes()).unwrap();
    let mut oid_arr = [0u8; 20];
    oid_arr.copy_from_slice(blob_oid.as_bytes());

    let mut rev_idx = Vec::new();
    rev_idx.extend_from_slice(b"DIRC");
    rev_idx.extend_from_slice(&2u32.to_be_bytes());
    rev_idx.extend_from_slice(&1u32.to_be_bytes());
    append_v2_entry(&mut rev_idx, b"a.txt", &oid_arr);
    let ext_start = rev_idx.len() as u32;

    let mut xxxx_payload = Vec::new();
    append_v2_entry(&mut xxxx_payload, b"../outside_secret.txt", &oid_arr);
    let mut ext_buf = Vec::new();
    ext_buf.extend_from_slice(b"XXXX");
    ext_buf.extend_from_slice(&(xxxx_payload.len() as u32).to_be_bytes());
    ext_buf.extend_from_slice(&xxxx_payload);
    let ieot_payload = {
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&(ext_start + 8).to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        p
    };
    ext_buf.extend_from_slice(b"IEOT");
    ext_buf.extend_from_slice(&(ieot_payload.len() as u32).to_be_bytes());
    ext_buf.extend_from_slice(&ieot_payload);
    let ext_hash = sha1_of(&ext_buf);
    rev_idx.extend_from_slice(&ext_buf);
    rev_idx.extend_from_slice(b"EOIE");
    rev_idx.extend_from_slice(&24u32.to_be_bytes());
    rev_idx.extend_from_slice(&ext_start.to_be_bytes());
    rev_idx.extend_from_slice(&ext_hash);
    let trailer = sha1_of(&rev_idx);
    rev_idx.extend_from_slice(&trailer);
    std::fs::write(r1.join(".git/index"), &rev_idx).unwrap();

    let plan = build_repo_config_sanitization(&r1).expect("plan");
    assert!(
        plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("index.threads"),
            std::ffi::OsString::from("1")
        )),
        "R23 P0-1a: safe_git_command must pin index.threads=1"
    );
    let diff = eng1
        .compute_status_section_diff(crate::status::StatusSection::Unstaged, &[])
        .expect("unstaged diff");
    let leaked = diff.files.iter().any(|f| {
        f.path.contains("outside_secret")
            || f.hunks
                .iter()
                .any(|h| h.lines.iter().any(|l| l.content.contains("TOP_SECRET_R23")))
    });
    assert!(
        !leaked,
        "R23 P0-1b: reverse EOIE+IEOT must never exfiltrate ../outside_secret.txt"
    );

    // 2. P0-2 & P0-3: `\r` symref truncation, `^<ref>`, `@{-1}` via logs/HEAD, and `@{u}` via config.
    let r2 = temp.path().join("r23_p0_2_3_symref_and_revspecs");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(
        &r2,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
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
            "init",
        ],
    );
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();

    // 2a. Interior `\r` symref into `.git/worktrees/evil/hooks/trap` FIFO
    std::fs::create_dir_all(r2.join(".git/worktrees/evil/hooks")).unwrap();
    let wt_hook_fifo = r2.join(".git/worktrees/evil/hooks/trap");
    mkfifo(&wt_hook_fifo);
    let cr_ref = r2.join(".git/refs/heads/cr_trap");
    std::fs::write(&cr_ref, b"ref: worktrees/evil/hooks/trap\rx\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r2)),
            Err(TigError::Security(_))
        ),
        "R23 P0-2a: CR-truncated symref to FIFO must fail closed in discover_repository"
    );
    assert!(
        matches!(eng2.resolve_revision("cr_trap"), Err(TigError::Security(_))),
        "R23 P0-2b: CR-truncated symref to FIFO must fail closed in resolve_revision"
    );
    std::fs::remove_file(&cr_ref).unwrap();

    // 2b. `^`-prefixed exclusion specs in `resolve_revision` and `read_reflog`
    std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
    let hook_fifo = r2.join(".git/hooks/trap");
    mkfifo(&hook_fifo);
    assert!(
        matches!(
            eng2.resolve_revision("^worktrees/evil/hooks/trap"),
            Err(TigError::Security(_))
        ),
        "R23 P0-3a: ^-prefixed refspec must fail closed in resolve_revision"
    );
    assert!(
        matches!(eng2.read_reflog("^hooks/trap"), Err(TigError::Security(_))),
        "R23 P0-3b: ^-prefixed refspec must fail closed in read_reflog"
    );

    // 2c. `@{-1}` via `checkout: moving from hooks/trap to main` in `.git/logs/HEAD`
    let log_head = r2.join(".git/logs/HEAD");
    let orig_log = std::fs::read(&log_head).unwrap();
    let mut poisoned_log = orig_log.clone();
    poisoned_log.extend_from_slice(
        b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice Developer <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
    );
    std::fs::write(&log_head, &poisoned_log).unwrap();
    assert!(
        matches!(eng2.resolve_revision("@{-1}"), Err(TigError::Security(_))),
        "R23 P0-3c: @{{-1}} pointing to FIFO via logs/HEAD must fail closed in resolve_revision"
    );
    assert!(
        matches!(eng2.read_reflog("@{-1}"), Err(TigError::Security(_))),
        "R23 P0-3d: @{{-1}} pointing to FIFO via logs/HEAD must fail closed in read_reflog"
    );
    std::fs::write(&log_head, &orig_log).unwrap();

    // 2d. `main@{u}` via `[branch "main"] remote = . ; merge = hooks/trap`
    run_git(&r2, &["config", "branch.main.remote", "."]);
    run_git(&r2, &["config", "branch.main.merge", "hooks/trap"]);
    assert!(
        matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
        "R23 P0-3e: main@{{u}} targeting FIFO via branch.main.merge must fail closed in read_reflog"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R23 P0-3f: branch.main.merge targeting FIFO must fail closed in build_repo_config_sanitization"
    );

    // 3. P0-4 & P1-1: Deeply nested `TREE` & `UNTR` extensions + V4 delta-path OOM + `REUC` OOM.
    let r3 = temp.path().join("r23_p0_4_p1_1_index_bombs");
    std::fs::create_dir_all(&r3).unwrap();
    run_git(
        &r3,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    let eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();

    let wrap_ext_index = |sig: &[u8; 4], payload: &[u8]| -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"DIRC");
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(sig);
        b.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        b.extend_from_slice(payload);
        let tr = sha1_of(&b);
        b.extend_from_slice(&tr);
        b
    };

    // 3a. Deeply nested `TREE` extension (300 frames -> exceeds MAX_EXT_DEPTH = 256)
    let mut tree_payload = Vec::new();
    for _ in 0..300 {
        tree_payload.extend_from_slice(b"\0-1 1\n");
    }
    tree_payload.extend_from_slice(b"\0-1 0\n");
    let deep_tree_idx = wrap_ext_index(b"TREE", &tree_payload);
    let shared_hex = gix::ObjectId::from_bytes_or_panic(&deep_tree_idx[deep_tree_idx.len() - 20..])
        .to_hex()
        .to_string();
    let shared_tree_path = r3.join(format!(".git/sharedindex.{shared_hex}"));
    std::fs::write(&shared_tree_path, &deep_tree_idx).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r3)),
            Err(TigError::Security(_))
        ),
        "R23 P0-4a: deeply nested TREE sharedindex must fail closed in discover_repository"
    );
    std::fs::remove_file(&shared_tree_path).unwrap();
    std::fs::write(r3.join(".git/index"), &deep_tree_idx).unwrap();
    assert!(
        matches!(
            eng3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R23 P0-4b: deeply nested TREE .git/index must fail closed in load_status"
    );

    // 3b. Deeply nested `UNTR` extension (300 nested directory blocks)
    let mut untr_payload = Vec::new();
    untr_payload.push(0); // identifier_len = 0
    untr_payload.extend(std::iter::repeat_n(0u8, 36 + 36 + 4 + 20 + 20)); // stats + flags + oids
    untr_payload.push(0); // exclude_per_dir = ""
    // varint(301) = [(301 >> 7) - 1 | 0x80, 301 & 0x7f] = [0x81, 0x2d]
    untr_payload.extend_from_slice(&[0x81, 0x2d]);
    for _ in 0..300 {
        untr_payload.extend_from_slice(&[0x00, 0x01, 0x00]); // 0 untracked, 1 subdir, ""
    }
    untr_payload.extend_from_slice(&[0x00, 0x00, 0x00]); // leaf: 0 untracked, 0 subdirs, ""
    untr_payload.push(0); // trailing NUL
    let deep_untr_idx = wrap_ext_index(b"UNTR", &untr_payload);
    std::fs::write(r3.join(".git/index"), &deep_untr_idx).unwrap();
    assert!(
        matches!(
            eng3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R23 P0-4c: deeply nested UNTR .git/index must fail closed in load_status"
    );

    // 3c. V4 quadratic delta-path OOM bomb (60 KiB Entry 0 + 2,500 delta entries -> ~150 MiB!)
    let mut v4_idx = Vec::new();
    v4_idx.extend_from_slice(b"DIRC");
    v4_idx.extend_from_slice(&4u32.to_be_bytes());
    v4_idx.extend_from_slice(&2_501u32.to_be_bytes());
    // Entry 0: 60 KiB path
    v4_idx.extend(std::iter::repeat_n(0u8, 40));
    v4_idx.extend_from_slice(&[0x33u8; 20]);
    v4_idx.extend_from_slice(&0x0fffu16.to_be_bytes());
    v4_idx.push(0); // strip_len = 0
    v4_idx.extend(std::iter::repeat_n(b'a', 60 * 1024));
    v4_idx.push(0);
    // 2,500 delta entries: strip_len = 0, suffix = "" (copies 60 KiB each = ~150 MiB total!)
    for _ in 0..2_500 {
        v4_idx.extend(std::iter::repeat_n(0u8, 40));
        v4_idx.extend_from_slice(&[0x33u8; 20]);
        v4_idx.extend_from_slice(&0x0fffu16.to_be_bytes());
        v4_idx.push(0); // strip_len = 0
        v4_idx.push(0); // empty suffix
    }
    let v4_trailer = sha1_of(&v4_idx);
    v4_idx.extend_from_slice(&v4_trailer);
    std::fs::write(r3.join(".git/index"), &v4_idx).unwrap();
    assert!(
        matches!(
            eng3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R23 P1-1a: V4 quadratic delta-path OOM bomb must fail closed in load_status"
    );

    // 3d. `REUC` memory amplification bomb (~500,000 minimal 7-byte records = 3.5 MiB -> ~72 MiB > 64 MiB budget)
    let mut reuc_payload = Vec::with_capacity(500_000 * 7);
    for _ in 0..500_000 {
        reuc_payload.extend_from_slice(b"\x000\x000\x000\x00");
    }
    let reuc_idx = wrap_ext_index(b"REUC", &reuc_payload);
    std::fs::write(r3.join(".git/index"), &reuc_idx).unwrap();
    assert!(
        matches!(
            eng3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R23 P1-1b: REUC amplification bomb must fail closed in load_status"
    );
}

#[cfg(unix)]
#[test]
fn test_round24_v4_entry0_0x0fff_colon_rev_reflog_tab_config_cap_and_at_ref() {
    let temp = tempfile::TempDir::new().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "gc.auto=0"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mkfifo = |path: &Path| {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed at {}", path.display());
    };
    let sha1_of = |data: &[u8]| -> [u8; 20] {
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(data);
        let d = hasher.try_finalize().unwrap();
        let mut out = [0u8; 20];
        out.copy_from_slice(d.as_bytes());
        out
    };

    let r1 = temp.path().join("r24_index_checks");
    std::fs::create_dir_all(&r1).unwrap();
    run_git(
        &r1,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r1.join("a.txt"), "ok\n").unwrap();
    run_git(&r1, &["add", "a.txt"]);
    run_git(
        &r1,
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
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();

    // 1. P0-1: V4 Entry 0 with `strip_len = 1` + deeply nested `TREE` extension must fail closed!
    let mut v4_bad_e0 = Vec::new();
    v4_bad_e0.extend_from_slice(b"DIRC");
    v4_bad_e0.extend_from_slice(&4u32.to_be_bytes());
    v4_bad_e0.extend_from_slice(&1u32.to_be_bytes());
    v4_bad_e0.extend(std::iter::repeat_n(0u8, 40));
    v4_bad_e0.extend_from_slice(&[0x33u8; 20]);
    v4_bad_e0.extend_from_slice(&5u16.to_be_bytes());
    v4_bad_e0.push(1); // non-zero strip_len = 1 on Entry 0!
    v4_bad_e0.extend_from_slice(b"a.txt\0");
    let mut tree_payload = Vec::new();
    for _ in 0..300 {
        tree_payload.extend_from_slice(b"\0-1 1\n");
    }
    tree_payload.extend_from_slice(b"\0-1 0\n");
    v4_bad_e0.extend_from_slice(b"TREE");
    v4_bad_e0.extend_from_slice(&(tree_payload.len() as u32).to_be_bytes());
    v4_bad_e0.extend_from_slice(&tree_payload);
    let tr1 = sha1_of(&v4_bad_e0);
    v4_bad_e0.extend_from_slice(&tr1);
    std::fs::write(r1.join(".git/index"), &v4_bad_e0).unwrap();
    assert!(
        matches!(
            eng1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R24 P0-1: V4 Entry 0 non-zero strip_len must fail closed in load_status"
    );

    // 2. P0-3: `resolve_revision(":a.txt")` must also validate `.git/index`!
    assert!(
        matches!(eng1.resolve_revision(":a.txt"), Err(TigError::Security(_))),
        "R24 P0-3: resolve_revision(:a.txt) must fail closed on hostile .git/index"
    );

    // 3. P0-2: V2 `flags & 0x0fff == 0x0fff` entry must fail closed!
    let mut v2_0fff = Vec::new();
    v2_0fff.extend_from_slice(b"DIRC");
    v2_0fff.extend_from_slice(&2u32.to_be_bytes());
    v2_0fff.extend_from_slice(&1u32.to_be_bytes());
    v2_0fff.extend(std::iter::repeat_n(0u8, 40));
    v2_0fff.extend_from_slice(&[0x44u8; 20]);
    v2_0fff.extend_from_slice(&0x8fffu16.to_be_bytes()); // ASSUME_VALID | 0x0fff
    v2_0fff.extend(std::iter::repeat_n(b'a', 4098));
    v2_0fff.extend(std::iter::repeat_n(0u8, 8));
    let tr2 = sha1_of(&v2_0fff);
    v2_0fff.extend_from_slice(&tr2);
    std::fs::write(r1.join(".git/index"), &v2_0fff).unwrap();
    assert!(
        matches!(
            eng1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R24 P0-2: V2 0x0fff entry must fail closed to prevent gix/git padding differential"
    );

    // 4. P0-4, P0-5, P1-1: `\t`-spoofed logs/HEAD, 4096+ config ref targets, wildcard refspecs,
    //    and ref names containing `@`.
    let r2 = temp.path().join("r24_ref_checks");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(
        &r2,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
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
            "init",
        ],
    );
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
    std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
    mkfifo(&r2.join(".git/hooks/trap"));
    mkfifo(&r2.join(".git/hooks/xtrap"));
    mkfifo(&r2.join(".git/hooks/a@b"));

    // 4a. P0-4: Committer name spoofing `checkout: moving from main to x` before `\t`
    let log_head = r2.join(".git/logs/HEAD");
    let orig_log = std::fs::read(&log_head).unwrap();
    let mut spoof_log = orig_log.clone();
    spoof_log.extend_from_slice(
        b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 checkout: moving from main to x <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
    );
    std::fs::write(&log_head, &spoof_log).unwrap();
    assert!(
        matches!(eng2.resolve_revision("@{-1}"), Err(TigError::Security(_))),
        "R24 P0-4: pre-tab committer spoof must not bypass @{{-1}} FIFO validation"
    );
    std::fs::write(&log_head, &orig_log).unwrap();

    // 4b. P1-1: Ref name containing `@` (`hooks/a@b^0` and `hooks/a@b@{0}`)
    assert!(
        matches!(
            eng2.resolve_revision("hooks/a@b^0"),
            Err(TigError::Security(_))
        ),
        "R24 P1-1a: ref name containing @ with ^0 must fail closed in resolve_revision"
    );
    assert!(
        matches!(eng2.read_reflog("hooks/a@b^0"), Err(TigError::Security(_))),
        "R24 P1-1b: ref name containing @ with ^0 must fail closed in read_reflog"
    );

    // 4c. P0-5a: 4,096+ duplicate benign merge lines + malicious last merge line
    let cfg_path = r2.join(".git/config");
    let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
    let mut spam_cfg = orig_cfg.clone();
    spam_cfg.push_str("\n[branch \"main\"]\n\tremote = .\n");
    for _ in 0..4_100 {
        spam_cfg.push_str("\tmerge = refs/heads/main\n");
    }
    spam_cfg.push_str("\tmerge = hooks/trap\n");
    std::fs::write(&cfg_path, &spam_cfg).unwrap();
    assert!(
        matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
        "R24 P0-5a: 4100 benign merges + final FIFO merge must fail closed"
    );

    // 4d. P0-5b: Mid-component wildcard `hooks/x*` and bare wildcard `*`
    let mid_wc_cfg = format!(
        "{orig_cfg}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/trap\n[remote \"origin\"]\n\tfetch = +refs/heads/*:hooks/x*\n"
    );
    std::fs::write(&cfg_path, &mid_wc_cfg).unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R24 P0-5b: mid-component wildcard hooks/x* with hooks/xtrap FIFO must fail closed"
    );

    let bare_wc_cfg = format!(
        "{orig_cfg}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/hooks/trap\n[remote \"origin\"]\n\tfetch = +refs/heads/*:*\n"
    );
    std::fs::write(&cfg_path, &bare_wc_cfg).unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R24 P0-5c: bare root wildcard * refspec must fail closed"
    );
    std::fs::write(&cfg_path, &orig_cfg).unwrap();

    // 5. P2-2: TREE cumulative try_reserve bomb (250 nested nodes each declaring 1_300_000 children)
    let mut reserve_tree = Vec::new();
    for _ in 0..250 {
        reserve_tree.extend_from_slice(b"\0-1 1300000\n");
    }
    assert!(
        verify_index_tree_extension_iterative(&reserve_tree, 20).is_err(),
        "R24 P2-2: TREE cumulative reserve bomb must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn test_round25_v4_flags_varint_reflog_tab_branches_remotes_at_sep_and_include_dos() {
    let temp = tempfile::TempDir::new().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "gc.auto=0"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mkfifo = |path: &Path| {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed at {}", path.display());
    };
    let sha1_of = |data: &[u8]| -> [u8; 20] {
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(data);
        let d = hasher.try_finalize().unwrap();
        let mut out = [0u8; 20];
        out.copy_from_slice(d.as_bytes());
        out
    };

    // 1. P0-1 & P1-1: Real V4 index succeeds (zero false positive), while V4 mismatched
    //    `flags & 0x0fff` and overflowing 2^64 varint both fail closed!
    let r1 = temp.path().join("r25_v4_index");
    std::fs::create_dir_all(r1.join("sub")).unwrap();
    run_git(
        &r1,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
    std::fs::write(r1.join("sub/file.txt"), "world\n").unwrap();
    run_git(&r1, &["update-index", "--index-version", "4"]);
    run_git(&r1, &["add", "a.txt", "sub/file.txt"]);
    run_git(
        &r1,
        &[
            "-c",
            "user.name=Alice Developer",
            "-c",
            "user.email=alice@example.com",
            "commit",
            "-m",
            "v4 init",
        ],
    );
    let eng1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();
    assert!(
        eng1.load_status(&tigrs_core::CancellationToken::none())
            .is_ok(),
        "R25 P0-1a: genuine git V4 index must pass load_status without false positive"
    );

    // 1b. V4 entry with mismatched `flags & 0x0fff` (declares len 0, actual NUL path len 5)
    let mut v4_flags_mismatch = Vec::new();
    v4_flags_mismatch.extend_from_slice(b"DIRC");
    v4_flags_mismatch.extend_from_slice(&4u32.to_be_bytes());
    v4_flags_mismatch.extend_from_slice(&1u32.to_be_bytes());
    v4_flags_mismatch.extend(std::iter::repeat_n(0u8, 40));
    v4_flags_mismatch.extend_from_slice(&[0x11u8; 20]);
    v4_flags_mismatch.extend_from_slice(&0u16.to_be_bytes()); // flags=0 != len("a.txt")=5
    v4_flags_mismatch.push(0); // strip_len=0
    v4_flags_mismatch.extend_from_slice(b"a.txt\0");
    let tr = sha1_of(&v4_flags_mismatch);
    v4_flags_mismatch.extend_from_slice(&tr);
    std::fs::write(r1.join(".git/index"), &v4_flags_mismatch).unwrap();
    assert!(
        matches!(
            eng1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R25 P0-1b: V4 mismatched flags & 0x0fff must fail closed"
    );

    // 1c. P1-1: 10-byte overflowing 2^64 varint `[0x80, 0xff*8, 0x00]` must NOT wrap to 0!
    let overflow_varint = [0x80u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    assert!(
        decode_git_varint(&overflow_varint).is_none(),
        "R25 P1-1a: decode_git_varint must reject 2^64 overflow instead of wrapping to 0"
    );
    let mut v4_overflow = Vec::new();
    v4_overflow.extend_from_slice(b"DIRC");
    v4_overflow.extend_from_slice(&4u32.to_be_bytes());
    v4_overflow.extend_from_slice(&1u32.to_be_bytes());
    v4_overflow.extend(std::iter::repeat_n(0u8, 40));
    v4_overflow.extend_from_slice(&[0x11u8; 20]);
    v4_overflow.extend_from_slice(&5u16.to_be_bytes());
    v4_overflow.extend_from_slice(&overflow_varint);
    v4_overflow.extend_from_slice(b"a.txt\0");
    let tr2 = sha1_of(&v4_overflow);
    v4_overflow.extend_from_slice(&tr2);
    std::fs::write(r1.join(".git/index"), &v4_overflow).unwrap();
    assert!(
        matches!(
            eng1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R25 P1-1b: V4 overflowing varint must fail closed in load_status"
    );

    // 2. P0-2, P0-3, P0-4: `\t` in committer name, `.git/branches/` FIFO, `.git/remotes/`
    //    `Pull:` refspec, and `gix-revision` `@` + `.`/`^`/`~`/`:` split.
    let r2 = temp.path().join("r25_refs_and_remotes");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(
        &r2,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r2.join("a.txt"), "ok\n").unwrap();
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
            "init",
        ],
    );
    let eng2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
    std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
    mkfifo(&r2.join(".git/hooks/trap"));
    mkfifo(&r2.join(".git/hooks/a@b"));

    // 2a. P0-2: `\t` inside committer name before real `\tcheckout: moving from hooks/trap to main`
    let log_head = r2.join(".git/logs/HEAD");
    let orig_log = std::fs::read(&log_head).unwrap();
    let mut tab_log = orig_log.clone();
    tab_log.extend_from_slice(
        b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 foo\tbar <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/trap to main\n",
    );
    std::fs::write(&log_head, &tab_log).unwrap();
    assert!(
        matches!(eng2.read_reflog("@{-1}"), Err(TigError::Security(_))),
        "R25 P0-2: committer-name tab must not hide @{{-1}} FIFO target from read_reflog"
    );
    std::fs::write(&log_head, &orig_log).unwrap();

    // 2b. P0-4: `gix-revision` `@` + `.`/`^`/`~`/`:` split
    for evil_rev in [
        "hooks/trap@.x",
        "hooks/trap@^0",
        "hooks/trap@~1",
        "hooks/trap@:a",
        "hooks/a@b@.x",
    ] {
        assert!(
            matches!(eng2.resolve_revision(evil_rev), Err(TigError::Security(_))),
            "R25 P0-4: resolve_revision({evil_rev:?}) must fail closed on FIFO"
        );
    }

    // 2c. P0-3a: `.git/branches/mybr` FIFO
    std::fs::create_dir_all(r2.join(".git/branches")).unwrap();
    let br_fifo = r2.join(".git/branches/mybr");
    mkfifo(&br_fifo);
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r2)),
            Err(TigError::Security(_))
        ),
        "R25 P0-3a: .git/branches/<name> FIFO must fail closed in discover_repository"
    );
    assert!(
        matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
        "R25 P0-3b: .git/branches/<name> FIFO must fail closed in read_reflog"
    );
    std::fs::remove_file(&br_fifo).unwrap();

    // 2d. P0-3b: `.git/remotes/myrem` with `Pull: refs/heads/*:hooks/*`
    std::fs::create_dir_all(r2.join(".git/remotes")).unwrap();
    let rem_file = r2.join(".git/remotes/myrem");
    std::fs::write(&rem_file, "URL: /tmp/x\nPull: refs/heads/*:hooks/*\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r2)),
            Err(TigError::Security(_))
        ),
        "R25 P0-3c: legacy .git/remotes/* Pull: pointing at hooks/* FIFO must fail closed"
    );
    assert!(
        matches!(eng2.read_reflog("main@{u}"), Err(TigError::Security(_))),
        "R25 P0-3d: legacy .git/remotes/* Pull: pointing at hooks/* FIFO must fail closed in read_reflog"
    );
    std::fs::remove_file(&rem_file).unwrap();

    // 3. P1-2: 20,000 duplicate `path=` lines inside `[include]` must complete in < 1s (O(N), not O(N^2))!
    let r3 = temp.path().join("r25_include_dos");
    std::fs::create_dir_all(&r3).unwrap();
    run_git(
        &r3,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    let cfg3 = r3.join(".git/config");
    let mut big_inc = std::fs::read_to_string(&cfg3).unwrap();
    big_inc.push_str("\n[include]\n");
    for _ in 0..20_000 {
        big_inc.push_str("\tpath =\n");
    }
    std::fs::write(&cfg3, &big_inc).unwrap();
    let t0 = std::time::Instant::now();
    let _ = crate::discovery::discover_repository(Some(&r3)).unwrap();
    let _ = build_repo_config_sanitization(&r3).unwrap();
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "R25 P1-2: 20k duplicate [include] path= lines must stay O(N), took {:?}",
        t0.elapsed()
    );

    // 4. P2: `run_git_grep` must refuse to leak files outside the worktree when a tracked
    //    directory is replaced by a symlink outside the worktree.
    let outside_dir = temp.path().join("outside_grep_target");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("file.txt"), "GREP_LEAK_SECRET_R25\n").unwrap();
    let r4 = temp.path().join("r25_grep_symlink");
    std::fs::create_dir_all(r4.join("sub")).unwrap();
    run_git(
        &r4,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r4.join("sub/file.txt"), "safe content\n").unwrap();
    run_git(&r4, &["add", "sub/file.txt"]);
    run_git(
        &r4,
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
    std::fs::remove_dir_all(r4.join("sub")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, r4.join("sub")).unwrap();
    assert!(
        matches!(
            crate::grep::run_git_grep("GREP_LEAK_SECRET_R25", Some(&r4)),
            Err(TigError::Security(_))
        ),
        "R25 P2: run_git_grep must reject matched path traversing symlink outside worktree"
    );
}

#[cfg(unix)]
#[test]
fn test_round26_p0_untr_varint_remotes_utf8_refspec_grep_and_blame_worktree() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::process::Command;

    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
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
    };
    let mkfifo = |p: &Path| {
        let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
        assert!(status.success(), "mkfifo {} failed", p.display());
    };
    let wrap_ext_index = |sig: &[u8; 4], payload: &[u8]| -> Vec<u8> {
        let mut idx = Vec::new();
        idx.extend_from_slice(b"DIRC");
        idx.extend_from_slice(&2u32.to_be_bytes());
        idx.extend_from_slice(&0u32.to_be_bytes());
        idx.extend_from_slice(sig);
        idx.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        idx.extend_from_slice(payload);
        idx.extend_from_slice(&[0x11u8; 20]);
        idx
    };

    // 1. R26 P0-1: Overflowing 10-byte varint in UNTR extension must FAIL CLOSED instead of
    //    returning Ok(()) while gix-utils wraps it to 0 and enters deep recursion.
    let r1 = temp.path().join("r26_untr_varint");
    std::fs::create_dir_all(&r1).unwrap();
    run_git(
        &r1,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r1.join("a.txt"), "hello\n").unwrap();
    run_git(&r1, &["add", "a.txt"]);
    run_git(
        &r1,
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

    let overflow_varint_zero: [u8; 10] =
        [0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    let mut untr_overflow_ident = Vec::new();
    untr_overflow_ident.extend_from_slice(&overflow_varint_zero); // ident_len wraps to 0 in gix
    untr_overflow_ident.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]); // fixed header
    untr_overflow_ident.extend_from_slice(b".gitignore\0");
    untr_overflow_ident.push(2); // num_dir_blocks = 2
    untr_overflow_ident.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
    untr_overflow_ident.push(0); // trailing NUL
    let idx_p0_1a = wrap_ext_index(b"UNTR", &untr_overflow_ident);
    std::fs::write(r1.join(".git/index"), &idx_p0_1a).unwrap();
    assert!(
        verify_index_binary_nonblocking(&r1.join(".git/index"), false).is_err(),
        "R26 P0-1a: UNTR overflowing ident_len varint must fail closed"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&r1),
            Err(TigError::Security(_))
        ),
        "R26 P0-1a: build_repo_config_sanitization must reject UNTR overflowing ident_len varint"
    );

    // Also test overflowing num_dir_blocks, num_untracked, and num_dirs varints.
    let mut untr_overflow_num_dirs = Vec::new();
    untr_overflow_num_dirs.push(0); // ident_len = 0
    untr_overflow_num_dirs.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]);
    untr_overflow_num_dirs.extend_from_slice(b".gitignore\0");
    untr_overflow_num_dirs.push(1); // num_dir_blocks = 1
    untr_overflow_num_dirs.push(0); // num_untracked = 0
    untr_overflow_num_dirs.extend_from_slice(&overflow_varint_zero); // num_dirs overflows
    untr_overflow_num_dirs.push(0);
    assert!(
        verify_index_untr_extension_iterative(&untr_overflow_num_dirs, 20).is_err(),
        "R26 P0-1b: UNTR overflowing num_dirs varint must fail closed"
    );

    // Positive check: valid UNTR extension with small varints must be accepted.
    let mut valid_untr = Vec::new();
    valid_untr.push(0); // ident_len = 0
    valid_untr.extend_from_slice(&[0u8; 36 + 36 + 4 + 40]);
    valid_untr.extend_from_slice(b".gitignore\0");
    valid_untr.push(1); // num_dir_blocks = 1
    valid_untr.extend_from_slice(&[0, 0, 0]); // num_untracked=0, num_dirs=0, name=""
    valid_untr.push(0); // trailing NUL
    assert!(
        verify_index_untr_extension_iterative(&valid_untr, 20).is_ok(),
        "R26 P0-1c: valid UNTR extension must be accepted"
    );

    // 2. R26 P0-2 & P0-3: Non-ASCII bytes in `.git/remotes/*` must NEVER panic, and
    //    non-ASCII UTF-8 refspecs in `.git/remotes/*` AND `.git/config` must NOT double-encode
    //    and miss FIFOs!
    let r2 = temp.path().join("r26_remotes_utf8");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(
        &r2,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r2.join("a.txt"), "hello\n").unwrap();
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
            "init",
        ],
    );

    // 2a. P0-2: Non-ASCII bytes straddling byte index 5 in `.git/remotes/x` must NOT panic.
    std::fs::create_dir_all(r2.join(".git/remotes")).unwrap();
    for payload in [
        &b"\xff\xff\xff"[..],
        &b"aaaa\xff"[..],
        &b"Pull:\xff\xff\xff\n"[..],
    ] {
        std::fs::write(r2.join(".git/remotes/nonascii"), payload).unwrap();
        let _ = crate::discovery::discover_repository(Some(&r2));
        let _ = build_repo_config_sanitization(&r2);
    }
    std::fs::remove_file(r2.join(".git/remotes/nonascii")).unwrap();

    // 2b. P0-3a: `.git/remotes/myrem` with `Pull: refs/heads/*:café/*` targeting FIFO `.git/café/trap`
    std::fs::create_dir_all(r2.join(".git/café")).unwrap();
    mkfifo(&r2.join(".git/café/trap"));
    std::fs::write(
        r2.join(".git/remotes/myrem"),
        "URL: /tmp/x\nPull: refs/heads/*:café/*\n",
    )
    .unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r2)),
            Err(TigError::Security(_))
        ),
        "R26 P0-3a: legacy .git/remotes/* Pull: with UTF-8 dir 'café/*' must detect FIFO"
    );
    std::fs::remove_file(r2.join(".git/remotes/myrem")).unwrap();

    // 2c. P0-3b: `.git/config` `[remote "origin"] fetch = refs/heads/*:café/*` targeting FIFO
    let cfg2_orig = std::fs::read_to_string(r2.join(".git/config")).unwrap();
    let cfg2_fetch = format!(
        "{cfg2_orig}\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/trap\n[remote \"origin\"]\n\tfetch = refs/heads/*:café/*\n"
    );
    std::fs::write(r2.join(".git/config"), &cfg2_fetch).unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R26 P0-3b: .git/config fetch refspec with UTF-8 'café/*' must detect FIFO"
    );
    assert!(
        matches!(
            verify_single_ref_spec_nonblocking(&r2.join(".git"), &r2.join(".git"), "main@{u}"),
            Err(TigError::Security(_))
        ),
        "R26 P0-3b: verify_single_ref_spec_nonblocking must detect UTF-8 fetch refspec FIFO"
    );

    // 2d. P0-3c: `.git/config` `[branch "main"] merge = hooks/café` targeting FIFO `.git/hooks/café`
    std::fs::remove_dir_all(r2.join(".git/café")).unwrap();
    std::fs::create_dir_all(r2.join(".git/hooks")).unwrap();
    mkfifo(&r2.join(".git/hooks/café"));
    let cfg2_merge =
        format!("{cfg2_orig}\n[branch \"main\"]\n\tremote = .\n\tmerge = hooks/café\n");
    std::fs::write(r2.join(".git/config"), &cfg2_merge).unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R26 P0-3c: .git/config merge refspec with UTF-8 'hooks/café' must detect FIFO"
    );
    assert!(
        matches!(
            verify_single_ref_spec_nonblocking(&r2.join(".git"), &r2.join(".git"), "main@{u}"),
            Err(TigError::Security(_))
        ),
        "R26 P0-3c: verify_single_ref_spec_nonblocking must detect UTF-8 merge refspec FIFO"
    );

    // 3. R26 P0-4: `run_git_grep` must validate raw OS-byte paths BEFORE UTF-8 lossy decoding
    //    and ANSI/control-char stripping, catching both `sub\x1b[31m/passwd` and `sub\xff/passwd`.
    let ext_grep = temp.path().join("outside_grep_r26");
    std::fs::create_dir_all(&ext_grep).unwrap();
    std::fs::write(ext_grep.join("passwd"), "R26_GREP_ESCAPE_SECRET\n").unwrap();

    for (label, raw_dir_bytes) in [
        ("ansi_escape_dir", &b"sub\x1b[31m"[..]),
        ("non_utf8_dir", &b"sub\xff"[..]),
    ] {
        let r_grep = temp.path().join(format!("r26_grep_{label}"));
        let evil_sub = r_grep.join(std::ffi::OsStr::from_bytes(raw_dir_bytes));
        if let Err(err) = std::fs::create_dir_all(&evil_sub) {
            // APFS on macOS rejects non-UTF-8 filenames at the kernel level (EILSEQ).
            assert!(
                cfg!(target_os = "macos") && label == "non_utf8_dir",
                "create_dir_all({}) failed: {err}",
                evil_sub.display()
            );
            continue;
        }
        run_git(
            &r_grep,
            &["init", "--ref-format=files", "--initial-branch=main"],
        );
        std::fs::write(evil_sub.join("passwd"), "benign\n").unwrap();
        run_git(&r_grep, &["add", "."]);
        run_git(
            &r_grep,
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
        // Plant a decoy safe `sub/` directory so a post-sanitization check would falsely pass!
        std::fs::create_dir_all(r_grep.join("sub")).unwrap();
        std::fs::remove_dir_all(&evil_sub).unwrap();
        std::os::unix::fs::symlink(&ext_grep, &evil_sub).unwrap();

        assert!(
            matches!(
                crate::grep::run_git_grep("R26_GREP_ESCAPE_SECRET", Some(&r_grep)),
                Err(TigError::Security(_))
            ),
            "R26 P0-4 ({label}): run_git_grep must reject symlink escape before path sanitization"
        );
    }

    // 4. R26 P0-5: Public `compute_blame_via_cli` with `commit_oid == None` must reject
    //    worktree directory symlinks escaping the repo AND FIFO worktree targets.
    let ext_blame = temp.path().join("outside_blame_r26");
    std::fs::create_dir_all(&ext_blame).unwrap();
    std::fs::write(ext_blame.join("file.txt"), "R26_BLAME_ESCAPE_SECRET\n").unwrap();

    let r_blame = temp.path().join("r26_blame_wt");
    std::fs::create_dir_all(r_blame.join("sub")).unwrap();
    run_git(
        &r_blame,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r_blame.join("sub/file.txt"), "safe line\n").unwrap();
    std::fs::write(r_blame.join("fifo_target.txt"), "safe fifo\n").unwrap();
    std::fs::write(r_blame.join("normal.txt"), "normal line\n").unwrap();
    run_git(&r_blame, &["add", "."]);
    run_git(
        &r_blame,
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

    // Positive check: blaming a normal worktree file with commit_oid == None succeeds.
    assert!(
        crate::blame::compute_blame_via_cli(Some(&r_blame), None, "normal.txt").is_ok(),
        "R26 P0-5: normal worktree blame with commit_oid=None must succeed"
    );

    // Escaping dir symlink:
    std::fs::remove_dir_all(r_blame.join("sub")).unwrap();
    std::os::unix::fs::symlink(&ext_blame, r_blame.join("sub")).unwrap();
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r_blame), None, "sub/file.txt"),
            Err(TigError::Security(_))
        ),
        "R26 P0-5a: compute_blame_via_cli(None) must reject escaping directory symlink"
    );

    // FIFO worktree target:
    std::fs::remove_file(r_blame.join("fifo_target.txt")).unwrap();
    mkfifo(&r_blame.join("fifo_target.txt"));
    assert!(
        matches!(
            crate::blame::compute_blame_via_cli(Some(&r_blame), None, "fifo_target.txt"),
            Err(TigError::Security(_))
        ),
        "R26 P0-5b: compute_blame_via_cli(None) must reject FIFO worktree target"
    );
}

#[cfg(unix)]
#[test]
fn test_round26_p1_reflog_multi_tab_linear_time() {
    use std::process::Command;

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("r26_p1_reflog");
    std::fs::create_dir_all(&repo).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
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
    };
    let mkfifo = |p: &Path| {
        let status = Command::new("mkfifo").arg(p).status().expect("mkfifo");
        assert!(status.success(), "mkfifo {} failed", p.display());
    };
    run_git(
        &repo,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
    run_git(&repo, &["add", "a.txt"]);
    run_git(
        &repo,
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

    let git_dir = repo.join(".git");
    let log_head = git_dir.join("logs/HEAD");

    // 1. 4 MiB line repeating `\tcheckout: moving from ` 180,000 times with NO ` to `
    //    must finish in O(N) time (< 1s, not hours).
    let mut dos_no_sep = Vec::with_capacity(180_000 * 23 + 128);
    dos_no_sep.extend_from_slice(
        b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice <alice@example.com> 1700000000 +0000",
    );
    for _ in 0..180_000 {
        dos_no_sep.extend_from_slice(b"\tcheckout: moving from ");
    }
    dos_no_sep.push(b'\n');
    std::fs::write(&log_head, &dos_no_sep).unwrap();
    let t0 = std::time::Instant::now();
    verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).unwrap();
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(1),
        "R26 P1-1a: 4 MiB repeated-tab reflog line without ' to ' must be O(N), took {:?}",
        t0.elapsed()
    );

    // 2. 4 MiB line repeating `\tcheckout: moving from ` 180,000 times WITH trailing ` to main`
    //    must fail closed cleanly in O(N) time without quadratic allocation.
    let mut dos_trailing_sep = dos_no_sep;
    dos_trailing_sep.pop(); // remove '\n'
    dos_trailing_sep.extend_from_slice(b" to main\n");
    std::fs::write(&log_head, &dos_trailing_sep).unwrap();
    let t1 = std::time::Instant::now();
    assert!(
        verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).is_err(),
        "R26 P1-1b: repeated-tab reflog line with trailing ' to main' must fail closed"
    );
    assert!(
        t1.elapsed() < std::time::Duration::from_secs(1),
        "R26 P1-1b: 4 MiB repeated-tab reflog line with trailing ' to ' must be O(N), took {:?}",
        t1.elapsed()
    );

    // 3. Multi-tab line with two distinct `checkout: moving from <ref> to ...` segments must
    //    still validate the second segment and catch a FIFO target.
    std::fs::create_dir_all(git_dir.join("hooks")).unwrap();
    mkfifo(&git_dir.join("hooks/r26_p1_fifo"));
    std::fs::write(
        &log_head,
        b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Alice\tcheckout: moving from safe to other <alice@example.com> 1700000000 +0000\tcheckout: moving from hooks/r26_p1_fifo to main\n",
    )
    .unwrap();
    assert!(
        verify_head_reflog_checkout_targets_nonblocking(&git_dir, &git_dir).is_err(),
        "R26 P1-1c: second checkout segment on multi-tab reflog line must still catch FIFO"
    );
}
