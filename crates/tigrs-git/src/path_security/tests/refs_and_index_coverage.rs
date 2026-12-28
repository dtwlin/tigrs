// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Coverage tests for `path_security::refs_and_objects` and `path_security::index_guard`:
//! wildcard refspec chaining, depth limits, legacy remotes, ref-tree traversal, `HEAD` raw and
//! peeled resolution (including `core.precomposeUnicode` split-brain guards), `objects/` hygiene,
//! dual-hash detection, sparse-tree OID validation, `sharedindex.*` truncation, and C-config keys.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tigrs_core::error::TigError;

use super::super::{
    index_guard::{
        detect_git_dir_hash_lens, for_each_c_config_entry, resolve_common_dir_candidates_for_index,
        verify_index_binary_nonblocking, verify_sparse_tree_oids_for_git_dir,
    },
    io_helpers::{MAX_CONFIG_FILE_BYTES, SHA1_EMPTY_TREE_HEX, SHA256_EMPTY_TREE_HEX},
    refs_and_objects::{
        resolve_head_commit_oid_nonblocking, resolve_head_raw_oid_nonblocking,
        verify_config_refspec_bytes_nonblocking, verify_config_refspec_targets_nonblocking,
        verify_git_tree_files_nonblocking, verify_legacy_remotes_dir_refspecs_nonblocking,
        verify_objects_and_alternates_nonblocking,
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

fn init_repo(dir: &Path, extra_init_args: &[&str]) -> String {
    fs::create_dir_all(dir).expect("mkdir repo");
    let mut args = vec!["init", "--initial-branch=main"];
    args.extend_from_slice(extra_init_args);
    run_git(dir, &args);
    run_git(dir, &["config", "user.name", "Alice Developer"]);
    run_git(dir, &["config", "user.email", "alice@example.com"]);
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
fn test_wildcard_refspec_chaining_depth_and_legacy_remotes() {
    let temp = TempDir::new().expect("tempdir");
    let gd = temp.path().join("gd");
    let cd = temp.path().join("cd");
    for base in [&gd, &cd] {
        fs::create_dir_all(base.join("refs/heads")).expect("mkdir refs/heads");
        fs::create_dir_all(base.join("objects")).expect("mkdir objects");
        fs::create_dir_all(base.join("hooks")).expect("mkdir hooks");
        fs::create_dir_all(base.join("custom")).expect("mkdir custom");
    }

    // 1. `verify_config_refspec_bytes_nonblocking`: empty/ws and forbidden wildcard prefixes.
    verify_config_refspec_bytes_nonblocking(b"", &cd, &cd).expect("empty");
    verify_config_refspec_bytes_nonblocking(b" \t\r\n", &cd, &cd).expect("whitespace");
    for bad in [
        b"/*".as_slice(),
        b"a\x01b/*",
        b"a\\b/*",
        b"./*",
        b"../*",
        b"a\x7f*",
        b"a\\*",
        b".*",
        b"..*",
    ] {
        let res = verify_config_refspec_bytes_nonblocking(bad, &cd, &cd);
        assert!(
            res.is_err_and(|m| m.contains("forbidden wildcard path prefix")),
            "expected rejection for {bad:?}"
        );
    }

    // 2. Wildcard prefix FIFO checks, `*:*` skipping `objects/`, suffix & 2-hop chaining.
    #[cfg(unix)]
    {
        let custom_fifo = cd.join("custom/trap");
        mkfifo(&custom_fifo);
        assert!(verify_config_refspec_bytes_nonblocking(b"custom/*", &cd, &cd).is_err());
        fs::remove_file(&custom_fifo).expect("rm custom trap");

        let hooks_fifo = cd.join("hooks/trap");
        mkfifo(&hooks_fifo);
        assert!(verify_config_refspec_bytes_nonblocking(b"h*", &cd, &cd).is_err());
        fs::remove_file(&hooks_fifo).expect("rm hooks trap");

        let obj_fifo = cd.join("objects/trap");
        mkfifo(&obj_fifo);
        verify_config_refspec_bytes_nonblocking(b"*:*", &cd, &cd)
            .expect("*:* skips objects/ in direct wildcard pass");
        fs::remove_file(&obj_fifo).expect("rm obj trap");

        // Multi-`*` refspec is ignored by wildcard expansion.
        let multi_fifo = cd.join("objects/multi");
        mkfifo(&multi_fifo);
        verify_config_refspec_targets_nonblocking(
            ["refs/heads/*/*:*"],
            &[b"refs/heads/objects/multi".to_vec()],
            &cd,
            &cd,
        )
        .expect("multi-* ignored");
        fs::remove_file(&multi_fifo).expect("rm multi trap");

        // `+^` prefix stripping.
        let plus_fifo = cd.join("objects/plus");
        mkfifo(&plus_fifo);
        assert!(
            verify_config_refspec_targets_nonblocking(
                ["+^refs/heads/*:+^*"],
                &[b"objects/plus".to_vec()],
                &cd,
                &cd,
            )
            .is_err()
        );
        fs::remove_file(&plus_fifo).expect("rm plus trap");

        // Suffix wildcard `refs/heads/feat-*-dev:*`.
        let suf_fifo = cd.join("objects/alpha");
        mkfifo(&suf_fifo);
        assert!(
            verify_config_refspec_targets_nonblocking(
                ["refs/heads/feat-*-dev:*"],
                &[b"refs/heads/feat-objects/alpha-dev".to_vec()],
                &cd,
                &cd,
            )
            .is_err()
        );
        fs::remove_file(&suf_fifo).expect("rm suf trap");
        verify_config_refspec_targets_nonblocking(
            ["refs/heads/feat-*-dev:refs/out/*"],
            &[b"refs/heads/feat-ok-dev".to_vec()],
            &cd,
            &cd,
        )
        .expect("suffix wildcard without trap");

        // 2-hop chaining: `refs/heads/*:refs/tmp/*` -> `refs/tmp/*:*`.
        let chain_fifo = cd.join("objects/chain");
        mkfifo(&chain_fifo);
        assert!(
            verify_config_refspec_targets_nonblocking(
                ["refs/heads/*:refs/tmp/*", "refs/tmp/*:*"],
                &[b"refs/heads/objects/chain".to_vec()],
                &cd,
                &cd,
            )
            .is_err()
        );
        fs::remove_file(&chain_fifo).expect("rm chain trap");

        // Legacy symlink `HEAD -> refs/heads/objects/symseed` seeds wildcard expansion.
        let sym_fifo = cd.join("objects/symseed");
        mkfifo(&sym_fifo);
        symlink(Path::new("refs/heads/objects/symseed"), &cd.join("HEAD"));
        assert!(
            verify_config_refspec_targets_nonblocking(["refs/heads/*:*"], &[], &cd, &cd).is_err()
        );
        fs::remove_file(cd.join("HEAD")).expect("rm HEAD symlink");
        fs::remove_file(&sym_fifo).expect("rm symseed trap");

        // Linked worktree (`git_dir != common_dir`) reads both `common_dir/remotes` and `git_dir/remotes`.
        fs::create_dir_all(cd.join("remotes")).expect("mkdir cd remotes");
        fs::create_dir_all(gd.join("remotes")).expect("mkdir gd remotes");
        fs::write(
            cd.join("remotes/common_rem"),
            "Push: refs/heads/a:refs/heads/b\n",
        )
        .expect("write common remote");
        fs::write(gd.join("remotes/wt_rem"), "PULL: +refs/heads/*:*\n").expect("write wt remote");
        let wt_fifo = cd.join("objects/wtseed");
        mkfifo(&wt_fifo);
        assert!(
            verify_config_refspec_targets_nonblocking(
                Vec::<&str>::new(),
                &[b"objects/wtseed".to_vec()],
                &gd,
                &cd,
            )
            .is_err()
        );
        fs::remove_file(&wt_fifo).expect("rm wtseed trap");
        fs::remove_dir_all(cd.join("remotes")).expect("rm cd remotes");
        fs::remove_dir_all(gd.join("remotes")).expect("rm gd remotes");
    }

    // 3. `refs/heads/` depth 33: `*` traverses `refs/` directly and hits `MAX_META_TREE_DEPTH`
    //    (32); `h*` skips `refs/` in the direct pass so `collect_loose_head_seeds_bounded` hits
    //    its depth cap (32) and fails closed for non-`refs/` wildcards; `refs/remotes/origin/*`
    //    remains allowed because `has_non_refs_wildcard` is false.
    let deep_gd = temp.path().join("deep_heads_gd");
    let mut heads_cur = deep_gd.join("refs/heads");
    for idx in 0..34usize {
        heads_cur = heads_cur.join(format!("d{idx}"));
    }
    fs::create_dir_all(&heads_cur).expect("mkdir deep refs/heads");
    let star_res =
        verify_config_refspec_targets_nonblocking(["refs/heads/*:*"], &[], &deep_gd, &deep_gd);
    assert!(
        star_res
            .as_ref()
            .is_err_and(|m| m.contains("directory depth exceeds maximum safe limit (32)")),
        "expected refspec tree depth limit, got {star_res:?}"
    );
    let non_refs_res =
        verify_config_refspec_targets_nonblocking(["refs/heads/*:h*"], &[], &deep_gd, &deep_gd);
    assert!(
        non_refs_res
            .as_ref()
            .is_err_and(|m| m.contains("loose branch count (4096)")),
        "expected loose branch depth/count cap, got {non_refs_res:?}"
    );
    verify_config_refspec_targets_nonblocking(
        ["refs/heads/*:refs/remotes/origin/*"],
        &[],
        &deep_gd,
        &deep_gd,
    )
    .expect("refs/ wildcard allowed when loose heads exceed depth");

    // 4. Legacy `remotes/` depth > 16.
    let mut remotes_cur = cd.join("remotes");
    for idx in 0..18usize {
        remotes_cur = remotes_cur.join(format!("r{idx}"));
    }
    fs::create_dir_all(&remotes_cur).expect("mkdir deep remotes");
    assert!(
        verify_legacy_remotes_dir_refspecs_nonblocking(&cd, &cd, &cd)
            .is_err_and(|m| m.contains("maximum safe depth (16)"))
    );

    // 5. `verify_git_tree_files_nonblocking`: missing root and Unix symlink root/entry cases.
    verify_git_tree_files_nonblocking(
        &temp.path().join("missing_tree"),
        "refs",
        MAX_CONFIG_FILE_BYTES,
        None,
        None,
    )
    .expect("missing root ok");

    #[cfg(unix)]
    {
        let dangling = temp.path().join("dangling_root");
        symlink(Path::new("does_not_exist"), &dangling);
        verify_git_tree_files_nonblocking(&dangling, "refs", MAX_CONFIG_FILE_BYTES, None, None)
            .expect("dangling symlink root ok");

        let reg = temp.path().join("reg_target");
        fs::write(&reg, "ok").expect("write reg");
        let sym_reg = temp.path().join("sym_reg_root");
        symlink(&reg, &sym_reg);
        verify_git_tree_files_nonblocking(&sym_reg, "refs", MAX_CONFIG_FILE_BYTES, None, None)
            .expect("symlink-to-regular root ok");

        let fifo = temp.path().join("fifo_target");
        mkfifo(&fifo);
        let sym_fifo = temp.path().join("sym_fifo_root");
        symlink(&fifo, &sym_fifo);
        assert!(
            verify_git_tree_files_nonblocking(&sym_fifo, "refs", MAX_CONFIG_FILE_BYTES, None, None)
                .is_err()
        );

        let escape_file = temp.path().join("escape_symref_file");
        fs::write(&escape_file, "ref: ../escape\n").expect("write escape symref");
        let tree_dir = temp.path().join("symref_tree");
        fs::create_dir_all(&tree_dir).expect("mkdir tree_dir");
        symlink(&escape_file, &tree_dir.join("bad"));
        assert!(
            verify_git_tree_files_nonblocking(
                &tree_dir,
                "refs",
                MAX_CONFIG_FILE_BYTES,
                Some((&gd, &cd)),
                None,
            )
            .is_err()
        );
    }
}

#[test]
fn test_resolve_head_raw_and_commit_oid_and_objects_hygiene() {
    let temp = TempDir::new().expect("tempdir");
    let repo_dir = temp.path().join("repo");
    let c1_hex = init_repo(&repo_dir, &[]);
    let c1_oid = gix::ObjectId::from_hex(c1_hex.as_bytes()).expect("c1 oid");
    fs::write(repo_dir.join("a.txt"), "second\n").expect("write second");
    run_git(&repo_dir, &["add", "a.txt"]);
    run_git(&repo_dir, &["commit", "-m", "second commit"]);
    let c2_hex = run_git(&repo_dir, &["rev-parse", "HEAD"]);
    let c2_oid = gix::ObjectId::from_hex(c2_hex.as_bytes()).expect("c2 oid");
    let blob_hex = run_git(&repo_dir, &["rev-parse", "HEAD:a.txt"]);
    let gd = repo_dir.join(".git");
    let head = gd.join("HEAD");

    // Reset main to c1 for clear expectations.
    run_git(&repo_dir, &["update-ref", "refs/heads/main", &c1_hex]);
    let repo = open_isolated(&repo_dir);

    // 1. `resolve_head_raw_oid_nonblocking` error & special-prefix paths.
    fs::write(&head, "ref: refs/heads/.invalid\n").expect("write .invalid");
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo),
        Err(TigError::Git(_))
    ));

    fs::write(&head, "not-a-valid-hex\n").expect("write bad hex");
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo),
        Err(TigError::Git(_))
    ));

    fs::write(&head, "ref: ../escape\n").expect("write escape");
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo),
        Err(TigError::Security(_))
    ));

    // 16-hop symref cycle.
    for idx in 0..16usize {
        let next = (idx + 1) % 16;
        fs::write(
            gd.join(format!("refs/heads/cyc{idx}")),
            format!("ref: refs/heads/cyc{next}\n"),
        )
        .expect("write cyc ref");
    }
    fs::write(&head, "ref: refs/heads/cyc0\n").expect("write cyc HEAD");
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo),
        Err(TigError::Security(ref m)) if m.contains("depth (16)")
    ));

    // `main-worktree/` and `worktrees/` prefixes.
    fs::write(&head, "ref: main-worktree/refs/heads/main\n").expect("write main-worktree HEAD");
    assert_eq!(
        resolve_head_raw_oid_nonblocking(&repo).expect("main-worktree"),
        Some(c1_oid)
    );

    fs::write(&head, "ref: worktrees/wt1/refs/heads/main\n").expect("write wt shared HEAD");
    assert_eq!(
        resolve_head_raw_oid_nonblocking(&repo).expect("wt shared"),
        Some(c1_oid)
    );

    let wt_local = gd.join("worktrees/wt1/refs/worktree/local");
    fs::create_dir_all(wt_local.parent().expect("wt local parent")).expect("mkdir wt local");
    fs::write(&wt_local, format!("{c2_hex}\n")).expect("write wt local ref");
    fs::write(&head, "ref: worktrees/wt1/refs/worktree/local\n").expect("write wt local HEAD");
    assert_eq!(
        resolve_head_raw_oid_nonblocking(&repo).expect("wt local"),
        Some(c2_oid)
    );

    fs::write(&head, "ref: worktrees/wt1/\n").expect("write empty wt rest");
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo),
        Err(TigError::Security(_))
    ));

    #[cfg(unix)]
    {
        // Legacy symlink `HEAD -> /dev/stdin`.
        symlink(Path::new("/dev/stdin"), &head);
        assert!(matches!(
            resolve_head_raw_oid_nonblocking(&repo),
            Err(TigError::Security(_))
        ));

        // Legacy symlink `HEAD -> refs/heads/packedonly` resolved from `packed-refs`.
        // Remove the `/dev/stdin` symlink and reopen while `HEAD` is valid because
        // `gix::open_opts` validates `HEAD` via `fs::metadata` (following symlinks).
        fs::remove_file(&head).expect("rm magic HEAD symlink");
        fs::write(&head, "ref: refs/heads/main\n").expect("restore HEAD before reopen");
        fs::write(
            gd.join("packed-refs"),
            format!(
                "# pack-refs with: peeled fully-peeled sorted \n{c1_hex} refs/heads/packedonly\n"
            ),
        )
        .expect("write packed-refs");
        let repo_packed = open_isolated(&repo_dir);
        symlink(Path::new("refs/heads/packedonly"), &head);
        assert_eq!(
            resolve_head_raw_oid_nonblocking(&repo_packed).expect("legacy packed symlink"),
            Some(c1_oid)
        );
        fs::remove_file(&head).expect("rm HEAD symlink");
        fs::remove_file(gd.join("packed-refs")).expect("rm packed-refs");
    }

    // 2. `core.precomposeUnicode = true` split-brain checks.
    fs::write(&head, "ref: refs/heads/main\n").expect("restore HEAD");
    run_git(&repo_dir, &["config", "core.precomposeUnicode", "true"]);
    let decomposed_ref = "refs/heads/cafe\u{0301}";
    let precomposed_ref = "refs/heads/caf\u{00e9}";
    fs::write(&head, format!("ref: {decomposed_ref}\n")).expect("write NFD HEAD");

    // Conflicting `packed-refs` (NFD bytes sort before NFC bytes: 0x65 < 0xc3).
    fs::write(
        gd.join("packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{c1_hex} {decomposed_ref}\n{c2_hex} {precomposed_ref}\n"
        ),
    )
    .expect("write conflicting packed-refs");
    let repo_pc_conflict = open_isolated(&repo_dir);
    assert!(matches!(
        resolve_head_raw_oid_nonblocking(&repo_pc_conflict),
        Err(TigError::Security(ref m)) if m.contains("conflicting raw and Unicode-precomposed")
    ));

    // Matching `packed-refs` succeeds.
    fs::write(
        gd.join("packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{c1_hex} {decomposed_ref}\n{c1_hex} {precomposed_ref}\n"
        ),
    )
    .expect("write matching packed-refs");
    let repo_pc_match = open_isolated(&repo_dir);
    assert_eq!(
        resolve_head_raw_oid_nonblocking(&repo_pc_match).expect("matching packed"),
        Some(c1_oid)
    );
    fs::remove_file(gd.join("packed-refs")).expect("rm packed-refs");

    // Probe filesystem normalization sensitivity before testing distinct loose NFD/NFC files.
    let probe_decomposed = temp.path().join("probe_e\u{0301}");
    let probe_precomposed = temp.path().join("probe_\u{00e9}");
    fs::write(&probe_decomposed, "p").expect("write probe");
    if !probe_precomposed.exists() {
        let loose_decomposed = gd.join(decomposed_ref);
        let loose_precomposed = gd.join(precomposed_ref);
        fs::write(&loose_decomposed, format!("{c1_hex}\n")).expect("write loose NFD");
        fs::write(&loose_precomposed, format!("{c2_hex}\n")).expect("write loose NFC");
        let repo_loose = open_isolated(&repo_dir);
        assert!(matches!(
            resolve_head_raw_oid_nonblocking(&repo_loose),
            Err(TigError::Security(_))
        ));

        // Loose NFD + packed NFC.
        fs::remove_file(&loose_precomposed).expect("rm loose NFC");
        fs::write(
            gd.join("packed-refs"),
            format!("# pack-refs with: peeled fully-peeled sorted \n{c2_hex} {precomposed_ref}\n"),
        )
        .expect("write packed NFC");
        let repo_mix1 = open_isolated(&repo_dir);
        assert!(matches!(
            resolve_head_raw_oid_nonblocking(&repo_mix1),
            Err(TigError::Security(_))
        ));

        // Loose NFC + packed NFD.
        fs::remove_file(&loose_decomposed).expect("rm loose NFD");
        fs::write(&loose_precomposed, format!("{c1_hex}\n")).expect("write loose NFC");
        fs::write(
            gd.join("packed-refs"),
            format!("# pack-refs with: peeled fully-peeled sorted \n{c2_hex} {decomposed_ref}\n"),
        )
        .expect("write packed NFD");
        let repo_mix2 = open_isolated(&repo_dir);
        assert!(matches!(
            resolve_head_raw_oid_nonblocking(&repo_mix2),
            Err(TigError::Security(_))
        ));

        // Only loose NFC, no `packed-refs`.
        fs::remove_file(gd.join("packed-refs")).expect("rm packed-refs");
        let repo_nfc_only = open_isolated(&repo_dir);
        assert_eq!(
            resolve_head_raw_oid_nonblocking(&repo_nfc_only).expect("loose NFC only"),
            Some(c1_oid)
        );
        fs::remove_file(&loose_precomposed).expect("rm loose NFC");
    }

    // 3. `resolve_head_commit_oid_nonblocking`: 2-hop tag peel, blob, oversized tag & commit.
    fs::write(&head, "ref: refs/heads/main\n").expect("restore HEAD");
    run_git(&repo_dir, &["config", "--unset", "core.precomposeUnicode"]);
    run_git(&repo_dir, &["tag", "-a", "v1", "-m", "tag 1", &c1_hex]);
    let v1_hex = run_git(&repo_dir, &["rev-parse", "v1"]);
    run_git(&repo_dir, &["tag", "-a", "v2", "-m", "tag 2", &v1_hex]);
    let v2_hex = run_git(&repo_dir, &["rev-parse", "v2"]);
    let obj_dirs = verify_objects_and_alternates_nonblocking(&gd, &gd).expect("obj dirs");
    let repo_peel = open_isolated(&repo_dir);

    fs::write(&head, format!("{v2_hex}\n")).expect("write v2 HEAD");
    assert_eq!(
        resolve_head_commit_oid_nonblocking(&repo_peel, &obj_dirs).expect("2-hop tag peel"),
        Some(c1_oid)
    );

    fs::write(&head, format!("{blob_hex}\n")).expect("write blob HEAD");
    assert!(matches!(
        resolve_head_commit_oid_nonblocking(&repo_peel, &obj_dirs),
        Err(TigError::Git(_))
    ));

    let big_tag = sha1_hex(0xaa);
    write_loose_object_bytes(
        &gd.join("objects"),
        &big_tag,
        &encode_truncated_zlib_header(b"tag 9999999\0x"),
    );
    fs::write(&head, format!("{big_tag}\n")).expect("write big tag HEAD");
    assert!(matches!(
        resolve_head_commit_oid_nonblocking(&repo_peel, &obj_dirs),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));

    let big_commit = sha1_hex(0xbb);
    write_loose_object_bytes(
        &gd.join("objects"),
        &big_commit,
        &encode_truncated_zlib_header(b"commit 9999999\0x"),
    );
    fs::write(&head, format!("{big_commit}\n")).expect("write big commit HEAD");
    assert!(matches!(
        resolve_head_commit_oid_nonblocking(&repo_peel, &obj_dirs),
        Err(TigError::Security(ref m)) if m.contains("exceeds maximum safe size")
    ));

    // 4. `verify_objects_and_alternates_nonblocking` hygiene checks.
    let hyg_gd = temp.path().join("hyg_gd");
    let hyg_obj = hyg_gd.join("objects");
    fs::create_dir_all(hyg_obj.join("extra")).expect("mkdir extra");
    fs::write(hyg_obj.join("note"), "hello").expect("write note");
    verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).expect("clean objects ok");

    #[cfg(unix)]
    {
        symlink(&hyg_obj.join("note"), &hyg_obj.join("sym"));
        verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).expect("regular symlink ok");
        fs::remove_file(hyg_obj.join("sym")).expect("rm sym");

        let fifo_nonhex = hyg_obj.join("trap");
        mkfifo(&fifo_nonhex);
        assert!(verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).is_err());
        fs::remove_file(&fifo_nonhex).expect("rm fifo_nonhex");

        let fifo_hex = hyg_obj.join("ab");
        mkfifo(&fifo_hex);
        assert!(verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).is_err());
        fs::remove_file(&fifo_hex).expect("rm fifo_hex");

        symlink(Path::new("/dev/stdin"), &hyg_obj.join("magic"));
        assert!(verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).is_err());
        fs::remove_file(hyg_obj.join("magic")).expect("rm magic");

        symlink(Path::new("/dev/stdin"), &hyg_obj.join("cd"));
        assert!(verify_objects_and_alternates_nonblocking(&hyg_gd, &hyg_gd).is_err());
        fs::remove_file(hyg_obj.join("cd")).expect("rm cd");
    }
}

#[test]
fn test_index_guard_hash_lens_sparse_oids_and_sharedindex_truncation() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `detect_git_dir_hash_lens` and `resolve_common_dir_candidates_for_index`.
    assert_eq!(detect_git_dir_hash_lens(None).expect("none"), vec![20]);

    let empty_gd = temp.path().join("empty_gd");
    fs::create_dir_all(&empty_gd).expect("mkdir empty_gd");
    assert_eq!(
        detect_git_dir_hash_lens(Some(&empty_gd)).expect("empty"),
        vec![20]
    );
    assert_eq!(
        resolve_common_dir_candidates_for_index(&empty_gd).expect("no commondir"),
        vec![empty_gd.clone()]
    );

    let cr_gd = temp.path().join("cr_sha256_gd");
    fs::create_dir_all(&cr_gd).expect("mkdir cr_gd");
    fs::write(
        cr_gd.join("config"),
        b"[core]\r\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n",
    )
    .expect("write bare-CR sha256 config");
    assert_eq!(
        detect_git_dir_hash_lens(Some(&cr_gd)).expect("bare-CR sha256"),
        vec![32]
    );

    let wt_gd = temp.path().join("wt_dual");
    let cd_space = temp.path().join("cd_real ");
    let cd_trim = temp.path().join("cd_real");
    fs::create_dir_all(&wt_gd).expect("mkdir wt_dual");
    fs::create_dir_all(&cd_space).expect("mkdir cd_space");
    fs::create_dir_all(&cd_trim).expect("mkdir cd_trim");
    fs::write(
        cd_space.join("config"),
        b"[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n",
    )
    .expect("write space sha256 config");
    fs::write(
        cd_trim.join("config"),
        b"[core]\n\trepositoryformatversion = 0\n",
    )
    .expect("write trim sha1 config");
    fs::write(wt_gd.join("commondir"), b"../cd_real \n").expect("write dual commondir");
    let mut lens = detect_git_dir_hash_lens(Some(&wt_gd)).expect("dual hash lens");
    lens.sort_unstable();
    assert_eq!(lens, vec![20, 32]);

    #[cfg(unix)]
    {
        let fifo_gd = temp.path().join("fifo_cd_gd");
        fs::create_dir_all(&fifo_gd).expect("mkdir fifo_cd_gd");
        mkfifo(&fifo_gd.join("commondir"));
        assert!(resolve_common_dir_candidates_for_index(&fifo_gd).is_err());
    }

    // 2. `verify_sparse_tree_oids_for_git_dir`.
    assert!(matches!(
        verify_sparse_tree_oids_for_git_dir(&empty_gd, &["deadbeef".to_string()]),
        Err(TigError::Security(_))
    ));
    verify_sparse_tree_oids_for_git_dir(&empty_gd, &[SHA1_EMPTY_TREE_HEX.to_string()])
        .expect("missing objects dir ok");

    fs::create_dir_all(cd_trim.join("objects")).expect("mkdir cd_trim objects");
    #[cfg(unix)]
    symlink(&cd_trim.join("objects"), &cd_space.join("objects"));
    verify_sparse_tree_oids_for_git_dir(&wt_gd, &[SHA1_EMPTY_TREE_HEX.to_string()])
        .expect("sha1 empty tree with deduped symlinked objects ok");

    let r256 = temp.path().join("sparse_sha256");
    init_repo(&r256, &["--object-format=sha256"]);
    verify_sparse_tree_oids_for_git_dir(&r256.join(".git"), &[SHA256_EMPTY_TREE_HEX.to_string()])
        .expect("sha256 empty tree ok");

    // 3. `verify_index_binary_nonblocking` on `sharedindex.<40-hex>` truncation vs regular index.
    let trailer = [0x11u8; 20];
    let shared_path = empty_gd.join(format!("sharedindex.{}", sha1_hex(0x11)));

    let mut trunc_table = b"DIRC".to_vec();
    trunc_table.extend_from_slice(&2u32.to_be_bytes());
    trunc_table.extend_from_slice(&1u32.to_be_bytes());
    trunc_table.extend_from_slice(&[0u8; 10]);
    trunc_table.extend_from_slice(&trailer);

    let mut trunc_ext = b"DIRC".to_vec();
    trunc_ext.extend_from_slice(&3u32.to_be_bytes());
    trunc_ext.extend_from_slice(&1u32.to_be_bytes());
    trunc_ext.extend_from_slice(&[0u8; 60]);
    trunc_ext.extend_from_slice(&0x4001u16.to_be_bytes());
    trunc_ext.push(0);
    trunc_ext.extend_from_slice(&trailer);

    let mut v4_strip = b"DIRC".to_vec();
    v4_strip.extend_from_slice(&4u32.to_be_bytes());
    v4_strip.extend_from_slice(&2u32.to_be_bytes());
    // Entry 0: `strip_len = 0`, name `"a"` (len 1 matches flags 1).
    v4_strip.extend_from_slice(&[0u8; 60]);
    v4_strip.extend_from_slice(&1u16.to_be_bytes());
    v4_strip.push(0);
    v4_strip.extend_from_slice(b"a\0");
    // Entry 1: `strip_len = 5 > prev_path_len (1)`.
    v4_strip.extend_from_slice(&[0u8; 60]);
    v4_strip.extend_from_slice(&1u16.to_be_bytes());
    v4_strip.push(5);
    v4_strip.extend_from_slice(b"b\0");
    v4_strip.extend_from_slice(&trailer);

    for (payload, needle) in [
        (trunc_table, "truncated entry table"),
        (trunc_ext, "truncated extended flags"),
        (v4_strip, "strip_len exceeds previous path length"),
    ] {
        fs::write(&shared_path, &payload).expect("write index payload");
        assert!(
            verify_index_binary_nonblocking(&shared_path, true).is_err_and(|m| m.contains(needle)),
            "expected sharedindex error `{needle}`"
        );
        verify_index_binary_nonblocking(&shared_path, false)
            .expect("non-shared index accepts truncated payload for gix");
    }

    // 4. `for_each_c_config_entry`: backslash line continuation and bare backslash in key.
    let mut entries = Vec::new();
    for_each_c_config_entry(
        b"[core]\n\tfo\\\no = bar\n\tbaz\\q = qux\n",
        |sec, has_sub, key, val| {
            entries.push((
                sec.to_string(),
                has_sub,
                key.to_string(),
                val.map(ToString::to_string),
            ));
        },
    );
    assert_eq!(
        entries,
        vec![
            (
                "core".to_string(),
                false,
                "foo".to_string(),
                Some("bar".to_string())
            ),
            (
                "core".to_string(),
                false,
                "baz\\q".to_string(),
                Some("qux".to_string())
            ),
        ]
    );
}
