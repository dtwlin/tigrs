// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Hardening regression tests covering rounds 15 through 21.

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

#[test]
fn test_round15_worktree_anchor_open_as_is_dwim_midx_dag_bomb_alloc_and_engine_fifos() {
    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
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

    // 1. P0-1: `.git/commondir` + `.git/gitdir` worktree redirection to victim repo OR `.git`
    //    must fail closed in `discover_repository` (both from worktree AND from `.git/`).
    let victim = temp.path().join("r15_victim");
    std::fs::create_dir_all(&victim).unwrap();
    run_git(&victim, &["init"]);
    let evil_wt = temp.path().join("r15_evil_gitdir");
    std::fs::create_dir_all(evil_wt.join(".git/objects")).unwrap();
    std::fs::create_dir_all(evil_wt.join(".git/refs")).unwrap();
    std::fs::write(evil_wt.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(evil_wt.join(".git/commondir"), ".\n").unwrap();
    std::fs::write(
        evil_wt.join(".git/gitdir"),
        format!("{}\n", victim.join(".git").display()),
    )
    .unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&evil_wt)),
            Err(TigError::Security(_))
        ),
        "P0-1: .git/commondir + .git/gitdir redirecting work_dir to victim must fail closed"
    );
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&evil_wt.join(".git"))),
            Err(TigError::Security(_))
        ),
        "P0-1: opening .git directly when .git/gitdir points to unlinked victim must fail closed"
    );
    // Self-redirecting worktree into `.git` itself (`gitdir = .git`).
    std::fs::write(evil_wt.join(".git/gitdir"), ".git\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&evil_wt)),
            Err(TigError::Security(_))
        ),
        "P0-1: .git/gitdir redirecting work_dir into .git itself must fail closed"
    );

    // 2. P1-4: Exponential 9-file include DAG bomb (`20^8`) must fail closed promptly in BOTH
    //    `discover_repository` AND `build_repo_config_sanitization`.
    let dag_repo = temp.path().join("r15_dag_bomb");
    std::fs::create_dir_all(&dag_repo).unwrap();
    run_git(&dag_repo, &["init"]);
    for lvl in 1..=8usize {
        use std::fmt::Write as _;
        let mut body = String::new();
        if lvl < 8 {
            body.push_str("[include]\n");
            for _ in 0..20 {
                let _ = writeln!(body, "\tpath = l{}.cfg", lvl + 1);
            }
        }
        std::fs::write(dag_repo.join(format!(".git/l{lvl}.cfg")), body).unwrap();
    }
    let mut root_cfg = std::fs::read_to_string(dag_repo.join(".git/config")).unwrap();
    root_cfg.push_str("\n[include]\n");
    for _ in 0..20 {
        root_cfg.push_str("\tpath = l1.cfg\n");
    }
    std::fs::write(dag_repo.join(".git/config"), root_cfg).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&dag_repo)),
            Err(TigError::Security(_))
        ),
        "P1-4: exponential include DAG bomb must fail closed in discover_repository"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&dag_repo),
            Err(TigError::Security(_))
        ),
        "P1-4: exponential include DAG bomb must fail closed in build_repo_config_sanitization"
    );

    // 3. P1-3: Valid `multi-pack-index` whose `PNAM` chunk contains `../evil.idx` must fail closed.
    let midx_repo = temp.path().join("r15_midx_pnam");
    std::fs::create_dir_all(midx_repo.join(".git/objects/pack")).unwrap();
    std::fs::create_dir_all(midx_repo.join(".git/refs")).unwrap();
    std::fs::write(midx_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let pnam = b"../evil.idx\0";
    let header_len: u64 = 12;
    let toc_len: u64 = 5 * 12; // 4 chunks + sentinel
    let pnam_off = header_len + toc_len;
    let fanout_off = pnam_off + pnam.len() as u64;
    let lookup_off = fanout_off + 1024;
    let offsets_off = lookup_off + 20;
    let end_off = offsets_off + 8;
    let mut midx_bytes = Vec::new();
    midx_bytes.extend_from_slice(b"MIDX");
    midx_bytes.extend_from_slice(&[1, 1, 4, 0]); // v1, sha1, 4 chunks, 0 base
    midx_bytes.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
    for (id, off) in [
        (b"PNAM", pnam_off),
        (b"OIDF", fanout_off),
        (b"OIDL", lookup_off),
        (b"OOFF", offsets_off),
        (&[0u8; 4], end_off),
    ] {
        midx_bytes.extend_from_slice(id);
        midx_bytes.extend_from_slice(&off.to_be_bytes());
    }
    midx_bytes.extend_from_slice(pnam);
    // OIDF: 256 u32 entries (all = 1 -> 1 object with prefix 0x00)
    for _ in 0..256 {
        midx_bytes.extend_from_slice(&1u32.to_be_bytes());
    }
    midx_bytes.extend_from_slice(&[0u8; 20]); // OIDL (1 sha1)
    midx_bytes.extend_from_slice(&[0u8; 8]); // OOFF (pack 0, off 0)
    midx_bytes.extend_from_slice(&[0u8; 20]); // trailing hash
    std::fs::write(
        midx_repo.join(".git/objects/pack/multi-pack-index"),
        &midx_bytes,
    )
    .unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&midx_repo)),
            Err(TigError::Security(_))
        ),
        "P1-3: multi-pack-index PNAM path traversal must fail closed"
    );

    #[cfg(unix)]
    {
        let mkfifo = |p: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(p)
                    .status()
                    .unwrap()
                    .success()
            );
        };

        // 4. P1-1: `git_dir/.git/HEAD` FIFO inside a custom gitdir (not ending in `.git`) AND
        //    `stage_file` bare fallback FIFO (`sub/.git` empty + `sub/HEAD` FIFO).
        let p11_repo = temp.path().join("r15_open_as_is");
        std::fs::create_dir_all(&p11_repo).unwrap();
        let custom_gd = temp.path().join("r15_custom_gd_outside");
        run_git(
            &p11_repo,
            &["init", "--separate-git-dir", custom_gd.to_str().unwrap()],
        );
        std::fs::create_dir_all(custom_gd.join(".git")).unwrap();
        mkfifo(&custom_gd.join(".git/HEAD"));
        assert!(
            build_repo_config_sanitization(&p11_repo).is_ok(),
            "P1-1: open_path_as_is(true) must ignore decoy git_dir/.git/HEAD FIFO without hanging"
        );

        let p11_stage = temp.path().join("r15_stage_bare_fallback");
        std::fs::create_dir_all(&p11_stage).unwrap();
        run_git(&p11_stage, &["init"]);
        let sub = p11_stage.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(".git"), "").unwrap(); // invalid decoy .git file
        mkfifo(&sub.join("HEAD"));
        assert!(
            crate::stage::stage_file(&p11_stage, "sub", None).is_err(),
            "P1-1: stage_file must fail cleanly without hanging on sub/HEAD bare fallback FIFO"
        );

        // 5. P1-2: `HEAD/` dir + `refs/HEAD` FIFO, unborn DWIM `tags/refs/heads/main` FIFO,
        //    and `worktrees/x/refs/heads/evil` FIFO.
        let p12_head_dir = temp.path().join("r15_head_dir_fifo");
        std::fs::create_dir_all(p12_head_dir.join("HEAD")).unwrap();
        std::fs::create_dir_all(p12_head_dir.join("refs")).unwrap();
        mkfifo(&p12_head_dir.join("refs/HEAD"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&p12_head_dir)),
            Err(TigError::Security(_))
        ));

        let p12_dwim = temp.path().join("r15_dwim_unborn_fifo");
        std::fs::create_dir_all(&p12_dwim).unwrap();
        run_git(&p12_dwim, &["init", "-b", "main"]);
        std::fs::create_dir_all(p12_dwim.join(".git/tags/refs/heads")).unwrap();
        mkfifo(&p12_dwim.join(".git/tags/refs/heads/main"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&p12_dwim)),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            build_repo_config_sanitization(&p12_dwim),
            Err(TigError::Security(_))
        ));

        let p12_wt_strip = temp.path().join("r15_wt_prefix_fifo");
        std::fs::create_dir_all(p12_wt_strip.join(".git/objects")).unwrap();
        std::fs::create_dir_all(p12_wt_strip.join(".git/refs/heads")).unwrap();
        std::fs::write(
            p12_wt_strip.join(".git/HEAD"),
            "ref: worktrees/x/refs/heads/evil\n",
        )
        .unwrap();
        mkfifo(&p12_wt_strip.join(".git/refs/heads/evil"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&p12_wt_strip)),
            Err(TigError::Security(_))
        ));

        // 6. P1-4b: Symlink-shadowing relative include (`a/link -> shared.cfg`, `b/link -> shared.cfg`
        //    with FIFO at `b/payload.cfg`) must fail closed in `discover_repository`.
        let p14_sym = temp.path().join("r15_sym_rel_inc");
        std::fs::create_dir_all(&p14_sym).unwrap();
        run_git(&p14_sym, &["init"]);
        std::fs::create_dir_all(p14_sym.join(".git/a")).unwrap();
        std::fs::create_dir_all(p14_sym.join(".git/b")).unwrap();
        std::fs::write(
            p14_sym.join(".git/shared.cfg"),
            "[include]\n\tpath = payload.cfg\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared.cfg", p14_sym.join(".git/a/link")).unwrap();
        std::os::unix::fs::symlink("../shared.cfg", p14_sym.join(".git/b/link")).unwrap();
        mkfifo(&p14_sym.join(".git/b/payload.cfg"));
        let mut cfg = std::fs::read_to_string(p14_sym.join(".git/config")).unwrap();
        cfg.push_str("\n[include]\n\tpath = a/link\n\tpath = b/link\n");
        std::fs::write(p14_sym.join(".git/config"), cfg).unwrap();
        assert!(matches!(
            crate::discovery::discover_repository(Some(&p14_sym)),
            Err(TigError::Security(_))
        ));

        // 7. P1-6: `.git/shallow`, `info/exclude`, `info/attributes`, `<wt>/.gitmodules`, and
        //    submodule `.git` FIFOs fail closed in `GitEngine::open` / `load_status`.
        for rel_fifo in [
            ".git/shallow",
            ".git/info/exclude",
            ".git/info/attributes",
            ".git/info/sparse-checkout",
        ] {
            let r = temp
                .path()
                .join(format!("r15_meta_{}", rel_fifo.replace(['/', '.'], "_")));
            std::fs::create_dir_all(&r).unwrap();
            run_git(&r, &["init"]);
            let fp = r.join(rel_fifo);
            if fp.exists() {
                std::fs::remove_file(&fp).unwrap();
            }
            if let Some(p) = fp.parent() {
                std::fs::create_dir_all(p).unwrap();
            }
            mkfifo(&fp);
            assert!(
                matches!(
                    crate::engine::GitEngine::open(Some(&r)),
                    Err(TigError::Security(_))
                ),
                "P1-6: FIFO at {rel_fifo} must fail closed on GitEngine::open"
            );
        }

        let gm_fifo_repo = temp.path().join("r15_gitmodules_fifo");
        std::fs::create_dir_all(&gm_fifo_repo).unwrap();
        run_git(&gm_fifo_repo, &["init"]);
        mkfifo(&gm_fifo_repo.join(".gitmodules"));
        let engine = crate::engine::GitEngine::open(Some(&gm_fifo_repo)).unwrap();
        assert!(
            matches!(
                engine.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-6: FIFO at worktree/.gitmodules must fail closed in load_status"
        );

        // Submodule `160000` gitlink with FIFO at `sub/.git` in `load_status`.
        let sm_fifo_repo = temp.path().join("r15_sub_status_fifo");
        std::fs::create_dir_all(&sm_fifo_repo).unwrap();
        run_git(&sm_fifo_repo, &["init"]);
        run_git(
            &sm_fifo_repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000",
                "11223344556677889900aabbccddeeff00112233",
                "sub",
            ],
        );
        std::fs::create_dir_all(sm_fifo_repo.join("sub")).unwrap();
        mkfifo(&sm_fifo_repo.join("sub/.git"));
        let engine = crate::engine::GitEngine::open(Some(&sm_fifo_repo)).unwrap();
        assert!(
            matches!(
                engine.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-6: FIFO at gitlink sub/.git must fail closed in load_status"
        );
    }
}

#[test]
#[allow(clippy::similar_names)]
fn test_round16_worktree_cfg_dag_discovery_diff_midx_modules_wt_fifos_precompose_and_loose_obj() {
    use std::fmt::Write as _;
    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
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

    // 1. P1-1: `config` reaching `config.worktree` at depth 11 via unmatched `[includeIf]`
    //    while `config.worktree` fans out 30^5 must fail closed in BOTH `discover_repository`
    //    AND `build_repo_config_sanitization`.
    let dag_wt = temp.path().join("r16_p11_dag_worktree");
    std::fs::create_dir_all(&dag_wt).unwrap();
    run_git(&dag_wt, &["init"]);
    for i in 1..=10usize {
        let next = if i < 10 {
            format!("d{}.cfg", i + 1)
        } else {
            "config.worktree".to_string()
        };
        std::fs::write(
            dag_wt.join(format!(".git/d{i}.cfg")),
            format!("[include]\n\tpath = {next}\n"),
        )
        .unwrap();
    }
    for i in 1..=5usize {
        let mut body = String::new();
        if i < 5 {
            body.push_str("[include]\n");
            for _ in 0..30 {
                let _ = writeln!(body, "\tpath = b{}.cfg", i + 1);
            }
        }
        std::fs::write(dag_wt.join(format!(".git/b{i}.cfg")), body).unwrap();
    }
    let mut wt_cfg = String::from("[include]\n");
    for _ in 0..30 {
        wt_cfg.push_str("\tpath = b1.cfg\n");
    }
    std::fs::write(dag_wt.join(".git/config.worktree"), wt_cfg).unwrap();
    let mut root_cfg = std::fs::read_to_string(dag_wt.join(".git/config")).unwrap();
    root_cfg.push_str(
        "\n[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n[includeIf \"gitdir:/nonexistent_dir_xyz/\"]\n\tpath = d1.cfg\n",
    );
    std::fs::write(dag_wt.join(".git/config"), root_cfg).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&dag_wt)),
            Err(TigError::Security(_))
        ),
        "P1-1: config.worktree DAG bomb shadowed by depth-10 includeIf must fail closed in discover_repository"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&dag_wt),
            Err(TigError::Security(_))
        ),
        "P1-1: config.worktree DAG bomb shadowed by depth-10 includeIf must fail closed in build_repo_config_sanitization"
    );

    // 2. P1-3: Non-zero PNAM padding, trailing bytes, and SHA-256 MIDX with `../evil.idx`
    //    must all fail closed in `verify_midx_pnam_nonblocking` / `discover_repository`.
    let make_midx = |hash_ver: u8, pad_byte: u8, extra_trailer: &[u8]| -> Vec<u8> {
        let mut pnam = b"../evil.idx\0".to_vec();
        while !pnam.len().is_multiple_of(4) {
            pnam.push(pad_byte);
        }
        let hash_len: usize = if hash_ver == 2 { 32 } else { 20 };
        let header_len: u64 = 12;
        let toc_len: u64 = 5 * 12;
        let pnam_off = header_len + toc_len;
        let fanout_off = pnam_off + pnam.len() as u64;
        let lookup_off = fanout_off + 1024;
        let offsets_off = lookup_off + hash_len as u64;
        let end_off = offsets_off + 8;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"MIDX");
        bytes.extend_from_slice(&[1, hash_ver, 4, 0]);
        bytes.extend_from_slice(&1u32.to_be_bytes());
        for (id, off) in [
            (b"PNAM", pnam_off),
            (b"OIDF", fanout_off),
            (b"OIDL", lookup_off),
            (b"OOFF", offsets_off),
            (&[0u8; 4], end_off),
        ] {
            bytes.extend_from_slice(id);
            bytes.extend_from_slice(&off.to_be_bytes());
        }
        bytes.extend_from_slice(&pnam);
        for _ in 0..256 {
            bytes.extend_from_slice(&1u32.to_be_bytes());
        }
        bytes.resize(bytes.len() + hash_len, 0);
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.resize(bytes.len() + hash_len, 0);
        bytes.extend_from_slice(extra_trailer);
        bytes
    };
    for (label, bytes) in [
        ("nonzero_pad", make_midx(1, 0x41, &[])),
        ("trailing", make_midx(1, 0x00, b"EXTRA")),
        ("sha256_midx", make_midx(2, 0x00, &[])),
    ] {
        let r = temp.path().join(format!("r16_p13_{label}"));
        std::fs::create_dir_all(r.join(".git/objects/pack")).unwrap();
        std::fs::create_dir_all(r.join(".git/refs")).unwrap();
        std::fs::write(r.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(r.join(".git/objects/pack/multi-pack-index"), &bytes).unwrap();
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r)),
                Err(TigError::Security(_))
            ),
            "P1-3 ({label}): MIDX PNAM traversal must fail closed"
        );
    }

    #[cfg(unix)]
    {
        let mkfifo = |p: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(p)
                    .status()
                    .unwrap()
                    .success()
            );
        };

        // 3. P1-2: Discovery early-break differential (Variant A whitespace-only commondir
        //    and Variant B dangling symlink HEAD) with bare `dir/HEAD` FIFO must fail closed.
        let p12a = temp.path().join("r16_p12_ws_commondir");
        let p12a_gd = p12a.join("sub_gd");
        std::fs::create_dir_all(p12a_gd.join("objects")).unwrap();
        std::fs::create_dir_all(p12a_gd.join("refs")).unwrap();
        std::fs::write(p12a_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(p12a_gd.join("commondir"), "\n").unwrap();
        std::fs::write(p12a.join(".git"), "gitdir: sub_gd\n").unwrap();
        mkfifo(&p12a.join("HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&p12a)),
                Err(TigError::Security(_))
            ),
            "P1-2 Variant A: whitespace-only commondir + dir/HEAD FIFO must fail closed"
        );

        let p12b = temp.path().join("r16_p12_dangling_head");
        std::fs::create_dir_all(p12b.join(".git/objects")).unwrap();
        std::fs::create_dir_all(p12b.join(".git/refs")).unwrap();
        std::os::unix::fs::symlink("refs/heads/missing", p12b.join(".git/HEAD")).unwrap();
        mkfifo(&p12b.join("HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&p12b)),
                Err(TigError::Security(_))
            ),
            "P1-2 Variant B: dangling symlink .git/HEAD + dir/HEAD FIFO must fail closed"
        );

        // 4. P1-4: `.git/modules/foo/HEAD` FIFO when `sub/.git` is absent AND
        //    `.git/modules/foo/commondir -> ../bar` with `.git/modules/bar/config` FIFO.
        let p14a = temp.path().join("r16_p14_mod_head_fifo");
        std::fs::create_dir_all(&p14a).unwrap();
        run_git(&p14a, &["init"]);
        std::fs::write(
            p14a.join(".gitmodules"),
            "[submodule \"foo\"]\n\tpath = sub\n\turl = https://example.com/foo.git\n",
        )
        .unwrap();
        run_git(
            &p14a,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000",
                "11223344556677889900aabbccddeeff00112233",
                "sub",
            ],
        );
        std::fs::create_dir_all(p14a.join(".git/modules/foo")).unwrap();
        mkfifo(&p14a.join(".git/modules/foo/HEAD"));
        let eng14a = crate::engine::GitEngine::open(Some(&p14a)).unwrap();
        assert!(
            matches!(
                eng14a.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-4 Vector A: .git/modules/foo/HEAD FIFO must fail closed in load_status"
        );

        let p14b = temp.path().join("r16_p14_mod_common_cfg_fifo");
        std::fs::create_dir_all(&p14b).unwrap();
        run_git(&p14b, &["init"]);
        std::fs::create_dir_all(p14b.join(".git/modules/foo/objects")).unwrap();
        std::fs::create_dir_all(p14b.join(".git/modules/foo/refs")).unwrap();
        std::fs::write(p14b.join(".git/modules/foo/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(p14b.join(".git/modules/foo/commondir"), "../bar\n").unwrap();
        std::fs::create_dir_all(p14b.join(".git/modules/bar")).unwrap();
        mkfifo(&p14b.join(".git/modules/bar/config"));
        let eng14b = crate::engine::GitEngine::open(Some(&p14b)).unwrap();
        assert!(
            matches!(
                eng14b.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-4 Vector B: .git/modules/bar/config FIFO via commondir must fail closed"
        );

        // 5. P1-5: Worktree `.gitignore` FIFO, `.gitattributes` FIFO, and tracked 100755 FIFO.
        let p15_gi = temp.path().join("r16_p15_gitignore_fifo");
        std::fs::create_dir_all(&p15_gi).unwrap();
        run_git(&p15_gi, &["init"]);
        mkfifo(&p15_gi.join(".gitignore"));
        let eng_gi = crate::engine::GitEngine::open(Some(&p15_gi)).unwrap();
        assert!(
            matches!(
                eng_gi.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-5 Vector A: worktree .gitignore FIFO must fail closed in load_status"
        );

        let p15_ga = temp.path().join("r16_p15_gitattrs_fifo");
        std::fs::create_dir_all(&p15_ga).unwrap();
        run_git(&p15_ga, &["init"]);
        std::fs::create_dir_all(p15_ga.join("sub")).unwrap();
        mkfifo(&p15_ga.join("sub/.gitattributes"));
        let eng_ga = crate::engine::GitEngine::open(Some(&p15_ga)).unwrap();
        assert!(
            matches!(
                eng_ga.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-5 Vector B: nested .gitattributes FIFO must fail closed in load_status"
        );

        let p15_exec = temp.path().join("r16_p15_exec_fifo");
        std::fs::create_dir_all(&p15_exec).unwrap();
        run_git(&p15_exec, &["init"]);
        let empty_blob = run_git(&p15_exec, &["hash-object", "-w", "/dev/null"]);
        run_git(
            &p15_exec,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100755",
                &empty_blob,
                "run.sh",
            ],
        );
        mkfifo(&p15_exec.join("run.sh"));
        let eng_exec = crate::engine::GitEngine::open(Some(&p15_exec)).unwrap();
        assert!(
            matches!(
                eng_exec.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "P1-5 Vector C: tracked 100755 replaced by FIFO must fail closed in load_status"
        );

        // 6. P1-6: `core.precomposeUnicode = true` NFD->NFC redirection on gitdir AND HEAD symref.
        let p16a = temp.path().join("r16_p16_precompose_gd");
        let nfd_gd = p16a.join(".git_a\u{0308}");
        let nfc_gd = p16a.join(".git_\u{00e4}");
        std::fs::create_dir_all(nfd_gd.join("objects")).unwrap();
        std::fs::create_dir_all(nfd_gd.join("refs")).unwrap();
        std::fs::write(nfd_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            nfd_gd.join("config"),
            "[core]\n\tprecomposeUnicode = true\n",
        )
        .unwrap();
        std::fs::write(p16a.join(".git"), "gitdir: .git_a\u{0308}\n").unwrap();
        std::fs::create_dir_all(&nfc_gd).unwrap();
        // On normalization-insensitive filesystems (macOS APFS), `nfc_gd` aliases
        // `nfd_gd`, so clear the regular `HEAD` before replacing it with a FIFO.
        let _ = std::fs::remove_file(nfc_gd.join("HEAD"));
        mkfifo(&nfc_gd.join("HEAD"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&p16a)),
                Err(TigError::Security(_))
            ),
            "P1-6 Vector A: NFD gitdir + core.precomposeUnicode=true -> NFC HEAD FIFO must fail closed"
        );

        let p16b = temp.path().join("r16_p16_precompose_ref");
        std::fs::create_dir_all(&p16b).unwrap();
        run_git(&p16b, &["init"]);
        run_git(&p16b, &["config", "core.precomposeUnicode", "true"]);
        std::fs::write(p16b.join(".git/packed-refs"), "").unwrap();
        std::fs::write(p16b.join(".git/HEAD"), "ref: refs/heads/a\u{0308}\n").unwrap();
        std::fs::create_dir_all(p16b.join(".git/refs/heads")).unwrap();
        mkfifo(&p16b.join(".git/refs/heads/\u{00e4}"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&p16b)),
                Err(TigError::Security(_))
            ),
            "P1-6 Vector B: NFD HEAD symref + core.precomposeUnicode=true -> NFC ref FIFO must fail closed"
        );

        // 7. P1-7: Non-HEAD loose object FIFO under `objects/ab/...` must fail closed in BOTH
        //    `discover_repository` AND `build_repo_config_sanitization` / `safe_git_command`.
        let p17 = temp.path().join("r16_p17_loose_obj_fifo");
        std::fs::create_dir_all(&p17).unwrap();
        run_git(&p17, &["init"]);
        std::fs::create_dir_all(p17.join(".git/objects/ab")).unwrap();
        mkfifo(&p17.join(".git/objects/ab/cdef0123456789abcdef0123456789abcdef01"));
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&p17)),
                Err(TigError::Security(_))
            ),
            "P1-7: non-HEAD loose object FIFO must fail closed in discover_repository"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&p17),
                Err(TigError::Security(_))
            ),
            "P1-7: non-HEAD loose object FIFO must fail closed in build_repo_config_sanitization"
        );
    }
}

#[cfg(unix)]
#[test]
#[allow(clippy::similar_names)]
fn test_round17_discovery_parity_untracked_nested_git_dir_cap_raw_index_modules_bytes_precompose_and_case()
 {
    let temp = tempfile::tempdir().unwrap();
    let mkfifo = |p: &Path| {
        let status = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo failed for {}", p.display());
    };
    let run_git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. Finding 1a: Directory `.git` with `commondir` and NO `gitdir` file -> `gix-discover`
    //    rejects decoy and ascends to outer repo with FIFO `HEAD`.
    let f1a = temp.path().join("r17_f1a_commondir_no_gitdir");
    std::fs::create_dir_all(f1a.join(".git/objects")).unwrap();
    std::fs::create_dir_all(f1a.join(".git/refs")).unwrap();
    mkfifo(&f1a.join(".git/HEAD"));
    let f1a_common = f1a.join("real_common");
    std::fs::create_dir_all(f1a_common.join("objects")).unwrap();
    std::fs::create_dir_all(f1a_common.join("refs")).unwrap();
    let f1a_inner = f1a.join("inner");
    std::fs::create_dir_all(f1a_inner.join(".git")).unwrap();
    std::fs::write(f1a_inner.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(f1a_inner.join(".git/commondir"), "../../real_common\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f1a_inner)),
            Err(TigError::Security(_))
        ),
        "F1a: decoy dir .git with commondir & no gitdir must not hide outer HEAD FIFO"
    );

    // 2. Finding 1b: >64 KiB `.git` gitfile -> `gix-discover` rejects decoy and ascends.
    let f1b = temp.path().join("r17_f1b_big_gitfile");
    std::fs::create_dir_all(f1b.join(".git/objects")).unwrap();
    std::fs::create_dir_all(f1b.join(".git/refs")).unwrap();
    mkfifo(&f1b.join(".git/HEAD"));
    let f1b_real = f1b.join("decoy_gd");
    std::fs::create_dir_all(f1b_real.join("objects")).unwrap();
    std::fs::create_dir_all(f1b_real.join("refs")).unwrap();
    std::fs::write(f1b_real.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let f1b_inner = f1b.join("inner");
    std::fs::create_dir_all(&f1b_inner).unwrap();
    let mut big_gf = b"gitdir: ../decoy_gd".to_vec();
    big_gf.resize(70 * 1024, b'\n');
    std::fs::write(f1b_inner.join(".git"), &big_gf).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f1b_inner)),
            Err(TigError::Security(_))
        ),
        "F1b: >64 KiB gitfile decoy must not hide outer HEAD FIFO"
    );

    // 3. Finding 1c & 1d: Symlink `HEAD -> refs/heads/main` pointing to a directory -> `gix-discover` rejects.
    let f1d = temp.path().join("r17_f1d_head_symlink_dir");
    std::fs::create_dir_all(f1d.join(".git/objects")).unwrap();
    std::fs::create_dir_all(f1d.join(".git/refs")).unwrap();
    mkfifo(&f1d.join(".git/HEAD"));
    let f1d_inner = f1d.join("inner");
    std::fs::create_dir_all(f1d_inner.join(".git/objects")).unwrap();
    std::fs::create_dir_all(f1d_inner.join(".git/refs/heads/main")).unwrap();
    std::os::unix::fs::symlink("refs/heads/main", f1d_inner.join(".git/HEAD")).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f1d_inner)),
            Err(TigError::Security(_))
        ),
        "F1d: decoy symlink HEAD->dir must not hide outer HEAD FIFO"
    );

    // 4. Finding 1e: `start_path` named `.git` with decoy `.git/.git` and FIFO `.git/config`.
    let f1e = temp.path().join("r17_f1e_start_dot_git");
    let f1e_dot = f1e.join(".git");
    std::fs::create_dir_all(f1e_dot.join("objects")).unwrap();
    std::fs::create_dir_all(f1e_dot.join("refs")).unwrap();
    std::fs::write(f1e_dot.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    mkfifo(&f1e_dot.join("config"));
    std::fs::create_dir_all(f1e_dot.join(".git/objects")).unwrap();
    std::fs::create_dir_all(f1e_dot.join(".git/refs")).unwrap();
    std::fs::write(f1e_dot.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f1e_dot)),
            Err(TigError::Security(_))
        ),
        "F1e: start_path named .git with decoy .git/.git must validate .git/config FIFO"
    );

    // 5. Finding 2: Untracked `<subdir>/.git/HEAD` FIFO must fail closed in BOTH
    //    `load_status` (even on an already-open engine) AND `build_repo_config_sanitization`.
    let f2 = temp.path().join("r17_f2_untracked_nested_git");
    std::fs::create_dir_all(&f2).unwrap();
    run_git(&f2, &["init", "--ref-format=files"]);
    let eng_f2 = crate::engine::GitEngine::open(Some(&f2)).unwrap();
    std::fs::create_dir_all(f2.join("untracked_sub/.git")).unwrap();
    mkfifo(&f2.join("untracked_sub/.git/HEAD"));
    assert!(
        matches!(
            eng_f2.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "F2: untracked nested <subdir>/.git/HEAD FIFO must fail closed in load_status"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&f2),
            Err(TigError::Security(_))
        ),
        "F2: untracked nested <subdir>/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
    );

    // 6. Finding 4: Tracked `100755` executable at `:!run.sh` replaced by FIFO must fail closed.
    let f4 = temp.path().join("r17_f4_bang_exec_fifo");
    std::fs::create_dir_all(&f4).unwrap();
    run_git(&f4, &["init", "--ref-format=files"]);
    let empty_blob = run_git(&f4, &["hash-object", "-w", "/dev/null"]);
    run_git(
        &f4,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "100755",
            &empty_blob,
            ":!run.sh",
        ],
    );
    mkfifo(&f4.join(":!run.sh"));
    let eng_f4 = crate::engine::GitEngine::open(Some(&f4)).unwrap();
    assert!(
        matches!(
            eng_f4.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "F4: tracked 100755 `:!run.sh` replaced by FIFO must fail closed in load_status"
    );

    // 7. Finding 5: `.git/modules/a/HEAD` (valid) + sibling `.git/modules/a/b/HEAD` (FIFO).
    let f5 = temp.path().join("r17_f5_nested_module_sibling");
    std::fs::create_dir_all(&f5).unwrap();
    run_git(&f5, &["init", "--ref-format=files"]);
    let eng_f5 = crate::engine::GitEngine::open(Some(&f5)).unwrap();
    std::fs::create_dir_all(f5.join(".git/modules/a/objects")).unwrap();
    std::fs::create_dir_all(f5.join(".git/modules/a/refs")).unwrap();
    std::fs::write(f5.join(".git/modules/a/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(f5.join(".git/modules/a/b")).unwrap();
    mkfifo(&f5.join(".git/modules/a/b/HEAD"));
    assert!(
        matches!(
            eng_f5.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "F5: .git/modules/a/b/HEAD FIFO hidden under .git/modules/a must fail closed"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&f5),
            Err(TigError::Security(_))
        ),
        "F5: .git/modules/a/b/HEAD FIFO must fail closed in build_repo_config_sanitization"
    );

    // 8. Finding 6: Config byte-amplification bomb (2 MiB file included 10x -> 20 MiB > 16 MiB).
    let f6 = temp.path().join("r17_f6_cfg_byte_bomb");
    std::fs::create_dir_all(&f6).unwrap();
    run_git(&f6, &["init"]);
    let big_body = "[a]\n\tb = 1\n".repeat(200_000); // ~2.2 MiB
    std::fs::write(f6.join(".git/big.cfg"), &big_body).unwrap();
    let mut inc_cfg = String::from("[include]\n");
    for _ in 0..10 {
        inc_cfg.push_str("\tpath = big.cfg\n");
    }
    std::fs::write(f6.join(".git/config"), &inc_cfg).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f6)),
            Err(TigError::Security(_))
        ),
        "F6: config include byte-amplification (>16 MiB expanded) must fail closed in discover_repository"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&f6),
            Err(TigError::Security(_))
        ),
        "F6: config include byte-amplification must fail closed in build_repo_config_sanitization"
    );

    // 9. Finding 7: NFD submodule gitdir with `core.precomposeUnicode=true` + NFC HEAD FIFO
    //    must fail closed in `build_repo_config_sanitization`.
    let f7 = temp.path().join("r17_f7_sub_precompose");
    std::fs::create_dir_all(&f7).unwrap();
    run_git(&f7, &["init"]);
    let nfd_sub_gd = f7.join("sub_gd_a\u{0308}");
    let nfc_sub_gd = f7.join("sub_gd_\u{00e4}");
    std::fs::create_dir_all(nfd_sub_gd.join("objects")).unwrap();
    std::fs::create_dir_all(nfd_sub_gd.join("refs")).unwrap();
    std::fs::write(nfd_sub_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        nfd_sub_gd.join("config"),
        "[core]\n\tprecomposeUnicode = true\n",
    )
    .unwrap();
    std::fs::create_dir_all(&nfc_sub_gd).unwrap();
    // On normalization-insensitive filesystems (macOS APFS), `nfc_sub_gd` aliases
    // `nfd_sub_gd`, so clear the regular `HEAD` before replacing it with a FIFO.
    let _ = std::fs::remove_file(nfc_sub_gd.join("HEAD"));
    mkfifo(&nfc_sub_gd.join("HEAD"));
    std::fs::create_dir_all(f7.join("sub")).unwrap();
    std::fs::write(f7.join("sub/.git"), "gitdir: ../sub_gd_a\u{0308}\n").unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&f7),
            Err(TigError::Security(_))
        ),
        "F7: NFD submodule gitdir + precomposeUnicode -> NFC HEAD FIFO must fail closed"
    );

    // 10. Finding 8 + P2: Case-insensitive `MULTI-PACK-INDEX`, `.GitIgnore`, and duplicate PNAM.
    let f8_midx = temp.path().join("r17_f8_upper_midx");
    std::fs::create_dir_all(&f8_midx).unwrap();
    run_git(&f8_midx, &["init"]);
    let pack_dir = f8_midx.join(".git/objects/pack");
    std::fs::create_dir_all(&pack_dir).unwrap();
    let mut bad_midx = Vec::new();
    bad_midx.extend_from_slice(b"MIDX");
    bad_midx.push(1); // version
    bad_midx.push(1); // SHA-1
    bad_midx.push(1); // 1 chunk
    bad_midx.push(0); // base files
    bad_midx.extend_from_slice(&1u32.to_be_bytes()); // 1 pack
    let pnam_off = (12 + 2 * 12) as u64;
    let pnam_bytes = b"../evil_fifo.idx\0";
    let pnam_end = pnam_off + pnam_bytes.len() as u64;
    bad_midx.extend_from_slice(b"PNAM");
    bad_midx.extend_from_slice(&pnam_off.to_be_bytes());
    bad_midx.extend_from_slice(&[0u8; 4]);
    bad_midx.extend_from_slice(&pnam_end.to_be_bytes());
    bad_midx.extend_from_slice(pnam_bytes);
    std::fs::write(pack_dir.join("MULTI-PACK-INDEX"), &bad_midx).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f8_midx)),
            Err(TigError::Security(_))
        ),
        "F8: uppercase MULTI-PACK-INDEX traversal must fail closed"
    );

    // Duplicate PNAM chunk rejection
    let f8_dup = temp.path().join("r17_f8_dup_pnam");
    std::fs::create_dir_all(&f8_dup).unwrap();
    run_git(&f8_dup, &["init"]);
    let dup_pack = f8_dup.join(".git/objects/pack");
    std::fs::create_dir_all(&dup_pack).unwrap();
    let mut dup_midx = Vec::new();
    dup_midx.extend_from_slice(b"MIDX");
    dup_midx.extend_from_slice(&[1, 1, 2, 0]);
    dup_midx.extend_from_slice(&1u32.to_be_bytes());
    let off0 = (12 + 3 * 12) as u64;
    let b0 = b"ok.idx\0";
    let off1 = off0 + b0.len() as u64;
    let off2 = off1 + b0.len() as u64;
    dup_midx.extend_from_slice(b"PNAM");
    dup_midx.extend_from_slice(&off0.to_be_bytes());
    dup_midx.extend_from_slice(b"PNAM");
    dup_midx.extend_from_slice(&off1.to_be_bytes());
    dup_midx.extend_from_slice(&[0u8; 4]);
    dup_midx.extend_from_slice(&off2.to_be_bytes());
    dup_midx.extend_from_slice(b0);
    dup_midx.extend_from_slice(b0);
    std::fs::write(dup_pack.join("multi-pack-index"), &dup_midx).unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&f8_dup)),
            Err(TigError::Security(_))
        ),
        "P2: duplicate PNAM chunks in multi-pack-index must fail closed"
    );

    // Uppercase `.GitIgnore` FIFO in worktree subdir
    let f8_gi = temp.path().join("r17_f8_upper_gitignore");
    std::fs::create_dir_all(&f8_gi).unwrap();
    run_git(&f8_gi, &["init", "--ref-format=files"]);
    std::fs::create_dir_all(f8_gi.join("sub")).unwrap();
    mkfifo(&f8_gi.join("sub/.GitIgnore"));
    let eng_gi = crate::engine::GitEngine::open(Some(&f8_gi)).unwrap();
    assert!(
        matches!(
            eng_gi.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "F8: mixed-case sub/.GitIgnore FIFO must fail closed in load_status"
    );
}

#[cfg(unix)]
#[test]
#[allow(clippy::similar_names)]
fn test_round18_head_fallback_fifo_case_git_and_gitignore_dirs_index_norm_lexical_gitfile_and_large_mod()
 {
    let temp = tempfile::tempdir().unwrap();
    let mkfifo = |p: &Path| {
        let status = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo failed for {}", p.display());
    };
    let run_git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. Finding 1 (P0): Symlink `HEAD -> refs/heads/main` (dir) + `refs/HEAD` FIFO must fail
    //    closed immediately in `discover_repository` instead of hanging `gix::discover::is_git`.
    let r1 = temp.path().join("r18_f1_head_dir_refs_head_fifo");
    std::fs::create_dir_all(r1.join(".git/objects")).unwrap();
    std::fs::create_dir_all(r1.join(".git/refs/heads/main")).unwrap();
    std::os::unix::fs::symlink("refs/heads/main", r1.join(".git/HEAD")).unwrap();
    mkfifo(&r1.join(".git/refs/HEAD"));
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r1)),
            Err(TigError::Security(_))
        ),
        "R18 F1: HEAD->dir + refs/HEAD FIFO must fail closed in discover_repository"
    );

    // 2. Finding 2 (P0): Uppercase `.GIT/` at root AND `sub/.GIT/` on Linux containing
    //    `.gitignore` FIFO must fail closed in `load_status` AND `build_repo_config_sanitization`.
    let r2 = temp.path().join("r18_f2_upper_dot_git_dir");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(&r2, &["init", "--ref-format=files"]);
    let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
    // On case-sensitive filesystems, `.GIT` is distinct from `.git`. On case-insensitive
    // volumes (e.g. macOS APFS), `.GIT` aliases `.git` itself, so removing `.GIT` would
    // delete the repository's real `.git` metadata before F2b/F2c run.
    if !r2.join(".GIT").exists() {
        std::fs::create_dir_all(r2.join(".GIT")).unwrap();
        mkfifo(&r2.join(".GIT/.gitignore"));
        assert!(
            matches!(
                eng_r2.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R18 F2a: root .GIT/.gitignore FIFO must fail closed in load_status"
        );
        std::fs::remove_dir_all(r2.join(".GIT")).unwrap();
    }
    assert!(
        r2.join(".git").is_dir(),
        "R18 F2: repository .git directory must remain intact before testing sub/.GIT"
    );
    std::fs::create_dir_all(r2.join("sub/.GIT/child/.git")).unwrap();
    mkfifo(&r2.join("sub/.GIT/child/.git/HEAD"));
    assert!(
        matches!(
            eng_r2.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R18 F2b: sub/.GIT/child/.git/HEAD FIFO must fail closed in load_status"
    );
    assert!(
        matches!(
            build_repo_config_sanitization(&r2),
            Err(TigError::Security(_))
        ),
        "R18 F2c: sub/.GIT/child/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
    );

    // 3. Finding 3 (P0): Directory named `.gitignore/` (or `.gitattributes/`) containing a
    //    nested `.gitignore` FIFO must fail closed instead of `continue;` skipping recursion.
    let r3 = temp.path().join("r18_f3_dir_named_gitignore");
    std::fs::create_dir_all(&r3).unwrap();
    run_git(&r3, &["init", "--ref-format=files"]);
    let eng_r3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
    std::fs::create_dir_all(r3.join(".gitignore")).unwrap();
    mkfifo(&r3.join(".gitignore/.gitignore"));
    assert!(
        matches!(
            eng_r3.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R18 F3a: .gitignore/.gitignore FIFO must fail closed in load_status"
    );
    std::fs::remove_dir_all(r3.join(".gitignore")).unwrap();
    std::fs::create_dir_all(r3.join(".gitattributes/child/.git")).unwrap();
    mkfifo(&r3.join(".gitattributes/child/.git/HEAD"));
    assert!(
        matches!(
            build_repo_config_sanitization(&r3),
            Err(TigError::Security(_))
        ),
        "R18 F3b: .gitattributes/child/.git/HEAD FIFO must fail closed in build_repo_config_sanitization"
    );

    // 4. Finding 4 (P0): `join_raw_index_path_in_worktree` must normalize `a//run.sh`,
    //    `a/./run.sh`, and `run.sh/` identically to `Path::components()` / `gix_fs::Stack`.
    let r4 = temp.path().join("r18_f4_index_path_norm");
    std::fs::create_dir_all(r4.join("a")).unwrap();
    assert_eq!(
        join_raw_index_path_in_worktree(&r4, b"a//run.sh"),
        Some(r4.join("a/run.sh"))
    );
    assert_eq!(
        join_raw_index_path_in_worktree(&r4, b"a/./run.sh"),
        Some(r4.join("a/run.sh"))
    );
    assert_eq!(
        join_raw_index_path_in_worktree(&r4, b"run.sh/"),
        Some(r4.join("run.sh"))
    );
    assert_eq!(join_raw_index_path_in_worktree(&r4, b"../escape"), None);

    // 5. Finding 5 (P0): `gitdir: sym/../clean_gd` where physical target `<repo>/real/clean_gd`
    //    is clean while lexical target `<repo>/clean_gd/config` is a FIFO must fail closed!
    let r5 = temp.path().join("r18_f5_lexical_gitfile");
    std::fs::create_dir_all(r5.join("real/nested")).unwrap();
    std::os::unix::fs::symlink("real/nested", r5.join("sym")).unwrap();
    std::fs::create_dir_all(r5.join("real/clean_gd/objects")).unwrap();
    std::fs::create_dir_all(r5.join("real/clean_gd/refs")).unwrap();
    std::fs::write(r5.join("real/clean_gd/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(r5.join("real/clean_gd/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::create_dir_all(r5.join("clean_gd")).unwrap();
    mkfifo(&r5.join("clean_gd/config"));
    std::fs::write(r5.join(".git"), "gitdir: sym/../clean_gd\n").unwrap();
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r5)),
            Err(TigError::Security(_))
        ),
        "R18 F5: gitdir: sym/../clean_gd with lexical clean_gd/config FIFO must fail closed"
    );

    // 6. Finding 6 (P0): Uppercase `.GIT` directory containing `.git/HEAD` FIFO AND symlink
    //    named `.git` pointing to a dir with decoy `.git/` + bare `config` FIFO.
    let r6a = temp.path().join("r18_f6a_upper_git_parent/.GIT");
    std::fs::create_dir_all(r6a.join(".git/objects")).unwrap();
    std::fs::create_dir_all(r6a.join(".git/refs")).unwrap();
    mkfifo(&r6a.join(".git/HEAD"));
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r6a)),
            Err(TigError::Security(_))
        ),
        "R18 F6a: <parent>/.GIT/.git/HEAD FIFO must fail closed in discover_repository"
    );

    let r6c_root = temp.path().join("r18_f6c_symlink_dot_git");
    let r6c_target = r6c_root.join("not_dot_git");
    std::fs::create_dir_all(r6c_target.join("objects")).unwrap();
    std::fs::create_dir_all(r6c_target.join("refs")).unwrap();
    std::fs::write(r6c_target.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    mkfifo(&r6c_target.join("config"));
    std::fs::create_dir_all(r6c_target.join(".git/objects")).unwrap();
    std::fs::create_dir_all(r6c_target.join(".git/refs")).unwrap();
    std::fs::write(r6c_target.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let r6c_link = r6c_root.join("link_holder/.git");
    std::fs::create_dir_all(r6c_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&r6c_target, &r6c_link).unwrap();
    assert!(
        matches!(
            verify_discovery_metadata_nonblocking(&r6c_link),
            Err(TigError::Security(_))
        ),
        "R18 F6c: symlink named .git pointing to decoy .git + bare config FIFO must fail closed"
    );

    // 7. P2 benign large-submodule regression: a 10 MiB `index` inside `.git/modules/sub/`
    //    must NOT be falsely rejected by the 8 MiB config cap.
    let r_p2 = temp.path().join("r18_p2_large_mod_index");
    std::fs::create_dir_all(&r_p2).unwrap();
    run_git(&r_p2, &["init", "--ref-format=files"]);
    let mod_gd = r_p2.join(".git/modules/bigsub");
    std::fs::create_dir_all(mod_gd.join("objects/pack")).unwrap();
    std::fs::create_dir_all(mod_gd.join("refs/heads")).unwrap();
    std::fs::write(mod_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        mod_gd.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    // Sparse 10 MiB index file (zero disk cost on tmpfs/ext4, `meta.len() == 10 MiB > 8 MiB`).
    let idx_file = std::fs::File::create(mod_gd.join("index")).unwrap();
    idx_file.set_len(10 * 1024 * 1024).unwrap();
    assert!(
        verify_modules_dir_nonblocking(&r_p2.join(".git"), &r_p2.join(".git")).is_ok(),
        "R18 P2: benign 10 MiB .git/modules/bigsub/index must be allowed (256 MiB cap)"
    );
}

#[cfg(unix)]
#[test]
#[allow(clippy::similar_names)]
fn test_round19_noncanonical_index_mode_dot_git_index_and_diff_gitattributes() {
    let temp = tempfile::tempdir().unwrap();
    let mkfifo = |p: &Path| {
        let status = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo failed for {}", p.display());
    };
    let run_git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let write_v2_index = |index_path: &Path, mode: u32, oid_bytes: [u8; 20], rel_path: &[u8]| {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DIRC");
        buf.extend_from_slice(&2u32.to_be_bytes()); // version 2
        buf.extend_from_slice(&1u32.to_be_bytes()); // 1 entry
        // 10 x u32 stat/meta fields: ctime_s, ctime_ns, mtime_s, mtime_ns, dev, ino, mode, uid, gid, size
        for _ in 0..6 {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        buf.extend_from_slice(&mode.to_be_bytes());
        for _ in 0..3 {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        buf.extend_from_slice(&oid_bytes);
        let flags = (rel_path.len().min(0x0FFF)) as u16;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(rel_path);
        buf.push(0);
        let entry_len = 62 + rel_path.len() + 1;
        let pad = (8 - (entry_len % 8)) % 8;
        buf.extend(std::iter::repeat_n(0u8, pad));
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&buf);
        let digest = hasher.try_finalize().unwrap();
        buf.extend_from_slice(digest.as_bytes());
        std::fs::write(index_path, &buf).unwrap();
    };

    // 1. P0-1 Variant A & B: Non-canonical `.git/index` mode (`0o100000`) targeting a FIFO
    //    or symlink to `/dev/zero` must fail closed immediately in `load_status`.
    let r1 = temp.path().join("r19_p0_1_noncanonical_mode");
    std::fs::create_dir_all(&r1).unwrap();
    run_git(&r1, &["init", "--ref-format=files"]);
    let blob_hex = run_git(&r1, &["hash-object", "-w", "/dev/null"]);
    let blob_oid = gix::ObjectId::from_hex(blob_hex.as_bytes()).unwrap();
    let mut oid20 = [0u8; 20];
    oid20.copy_from_slice(blob_oid.as_bytes());
    write_v2_index(&r1.join(".git/index"), 0o100_000, oid20, b"trap");
    mkfifo(&r1.join("trap"));
    let eng_r1 = crate::engine::GitEngine::open(Some(&r1)).unwrap();
    assert!(
        matches!(
            eng_r1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R19 P0-1a: non-canonical mode 0o100000 FIFO must fail closed in load_status"
    );
    std::fs::remove_file(r1.join("trap")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", r1.join("trap")).unwrap();
    assert!(
        matches!(
            eng_r1.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R19 P0-1b: non-canonical mode 0o100000 symlink->/dev/zero must fail closed in load_status"
    );

    // 2. P0-2: Crafted canonical `Mode::FILE` index entry traversing `.git/foo` must fail
    //    closed in `load_status` AND `.git/.gitattributes` FIFO must fail closed in `discover_repository`.
    let r2 = temp.path().join("r19_p0_2_dot_git_index_entry");
    std::fs::create_dir_all(&r2).unwrap();
    run_git(&r2, &["init", "--ref-format=files"]);
    let b2_hex = run_git(&r2, &["hash-object", "-w", "/dev/null"]);
    let b2_oid = gix::ObjectId::from_hex(b2_hex.as_bytes()).unwrap();
    let mut oid2 = [0u8; 20];
    oid2.copy_from_slice(b2_oid.as_bytes());
    std::fs::write(r2.join(".git/foo"), "").unwrap();
    write_v2_index(&r2.join(".git/index"), 0o100_644, oid2, b".git/foo");
    let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
    assert!(
        matches!(
            eng_r2.load_status(&tigrs_core::CancellationToken::none()),
            Err(TigError::Security(_))
        ),
        "R19 P0-2a: index entry traversing .git/foo must fail closed in load_status"
    );
    mkfifo(&r2.join(".git/.gitattributes"));
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r2)),
            Err(TigError::Security(_))
        ),
        "R19 P0-2b: .git/.gitattributes FIFO must fail closed in discover_repository"
    );

    // 3. P0-3 Variants A, B, C: `compute_commit_diff` with FIFO at `<wt>/.gitattributes`,
    //    FIFO at `<wt>/sub/.gitattributes`, and historical path whose parent became a symlink
    //    pointing to a directory containing a `.gitattributes` FIFO.
    let r3 = temp.path().join("r19_p0_3_diff_gitattributes");
    std::fs::create_dir_all(r3.join("sub")).unwrap();
    std::fs::create_dir_all(r3.join("sym")).unwrap();
    run_git(&r3, &["init", "--ref-format=files"]);
    std::fs::write(r3.join("sub/a.txt"), "hello\n").unwrap();
    std::fs::write(r3.join("sym/b.txt"), "world\n").unwrap();
    run_git(&r3, &["add", "sub/a.txt", "sym/b.txt"]);
    run_git(&r3, &["commit", "-m", "initial"]);
    let head_hex = run_git(&r3, &["rev-parse", "HEAD"]);
    let head_oid = gix::ObjectId::from_hex(head_hex.as_bytes()).unwrap();

    // Variant A: root `.gitattributes` FIFO
    mkfifo(&r3.join(".gitattributes"));
    let eng_r3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
    assert!(
        matches!(
            eng_r3.compute_commit_diff(head_oid),
            Err(TigError::Security(_))
        ),
        "R19 P0-3a: root .gitattributes FIFO must fail closed in compute_commit_diff"
    );
    std::fs::remove_file(r3.join(".gitattributes")).unwrap();

    // Variant B: nested `sub/.gitattributes` FIFO
    mkfifo(&r3.join("sub/.gitattributes"));
    assert!(
        matches!(
            eng_r3.compute_commit_diff(head_oid),
            Err(TigError::Security(_))
        ),
        "R19 P0-3b: sub/.gitattributes FIFO must fail closed in compute_commit_diff"
    );
    std::fs::remove_file(r3.join("sub/.gitattributes")).unwrap();

    // Variant C: historical path `sym/b.txt` where worktree `sym` is now a symlink to an
    // external dir with a `.gitattributes` FIFO -> must NOT hang and must cleanly diff via
    // `IdMapping`-only attributes!
    let ext_fifo_dir = temp.path().join("r19_ext_fifo_dir");
    std::fs::create_dir_all(&ext_fifo_dir).unwrap();
    mkfifo(&ext_fifo_dir.join(".gitattributes"));
    std::fs::remove_dir_all(r3.join("sym")).unwrap();
    std::os::unix::fs::symlink(&ext_fifo_dir, r3.join("sym")).unwrap();
    let diff_ok = eng_r3
        .compute_commit_diff(head_oid)
        .expect("R19 P0-3c: historical diff over symlinked worktree dir must succeed via IdMapping fallback");
    assert_eq!(diff_ok.files.len(), 2);
}

#[cfg(unix)]
#[test]
fn test_round20_trailing_dot_and_chmod_0111_evasion() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let mkfifo = |p: &Path| {
        let status = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo failed for {}", p.display());
    };
    let run_git = |cwd: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // 1. P0-1: Trailing `/.` and interior `/./` segments must return `UseIdMappingOnly` so
    //    `gix_fs::Stack` never pushes `<wd>/sub` and opens `<wd>/sub/.gitattributes` FIFO.
    let r1 = temp.path().join("r20_p0_1_trailing_dot");
    std::fs::create_dir_all(r1.join("sub")).unwrap();
    mkfifo(&r1.join("sub/.gitattributes"));
    let mut checked = std::collections::HashSet::new();
    assert_eq!(
        verify_worktree_gitattributes_for_path_cached(&r1, b"sub/.", &mut checked).unwrap(),
        WorktreeAttrSafety::UseIdMappingOnly,
        "R20 P0-1a: trailing `sub/.` must fall back to UseIdMappingOnly"
    );
    assert_eq!(
        verify_worktree_gitattributes_for_path_cached(&r1, b"sub/./a.txt", &mut checked).unwrap(),
        WorktreeAttrSafety::UseIdMappingOnly,
        "R20 P0-1b: interior `sub/./a.txt` must fall back to UseIdMappingOnly"
    );

    // 2. P0-2: Execute-only (`chmod 0111`) worktree subdir hiding `.gitattributes` FIFO must
    //    fail closed in BOTH `load_status` AND `build_repo_config_sanitization`, while
    //    completely inaccessible (`chmod 0000`) subdirs remain safely skipped.
    let r2 = temp.path().join("r20_p0_2_chmod_0111_worktree");
    std::fs::create_dir_all(r2.join("d")).unwrap();
    run_git(&r2, &["init", "--ref-format=files"]);
    let eng_r2 = crate::engine::GitEngine::open(Some(&r2)).unwrap();
    mkfifo(&r2.join("d/.gitattributes"));
    std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o111)).unwrap();
    let status_res = eng_r2.load_status(&tigrs_core::CancellationToken::none());
    let san_res = build_repo_config_sanitization(&r2);
    // Restore permissions before assertions so tempdir cleanup always succeeds.
    std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(status_res, Err(TigError::Security(_))),
        "R20 P0-2a: chmod 0111 worktree dir must fail closed in load_status"
    );
    assert!(
        matches!(san_res, Err(TigError::Security(_))),
        "R20 P0-2b: chmod 0111 worktree dir must fail closed in build_repo_config_sanitization"
    );

    // Benign `chmod 0000` dir (neither readable nor searchable) must NOT false-positive.
    std::fs::remove_file(r2.join("d/.gitattributes")).unwrap();
    std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let zero_res = verify_worktree_status_files_nonblocking(&r2, None);
    std::fs::set_permissions(r2.join("d"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        zero_res.is_ok(),
        "R20 P0-2c: chmod 0000 non-searchable dir should not false-positive"
    );

    // 3. P0-3: Execute-only (`chmod 0111`) `.git/objects` hiding a loose-object FIFO must
    //    fail closed in `discover_repository` and `verify_objects_and_alternates_nonblocking`.
    let r3 = temp.path().join("r20_p0_3_chmod_0111_objects");
    std::fs::create_dir_all(&r3).unwrap();
    run_git(&r3, &["init", "--ref-format=files"]);
    std::fs::create_dir_all(r3.join(".git/objects/ab")).unwrap();
    mkfifo(&r3.join(".git/objects/ab/cdef0123456789abcdef0123456789abcdef01"));
    std::fs::set_permissions(
        r3.join(".git/objects"),
        std::fs::Permissions::from_mode(0o111),
    )
    .unwrap();
    let disc_res = crate::discovery::discover_repository(Some(&r3));
    std::fs::set_permissions(
        r3.join(".git/objects"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(
        matches!(disc_res, Err(TigError::Security(_))),
        "R20 P0-3: chmod 0111 .git/objects must fail closed in discover_repository"
    );
}

#[cfg(unix)]
#[test]
fn test_round21_refs_logs_index_traversal_and_gitignore_fifo() {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::TempDir::new().unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
    let write_crafted_v2_index = |index_path: &Path, entry_path: &[u8]| {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DIRC");
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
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
        buf.extend_from_slice(&[0x11u8; 20]); // sha1
        let flags = (entry_path.len().min(0x0fff)) as u16;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(entry_path);
        let entry_len = 62 + entry_path.len();
        let pad = 8 - (entry_len % 8);
        buf.extend(std::iter::repeat_n(0u8, pad));
        // Compute SHA-1 trailing checksum via gix::hash::hasher
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&buf);
        let digest = hasher.try_finalize().unwrap();
        buf.extend_from_slice(digest.as_bytes());
        std::fs::write(index_path, buf).unwrap();
    };

    // 1. P0-1: Unvalidated `.git/refs/**` and `.git/logs/**` FIFOs + `chmod 0111` refs dir.
    let r1 = temp.path().join("r21_p0_1_refs_logs");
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

    // Plant non-HEAD loose ref FIFO after open:
    let trap_ref = r1.join(".git/refs/heads/trap");
    mkfifo(&trap_ref);
    assert!(
        matches!(
            crate::discovery::discover_repository(Some(&r1)),
            Err(TigError::Security(_))
        ),
        "R21 P0-1a: loose ref FIFO must fail closed in discover_repository"
    );
    assert!(
        matches!(eng1.list_refs(), Err(TigError::Security(_))),
        "R21 P0-1b: loose ref FIFO must fail closed in list_refs"
    );
    assert!(
        matches!(eng1.resolve_revision("trap"), Err(TigError::Security(_))),
        "R21 P0-1c: loose ref FIFO must fail closed in resolve_revision"
    );
    std::fs::remove_file(&trap_ref).unwrap();

    // Plant `.git/logs/HEAD` FIFO after open:
    let log_head = r1.join(".git/logs/HEAD");
    let saved_log = std::fs::read(&log_head).unwrap();
    std::fs::remove_file(&log_head).unwrap();
    mkfifo(&log_head);
    assert!(
        matches!(eng1.read_reflog("HEAD"), Err(TigError::Security(_))),
        "R21 P0-1d: .git/logs/HEAD FIFO must fail closed in read_reflog"
    );
    std::fs::remove_file(&log_head).unwrap();
    std::fs::write(&log_head, saved_log).unwrap();

    // Plant `.git/refs/stash` FIFO after open:
    let stash_ref = r1.join(".git/refs/stash");
    mkfifo(&stash_ref);
    assert!(
        matches!(eng1.list_stashes(), Err(TigError::Security(_))),
        "R21 P0-1e: .git/refs/stash FIFO must fail closed in list_stashes"
    );
    std::fs::remove_file(&stash_ref).unwrap();

    // Plant `chmod 0111` `.git/refs/heads` hiding a FIFO:
    mkfifo(&trap_ref);
    std::fs::set_permissions(
        r1.join(".git/refs/heads"),
        std::fs::Permissions::from_mode(0o111),
    )
    .unwrap();
    let rev_res = eng1.resolve_revision("trap");
    let disc_res = crate::discovery::discover_repository(Some(&r1));
    std::fs::set_permissions(
        r1.join(".git/refs/heads"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::remove_file(&trap_ref).unwrap();
    assert!(
        matches!(rev_res, Err(TigError::Security(_))),
        "R21 P0-1f: chmod 0111 .git/refs/heads must fail closed in resolve_revision"
    );
    assert!(
        matches!(disc_res, Err(TigError::Security(_))),
        "R21 P0-1g: chmod 0111 .git/refs/heads must fail closed in discover_repository"
    );

    // 2. P1-1: Crafted `.git/index` traversal (`../secret.txt`) and absolute path (`/etc/passwd`)
    //    must be rejected in both `files` and `reftable` repos across `load_status`,
    //    `compute_status_section_diff`, and `build_repo_config_sanitization`.
    std::fs::write(temp.path().join("outside_secret.txt"), "TOP_SECRET\n").unwrap();
    for (name, ref_fmt, evil_entry) in [
        (
            "r21_p1_1_files_parent",
            "files",
            &b"../outside_secret.txt"[..],
        ),
        ("r21_p1_1_files_abs", "files", &b"/etc/passwd"[..]),
        (
            "r21_p1_1_reftable_parent",
            "reftable",
            &b"../outside_secret.txt"[..],
        ),
    ] {
        let repo_dir = temp.path().join(name);
        std::fs::create_dir_all(&repo_dir).unwrap();
        run_git(
            &repo_dir,
            &[
                "init",
                &format!("--ref-format={ref_fmt}"),
                "--initial-branch=main",
            ],
        );
        let eng = crate::engine::GitEngine::open(Some(&repo_dir)).unwrap();
        write_crafted_v2_index(&repo_dir.join(".git/index"), evil_entry);
        assert!(
            matches!(
                eng.load_status(&tigrs_core::CancellationToken::none()),
                Err(TigError::Security(_))
            ),
            "R21 P1-1 ({name}): crafted index must fail closed in load_status"
        );
        assert!(
            matches!(
                eng.compute_status_section_diff(crate::status::StatusSection::Unstaged, &[]),
                Err(TigError::Security(_))
            ),
            "R21 P1-1 ({name}): crafted index must fail closed in compute_status_section_diff"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&repo_dir),
                Err(TigError::Security(_))
            ),
            "R21 P1-1 ({name}): crafted index must fail closed in build_repo_config_sanitization"
        );
    }

    // 3. P1-2: Root & nested worktree `.gitignore` FIFOs must fail closed in
    //    `build_repo_config_sanitization`, `apply_untrusted_repo_env`, `stage_file`,
    //    and `discard_untracked_file`.
    let r3 = temp.path().join("r21_p1_2_gitignore_fifo");
    std::fs::create_dir_all(r3.join("sub")).unwrap();
    run_git(
        &r3,
        &["init", "--ref-format=files", "--initial-branch=main"],
    );
    std::fs::write(r3.join("sub/file.txt"), "ok\n").unwrap();
    let _eng3 = crate::engine::GitEngine::open(Some(&r3)).unwrap();
    mkfifo(&r3.join("sub/.gitignore"));
    assert!(
        matches!(
            build_repo_config_sanitization(&r3),
            Err(TigError::Security(_))
        ),
        "R21 P1-2a: nested .gitignore FIFO must fail closed in build_repo_config_sanitization"
    );
    let mut dummy_cmd = std::process::Command::new("true");
    assert!(
        matches!(
            apply_untrusted_repo_env(&mut dummy_cmd, &r3),
            Err(TigError::Security(_))
        ),
        "R21 P1-2b: nested .gitignore FIFO must fail closed in apply_untrusted_repo_env"
    );
    assert!(
        matches!(
            crate::stage::stage_file(&r3, "sub/file.txt", None),
            Err(TigError::Security(_))
        ),
        "R21 P1-2c: nested .gitignore FIFO must fail closed in stage_file"
    );
    assert!(
        matches!(
            crate::stage::discard_untracked_file(&r3, "sub/file.txt"),
            Err(TigError::Security(_))
        ),
        "R21 P1-2d: nested .gitignore FIFO must fail closed in discard_untracked_file"
    );
}
