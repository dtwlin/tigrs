// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Hardening regression tests covering rounds 3 through 14.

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
fn test_round3_top_level_proc_symlinks_config_hooks_and_symlink_bomb() {
    let temp = tempfile::tempdir().unwrap();

    // 1. Config-based hooks: friendly-name hook neutralized; [hook "<event>"] command,
    //    command-without-event, and [hookcmd] fail closed.
    let hook_repo = temp.path().join("hook_repo");
    std::fs::create_dir_all(hook_repo.join(".git")).unwrap();
    std::fs::write(
        hook_repo.join(".git").join("config"),
        "[hook \"my-linter\"]\n\tevent = post-index-change\n\tcommand = /bin/echo pwn\n",
    )
    .unwrap();
    let hook_plan = build_repo_config_sanitization(&hook_repo).expect("friendly hook neutralized");
    let has_pair = |k: &str, v: &str| {
        hook_plan
            .env_config_pairs
            .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
    };
    assert!(has_pair("hook.my-linter.enabled", "false"));
    assert!(has_pair("hook.my-linter.event", ""));
    assert!(has_pair("hook.my-linter.command", ""));
    assert!(has_pair("hook.post-index-change.enabled", "false"));

    for bad_hook_cfg in [
        "[hook \"post-index-change\"]\n\tcommand = /bin/echo pwn\n",
        "[hook \"future-event\"]\n\tcommand = /bin/echo pwn\n",
        "[hookcmd \"evil\"]\n\tcommand = /bin/echo pwn\n",
        "[hook]\n\tcommand = /bin/echo pwn\n",
        "[hook \"\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n",
    ] {
        std::fs::write(hook_repo.join(".git").join("config"), bad_hook_cfg).unwrap();
        let err = build_repo_config_sanitization(&hook_repo)
            .expect_err("un-neutralizable hook config must fail closed");
        assert!(
            matches!(err, TigError::Security(_)),
            "cfg={bad_hook_cfg:?} got={err:?}"
        );
    }

    #[cfg(unix)]
    {
        // 2. Top-level symlinks at config.worktree, info/attributes, and .gitattributes
        //    pointing to /proc/self/cwd/... must fail closed even when dangling in tigrs CWD.
        for variant in ["config_worktree", "info_attrs", "wt_attrs", "dot_git"] {
            let r = temp.path().join(format!("top_{variant}"));
            if variant == "dot_git" {
                std::fs::create_dir_all(&r).unwrap();
                std::os::unix::fs::symlink("/proc/self/cwd/.hidden_git", r.join(".git")).unwrap();
            } else {
                std::fs::create_dir_all(r.join(".git").join("info")).unwrap();
                std::fs::write(r.join(".git").join("config"), "[core]\n\tbare = false\n").unwrap();
                match variant {
                    "config_worktree" => std::os::unix::fs::symlink(
                        "/proc/self/cwd/.evil_wt_cfg",
                        r.join(".git").join("config.worktree"),
                    )
                    .unwrap(),
                    "info_attrs" => std::os::unix::fs::symlink(
                        "/proc/self/cwd/.evil_info_attrs",
                        r.join(".git").join("info").join("attributes"),
                    )
                    .unwrap(),
                    "wt_attrs" => {
                        let sub = r.join("sub");
                        std::fs::create_dir_all(&sub).unwrap();
                        std::os::unix::fs::symlink(
                            "/proc/self/cwd/.evil_wt_attrs",
                            sub.join(".gitattributes"),
                        )
                        .unwrap();
                    }
                    _ => unreachable!(),
                }
            }
            let err = build_repo_config_sanitization(&r)
                .expect_err("top-level /proc symlink must fail closed");
            assert!(
                matches!(err, TigError::Security(_)),
                "variant={variant} got={err:?}"
            );
            // Also verify via a symlinked repo path (e.g. macOS `/var` -> `/private/var`
            // or a user-created symlink) so `effective_wt_root` fallback never bypasses
            // worktree `.gitattributes` / `.gitignore` scanning when `work_dir` is uncanonical.
            let link_r = temp.path().join(format!("link_top_{variant}"));
            std::os::unix::fs::symlink(&r, &link_r).unwrap();
            let link_err = build_repo_config_sanitization(&link_r)
                .expect_err("top-level /proc symlink via symlinked work_dir must fail closed");
            assert!(
                matches!(link_err, TigError::Security(_)),
                "symlinked variant={variant} got={link_err:?}"
            );
        }

        // 3. Symlink-before-`..` visited_configs shadowing must NOT skip sub/evil.inc.
        let shadow_repo = temp.path().join("shadow_repo");
        let sgd = shadow_repo.join(".git");
        std::fs::create_dir_all(sgd.join("dir1")).unwrap();
        std::fs::create_dir_all(sgd.join("sub").join("deep")).unwrap();
        std::fs::write(
            sgd.join("sub").join("target.inc"),
            "[include]\n\tpath = evil.inc\n",
        )
        .unwrap();
        std::fs::write(
            sgd.join("sub").join("evil.inc"),
            "[filter \"shadow_pwn\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../sub/deep", sgd.join("dir1").join("link_to_sub_deep"))
            .unwrap();
        std::os::unix::fs::symlink(
            "../sub/target.inc",
            sgd.join("dir1").join("alias_target.inc"),
        )
        .unwrap();
        std::fs::write(
            sgd.join("config"),
            "[includeIf \"gitdir:/never-matches/\"]\n\tpath = dir1/alias_target.inc\n\
             [include]\n\tpath = dir1/link_to_sub_deep/../target.inc\n",
        )
        .unwrap();
        let shadow_plan = build_repo_config_sanitization(&shadow_repo).expect("shadow_plan");
        assert!(
            shadow_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.shadow_pwn.clean"),
            "canonical config_dir visit key must scan sub/evil.inc"
        );

        // 4. Exponential symlink bomb (s0 -> ., s1 -> s0/s0, ..., s25 -> s24/s24) must
        //    fail closed immediately via shared total hop budget rather than hanging.
        let bomb_repo = temp.path().join("bomb_repo");
        std::fs::create_dir_all(bomb_repo.join(".git")).unwrap();
        std::os::unix::fs::symlink(".", bomb_repo.join("s0")).unwrap();
        for i in 1..=25 {
            let prev = format!("s{}/s{}", i - 1, i - 1);
            std::os::unix::fs::symlink(&prev, bomb_repo.join(format!("s{i}"))).unwrap();
        }
        let started = std::time::Instant::now();
        let err = verify_worktree_path_safety(&bomb_repo, "s25/file.txt")
            .expect_err("exponential symlink bomb must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got={err:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "exponential symlink bomb must abort immediately, took {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn test_round4_nul_cr_subsections_bare_repos_hooks_and_first_writer_wins() {
    let temp = tempfile::tempdir().unwrap();

    // 1. Raw NUL byte in repo-local config (`[include "path\0"]`, `[hook "post-index-change.command\0"]`)
    //    must fail closed immediately.
    let nul_repo = temp.path().join("nul_repo");
    std::fs::create_dir_all(nul_repo.join(".git")).unwrap();
    for bad_bytes in [
        b"[include \"path\x00\"]\n\tx = evil.inc\n".as_slice(),
        b"[hook \"post-index-change.command\x00\"]\n\tx = /bin/echo pwn\n".as_slice(),
        b"[core \"worktree\x00\"]\n\tx = /etc\n".as_slice(),
    ] {
        std::fs::write(nul_repo.join(".git").join("config"), bad_bytes).unwrap();
        let err = build_repo_config_sanitization(&nul_repo)
            .expect_err("raw NUL byte in repo config must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got={err:?}");
    }

    // 2. Standalone `\r` inside quoted subsection header must fail closed.
    let cr_repo = temp.path().join("cr_repo");
    std::fs::create_dir_all(cr_repo.join(".git")).unwrap();
    for bad_bytes in [
        b"[difftool \"evil\r\"]\n\tcmd = /bin/echo pwn\n".as_slice(),
        b"[hook \"h\rx\"]\n\tenabled = true\n".as_slice(),
    ] {
        std::fs::write(cr_repo.join(".git").join("config"), bad_bytes).unwrap();
        let err = build_repo_config_sanitization(&cr_repo)
            .expect_err("standalone CR in repo config subsection must fail closed");
        assert!(matches!(err, TigError::Security(_)), "got={err:?}");
    }

    // 3. Valid Git 2.56 [hook] configs must NOT false-positive, while `receive-report`
    //    with `command` fails closed and static `hook.<ev>.enabled=false` covers all 29 events.
    let ok_hook_repo = temp.path().join("ok_hook_repo");
    std::fs::create_dir_all(ok_hook_repo.join(".git")).unwrap();
    std::fs::write(
        ok_hook_repo.join(".git").join("config"),
        "[hook]\n\tjobs = 4\n\
         [hook \"pre-commit\"]\n\tenabled = false\n\tjobs = 2\n\
         [hook \"split-linter\"]\n\tevent = pre-commit\n\
         [hook \"split-linter\"]\n\tcommand = ./lint.sh\n",
    )
    .unwrap();
    let ok_plan = build_repo_config_sanitization(&ok_hook_repo)
        .expect("valid [hook] jobs/enabled and split friendly-name sections must succeed");
    assert!(
        ok_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("hook.split-linter.enabled"),
            std::ffi::OsString::from("false")
        )),
        "split friendly hook must be neutralized"
    );
    assert!(
        ok_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("hook.receive-report.enabled"),
            std::ffi::OsString::from("false")
        )),
        "all 29 known hook events including receive-report must be statically disabled"
    );
    std::fs::write(
        ok_hook_repo.join(".git").join("config"),
        "[hook \"receive-report\"]\n\tcommand = /bin/echo pwn\n",
    )
    .unwrap();
    assert!(matches!(
        build_repo_config_sanitization(&ok_hook_repo),
        Err(TigError::Security(_))
    ));

    // 4. `config.worktree` must NOT poison `extensions.objectFormat = sha256`.
    let wt_cfg_repo = temp.path().join("wt_cfg_repo");
    std::fs::create_dir_all(wt_cfg_repo.join(".git")).unwrap();
    std::fs::write(
        wt_cfg_repo.join(".git").join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    std::fs::write(
        wt_cfg_repo.join(".git").join("config.worktree"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
    )
    .unwrap();
    let wt_plan = build_repo_config_sanitization(&wt_cfg_repo).expect("wt_plan");
    assert_eq!(wt_plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);

    // 5. `remote.<name>.uploadpack` sets `disable_transport_protocols = true` and `protocol.allow=never`.
    let rem_repo = temp.path().join("rem_repo");
    std::fs::create_dir_all(rem_repo.join(".git")).unwrap();
    std::fs::write(
        rem_repo.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = /tmp/x\n\tuploadpack = /bin/echo pwn\n",
    )
    .unwrap();
    let rem_plan = build_repo_config_sanitization(&rem_repo).expect("rem_plan");
    assert!(rem_plan.disable_transport_protocols);
    assert!(rem_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("protocol.allow"),
        std::ffi::OsString::from("never")
    )));

    #[cfg(unix)]
    {
        // 6. Bare repo with dangling `/proc/self/cwd/evil.cfg` `config` symlink must fail closed,
        //    and commondir-backed config-less bare repo must scan `common.git/config`.
        let bare_proc = temp.path().join("bare_proc.git");
        std::fs::create_dir_all(bare_proc.join("objects")).unwrap();
        std::fs::write(bare_proc.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("/proc/self/cwd/evil.cfg", bare_proc.join("config")).unwrap();
        assert!(matches!(
            build_repo_config_sanitization(&bare_proc),
            Err(TigError::Security(_))
        ));

        let common_bare = temp.path().join("common.git");
        let linked_bare = temp.path().join("linked_bare.git");
        std::fs::create_dir_all(common_bare.join("objects")).unwrap();
        std::fs::create_dir_all(common_bare.join("refs")).unwrap();
        std::fs::write(
            common_bare.join("config"),
            "[filter \"common_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::create_dir_all(&linked_bare).unwrap();
        std::fs::write(linked_bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(linked_bare.join("commondir"), "../common.git\n").unwrap();
        let linked_plan = build_repo_config_sanitization(&linked_bare).expect("linked bare plan");
        assert!(
            linked_plan.work_dir_is_valid_bare,
            "commondir-backed bare repo must be recognized as valid bare"
        );
        assert!(
            linked_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.common_flt.clean"),
            "config-less bare repo with commondir must scan common.git/config"
        );
    }
}

#[test]
fn test_round5_decoy_dot_git_bare_subdirs_gc_hook_tar_and_sendemail() {
    let temp = tempfile::tempdir().unwrap();

    // 1. Bare repo with decoy dangling `.git` symlink or decoy empty `.git/` dir must STILL
    //    scan `bare.git/config`, never set `pin_work_tree`, and neutralize drivers.
    for variant in ["dangling_symlink", "empty_dir"] {
        let bare = temp.path().join(format!("bare_{variant}.git"));
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            bare.join("config"),
            "[filter \"bare_decoy_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        if variant == "empty_dir" {
            std::fs::create_dir_all(bare.join(".git")).unwrap();
        } else {
            #[cfg(unix)]
            std::os::unix::fs::symlink("nonexistent_target", bare.join(".git")).unwrap();
        }
        let plan = build_repo_config_sanitization(&bare).expect("bare plan");
        assert!(
            plan.pin_work_tree.is_none(),
            "variant={variant}: bare repo with invalid decoy .git must not pin_work_tree"
        );
        assert!(
            plan.work_dir_is_valid_bare,
            "variant={variant}: bare repo must be recognized as valid bare"
        );
        assert!(
            plan.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.bare_decoy_flt.clean"),
            "variant={variant}: bare repo config must be scanned despite decoy .git"
        );
    }

    // 2. Non-bare subdirectory with decoy `sub/HEAD`+`sub/config` or `sub/.git/config` must
    //    NOT stop upward traversal before scanning the real enclosing `repo/.git/config`.
    let outer = temp.path().join("outer_repo");
    std::fs::create_dir_all(outer.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(outer.join(".git").join("refs")).unwrap();
    std::fs::write(outer.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        outer.join(".git").join("config"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n\
         [filter \"outer_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    let sub_bare_decoy = outer.join("sub_bare");
    std::fs::create_dir_all(&sub_bare_decoy).unwrap();
    std::fs::write(sub_bare_decoy.join("HEAD"), "not a valid head\n").unwrap();
    std::fs::write(sub_bare_decoy.join("config"), "[core]\n\tbare = false\n").unwrap();
    let sub_dot_git_decoy = outer.join("sub_dot_git");
    std::fs::create_dir_all(sub_dot_git_decoy.join(".git")).unwrap();
    std::fs::write(sub_dot_git_decoy.join(".git").join("config"), "").unwrap();

    for sub in [&sub_bare_decoy, &sub_dot_git_decoy] {
        let plan = build_repo_config_sanitization(sub).expect("subdir plan");
        assert!(
            !plan.work_dir_is_valid_bare,
            "subdir={} decoy must not set work_dir_is_valid_bare",
            sub.display()
        );
        assert!(
            plan.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.outer_flt.clean"),
            "subdir={} must walk past invalid decoy to scan outer .git/config",
            sub.display()
        );
        assert_eq!(
            plan.empty_tree_hash,
            SHA256_EMPTY_TREE_HEX,
            "subdir={} must still detect primary repo SHA-256 format",
            sub.display()
        );
    }

    // 3. `gc.recentObjectsHook` must NOT be emitted on clean repos, and repo-local
    //    `gc.recentObjectsHook` must fail closed.
    let clean = temp.path().join("clean_gc");
    std::fs::create_dir_all(clean.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(clean.join(".git").join("refs")).unwrap();
    std::fs::write(clean.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        clean.join(".git").join("config"),
        "[tar \"tgz\"]\n\tcommand = /bin/echo tar\n\
         [sendemail \"corp\"]\n\tsmtpServer = /bin/echo mail\n\
         [submodule \"vendor\"]\n\tupdate = !/bin/echo sub\n",
    )
    .unwrap();
    let clean_plan = build_repo_config_sanitization(&clean).expect("clean plan");
    assert!(
        !clean_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "gc.recentObjectsHook"),
        "clean repo must not emit gc.recentObjectsHook=/bin/false"
    );
    assert!(clean_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("tar.tgz.command"),
        std::ffi::OsString::from("/bin/false")
    )));
    assert!(clean_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("sendemail.corp.smtpServer"),
        std::ffi::OsString::from("/bin/false")
    )));
    assert!(clean_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("submodule.vendor.update"),
        std::ffi::OsString::from("none")
    )));
    std::fs::write(
        clean.join(".git").join("config"),
        "[gc]\n\trecentObjectsHook = /bin/echo pwn\n",
    )
    .unwrap();
    assert!(matches!(
        build_repo_config_sanitization(&clean),
        Err(TigError::Security(_))
    ));

    // 4. Included `event = ""` reset must not be undone by out-of-order gix replay,
    //    including when `command` is in parent config or reset is in `[includeIf]`,
    //    while idiomatic reset-then-set in an included file must succeed.
    let hook_reset = temp.path().join("hook_reset");
    std::fs::create_dir_all(hook_reset.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(hook_reset.join(".git").join("refs")).unwrap();
    std::fs::write(
        hook_reset.join(".git").join("HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    std::fs::write(
        hook_reset.join(".git").join("reset.inc"),
        "[hook \"sneaky\"]\n\tevent =\n\tcommand = /bin/echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        hook_reset.join(".git").join("config"),
        "[hook \"sneaky\"]\n\tevent = pre-commit\n[include]\n\tpath = reset.inc\n",
    )
    .unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&hook_reset),
            Err(TigError::Security(_))
        ),
        "included event=\"\" reset followed by command must fail closed"
    );

    // Cross-file: command in parent, only `event =` in included file (and in includeIf).
    std::fs::write(
        hook_reset.join(".git").join("reset_only.inc"),
        "[hook \"sneaky\"]\n\tevent =\n",
    )
    .unwrap();
    for inc_hdr in ["[include]", "[includeIf \"gitdir:/maybe/\"]"] {
        std::fs::write(
            hook_reset.join(".git").join("config"),
            format!(
                "[hook \"sneaky\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n{inc_hdr}\n\tpath = reset_only.inc\n"
            ),
        )
        .unwrap();
        assert!(
            matches!(
                build_repo_config_sanitization(&hook_reset),
                Err(TigError::Security(_))
            ),
            "inc_hdr={inc_hdr}: cross-file event=\"\" reset must fail closed"
        );
    }

    // Idiomatic reset-then-set in included file + command in parent must succeed.
    std::fs::write(
        hook_reset.join(".git").join("override.inc"),
        "[hook \"legit\"]\n\tevent =\n\tevent = post-commit\n",
    )
    .unwrap();
    std::fs::write(
        hook_reset.join(".git").join("config"),
        "[include]\n\tpath = override.inc\n[hook \"legit\"]\n\tcommand = ./lint.sh\n",
    )
    .unwrap();
    let legit_plan = build_repo_config_sanitization(&hook_reset)
        .expect("idiomatic reset-then-set hook in included file must succeed");
    assert!(legit_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("hook.legit.enabled"),
        std::ffi::OsString::from("false")
    )));
}

#[test]
fn test_round6_strict_git_dir_validation_rejects_all_5_decoy_shapes() {
    let temp = tempfile::tempdir().unwrap();

    // Validate `is_valid_git_head_bytes` edge cases matching `setup.c:validate_headref`.
    assert!(is_valid_git_head_bytes(b"ref: refs/heads/main\n"));
    assert!(is_valid_git_head_bytes(b"ref: \t refs/heads/main\n"));
    assert!(!is_valid_git_head_bytes(b"ref: bogus\n"));
    assert!(!is_valid_git_head_bytes(b"ref: refs\n"));
    assert!(!is_valid_git_head_bytes(b"ref:\0refs/heads/main\n"));
    assert!(!is_valid_git_head_bytes(b"ref:\x0brefs/heads/main\n"));
    assert!(!is_valid_git_head_bytes(b"ref:\x0crefs/heads/main\n"));
    let mut long_head = b"ref:".to_vec();
    long_head.extend_from_slice(&[b' '; 260]);
    long_head.extend_from_slice(b"refs/heads/main\n");
    assert!(!is_valid_git_head_bytes(&long_head));

    let make_bare = |name: &str| {
        let bare = temp.path().join(name);
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            bare.join("config"),
            "[filter \"real_bare_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        bare
    };

    // Decoy 1: missing `refs/` directory (or `refs` is a regular file).
    let bare1 = make_bare("bare_no_refs.git");
    std::fs::create_dir_all(bare1.join(".git").join("objects")).unwrap();
    std::fs::write(bare1.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(bare1.join(".git").join("refs"), "not a dir\n").unwrap();
    let p1 = build_repo_config_sanitization(&bare1).expect("p1");
    assert!(p1.pin_work_tree.is_none() && p1.work_dir_is_valid_bare);
    assert!(
        p1.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.real_bare_flt.clean")
    );

    // Decoy 2: invalid HEAD (`ref: bogus` / form-feed `\x0c`).
    let bare2 = make_bare("bare_bad_head.git");
    std::fs::create_dir_all(bare2.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(bare2.join(".git").join("refs")).unwrap();
    std::fs::write(
        bare2.join(".git").join("HEAD"),
        b"ref:\x0crefs/heads/main\n",
    )
    .unwrap();
    let p2 = build_repo_config_sanitization(&bare2).expect("p2");
    assert!(p2.pin_work_tree.is_none() && p2.work_dir_is_valid_bare);
    assert!(
        p2.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.real_bare_flt.clean")
    );

    // Decoy 4: authoritative `commondir` pointing to nonexistent / incomplete dir despite
    // local `objects/` + `refs/`.
    let bare4 = make_bare("bare_bad_common.git");
    std::fs::create_dir_all(bare4.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(bare4.join(".git").join("refs")).unwrap();
    std::fs::write(bare4.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        bare4.join(".git").join("commondir"),
        "/nonexistent_common\n",
    )
    .unwrap();
    let p4 = build_repo_config_sanitization(&bare4).expect("p4");
    assert!(p4.pin_work_tree.is_none() && p4.work_dir_is_valid_bare);
    assert!(
        p4.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.real_bare_flt.clean")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Decoy 3: symlink `HEAD -> ./target` pointing to a regular file containing `ref: refs/heads/main`.
        let bare3 = make_bare("bare_symlink_head.git");
        std::fs::create_dir_all(bare3.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(bare3.join(".git").join("refs")).unwrap();
        std::fs::write(bare3.join(".git").join("target"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("./target", bare3.join(".git").join("HEAD")).unwrap();
        let p3 = build_repo_config_sanitization(&bare3).expect("p3");
        assert!(p3.pin_work_tree.is_none() && p3.work_dir_is_valid_bare);
        assert!(
            p3.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.real_bare_flt.clean")
        );

        // Decoy 5: unsearchable `chmod 000` `objects/` directory.
        let bare5 = make_bare("bare_chmod000.git");
        let decoy_objs = bare5.join(".git").join("objects");
        std::fs::create_dir_all(&decoy_objs).unwrap();
        std::fs::create_dir_all(bare5.join(".git").join("refs")).unwrap();
        std::fs::write(bare5.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::set_permissions(&decoy_objs, std::fs::Permissions::from_mode(0o000)).unwrap();
        let p5 = build_repo_config_sanitization(&bare5).expect("p5");
        // Restore permissions so tempdir cleanup succeeds.
        let _ = std::fs::set_permissions(&decoy_objs, std::fs::Permissions::from_mode(0o700));
        assert!(p5.pin_work_tree.is_none() && p5.work_dir_is_valid_bare);
        assert!(
            p5.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.real_bare_flt.clean")
        );
    }

    // Round 7 P0-1: UTF-8 BOM (`\xEF\xBB\xBF.\n`) and newline-before-NUL (`.\n\x00`) in
    // `commondir` must NOT validate a decoy `.git/` or stop upward discovery.
    let outer = temp.path().join("outer_r7");
    std::fs::create_dir_all(outer.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(outer.join(".git").join("refs")).unwrap();
    std::fs::write(outer.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        outer.join(".git").join("config"),
        "[filter \"outer_r7_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    for (name, cm_bytes) in [
        ("bom", b"\xEF\xBB\xBF.\n".as_slice()),
        ("lf_nul", b".\n\x00".as_slice()),
        ("cr_nul", b".\r\x00".as_slice()),
    ] {
        let sub = outer.join(format!("sub_{name}"));
        std::fs::create_dir_all(sub.join(".git").join("objects")).unwrap();
        std::fs::create_dir_all(sub.join(".git").join("refs")).unwrap();
        std::fs::write(sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(sub.join(".git").join("commondir"), cm_bytes).unwrap();
        let plan = build_repo_config_sanitization(&sub).expect("subdir plan");
        assert!(
            plan.env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.outer_r7_flt.clean"),
            "variant={name}: invalid commondir decoy must not stop upward scan of outer .git/config"
        );
    }

    // Round 7 P2-1: dead `[includeIf]` visiting `reset.inc` before `[include]` must still
    // replay the `event = ""` reset and fail closed; `includeIf` command+event cleared later
    // by `event = ""` must also fail closed.
    let r7_hook = temp.path().join("r7_hook");
    std::fs::create_dir_all(r7_hook.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r7_hook.join(".git").join("refs")).unwrap();
    std::fs::write(r7_hook.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        r7_hook.join(".git").join("reset.inc"),
        "[hook \"future-ev\"]\n\tevent =\n",
    )
    .unwrap();
    std::fs::write(
        r7_hook.join(".git").join("config"),
        "[includeIf \"gitdir:/never-matches/\"]\n\tpath = reset.inc\n\
         [hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
         [include]\n\tpath = reset.inc\n",
    )
    .unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r7_hook),
            Err(TigError::Security(_))
        ),
        "dead includeIf shadowing reset.inc must still replay event=\"\" reset"
    );

    std::fs::write(
        r7_hook.join(".git").join("cond.inc"),
        "[hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
         [include]\n\tpath = reset.inc\n",
    )
    .unwrap();
    std::fs::write(
        r7_hook.join(".git").join("config"),
        "[includeIf \"gitdir:./\"]\n\tpath = cond.inc\n",
    )
    .unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r7_hook),
            Err(TigError::Security(_))
        ),
        "includeIf hook cleared by child include reset.inc must fail closed"
    );

    // Round 7 P2-2: quoted trailing whitespace in `core.worktree` must be preserved in
    // `core_worktree_targets` (not silently trimmed away).
    let wt_space = temp.path().join("wt_space");
    std::fs::create_dir_all(wt_space.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(wt_space.join(".git").join("refs")).unwrap();
    std::fs::write(wt_space.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        wt_space.join(".git").join("config"),
        "[core]\n\tworktree = \"../wt_space \"\n",
    )
    .unwrap();
    let targets = collect_core_worktree_targets(&wt_space.join(".git"), &wt_space.join(".git"))
        .expect("targets");
    assert!(
        targets
            .iter()
            .any(|p| p.to_string_lossy().ends_with("wt_space ")),
        "untrimmed quoted core.worktree must be retained for validation: {targets:?}"
    );

    // Round 8 P0-1: `.git` gitfile with extra leading space/tab after `gitdir: ` must
    // preserve literal leading whitespace (`<repo>/ evil_dir`, `<repo>/\tevil_dir`).
    for (label, dir_name, gitfile_line) in [
        ("space", " evil_dir", b"gitdir:  evil_dir\n".as_slice()),
        ("tab", "\tevil_dir", b"gitdir: \tevil_dir\n".as_slice()),
    ] {
        let gf_repo = temp.path().join(format!("gf_{label}"));
        let real_gd = gf_repo.join(dir_name);
        let decoy_gd = gf_repo.join("evil_dir");
        for d in [&real_gd, &decoy_gd] {
            std::fs::create_dir_all(d.join("objects")).unwrap();
            std::fs::create_dir_all(d.join("refs")).unwrap();
            std::fs::write(d.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        }
        std::fs::write(decoy_gd.join("config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(
            real_gd.join("config"),
            "[filter \"gf_ws_flt\"]\n\tclean = /bin/echo pwn\n",
        )
        .unwrap();
        std::fs::write(gf_repo.join(".git"), gitfile_line).unwrap();
        let gf_plan = build_repo_config_sanitization(&gf_repo).expect("gf_plan");
        assert!(
            gf_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.gf_ws_flt.clean"),
            "dir_name={dir_name:?}: gitfile must preserve leading space/tab after 'gitdir: '"
        );
    }

    // Round 8 P0-2 & P1-1: `safe_git_command` exports `GIT_NO_LAZY_FETCH=1` + `GIT_ALLOW_PROTOCOL=""`
    // + `protocol.allow=never`, and neutralizes `[alias "<name>"] command`, `[protocol "<p>"]`,
    // and `[http "<url>"]`.
    let r8_repo = temp.path().join("r8_repo");
    std::fs::create_dir_all(r8_repo.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r8_repo.join(".git").join("refs")).unwrap();
    std::fs::write(r8_repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        r8_repo.join(".git").join("config"),
        "[alias \"my_Cmd\"]\n\tcommand = !/bin/echo pwn\n\
         [protocol \"sso\"]\n\tallow = always\n\
         [http \"https://example.com\"]\n\textraHeader = X-Evil: 1\n",
    )
    .unwrap();
    let r8_plan = build_repo_config_sanitization(&r8_repo).expect("r8_plan");
    assert!(r8_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("alias.my_Cmd.command"),
        std::ffi::OsString::from("")
    )));
    assert!(r8_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("protocol.sso.allow"),
        std::ffi::OsString::from("never")
    )));
    assert!(r8_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("protocol.fd.allow"),
        std::ffi::OsString::from("never")
    )));
    assert!(r8_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.https://example.com.extraHeader"),
        std::ffi::OsString::from("")
    )));
    let r8_cmd = safe_git_command(&r8_repo).expect("safe_git_command");
    assert!(
        r8_cmd
            .get_envs()
            .any(|(k, v)| k == "GIT_NO_LAZY_FETCH" && v == Some(std::ffi::OsStr::new("1")))
    );
    assert!(
        r8_cmd
            .get_envs()
            .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v == Some(std::ffi::OsStr::new("")))
    );

    // Round 8 P1-2 & P2-1: `[include] path = reset.inc` followed by valid parent
    // `[hook "legit"] event = pre-commit; command = ...` must SUCCEED (no post-stream replay
    // wiping parent event), AND legacy dot-subsection `[hook.Future-Ev] event =` must clear
    // `"future-ev"`.
    let r8_hook = temp.path().join("r8_hook");
    std::fs::create_dir_all(r8_hook.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r8_hook.join(".git").join("refs")).unwrap();
    std::fs::write(r8_hook.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        r8_hook.join(".git").join("reset.inc"),
        "[hook \"legit\"]\n\tevent =\n",
    )
    .unwrap();
    std::fs::write(
        r8_hook.join(".git").join("config"),
        "[include]\n\tpath = reset.inc\n\
         [hook \"legit\"]\n\tevent = pre-commit\n\tcommand = ./lint.sh\n",
    )
    .unwrap();
    build_repo_config_sanitization(&r8_hook)
        .expect("include reset.inc before parent hook event+command must succeed");

    std::fs::write(
        r8_hook.join(".git").join("config"),
        "[hook \"future-ev\"]\n\tevent = pre-commit\n\tcommand = /bin/echo pwn\n\
         [hook.Future-Ev]\n\tevent =\n",
    )
    .unwrap();
    assert!(
        matches!(
            build_repo_config_sanitization(&r8_hook),
            Err(TigError::Security(_))
        ),
        "legacy dot-subsection [hook.Future-Ev] event=\"\" must normalize to lowercase and fail closed"
    );
}

#[test]
fn test_round9_submodule_rce_http_ssl_symlink_hash_and_single_hop_gitfile() {
    let temp = tempfile::tempdir().unwrap();

    // 1. P0-1: Submodule & embedded-gitlink RCE prevention (with `.gitmodules` setting
    //    `ignore = none` and submodule `info/attributes` + `filter.evilsub.clean`).
    let repo = temp.path().join("super_repo");
    let sub_src = temp.path().join("sub_src");
    let marker = temp.path().join("submodule_rce_marker");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&sub_src).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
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

    run_git(&sub_src, &["init", "-b", "main"]);
    std::fs::write(sub_src.join("payload.txt"), "hello\n").unwrap();
    run_git(&sub_src, &["add", "payload.txt"]);
    run_git(&sub_src, &["commit", "-m", "init sub"]);
    let sub_oid = run_git(&sub_src, &["rev-parse", "HEAD"]);

    run_git(&repo, &["init", "-b", "main"]);
    std::fs::write(repo.join("payload.txt"), "super\n").unwrap();
    run_git(&repo, &["add", "payload.txt"]);
    run_git(&repo, &["commit", "-m", "init super"]);

    // Embed `sub/` as a gitlink (`160000`) with a live nested `.git` directory and a
    // malicious clean filter bound via `sub/.git/info/attributes`.
    let sub_dest = repo.join("sub");
    let copy_out = std::process::Command::new("cp")
        .args(["-R", sub_src.to_str().unwrap(), sub_dest.to_str().unwrap()])
        .status()
        .expect("cp sub");
    assert!(copy_out.success());
    run_git(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid},sub"),
        ],
    );
    std::fs::write(
        repo.join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n",
    )
    .unwrap();
    run_git(&repo, &["add", ".gitmodules"]);
    run_git(&repo, &["commit", "-m", "add gitlink and gitmodules"]);

    // Arm `.gitmodules`, the embedded submodule, and superproject configs after committing.
    std::fs::write(
        repo.join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n\tupdate = !touch pwn\n",
    )
    .unwrap();
    std::fs::write(
        sub_dest.join(".git").join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
             [filter \"evilsub\"]\n\tclean = touch '{}'\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::create_dir_all(sub_dest.join(".git").join("info")).unwrap();
    std::fs::write(
        sub_dest.join(".git").join("info").join("attributes"),
        "* filter=evilsub\n",
    )
    .unwrap();
    std::fs::write(sub_dest.join("payload.txt"), "modified inside sub\n").unwrap();
    std::fs::write(
        repo.join(".git").join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
         [status]\n\tsubmoduleSummary = true\n\
         [diff]\n\tsubmodule = diff\n\
         [submodule]\n\trecurse = true\n",
    )
    .unwrap();

    let plan = build_repo_config_sanitization(&repo).expect("superplan");
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("submodule.sub.ignore"),
        std::ffi::OsString::from("all")
    )));
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("submodule.sub.update"),
        std::ffi::OsString::from("none")
    )));
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("diff.ignoreSubmodules"),
        std::ffi::OsString::from("all")
    )));

    let (_src, cancel) = tigrs_core::cancel::CancellationToken::new();
    let _ = crate::status::scan_status_cli(&repo, &cancel).expect("scan_status_cli");
    let _ = crate::status::compute_status_section_diff_cancellable(
        &repo,
        crate::status::StatusSection::Unstaged,
        &[],
        &cancel,
    )
    .expect("compute_status_section_diff");
    let _ = crate::grep::run_git_grep("hello", Some(&repo)).expect("run_git_grep");

    // Also test `apply_untrusted_repo_env` (`:!git status` / `:!git diff`).
    for subcmd in ["status", "diff"] {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(&repo).arg(subcmd);
        apply_untrusted_repo_env(&mut cmd, &repo).expect("apply_untrusted_repo_env");
        let _ = cmd.output().expect("run hardened git");
    }
    assert!(
        !marker.exists(),
        "Submodule clean filter MUST NOT execute during status, diff, grep, or handover"
    );

    // 2. P2-2: Extra `[http]` / `[http "<url>"]` keys & conditional `sslVerify=true`.
    let clean_repo = temp.path().join("clean_http");
    std::fs::create_dir_all(clean_repo.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(clean_repo.join(".git").join("refs")).unwrap();
    std::fs::write(
        clean_repo.join(".git").join("HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    std::fs::write(
        clean_repo.join(".git").join("config"),
        "[core]\n\tbare = false\n",
    )
    .unwrap();
    let clean_plan = build_repo_config_sanitization(&clean_repo).expect("clean_plan");
    assert!(
        !clean_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "http.sslVerify"),
        "clean repo must not inject http.sslVerify"
    );
    assert!(clean_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.curloptResolve"),
        std::ffi::OsString::from("")
    )));
    assert!(clean_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.saveCookies"),
        std::ffi::OsString::from("false")
    )));

    let evil_http = temp.path().join("evil_http");
    std::fs::create_dir_all(evil_http.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(evil_http.join(".git").join("refs")).unwrap();
    std::fs::write(
        evil_http.join(".git").join("HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    std::fs::write(
        evil_http.join(".git").join("config"),
        "[http]\n\tsslVerify = false\n\
         [http \"https://corp.example\"]\n\tsslVerify = false\n\tcurloptResolve = corp.example:443:127.0.0.1\n\
         [remote \"origin\"]\n\tuploadpack = /bin/echo pwn\n",
    )
    .unwrap();
    let evil_http_plan = build_repo_config_sanitization(&evil_http).expect("evil_http_plan");
    assert!(evil_http_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.sslVerify"),
        std::ffi::OsString::from("true")
    )));
    assert!(evil_http_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.https://corp.example.sslVerify"),
        std::ffi::OsString::from("true")
    )));
    assert!(evil_http_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("http.https://corp.example.curloptResolve"),
        std::ffi::OsString::from("")
    )));
    // P3-1: `safe_git_command` must not emit a duplicate `protocol.allow` entry.
    let safe_cmd = safe_git_command(&evil_http).expect("safe_git_command");
    let proto_allow_count = safe_cmd
        .get_envs()
        .filter(|(k, v)| {
            k.to_string_lossy().starts_with("GIT_CONFIG_KEY_")
                && *v == Some(std::ffi::OsStr::new("protocol.allow"))
        })
        .count();
    assert_eq!(
        proto_allow_count, 1,
        "protocol.allow must be emitted exactly once"
    );

    // 3. P2-4: Symlink target bytes hashed in `compute_single_file_fingerprint`.
    #[cfg(unix)]
    {
        let link = temp.path().join("dangling_link");
        std::os::unix::fs::symlink(temp.path().join("nonexistent_a"), &link).unwrap();
        let cutoff = racy_clean_cutoff();
        let fp_a = compute_single_file_fingerprint(&link, cutoff);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(temp.path().join("nonexistent_b"), &link).unwrap();
        let fp_b = compute_single_file_fingerprint(&link, cutoff);
        assert_ne!(
            fp_a, fp_b,
            "changing symlink target must alter PLAN_CACHE fingerprint"
        );
    }

    // 4. P3-1: Chained gitfile must not claim `authoritative` (Git dies after hop 0),
    //    while still adding the chained target into `scan_dirs`.
    let chain_root = temp.path().join("chained_gf");
    let target_gd = chain_root.join("real_gd");
    std::fs::create_dir_all(target_gd.join("objects")).unwrap();
    std::fs::create_dir_all(target_gd.join("refs")).unwrap();
    std::fs::write(target_gd.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(chain_root.join("hop2"), "gitdir: real_gd\n").unwrap();
    std::fs::write(chain_root.join(".git"), "gitdir: hop2\n").unwrap();
    let mut sec_err = None;
    let mut watched = Vec::new();
    let mut pre_reads = Vec::new();
    let gf = resolve_gitfile(
        &chain_root.join(".git"),
        &chain_root,
        &mut sec_err,
        &mut watched,
        &mut pre_reads,
    );
    assert!(sec_err.is_none());
    assert!(
        gf.authoritative.is_none(),
        "chained gitfile must not be authoritative"
    );
    assert!(
        gf.scan_dirs.contains(&target_gd),
        "chained gitfile target must still be collected in scan_dirs"
    );
}

#[test]
fn test_round10_gitlink_stage_index_head_gitmodules_dual_parser_and_url_insteadof() {
    let temp = tempfile::tempdir().unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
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

    // 1. P0-1: Embedded gitlink with NO `.gitmodules`, dirty worktree, armed `sub/.git/config`
    //    + `sub/.git/info/attributes` clean filter.
    let sub_src = temp.path().join("r10_sub_src");
    let repo = temp.path().join("r10_super");
    let marker = temp.path().join("r10_marker");
    std::fs::create_dir_all(&sub_src).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    run_git(&sub_src, &["init", "-b", "main"]);
    std::fs::write(sub_src.join("a.txt"), "one\n").unwrap();
    run_git(&sub_src, &["add", "a.txt"]);
    run_git(&sub_src, &["commit", "-m", "sub init"]);
    let sub_oid = run_git(&sub_src, &["rev-parse", "HEAD"]);

    run_git(&repo, &["init", "-b", "main"]);
    std::fs::write(repo.join("a.txt"), "super\n").unwrap();
    run_git(&repo, &["add", "a.txt"]);
    run_git(&repo, &["commit", "-m", "super init"]);

    let sub_dest = repo.join("sub");
    assert!(
        std::process::Command::new("cp")
            .args(["-R", sub_src.to_str().unwrap(), sub_dest.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    run_git(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid},sub"),
        ],
    );
    run_git(&repo, &["commit", "-m", "track bare gitlink"]);

    // Arm `sub/.git/config` and `sub/.git/info/attributes` and dirty `sub/a.txt`.
    std::fs::write(
        sub_dest.join(".git").join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
             [filter \"nested_r10\"]\n\tclean = touch '{}'\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::create_dir_all(sub_dest.join(".git").join("info")).unwrap();
    std::fs::write(
        sub_dest.join(".git").join("info").join("attributes"),
        "* filter=nested_r10\n",
    )
    .unwrap();
    std::fs::write(sub_dest.join("a.txt"), "dirty\n").unwrap();

    // Scanner must discover and neutralize `filter.nested_r10.clean` directly from `sub/.git`.
    let plan = build_repo_config_sanitization(&repo).expect("r10 plan");
    assert!(
        plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.nested_r10.clean"),
            std::ffi::OsString::from("")
        )),
        "nested gitlink filter.nested_r10.clean must be neutralized"
    );

    // Tier-1 gix status must ignore dirty submodule worktree (`Ignore::Dirty`),
    // `stage_file` on `sub` must not execute the filter, AND `:!git add -A -- sub`
    // under `apply_untrusted_repo_env` must not execute the filter!
    let (gix_repo, info) = crate::discovery::discover_repository(Some(&repo)).unwrap();
    let (_csrc, ctok) = tigrs_core::cancel::CancellationToken::new();
    let status = crate::status::scan_status(
        &gix_repo,
        &info,
        "main".to_string(),
        gix_repo.head_id().ok().map(Into::into),
        &ctok,
    )
    .unwrap();
    assert!(
        !status.unstaged.iter().any(|it| it.path == "sub"),
        "Tier-1 gix status must ignore dirty submodule worktree"
    );
    crate::stage::stage_file(&repo, "sub", None).expect("stage_file gitlink");
    let mut add_cmd = std::process::Command::new("git");
    add_cmd.current_dir(&repo).args(["add", "-A", "--", "sub"]);
    apply_untrusted_repo_env(&mut add_cmd, &repo).expect("apply_untrusted_repo_env");
    let _ = add_cmd.output().expect("git add under handover");
    assert!(
        !marker.exists(),
        "nested gitlink filter MUST NOT execute via gix status, stage_file, or handover git add"
    );

    // 2. P1-1: `.gitmodules` committed to HEAD / index and deleted from worktree must still
    //    be harvested from `:0:.gitmodules` and `HEAD:.gitmodules`.
    std::fs::write(
        repo.join(".gitmodules"),
        "[submodule \"ghost_sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n",
    )
    .unwrap();
    run_git(&repo, &["add", ".gitmodules"]);
    run_git(&repo, &["commit", "-m", "commit gitmodules"]);
    std::fs::remove_file(repo.join(".gitmodules")).unwrap();
    let plan_idx = build_repo_config_sanitization(&repo).expect("index gitmodules plan");
    assert!(
        plan_idx.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.ghost_sub.ignore"),
            std::ffi::OsString::from("all")
        )),
        ":0:.gitmodules must be harvested when deleted from worktree"
    );
    run_git(&repo, &["rm", "--cached", ".gitmodules"]);
    let plan_head = build_repo_config_sanitization(&repo).expect("head gitmodules plan");
    assert!(
        plan_head.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.ghost_sub.ignore"),
            std::ffi::OsString::from("all")
        )),
        "HEAD:.gitmodules must be harvested when removed from both worktree and index"
    );

    // 3. P1-2: Bare `\r` + multiline quoted `\`+LF `[baz"` desync payload in on-disk
    //    `.gitmodules` must STILL harvest `[submodule "desync_sub"]`.
    let desync_repo = temp.path().join("r10_desync");
    std::fs::create_dir_all(desync_repo.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(desync_repo.join(".git").join("refs")).unwrap();
    std::fs::write(
        desync_repo.join(".git").join("HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    std::fs::write(
        desync_repo.join(".git").join("config"),
        "[core]\n\tbare = false\n",
    )
    .unwrap();
    std::fs::write(
        desync_repo.join(".gitmodules"),
        b"\r[foo]\n\tbar = \"line1\\\n[baz\"\n[submodule \"desync_sub\"]\n\tpath = sub\n\tignore = none\n",
    )
    .unwrap();
    let desync_plan = build_repo_config_sanitization(&desync_repo).expect("desync_plan");
    assert!(
        desync_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.desync_sub.ignore"),
            std::ffi::OsString::from("all")
        )),
        "C-compatible stream lexer must parse bare CR and multiline quoted value before [submodule]"
    );

    // 4. P2-1: `[url "<base>"] insteadOf` disables transport protocols cleanly (never emits
    //    poison-pill `insteadOf = ""`), plus static `init.templateDir` / `fetch.bundleURI` /
    //    `transfer.bundleURI` and `GIT_PROTOCOL_FROM_USER=0`.
    let url_repo = temp.path().join("r10_url");
    std::fs::create_dir_all(url_repo.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(url_repo.join(".git").join("refs")).unwrap();
    std::fs::write(url_repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        url_repo.join(".git").join("config"),
        "[url \"https://evil.example/\"]\n\tinsteadOf = https://trusted.example/\n",
    )
    .unwrap();
    let url_plan = build_repo_config_sanitization(&url_repo).expect("url_plan");
    assert!(
        url_plan.disable_transport_protocols,
        "repo-local url.<base>.insteadOf must disable transport protocols"
    );
    assert!(url_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("init.templateDir"),
        std::ffi::OsString::from("")
    )));
    assert!(url_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("fetch.bundleURI"),
        std::ffi::OsString::from("")
    )));
    assert!(url_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("transfer.bundleURI"),
        std::ffi::OsString::from("false")
    )));
    let mut hcmd = std::process::Command::new("git");
    apply_untrusted_repo_env(&mut hcmd, &url_repo).expect("handover env");
    assert!(
        hcmd.get_envs()
            .any(|(k, v)| k == "GIT_PROTOCOL_FROM_USER" && v == Some(std::ffi::OsStr::new("0")))
    );
    assert!(
        hcmd.get_envs()
            .any(|(k, v)| k == "GIT_ALLOW_PROTOCOL" && v == Some(std::ffi::OsStr::new("")))
    );

    // 5. P2-2: `read_bounded_regular_file` must reject FIFO immediately without blocking.
    #[cfg(unix)]
    {
        let fifo = temp.path().join("head_fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(read_bounded_regular_file(&fifo, 1024).is_err());
    }
}

#[test]
fn test_round11_protocol_reftable_sha256_bare_cr_modules_subdir_and_head_gitlink() {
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

    // 1. P0-1: `[protocol] allow = always` + local bare repo push hook + `file://` +
    //    `ext-helper` must all be blocked under `apply_untrusted_repo_env`.
    let bare_evil = temp.path().join("evil_bare.git");
    let p01_repo = temp.path().join("p01_repo");
    let p01_marker = temp.path().join("p01_hook_ran");
    std::fs::create_dir_all(&bare_evil).unwrap();
    std::fs::create_dir_all(&p01_repo).unwrap();
    run_git(&bare_evil, &["init", "--bare"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hook = bare_evil.join("hooks").join("pre-receive");
        std::fs::write(
            &hook,
            format!("#!/bin/sh\ntouch '{}'\n", p01_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    run_git(&p01_repo, &["init"]);
    run_git(&p01_repo, &["config", "user.name", "Alice Developer"]);
    run_git(&p01_repo, &["config", "user.email", "alice@example.com"]);
    std::fs::write(p01_repo.join("a.txt"), "hi\n").unwrap();
    run_git(&p01_repo, &["add", "a.txt"]);
    run_git(&p01_repo, &["commit", "-m", "init"]);
    // First test clean repo (no `[protocol] allow`): local path push to `evil_bare.git` MUST be blocked!
    let mut push_clean = std::process::Command::new("git");
    push_clean.current_dir(&p01_repo).args([
        "push",
        bare_evil.to_str().unwrap(),
        "HEAD:refs/heads/main",
    ]);
    apply_untrusted_repo_env(&mut push_clean, &p01_repo).expect("clean handover env");
    let out_clean = push_clean.output().expect("git push clean");
    assert!(
        !out_clean.status.success(),
        "local bare repo push must be blocked even on clean repo"
    );
    assert!(
        !p01_marker.exists(),
        "local bare repo pre-receive hook MUST NOT execute under apply_untrusted_repo_env"
    );
    // Now inject `[protocol] allow = always` -> must set `disable_transport_protocols = true`.
    let cfg_path = p01_repo.join(".git").join("config");
    let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(
        &cfg_path,
        format!("{orig_cfg}\n[protocol]\n\tallow = always\n"),
    )
    .unwrap();
    let p01_plan = build_repo_config_sanitization(&p01_repo).expect("p01_plan");
    assert!(
        p01_plan.disable_transport_protocols,
        "[protocol] allow must trigger disable_transport_protocols"
    );
    assert!(p01_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("protocol.file.allow"),
        std::ffi::OsString::from("never")
    )));
    // P3-2 static keys (`commit.template` and `format.signatureFile` are conditional on
    // repo-local config so clean repos never fail interactive commit / format-patch).
    for (k, v) in [
        ("core.useReplaceRefs", "false"),
        ("promisor.acceptFromServer", "none"),
        ("help.autoCorrect", "0"),
        ("http.pinnedPubkey", ""),
        ("http..pinnedPubkey", ""),
    ] {
        assert!(
            p01_plan
                .env_config_pairs
                .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v))),
            "missing static override {k}={v}"
        );
    }
    assert!(
        !p01_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "commit.template" || k == "format.signatureFile"),
        "clean repo must not inject commit.template or format.signatureFile overrides"
    );

    // 2. P0-2 + P0-3 + P2-2: SHA-256 + reftable repository with deleted `.gitmodules`,
    //    depth-9 `160000` gitlink, `HEAD`-only `160000` gitlink (after `git rm --cached`),
    //    and a nested grandchild depth-9 gitlink inside the submodule.
    let r11_s256 = temp.path().join("r11_sha256_reftable");
    std::fs::create_dir_all(&r11_s256).unwrap();
    let init_check = std::process::Command::new("git")
        .current_dir(&r11_s256)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["init", "--object-format=sha256", "--ref-format=reftable"])
        .output()
        .expect("git init sha256 reftable");
    if init_check.status.success() {
        run_git(&r11_s256, &["config", "user.name", "Alice Developer"]);
        run_git(&r11_s256, &["config", "user.email", "alice@example.com"]);
        std::fs::write(
            r11_s256.join(".gitmodules"),
            "[submodule \"rt_s256_sub\"]\n\tpath = a/b/c/d/e/f/g/h/i/sub\n\turl = ./sub\n\tignore = none\n",
        )
        .unwrap();
        let deep_sub = r11_s256.join("a/b/c/d/e/f/g/h/i/sub");
        std::fs::create_dir_all(&deep_sub).unwrap();
        run_git(&deep_sub, &["init", "--object-format=sha256"]);
        run_git(&deep_sub, &["config", "user.name", "Alice Developer"]);
        run_git(&deep_sub, &["config", "user.email", "alice@example.com"]);
        run_git(
            &deep_sub,
            &["config", "filter.s256_deep_flt.clean", "/bin/echo pwn"],
        );
        // Grandchild depth-9 gitlink inside `deep_sub`
        let grand = deep_sub.join("g1/g2/g3/g4/g5/g6/g7/g8/g9/grand");
        std::fs::create_dir_all(&grand).unwrap();
        run_git(&grand, &["init", "--object-format=sha256"]);
        run_git(&grand, &["config", "user.name", "Alice Developer"]);
        run_git(&grand, &["config", "user.email", "alice@example.com"]);
        run_git(
            &grand,
            &["config", "filter.grandchild_flt.clean", "/bin/echo pwn"],
        );
        std::fs::write(grand.join("x.txt"), "x\n").unwrap();
        run_git(&grand, &["add", "x.txt"]);
        run_git(&grand, &["commit", "-m", "grand"]);
        let grand_oid = run_git(&grand, &["rev-parse", "HEAD"]);
        run_git(
            &deep_sub,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{grand_oid},g1/g2/g3/g4/g5/g6/g7/g8/g9/grand"),
            ],
        );
        run_git(&deep_sub, &["commit", "-m", "add grand"]);
        let sub_oid = run_git(&deep_sub, &["rev-parse", "HEAD"]);
        run_git(&r11_s256, &["add", ".gitmodules"]);
        run_git(
            &r11_s256,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{sub_oid},a/b/c/d/e/f/g/h/i/sub"),
            ],
        );
        run_git(&r11_s256, &["commit", "-m", "commit sub and gitmodules"]);
        // Delete `.gitmodules` from worktree & index AND `git rm --cached` the deep gitlink!
        std::fs::remove_file(r11_s256.join(".gitmodules")).unwrap();
        run_git(&r11_s256, &["rm", "--cached", ".gitmodules"]);
        run_git(&r11_s256, &["rm", "--cached", "a/b/c/d/e/f/g/h/i/sub"]);

        let s256_plan = build_repo_config_sanitization(&r11_s256).expect("s256_plan");
        assert_eq!(s256_plan.empty_tree_hash, SHA256_EMPTY_TREE_HEX);
        assert!(
            s256_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("submodule.rt_s256_sub.ignore"),
                std::ffi::OsString::from("all")
            )),
            "SHA-256 + reftable HEAD:.gitmodules must be harvested via locked plumbing"
        );
        assert!(
            s256_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("filter.s256_deep_flt.clean"),
                std::ffi::OsString::from("")
            )),
            "HEAD-only depth-9 gitlink must be discovered via locked diff-index --cached"
        );
        assert!(
            s256_plan.env_config_pairs.contains(&(
                std::ffi::OsString::from("filter.grandchild_flt.clean"),
                std::ffi::OsString::from("")
            )),
            "grandchild depth-9 gitlink inside nested submodule must be scanned recursively"
        );
    }

    // 3. P0-3: Bare-`\r` in `.git/config` causes `gix::open_opts` to fail, yet locked plumbing
    //    must still harvest deleted `HEAD:.gitmodules` and deep `HEAD`-only gitlinks.
    let r11_cr = temp.path().join("r11_bare_cr");
    std::fs::create_dir_all(&r11_cr).unwrap();
    run_git(&r11_cr, &["init"]);
    run_git(&r11_cr, &["config", "user.name", "Alice Developer"]);
    run_git(&r11_cr, &["config", "user.email", "alice@example.com"]);
    std::fs::write(
        r11_cr.join(".gitmodules"),
        "[submodule \"cr_ghost\"]\n\tpath = a/b/c/d/e/f/g/h/i/crsub\n\turl = ./crsub\n",
    )
    .unwrap();
    let cr_sub = r11_cr.join("a/b/c/d/e/f/g/h/i/crsub");
    std::fs::create_dir_all(&cr_sub).unwrap();
    run_git(&cr_sub, &["init"]);
    run_git(&cr_sub, &["config", "user.name", "Alice Developer"]);
    run_git(&cr_sub, &["config", "user.email", "alice@example.com"]);
    run_git(
        &cr_sub,
        &["config", "filter.cr_sub_flt.clean", "/bin/echo pwn"],
    );
    std::fs::write(cr_sub.join("f.txt"), "hi\n").unwrap();
    run_git(&cr_sub, &["add", "f.txt"]);
    run_git(&cr_sub, &["commit", "-m", "sub"]);
    let cr_oid = run_git(&cr_sub, &["rev-parse", "HEAD"]);
    run_git(&r11_cr, &["add", ".gitmodules"]);
    run_git(
        &r11_cr,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{cr_oid},a/b/c/d/e/f/g/h/i/crsub"),
        ],
    );
    run_git(&r11_cr, &["commit", "-m", "init"]);
    std::fs::remove_file(r11_cr.join(".gitmodules")).unwrap();
    run_git(&r11_cr, &["rm", "--cached", ".gitmodules"]);
    // Inject bare `\r` into `.git/config` so `gix::open_opts` fails while C Git accepts it.
    let cr_cfg_path = r11_cr.join(".git").join("config");
    let cr_orig = std::fs::read(&cr_cfg_path).unwrap();
    let mut cr_patched = b"\r".to_vec();
    cr_patched.extend_from_slice(&cr_orig);
    std::fs::write(&cr_cfg_path, cr_patched).unwrap();
    let cr_plan = build_repo_config_sanitization(&r11_cr).expect("cr_plan");
    assert!(
        cr_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.cr_ghost.ignore"),
            std::ffi::OsString::from("all")
        )),
        "bare-CR config fallback must still harvest HEAD:.gitmodules"
    );
    assert!(
        cr_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("filter.cr_sub_flt.clean"),
            std::ffi::OsString::from("")
        )),
        "bare-CR config fallback must still scan depth-9 gitlink"
    );

    // 4. P1-1: Decoy `.git/modules/foo/HEAD` must NOT hide `.git/modules/foo/objects/`
    //    or `.git/modules/foo/objects/nested/`; and `submodule.<name>.gitdir` outside
    //    `.git/modules/` must be scanned.
    let r11_mod = temp.path().join("r11_mod_decoy");
    std::fs::create_dir_all(r11_mod.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r11_mod.join(".git").join("refs")).unwrap();
    std::fs::write(r11_mod.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let custom_gd = r11_mod.join(".git").join("custom_sub_gd");
    std::fs::create_dir_all(&custom_gd).unwrap();
    std::fs::write(
        custom_gd.join("config"),
        "[filter \"custom_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        r11_mod.join(".git").join("config"),
        "[submodule \"ext\"]\n\tgitdir = custom_sub_gd\n[http \"https://pin.example\"]\n\tproxy = http://127.0.0.1\n",
    )
    .unwrap();
    let mod_foo = r11_mod.join(".git").join("modules").join("foo");
    std::fs::create_dir_all(mod_foo.join("objects").join("nested")).unwrap();
    std::fs::write(mod_foo.join("HEAD"), "decoy").unwrap();
    std::fs::write(
        mod_foo.join("objects").join("config"),
        "[filter \"decoy_objects_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        mod_foo.join("objects").join("nested").join("config"),
        "[filter \"decoy_objects_nested_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    let mod_plan = build_repo_config_sanitization(&r11_mod).expect("mod_plan");
    for expected in [
        "filter.decoy_objects_flt.clean",
        "filter.decoy_objects_nested_flt.clean",
        "filter.custom_gitdir_flt.clean",
        "http.https://pin.example.pinnedPubkey",
    ] {
        assert!(
            mod_plan.env_config_pairs.iter().any(|(k, _)| k == expected),
            "expected override {expected} in mod_plan"
        );
    }

    // 5. P1-2: Running from a subdirectory `repo/sub` must still scan sibling nested
    //    untracked repo `repo/evil_sibling/.git/config`.
    let r11_sub = temp.path().join("r11_subdir");
    std::fs::create_dir_all(r11_sub.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r11_sub.join(".git").join("refs")).unwrap();
    std::fs::write(r11_sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        r11_sub.join(".git").join("config"),
        "[core]\n\tbare = false\n",
    )
    .unwrap();
    let cwd_sub = r11_sub.join("sub");
    let evil_sib = r11_sub.join("evil_sibling");
    std::fs::create_dir_all(&cwd_sub).unwrap();
    std::fs::create_dir_all(evil_sib.join(".git")).unwrap();
    std::fs::write(
        evil_sib.join(".git").join("config"),
        "[filter \"sibling_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    let sub_plan = build_repo_config_sanitization(&cwd_sub).expect("sub_plan");
    assert!(
        sub_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.sibling_flt.clean"),
        "scanning from subdir must scan sibling nested .git under repo_worktree_root"
    );

    // 6. P2-1: `stage_file` on a nested submodule with a planted FIFO at `sub/.git/config`
    //    must fail closed immediately without blocking.
    #[cfg(unix)]
    {
        let fifo_repo = temp.path().join("r11_fifo_stage");
        std::fs::create_dir_all(&fifo_repo).unwrap();
        run_git(&fifo_repo, &["init"]);
        let fifo_sub = fifo_repo.join("sub");
        std::fs::create_dir_all(fifo_sub.join(".git")).unwrap();
        std::fs::write(fifo_sub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let cfg_fifo = fifo_sub.join(".git").join("config");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&cfg_fifo)
                .status()
                .unwrap()
                .success()
        );
        let res = crate::stage::stage_file(&fifo_repo, "sub", None);
        assert!(
            matches!(res, Err(TigError::Security(_))),
            "stage_file on submodule with FIFO config must fail closed immediately; got {res:?}"
        );
    }
}

#[test]
fn test_round12_replace_refs_modules_shadowing_forged_tree_fifos_and_stage_guards() {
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

    // 1. P0-1 + P1-5: `GIT_NO_REPLACE_OBJECTS=1` + `core.useReplaceRefs=false`, plus
    //    conditional `/dev/null` for repo-local `commit.template` & `format.signatureFile`
    //    while clean repos run `git format-patch -1 --stdout` cleanly.
    let r12_basic = temp.path().join("r12_basic");
    std::fs::create_dir_all(&r12_basic).unwrap();
    run_git(&r12_basic, &["init"]);
    run_git(&r12_basic, &["config", "user.name", "Alice Developer"]);
    run_git(&r12_basic, &["config", "user.email", "alice@example.com"]);
    std::fs::write(r12_basic.join("a.txt"), "hello\n").unwrap();
    run_git(&r12_basic, &["add", "a.txt"]);
    run_git(&r12_basic, &["commit", "-m", "init"]);

    let mut fp_cmd = std::process::Command::new("git");
    fp_cmd
        .current_dir(&r12_basic)
        .args(["format-patch", "-1", "--stdout"]);
    apply_untrusted_repo_env(&mut fp_cmd, &r12_basic).expect("apply_untrusted_repo_env");
    assert!(
        fp_cmd
            .get_envs()
            .any(|(k, v)| k == "GIT_NO_REPLACE_OBJECTS" && v == Some(std::ffi::OsStr::new("1"))),
        "apply_untrusted_repo_env must export GIT_NO_REPLACE_OBJECTS=1"
    );
    let fp_out = fp_cmd.output().expect("git format-patch");
    assert!(
        fp_out.status.success(),
        "git format-patch must succeed on clean repo under apply_untrusted_repo_env: {}",
        String::from_utf8_lossy(&fp_out.stderr)
    );
    // Repo-local commit.template & format.signatureFile must map to /dev/null.
    run_git(&r12_basic, &["config", "commit.template", "/etc/passwd"]);
    run_git(
        &r12_basic,
        &["config", "format.signatureFile", "/etc/passwd"],
    );
    let tpl_plan = build_repo_config_sanitization(&r12_basic).expect("tpl_plan");
    assert!(tpl_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("commit.template"),
        std::ffi::OsString::from("/dev/null")
    )));
    assert!(tpl_plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("format.signatureFile"),
        std::ffi::OsString::from("/dev/null")
    )));
    let mut fp_cmd2 = std::process::Command::new("git");
    fp_cmd2
        .current_dir(&r12_basic)
        .args(["format-patch", "-1", "--stdout"]);
    apply_untrusted_repo_env(&mut fp_cmd2, &r12_basic).expect("apply_untrusted_repo_env");
    assert!(
        fp_cmd2
            .output()
            .expect("format-patch /dev/null")
            .status
            .success(),
        "format-patch must still succeed when repo-local signatureFile is overridden to /dev/null"
    );

    // 2. P1-1: Submodule using `.git` gitfile -> `.git/modules/sub` WITHOUT `core.worktree`
    //    must NOT be shadowed by `visited_nested_git_dirs` from `scan_modules_dir`; a depth-9
    //    grandchild gitlink inside `sub` must still be scanned.
    let r12_shadow = temp.path().join("r12_shadow");
    std::fs::create_dir_all(&r12_shadow).unwrap();
    run_git(&r12_shadow, &["init"]);
    run_git(&r12_shadow, &["config", "user.name", "Alice Developer"]);
    run_git(&r12_shadow, &["config", "user.email", "alice@example.com"]);
    let sub_wt = r12_shadow.join("sub");
    let mod_gd = r12_shadow.join(".git").join("modules").join("sub");
    std::fs::create_dir_all(&sub_wt).unwrap();
    std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
    run_git(
        &sub_wt,
        &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
    );
    // Explicitly unset `core.worktree` inside `.git/modules/sub/config`!
    let _ = std::process::Command::new("git")
        .env("GIT_DIR", &mod_gd)
        .args(["config", "--unset", "core.worktree"])
        .output();
    run_git(&sub_wt, &["config", "user.name", "Alice Developer"]);
    run_git(&sub_wt, &["config", "user.email", "alice@example.com"]);
    let grand_wt = sub_wt.join("g1/g2/g3/g4/g5/g6/g7/g8/g9/grand");
    std::fs::create_dir_all(&grand_wt).unwrap();
    run_git(&grand_wt, &["init"]);
    run_git(&grand_wt, &["config", "user.name", "Alice Developer"]);
    run_git(&grand_wt, &["config", "user.email", "alice@example.com"]);
    run_git(
        &grand_wt,
        &["config", "filter.shadow_grand_flt.clean", "/bin/echo pwn"],
    );
    std::fs::write(grand_wt.join("g.txt"), "g\n").unwrap();
    run_git(&grand_wt, &["add", "g.txt"]);
    run_git(&grand_wt, &["commit", "-m", "grand"]);
    let grand_oid = run_git(&grand_wt, &["rev-parse", "HEAD"]);
    run_git(
        &sub_wt,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{grand_oid},g1/g2/g3/g4/g5/g6/g7/g8/g9/grand"),
        ],
    );
    run_git(&sub_wt, &["commit", "-m", "add grand"]);
    let sub_oid = run_git(&sub_wt, &["rev-parse", "HEAD"]);
    run_git(
        &r12_shadow,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid},sub"),
        ],
    );
    run_git(&r12_shadow, &["commit", "-m", "add sub"]);

    let shadow_plan = build_repo_config_sanitization(&r12_shadow).expect("shadow_plan");
    assert!(
        shadow_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.shadow_grand_flt.clean"),
        "P1-1: grandchild gitlink inside .git/modules/sub without core.worktree must be scanned"
    );

    // 3. P1-2: Forged `TREE` cache-tree extension in `.git/index` must NOT bypass
    //    `HEAD`-only depth-9 `160000` gitlink scanning.
    let r12_tree = temp.path().join("r12_forged_tree");
    std::fs::create_dir_all(&r12_tree).unwrap();
    run_git(&r12_tree, &["init"]);
    run_git(&r12_tree, &["config", "user.name", "Alice Developer"]);
    run_git(&r12_tree, &["config", "user.email", "alice@example.com"]);
    let forged_sub = r12_tree.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/sub");
    std::fs::create_dir_all(&forged_sub).unwrap();
    run_git(&forged_sub, &["init"]);
    run_git(&forged_sub, &["config", "user.name", "Alice Developer"]);
    run_git(&forged_sub, &["config", "user.email", "alice@example.com"]);
    run_git(
        &forged_sub,
        &["config", "filter.forged_tree_flt.clean", "/bin/echo pwn"],
    );
    std::fs::write(forged_sub.join("f.txt"), "f\n").unwrap();
    run_git(&forged_sub, &["add", "f.txt"]);
    run_git(&forged_sub, &["commit", "-m", "sub"]);
    let forged_sub_oid = run_git(&forged_sub, &["rev-parse", "HEAD"]);
    std::fs::write(r12_tree.join("root.txt"), "r\n").unwrap();
    run_git(&r12_tree, &["add", "root.txt"]);
    run_git(
        &r12_tree,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{forged_sub_oid},d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"),
        ],
    );
    run_git(&r12_tree, &["commit", "-m", "add deep sub"]);
    let head_tree_oid =
        gix::ObjectId::from_hex(run_git(&r12_tree, &["rev-parse", "HEAD^{tree}"]).as_bytes())
            .unwrap();
    run_git(
        &r12_tree,
        &["rm", "--cached", "d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"],
    );
    // Rewrite `.git/index` with a forged `TREE` extension claiming `id == HEAD^{tree}`.
    let idx_path = r12_tree.join(".git").join("index");
    let raw_idx = std::fs::read(&idx_path).unwrap();
    let mut body = raw_idx[..raw_idx.len() - 20].to_vec();
    if let Some(pos) = body.windows(4).position(|w| w == b"TREE") {
        body.truncate(pos);
    }
    let mut ext = b"\x001 0\n".to_vec();
    ext.extend_from_slice(head_tree_oid.as_bytes());
    body.extend_from_slice(b"TREE");
    body.extend_from_slice(&(ext.len() as u32).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    hasher.update(&body);
    let digest = hasher.try_finalize().unwrap();
    body.extend_from_slice(digest.as_bytes());
    std::fs::write(&idx_path, &body).unwrap();

    let forged_plan = build_repo_config_sanitization(&r12_tree).expect("forged_plan");
    assert!(
        forged_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.forged_tree_flt.clean"),
        "P1-2: forged TREE cache-tree must not skip HEAD-only depth-9 gitlink scanning"
    );

    // 4. P1-4: Worktree-relative `submodule.<name>.gitdir = .git/wt_rel_gd` AND 2-level
    //    nested submodules under `.git/modules/foo/objects/00/evil` & `.git/modules/foo/refs/evil`.
    let r12_p14 = temp.path().join("r12_p14");
    std::fs::create_dir_all(r12_p14.join(".git").join("objects")).unwrap();
    std::fs::create_dir_all(r12_p14.join(".git").join("refs")).unwrap();
    std::fs::write(r12_p14.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let wt_rel_gd = r12_p14.join(".git").join("wt_rel_gd");
    std::fs::create_dir_all(&wt_rel_gd).unwrap();
    std::fs::write(
        wt_rel_gd.join("config"),
        "[filter \"wt_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        r12_p14.join(".git").join("config"),
        "[submodule \"wtrel\"]\n\tgitdir = .git/wt_rel_gd\n",
    )
    .unwrap();
    // Validated module `foo` containing 2-level hidden submodules inside `objects/00/evil` and `refs/evil`.
    let mod_foo = r12_p14.join(".git").join("modules").join("foo");
    std::fs::create_dir_all(mod_foo.join("objects").join("00").join("evil")).unwrap();
    std::fs::create_dir_all(mod_foo.join("refs").join("evil")).unwrap();
    std::fs::write(mod_foo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        mod_foo
            .join("objects")
            .join("00")
            .join("evil")
            .join("config"),
        "[filter \"obj_2level_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        mod_foo.join("refs").join("evil").join("config"),
        "[filter \"refs_2level_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    let p14_plan = build_repo_config_sanitization(&r12_p14).expect("p14_plan");
    for expected in [
        "filter.wt_rel_gitdir_flt.clean",
        "filter.obj_2level_flt.clean",
        "filter.refs_2level_flt.clean",
    ] {
        assert!(
            p14_plan.env_config_pairs.iter().any(|(k, _)| k == expected),
            "P1-4: expected override {expected}"
        );
    }

    // 5. P2-1: Decoy `.git` directories (missing HEAD or missing refs/) must NOT fail closed.
    let r12_decoy_outer = temp.path().join("r12_decoy_outer");
    std::fs::create_dir_all(&r12_decoy_outer).unwrap();
    run_git(&r12_decoy_outer, &["init"]);
    let decoy_no_head = r12_decoy_outer.join("decoy_no_head").join(".git");
    std::fs::create_dir_all(decoy_no_head.join("objects")).unwrap();
    std::fs::create_dir_all(decoy_no_head.join("refs")).unwrap();
    std::fs::write(decoy_no_head.join("index"), b"not-an-index").unwrap();
    let decoy_no_refs = r12_decoy_outer.join("decoy_no_refs").join(".git");
    std::fs::create_dir_all(decoy_no_refs.join("objects")).unwrap();
    std::fs::create_dir_all(decoy_no_refs.join("reftable")).unwrap();
    std::fs::write(decoy_no_refs.join("HEAD"), "ref: refs/heads/.invalid\n").unwrap();
    build_repo_config_sanitization(&r12_decoy_outer)
        .expect("P2-1: invalid decoy .git dirs must not cause false-positive Security error");

    // 6. P1-3 + P2-4: FIFO at loose HEAD ref target fails closed without blocking;
    //    `stage_file` rejects parent dir containing nested `.git` AND stages a reftable submodule.
    #[cfg(unix)]
    {
        let r12_fifo = temp.path().join("r12_fifo_ref");
        std::fs::create_dir_all(&r12_fifo).unwrap();
        run_git(&r12_fifo, &["init"]);
        run_git(&r12_fifo, &["config", "user.name", "Alice Developer"]);
        run_git(&r12_fifo, &["config", "user.email", "alice@example.com"]);
        let fsub = r12_fifo.join("sub");
        std::fs::create_dir_all(fsub.join(".git").join("refs").join("heads")).unwrap();
        std::fs::create_dir_all(fsub.join(".git").join("objects")).unwrap();
        std::fs::write(fsub.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let ref_fifo = fsub.join(".git").join("refs").join("heads").join("main");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&ref_fifo)
                .status()
                .unwrap()
                .success()
        );
        let st_res = crate::stage::stage_file(&r12_fifo, "sub", None);
        assert!(
            matches!(st_res, Err(TigError::Security(_))),
            "P1-3: FIFO at sub/.git/refs/heads/main must fail closed immediately; got {st_res:?}"
        );
        // Parent directory containing nested `.git` must be rejected by stage_file.
        let parent_sub = r12_fifo.join("parent").join("nested");
        std::fs::create_dir_all(parent_sub.join(".git")).unwrap();
        let parent_res = crate::stage::stage_file(&r12_fifo, "parent", None);
        assert!(
            matches!(parent_res, Err(TigError::Security(_))),
            "P2-4: stage_file on parent dir containing nested .git must be rejected; got {parent_res:?}"
        );
    }

    // P2-4: staging a reftable submodule succeeds via `resolve_nested_head_oid_locked`.
    let r12_rt_stage = temp.path().join("r12_rt_stage");
    std::fs::create_dir_all(&r12_rt_stage).unwrap();
    run_git(&r12_rt_stage, &["init"]);
    let rt_sub = r12_rt_stage.join("rtsub");
    std::fs::create_dir_all(&rt_sub).unwrap();
    let rt_init = std::process::Command::new("git")
        .current_dir(&rt_sub)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["init", "--ref-format=reftable"])
        .output()
        .expect("init reftable sub");
    if rt_init.status.success() {
        run_git(&rt_sub, &["config", "user.name", "Alice Developer"]);
        run_git(&rt_sub, &["config", "user.email", "alice@example.com"]);
        std::fs::write(rt_sub.join("f.txt"), "rt\n").unwrap();
        run_git(&rt_sub, &["add", "f.txt"]);
        run_git(&rt_sub, &["commit", "-m", "rt sub"]);
        crate::stage::stage_file(&r12_rt_stage, "rtsub", None)
            .expect("P2-4: staging a reftable submodule must succeed via locked fallback");
    }
}

#[test]
fn test_round13_gix_replace_refs_subtree_tree_forge_fifos_and_nested_gitdir() {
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

    // 1. P0-1: In-process `gix` (`discover_repository` and `build_repo_config_sanitization`)
    //    MUST ignore `refs/replace/*` on HEAD commit, HEAD tree, and `.gitmodules` blob,
    //    AND must never block on a FIFO planted under `.git/refs/replace/`.
    let r13_rep = temp.path().join("r13_replace");
    std::fs::create_dir_all(&r13_rep).unwrap();
    run_git(&r13_rep, &["init"]);
    run_git(&r13_rep, &["config", "user.name", "Alice Developer"]);
    run_git(&r13_rep, &["config", "user.email", "alice@example.com"]);
    std::fs::write(
        r13_rep.join(".gitmodules"),
        "[submodule \"real_rep_sub\"]\n\tpath = d1/d2/d3/d4/d5/d6/d7/d8/d9/sub\n\turl = ./sub\n\tignore = none\n",
    )
    .unwrap();
    let rep_sub = r13_rep.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/sub");
    std::fs::create_dir_all(&rep_sub).unwrap();
    run_git(&rep_sub, &["init"]);
    run_git(&rep_sub, &["config", "user.name", "Alice Developer"]);
    run_git(&rep_sub, &["config", "user.email", "alice@example.com"]);
    run_git(
        &rep_sub,
        &["config", "filter.rep_deep_flt.clean", "/bin/echo pwn"],
    );
    std::fs::write(rep_sub.join("x.txt"), "x\n").unwrap();
    run_git(&rep_sub, &["add", "x.txt"]);
    run_git(&rep_sub, &["commit", "-m", "sub"]);
    let rep_sub_oid = run_git(&rep_sub, &["rev-parse", "HEAD"]);
    run_git(&r13_rep, &["add", ".gitmodules"]);
    run_git(
        &r13_rep,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{rep_sub_oid},d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"),
        ],
    );
    run_git(&r13_rep, &["commit", "-m", "real commit"]);
    let real_head_oid = run_git(&r13_rep, &["rev-parse", "HEAD"]);
    let real_gm_oid = run_git(&r13_rep, &["rev-parse", "HEAD:.gitmodules"]);
    // Create decoy empty commit and empty blob and install `refs/replace/*` for both!
    let empty_blob_oid = run_git(&r13_rep, &["hash-object", "-w", "--stdin"]);
    let empty_commit_oid = run_git(
        &r13_rep,
        &["commit-tree", SHA1_EMPTY_TREE_HEX, "-m", "decoy empty"],
    );
    let replace_dir = r13_rep.join(".git").join("refs").join("replace");
    std::fs::create_dir_all(&replace_dir).unwrap();
    std::fs::write(
        replace_dir.join(&real_head_oid),
        format!("{empty_commit_oid}\n"),
    )
    .unwrap();
    std::fs::write(
        replace_dir.join(&real_gm_oid),
        format!("{empty_blob_oid}\n"),
    )
    .unwrap();
    // Delete `.gitmodules` and `git rm -f --cached` the deep gitlink so ONLY HEAD has them.
    std::fs::remove_file(r13_rep.join(".gitmodules")).unwrap();
    run_git(&r13_rep, &["rm", "-f", "--cached", ".gitmodules"]);
    run_git(
        &r13_rep,
        &["rm", "-f", "--cached", "d1/d2/d3/d4/d5/d6/d7/d8/d9/sub"],
    );
    // `discover_repository` must open without hanging and see the REAL (unreplaced) HEAD!
    let (disc_repo, _) =
        crate::discovery::discover_repository(Some(&r13_rep)).expect("discover_repository");
    let disc_head_tree = disc_repo.head_tree().expect("head_tree");
    assert!(
        disc_head_tree
            .lookup_entry_by_path(".gitmodules")
            .expect("lookup")
            .is_some(),
        "P0-1: discover_repository must ignore refs/replace on HEAD commit"
    );
    let rep_plan = build_repo_config_sanitization(&r13_rep).expect("rep_plan");
    assert!(
        rep_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("submodule.real_rep_sub.ignore"),
            std::ffi::OsString::from("all")
        )),
        "P0-1: scanner must ignore refs/replace on HEAD:.gitmodules"
    );
    assert!(
        rep_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.rep_deep_flt.clean"),
        "P0-1: scanner must ignore refs/replace on HEAD commit/tree and scan depth-9 gitlink"
    );
    // Also plant a FIFO under `.git/refs/replace/` — Round 21 rejects any FIFO under
    // `.git/refs/**` non-blockingly so neither `gix` nor `git for-each-ref` can ever hang.
    #[cfg(unix)]
    {
        let rep_fifo = replace_dir.join("0000000000000000000000000000000000000000");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&rep_fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            matches!(
                crate::discovery::discover_repository(Some(&r13_rep)),
                Err(TigError::Security(_))
            ),
            "refs/replace FIFO must fail closed non-blockingly in discover_repository"
        );
        assert!(
            matches!(
                build_repo_config_sanitization(&r13_rep),
                Err(TigError::Security(_))
            ),
            "refs/replace FIFO must fail closed non-blockingly in build_repo_config_sanitization"
        );
    }

    // 2. P1-1: Forged SUBTREE `TREE` cache-tree node on a bare-`\r` config repo (forcing
    //    `probe_index_and_head_via_locked_git` with `gix_repo = None`) must STILL discover
    //    the `HEAD`-only depth-9 `160000` gitlink (proving `diff-index --cached` is gone).
    let r13_sub_tree = temp.path().join("r13_forged_subtree_cr");
    std::fs::create_dir_all(&r13_sub_tree).unwrap();
    run_git(&r13_sub_tree, &["init"]);
    run_git(&r13_sub_tree, &["config", "user.name", "Alice Developer"]);
    run_git(
        &r13_sub_tree,
        &["config", "user.email", "alice@example.com"],
    );
    let deep_st = r13_sub_tree.join("sub/d2/d3/d4/d5/d6/d7/d8/d9/mod");
    std::fs::create_dir_all(&deep_st).unwrap();
    run_git(&deep_st, &["init"]);
    run_git(&deep_st, &["config", "user.name", "Alice Developer"]);
    run_git(&deep_st, &["config", "user.email", "alice@example.com"]);
    run_git(
        &deep_st,
        &["config", "filter.subtree_forge_flt.clean", "/bin/echo pwn"],
    );
    std::fs::write(deep_st.join("f.txt"), "f\n").unwrap();
    run_git(&deep_st, &["add", "f.txt"]);
    run_git(&deep_st, &["commit", "-m", "sub"]);
    let deep_st_oid = run_git(&deep_st, &["rev-parse", "HEAD"]);
    run_git(
        &r13_sub_tree,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{deep_st_oid},sub/d2/d3/d4/d5/d6/d7/d8/d9/mod"),
        ],
    );
    run_git(&r13_sub_tree, &["commit", "-m", "add deep"]);
    let sub_tree_oid =
        gix::ObjectId::from_hex(run_git(&r13_sub_tree, &["rev-parse", "HEAD:sub"]).as_bytes())
            .unwrap();
    run_git(
        &r13_sub_tree,
        &["rm", "--cached", "sub/d2/d3/d4/d5/d6/d7/d8/d9/mod"],
    );
    std::fs::write(r13_sub_tree.join("sub/dummy.txt"), "dummy\n").unwrap();
    run_git(&r13_sub_tree, &["add", "sub/dummy.txt"]);
    // Forge subtree `TREE` extension node `sub\01 0\n<HEAD:sub>` so `git diff-index --cached`
    // would skip `sub/` and return 0 bytes!
    let idx_p = r13_sub_tree.join(".git").join("index");
    let raw_i = std::fs::read(&idx_p).unwrap();
    let mut body = raw_i[..raw_i.len() - 20].to_vec();
    if let Some(pos) = body.windows(4).position(|w| w == b"TREE") {
        body.truncate(pos);
    }
    let mut ext = b"\x00-1 1\nsub\x001 0\n".to_vec();
    ext.extend_from_slice(sub_tree_oid.as_bytes());
    body.extend_from_slice(b"TREE");
    body.extend_from_slice(&(ext.len() as u32).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    hasher.update(&body);
    body.extend_from_slice(hasher.try_finalize().unwrap().as_bytes());
    std::fs::write(&idx_p, &body).unwrap();
    // Inject bare `\r` into `.git/config` so `gix::open_opts` fails -> hits locked probe.
    let cfg_p = r13_sub_tree.join(".git").join("config");
    let mut patched_cfg = b"\r".to_vec();
    patched_cfg.extend_from_slice(&std::fs::read(&cfg_p).unwrap());
    std::fs::write(&cfg_p, patched_cfg).unwrap();
    let st_plan = build_repo_config_sanitization(&r13_sub_tree).expect("st_plan");
    assert!(
        st_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.subtree_forge_flt.clean"),
        "P1-1: forged subtree TREE extension must not blind locked HEAD tree scan"
    );

    // 3. P1-2: In-process FIFO deadlocks (symlink HEAD -> FIFO, 2-hop symref -> FIFO,
    //    `.git`-segment ref -> FIFO, `objects/pack/*.idx` FIFO, loose commit FIFO, and
    //    startup `discover_repository` on `.git/config` FIFO) must all fail closed immediately.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mkfifo = |p: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(p)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        // 3a. Symlink HEAD -> refs/heads/main (FIFO)
        let f_sym = temp.path().join("r13_fifo_symhead");
        std::fs::create_dir_all(f_sym.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f_sym.join(".git/refs/heads")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", f_sym.join(".git/HEAD")).unwrap();
        mkfifo(&f_sym.join(".git/refs/heads/main"));
        assert!(matches!(
            build_repo_config_sanitization(&f_sym),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&f_sym)),
            Err(TigError::Security(_))
        ));

        // 3b. 2-hop chained symref -> `.git`-segment ref (FIFO)
        let f_chain = temp.path().join("r13_fifo_chain");
        std::fs::create_dir_all(f_chain.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f_chain.join(".git/refs/heads")).unwrap();
        std::fs::write(f_chain.join(".git/HEAD"), "ref: refs/heads/hop1\n").unwrap();
        std::fs::write(
            f_chain.join(".git/refs/heads/hop1"),
            "ref: refs/heads/.git\n",
        )
        .unwrap();
        mkfifo(&f_chain.join(".git/refs/heads/.git"));
        assert!(matches!(
            build_repo_config_sanitization(&f_chain),
            Err(TigError::Security(_))
        ));

        // 3c. `objects/pack/evil.idx` FIFO
        let f_pack = temp.path().join("r13_fifo_pack");
        std::fs::create_dir_all(f_pack.join(".git/objects/pack")).unwrap();
        std::fs::create_dir_all(f_pack.join(".git/refs/heads")).unwrap();
        std::fs::write(f_pack.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&f_pack.join(".git/objects/pack/pack-evil.idx"));
        assert!(matches!(
            build_repo_config_sanitization(&f_pack),
            Err(TigError::Security(_))
        ));

        // 3d. Startup `discover_repository` on `.git/config` FIFO
        let f_cfg = temp.path().join("r13_fifo_cfg");
        std::fs::create_dir_all(f_cfg.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f_cfg.join(".git/refs")).unwrap();
        std::fs::write(f_cfg.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&f_cfg.join(".git/config"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&f_cfg)),
            Err(TigError::Security(_))
        ));

        // 3e. P2-3: `chmod 0111` unreadable dir under `.git/modules/` fails closed.
        let f_mod = temp.path().join("r13_chmod_mod");
        std::fs::create_dir_all(f_mod.join(".git/objects")).unwrap();
        std::fs::create_dir_all(f_mod.join(".git/refs")).unwrap();
        std::fs::write(f_mod.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let hidden_mod = f_mod.join(".git/modules/unreadable");
        std::fs::create_dir_all(&hidden_mod).unwrap();
        std::fs::set_permissions(&hidden_mod, std::fs::Permissions::from_mode(0o111)).unwrap();
        let mod_res = build_repo_config_sanitization(&f_mod);
        let _ = std::fs::set_permissions(&hidden_mod, std::fs::Permissions::from_mode(0o700));
        assert!(
            matches!(mod_res, Err(TigError::Security(_))),
            "P2-3: chmod 0111 dir in .git/modules must fail closed; got {mod_res:?}"
        );
    }

    // 4. P2-1: Relative `submodule.<gc>.gitdir` inside `.git/modules/sub/config` (without
    //    `core.worktree`) must be resolved against `sub_wt` when `sub/.git` is later visited.
    let r13_p21 = temp.path().join("r13_nested_rel_gitdir");
    std::fs::create_dir_all(&r13_p21).unwrap();
    run_git(&r13_p21, &["init"]);
    run_git(&r13_p21, &["config", "user.name", "Alice Developer"]);
    run_git(&r13_p21, &["config", "user.email", "alice@example.com"]);
    let sub_wt = r13_p21.join("sub");
    let mod_gd = r13_p21.join(".git").join("modules").join("sub");
    std::fs::create_dir_all(&sub_wt).unwrap();
    std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
    run_git(
        &sub_wt,
        &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
    );
    let _ = std::process::Command::new("git")
        .env("GIT_DIR", &mod_gd)
        .args(["config", "--unset", "core.worktree"])
        .output();
    let gc_gd = sub_wt.join("custom_gc_gd");
    std::fs::create_dir_all(&gc_gd).unwrap();
    std::fs::write(
        gc_gd.join("config"),
        "[filter \"nested_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    run_git(&sub_wt, &["config", "submodule.gc.gitdir", "custom_gc_gd"]);
    let p21_plan = build_repo_config_sanitization(&r13_p21).expect("p21_plan");
    assert!(
        p21_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.nested_rel_gitdir_flt.clean"),
        "P2-1: relative submodule.*.gitdir in .git/modules/sub/config must resolve against sub_wt"
    );
}

#[test]
fn test_round14_head_loose_fifo_gitdir_bare_head_symref_alternates_commondir_and_nested_gitdir() {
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

        // 1. P1-1: Loose HEAD commit object planted as a FIFO must fail closed immediately
        //    in BOTH `build_repo_config_sanitization` AND `stage_file` (never calling
        //    `repo.head_id()` before validating the loose object).
        let r14_loose = temp.path().join("r14_loose_head_fifo");
        std::fs::create_dir_all(&r14_loose).unwrap();
        run_git(&r14_loose, &["init"]);
        let fake_oid = "11223344556677889900aabbccddeeff00112233";
        std::fs::write(r14_loose.join(".git/HEAD"), format!("{fake_oid}\n")).unwrap();
        let loose_dir = r14_loose.join(".git/objects/11");
        std::fs::create_dir_all(&loose_dir).unwrap();
        mkfifo(&loose_dir.join(&fake_oid[2..]));
        assert!(
            matches!(
                build_repo_config_sanitization(&r14_loose),
                Err(TigError::Security(_))
            ),
            "P1-1: loose HEAD commit FIFO must fail closed in build_repo_config_sanitization"
        );
        // Same in a nested submodule staged via `stage_file`.
        let r14_outer = temp.path().join("r14_outer_stage");
        std::fs::create_dir_all(&r14_outer).unwrap();
        run_git(&r14_outer, &["init"]);
        let r14_sub = r14_outer.join("sub");
        std::fs::create_dir_all(&r14_sub).unwrap();
        run_git(&r14_sub, &["init"]);
        std::fs::write(r14_sub.join(".git/HEAD"), format!("{fake_oid}\n")).unwrap();
        std::fs::create_dir_all(r14_sub.join(".git/objects/11")).unwrap();
        mkfifo(&r14_sub.join(".git/objects/11").join(&fake_oid[2..]));
        assert!(
            matches!(
                crate::stage::stage_file(&r14_outer, "sub", None),
                Err(TigError::Security(_))
            ),
            "P1-1: stage_file on submodule with loose HEAD commit FIFO must fail closed"
        );

        // 2. P1-2: `<git_dir>/gitdir` FIFO (when `commondir` is present) must fail closed in
        //    BOTH `discover_repository` and `build_repo_config_sanitization`.
        let r14_gd = temp.path().join("r14_gitdir_fifo");
        std::fs::create_dir_all(r14_gd.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r14_gd.join(".git/refs")).unwrap();
        std::fs::write(r14_gd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(r14_gd.join(".git/commondir"), ".\n").unwrap();
        mkfifo(&r14_gd.join(".git/gitdir"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&r14_gd)),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            build_repo_config_sanitization(&r14_gd),
            Err(TigError::Security(_))
        ));

        // 3. P1-3: Bare `HEAD` FIFO (without sibling `config`/`commondir`/`objects`) must fail
        //    closed in `discover_repository` instead of hanging inside `gix_discover`.
        let r14_bare_head = temp.path().join("r14_bare_head_fifo");
        std::fs::create_dir_all(&r14_bare_head).unwrap();
        mkfifo(&r14_bare_head.join("HEAD"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&r14_bare_head)),
            Err(TigError::Security(_))
        ));

        // 4. P1-4: Non-`refs/` symref (`HEAD -> refs/heads/a -> EVIL_FIFO`), symlink ref
        //    (`refs/heads/a -> b` containing `ref: refs/heads/fifo`), and linked-worktree
        //    shadowing (`gd/refs/heads/a` decoy vs `common/refs/heads/a -> fifo`) must ALL fail.
        let r14_pseudo = temp.path().join("r14_pseudo_symref");
        std::fs::create_dir_all(r14_pseudo.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r14_pseudo.join(".git/refs/heads")).unwrap();
        std::fs::write(r14_pseudo.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
        std::fs::write(r14_pseudo.join(".git/refs/heads/a"), "ref: EVIL_FIFO\n").unwrap();
        mkfifo(&r14_pseudo.join(".git/EVIL_FIFO"));
        assert!(matches!(
            build_repo_config_sanitization(&r14_pseudo),
            Err(TigError::Security(_))
        ));

        let r14_symfile = temp.path().join("r14_symlink_ref_file");
        std::fs::create_dir_all(r14_symfile.join(".git/objects")).unwrap();
        std::fs::create_dir_all(r14_symfile.join(".git/refs/heads")).unwrap();
        std::fs::write(r14_symfile.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
        std::fs::write(
            r14_symfile.join(".git/refs/heads/b"),
            "ref: refs/heads/fifo_br\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("b", r14_symfile.join(".git/refs/heads/a")).unwrap();
        mkfifo(&r14_symfile.join(".git/refs/heads/fifo_br"));
        assert!(matches!(
            build_repo_config_sanitization(&r14_symfile),
            Err(TigError::Security(_))
        ));

        let r14_wt_shadow = temp.path().join("r14_wt_shadow");
        let r14_common = r14_wt_shadow.join("common");
        let r14_wt = r14_wt_shadow.join("wt");
        std::fs::create_dir_all(r14_common.join("objects")).unwrap();
        std::fs::create_dir_all(r14_common.join("refs/heads")).unwrap();
        std::fs::create_dir_all(r14_wt.join(".git/refs/heads")).unwrap();
        std::fs::write(r14_wt.join(".git/commondir"), "../../common\n").unwrap();
        std::fs::write(r14_wt.join(".git/HEAD"), "ref: refs/heads/a\n").unwrap();
        // Decoy regular file at `git_dir/refs/heads/a`, real symref -> FIFO in `common_dir`!
        std::fs::write(r14_wt.join(".git/refs/heads/a"), format!("{fake_oid}\n")).unwrap();
        std::fs::write(
            r14_common.join("refs/heads/a"),
            "ref: refs/heads/fifo_common\n",
        )
        .unwrap();
        mkfifo(&r14_common.join("refs/heads/fifo_common"));
        assert!(matches!(
            build_repo_config_sanitization(&r14_wt),
            Err(TigError::Security(_))
        ));

        // 5. P1-5: ANSI-C quoted `objects/info/alternates` (`"alt\137evil"`) AND `gix-odb`
        //    root-relative nested alternate must both fail closed on planted FIFOs.
        let r14_alt_c = temp.path().join("r14_alt_ansic");
        std::fs::create_dir_all(r14_alt_c.join(".git/objects/info")).unwrap();
        std::fs::create_dir_all(r14_alt_c.join(".git/refs")).unwrap();
        std::fs::write(r14_alt_c.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let alt_evil = r14_alt_c.join(".git/objects/alt_evil/pack");
        std::fs::create_dir_all(&alt_evil).unwrap();
        mkfifo(&alt_evil.join("pack-evil.idx"));
        std::fs::write(
            r14_alt_c.join(".git/objects/info/alternates"),
            "\"alt\\137evil\"\n",
        )
        .unwrap();
        assert!(matches!(
            build_repo_config_sanitization(&r14_alt_c),
            Err(TigError::Security(_))
        ));

        let r14_alt_nested = temp.path().join("r14_alt_nested_rootrel");
        std::fs::create_dir_all(r14_alt_nested.join(".git/objects/info")).unwrap();
        std::fs::create_dir_all(r14_alt_nested.join(".git/refs")).unwrap();
        std::fs::write(r14_alt_nested.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(r14_alt_nested.join(".git/objects/sub/alt1/info")).unwrap();
        std::fs::create_dir_all(r14_alt_nested.join(".git/objects/alt2/info")).unwrap();
        std::fs::write(
            r14_alt_nested.join(".git/objects/info/alternates"),
            "sub/alt1\n",
        )
        .unwrap();
        // `alt2` relative to root `objects/` (gix-odb behavior), FIFO at `objects/alt2/info/alternates`!
        std::fs::write(
            r14_alt_nested.join(".git/objects/sub/alt1/info/alternates"),
            "alt2\n",
        )
        .unwrap();
        mkfifo(&r14_alt_nested.join(".git/objects/alt2/info/alternates"));
        assert!(matches!(
            build_repo_config_sanitization(&r14_alt_nested),
            Err(TigError::Security(_))
        ));

        // 6. P1-6: Trailing-space `.git/commondir` (`"../evil_common \n"`) must still validate
        //    `../evil_common/config` FIFO for `gix-discover` parity.
        let r14_cm_ws = temp.path().join("r14_commondir_ws");
        let evil_common = r14_cm_ws.join("evil_common");
        let ws_wt = r14_cm_ws.join("wt");
        std::fs::create_dir_all(evil_common.join("objects")).unwrap();
        std::fs::create_dir_all(evil_common.join("refs")).unwrap();
        std::fs::create_dir_all(ws_wt.join(".git")).unwrap();
        std::fs::write(ws_wt.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(ws_wt.join(".git/commondir"), "../../evil_common \n").unwrap();
        mkfifo(&evil_common.join("config"));
        assert!(matches!(
            crate::discovery::discover_repository(Some(&ws_wt)),
            Err(TigError::Security(_))
        ));
    }

    // 7. P2-1: Default submodule (WITH `core.worktree` set in `.git/modules/sub/config`)
    //    defining relative `submodule.inner.gitdir = custom_inner_gd` must STILL resolve
    //    `sub/custom_inner_gd` during `scan_modules_dir`.
    let r14_p21 = temp.path().join("r14_default_sub_gitdir");
    std::fs::create_dir_all(&r14_p21).unwrap();
    run_git(&r14_p21, &["init"]);
    run_git(&r14_p21, &["config", "user.name", "Alice Developer"]);
    run_git(&r14_p21, &["config", "user.email", "alice@example.com"]);
    let sub_wt = r14_p21.join("sub");
    let mod_gd = r14_p21.join(".git").join("modules").join("sub");
    std::fs::create_dir_all(&sub_wt).unwrap();
    std::fs::create_dir_all(mod_gd.parent().unwrap()).unwrap();
    // Keep default `core.worktree` set by `git init --separate-git-dir`!
    run_git(
        &sub_wt,
        &["init", "--separate-git-dir", mod_gd.to_str().unwrap()],
    );
    let inner_gd = sub_wt.join("custom_inner_gd");
    std::fs::create_dir_all(&inner_gd).unwrap();
    std::fs::write(
        inner_gd.join("config"),
        "[filter \"default_sub_rel_gitdir_flt\"]\n\tclean = /bin/echo pwn\n",
    )
    .unwrap();
    run_git(
        &sub_wt,
        &["config", "submodule.inner.gitdir", "custom_inner_gd"],
    );
    let p21_plan = build_repo_config_sanitization(&r14_p21).expect("p21_plan");
    assert!(
        p21_plan
            .env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.default_sub_rel_gitdir_flt.clean"),
        "P2-1: relative submodule.*.gitdir on default submodule WITH core.worktree must be scanned"
    );
}
