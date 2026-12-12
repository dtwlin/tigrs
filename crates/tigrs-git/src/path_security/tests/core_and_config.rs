// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Path safety, sanitization plan, cache invalidation, and config-include tests.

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
fn test_verify_relative_path_valid() {
    assert_eq!(verify_relative_path("src/main.rs").unwrap(), "src/main.rs");
    assert_eq!(
        verify_relative_path("./src/../src/lib.rs").unwrap(),
        "src/lib.rs"
    );
    assert_eq!(verify_relative_path("foo/bar/baz").unwrap(), "foo/bar/baz");
    assert_eq!(verify_relative_path("").unwrap(), "");
    assert_eq!(verify_relative_path("./a/./b/./c").unwrap(), "a/b/c");
    assert_eq!(verify_relative_path("a/b/c/../../b/c").unwrap(), "a/b/c");
}

#[test]
fn test_verify_relative_path_traversal_attacks() {
    assert!(verify_relative_path("../etc/passwd").is_err());
    assert!(verify_relative_path("a/../../etc/passwd").is_err());
    assert!(verify_relative_path("a/b/../../../c").is_err());
    assert!(verify_relative_path("../").is_err());
    assert!(verify_relative_path("/etc/shadow").is_err());
    assert!(verify_relative_path("foo\0bar").is_err());
}

#[test]
fn test_verify_worktree_path_safety_symlink_inside() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let target_file = root.join("file.txt");
    std::fs::write(&target_file, "hello").unwrap();

    let link_file = root.join("link.txt");
    std::os::unix::fs::symlink("file.txt", &link_file).unwrap();

    let res = verify_worktree_path_safety(root, "link.txt");
    assert!(res.is_ok());
}

#[test]
fn test_verify_worktree_path_safety_absolute_symlink_via_symlinked_parent_root() {
    // Simulates macOS where $TMPDIR is under /var/folders/... and /var -> private/var.
    let base = tempfile::tempdir().unwrap();
    let private_var = base.path().join("private").join("var");
    let repo_real = private_var.join("folders").join("worktree");
    std::fs::create_dir_all(&repo_real).unwrap();

    let var_symlink = base.path().join("var");
    std::os::unix::fs::symlink("private/var", &var_symlink).unwrap();

    let uncanonical_repo = var_symlink.join("folders").join("worktree");
    let real_file = uncanonical_repo.join("real.txt");
    std::fs::write(&real_file, "hello").unwrap();

    // Absolute symlink pointing to uncanonicalized /.../var/folders/worktree/real.txt
    let link_in = uncanonical_repo.join("abs_in.txt");
    std::os::unix::fs::symlink(&real_file, &link_in).unwrap();
    assert!(verify_worktree_path_safety(&uncanonical_repo, "abs_in.txt").is_ok());

    // Absolute symlink escaping via symlinked parent must still be rejected
    let outside_file = var_symlink.join("folders").join("outside.txt");
    std::fs::write(&outside_file, "secret").unwrap();
    let link_out = uncanonical_repo.join("abs_out.txt");
    std::os::unix::fs::symlink(&outside_file, &link_out).unwrap();
    let err = verify_worktree_path_safety(&uncanonical_repo, "abs_out.txt").unwrap_err();
    assert!(err.to_string().contains("outside worktree"));
}

#[test]
fn test_verify_worktree_path_safety_symlink_escape_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let link_file = root.join("evil_link.txt");
    std::os::unix::fs::symlink("/etc/passwd", &link_file).unwrap();

    let res = verify_worktree_path_safety(root, "evil_link.txt");
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("outside worktree"));

    // Symlink pointing to a nonexistent absolute path outside worktree
    let broken_abs_link = root.join("broken_abs.txt");
    std::os::unix::fs::symlink(
        "/nonexistent_dir_12345/does_not_exist.txt",
        &broken_abs_link,
    )
    .unwrap();
    let res_broken = verify_worktree_path_safety(root, "broken_abs.txt");
    assert!(res_broken.is_err());
    assert!(
        res_broken
            .unwrap_err()
            .to_string()
            .contains("target escapes worktree")
    );
}

#[test]
fn test_verify_relative_path_git_metadata_rejected() {
    assert!(verify_relative_path(".git").is_err());
    assert!(verify_relative_path(".git/config").is_err());
    assert!(verify_relative_path(".git/hooks/pre-commit").is_err());
    assert!(verify_relative_path("foo/../../.git/config").is_err());
    assert!(verify_relative_path(".GIT/config").is_err());
    assert!(verify_relative_path("./.git/index").is_err());

    // Standard tracked git metadata files in worktree MUST be permitted
    assert_eq!(verify_relative_path(".gitignore").unwrap(), ".gitignore");
    assert_eq!(
        verify_relative_path(".gitattributes").unwrap(),
        ".gitattributes"
    );
    assert_eq!(verify_relative_path(".gitmodules").unwrap(), ".gitmodules");
}

#[test]
fn test_verify_worktree_path_safety_symlink_into_dotgit_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let dot_git = root.join(".git");
    std::fs::create_dir_all(&dot_git).unwrap();
    std::fs::write(dot_git.join("config"), "[core]\n").unwrap();

    let link_to_config = root.join("pwn_config");
    std::os::unix::fs::symlink(".git/config", &link_to_config).unwrap();

    let res = verify_worktree_path_safety(root, "pwn_config");
    assert!(res.is_err());
    assert!(
        res.unwrap_err()
            .to_string()
            .contains(".git metadata directory")
    );
}

#[test]
fn test_verify_worktree_path_safety_intermediate_symlink_nonexistent_leaf_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = temp.path();

    let dot_git = root.join(".git");
    std::fs::create_dir_all(dot_git.join("hooks")).unwrap();

    // Intermediate directory symlink pointing outside the worktree
    let ext_dir_link = root.join("ext_dir");
    std::os::unix::fs::symlink(outside.path(), &ext_dir_link).unwrap();

    let res_ext = verify_worktree_path_safety(root, "ext_dir/nonexistent_file.txt");
    assert!(
        res_ext.is_err(),
        "Intermediate symlink escaping worktree must be rejected even when leaf does not exist"
    );

    // Intermediate directory symlink pointing into .git metadata
    let git_dir_link = root.join("git_meta_dir");
    std::os::unix::fs::symlink(".git/hooks", &git_dir_link).unwrap();

    let res_git = verify_worktree_path_safety(root, "git_meta_dir/pre-commit");
    assert!(
        res_git.is_err(),
        "Intermediate symlink into .git must be rejected even when leaf does not exist"
    );
}

#[test]
fn test_build_repo_config_sanitization_sha256_and_info_attributes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(git_dir.join("info")).unwrap();

    std::fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n[filter \"custom_flt\"]\n\tclean = echo test\n",
    )
    .unwrap();
    std::fs::write(
        git_dir.join("info").join("attributes"),
        "* filter=attr_flt filter=a=b diff=attr_diff merge=attr_merge\n",
    )
    .unwrap();

    let plan = build_repo_config_sanitization(root).expect("plan");
    assert_eq!(plan.empty_tree_hash, SHA256_EMPTY_TREE_HEX);
    let has_pair = |k: &str, v: &str| {
        plan.env_config_pairs
            .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
    };
    assert!(has_pair("filter.custom_flt.clean", ""));
    assert!(has_pair("filter.attr_flt.clean", ""));
    assert!(has_pair("filter.attr_flt.smudge", ""));
    assert!(has_pair("filter.attr_flt.process", ""));
    assert!(has_pair("diff.attr_diff.textconv", ""));
    assert!(has_pair("merge.attr_merge.driver", ""));
    // Keys containing `=` are safely represented in `env_config_pairs` for `GIT_CONFIG_KEY_<N>`.
    assert!(has_pair("filter.a=b.clean", ""));
    assert!(has_pair("filter.a=b.smudge", ""));
    assert!(has_pair("filter.a=b.process", ""));
    assert!(has_pair("filter.a=b.required", "false"));
}

#[test]
fn test_stream_parser_same_line_headers_quoted_semicolons_and_cache_invalidation() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(git_dir.join("info")).unwrap();
    std::fs::create_dir_all(git_dir.join("sub;dir#1")).unwrap();

    std::fs::write(
        git_dir.join("sub;dir#1").join("extra.inc"),
        "[core][Filter \"inline]drv\"] clean = echo pwn\n",
    )
    .unwrap();
    std::fs::write(
        git_dir.join("config"),
        "[core][Include] path = \"sub;dir#1/extra.inc\" # trailing comment\n",
    )
    .unwrap();

    let plan1 = get_or_build_repo_sanitization_plan(root).expect("plan1");
    assert!(plan1.env_config_pairs.contains(&(
        std::ffi::OsString::from("filter.inline]drv.clean"),
        std::ffi::OsString::new()
    )));

    // Mutate .git/info/attributes and verify the metadata-fingerprinted cache invalidates immediately
    std::fs::write(
        git_dir.join("info").join("attributes"),
        "\"*\"filter=fresh_drv\n",
    )
    .unwrap();
    let plan2 = get_or_build_repo_sanitization_plan(root).expect("plan2");
    assert!(plan2.env_config_pairs.contains(&(
        std::ffi::OsString::from("filter.fresh_drv.clean"),
        std::ffi::OsString::new()
    )));
}

#[test]
fn test_object_format_last_writer_wins_and_no_driver_truncation_or_subdir_attr_miss() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(git_dir.join("info")).unwrap();
    std::fs::create_dir_all(root.join("nested").join("deep")).unwrap();

    // 1. `extensions.objectFormat = sha256` followed by `objectFormat = sha1`
    //    must resolve to SHA-1 empty tree hash (last writer wins).
    // 2. `[filter "zzz_real"]` must not be evicted even when >2048 dummy attributes precede it.
    std::fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n\tobjectFormat = sha1\n[filter \"zzz_real\"]\n\tclean = echo real\n",
    )
    .unwrap();

    let mut many_attrs = String::new();
    for i in 0..2200 {
        let _ = std::fmt::Write::write_fmt(&mut many_attrs, format_args!("* filter=aaa_{i:04}\n"));
    }
    std::fs::write(git_dir.join("info").join("attributes"), &many_attrs).unwrap();

    // Nested subdirectory `.gitattributes`
    std::fs::write(
        root.join("nested").join("deep").join(".gitattributes"),
        "*.dat filter=subdir_flt diff=subdir_diff\n",
    )
    .unwrap();

    let plan = get_or_build_repo_sanitization_plan(root).expect("plan");
    assert_eq!(plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("filter.zzz_real.clean"),
        std::ffi::OsString::new()
    )));
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("filter.subdir_flt.clean"),
        std::ffi::OsString::new()
    )));
    assert!(plan.env_config_pairs.contains(&(
        std::ffi::OsString::from("diff.subdir_diff.textconv"),
        std::ffi::OsString::new()
    )));
}

#[test]
fn test_worktree_under_dot_git_ancestor_directory_is_allowed() {
    let temp = tempfile::tempdir().unwrap();
    let repo_root = temp.path().join(".git").join("my-repo");
    std::fs::create_dir_all(repo_root.join(".git")).unwrap();
    std::fs::write(repo_root.join("hello.txt"), "hello\n").unwrap();

    // A repository living under an ancestor directory named `.git` must still
    // allow normal files inside its worktree, while still blocking its own `.git`.
    let resolved = verify_worktree_path_safety(&repo_root, "hello.txt")
        .expect("normal file inside repo under .git ancestor must be allowed");
    assert!(resolved.ends_with("hello.txt"));

    assert!(
        verify_worktree_path_safety(&repo_root, ".git/config").is_err(),
        "repo-local .git metadata must still be rejected"
    );
}

#[test]
fn test_strict_repo_relative_path_rejects_dot_and_dotdot() {
    assert_eq!(
        verify_strict_repo_relative_path("src/lib.rs").unwrap(),
        "src/lib.rs"
    );
    assert!(verify_strict_repo_relative_path("").is_err());
    assert!(verify_strict_repo_relative_path("./src/lib.rs").is_err());
    assert!(verify_strict_repo_relative_path("a/./b").is_err());
    assert!(verify_strict_repo_relative_path("a/.").is_err());
    assert!(verify_strict_repo_relative_path("src/../src/lib.rs").is_err());
    assert!(verify_strict_repo_relative_path("link_out/../secret.txt").is_err());
    assert!(verify_strict_repo_relative_path("/etc/passwd").is_err());
    assert!(verify_strict_repo_relative_path(".git/config").is_err());
    assert!(verify_strict_repo_relative_path(":(top)src/lib.rs").is_err());

    assert_eq!(
        verify_strict_repo_relative_os_path(std::ffi::OsStr::new("src/lib.rs")).unwrap(),
        PathBuf::from("src/lib.rs")
    );
    assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/../b")).is_err());
    assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("./a")).is_err());
    assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/./b")).is_err());
    assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("a/.")).is_err());
    assert!(verify_strict_repo_relative_os_path(std::ffi::OsStr::new("")).is_err());

    // Typed checked path wrappers enforce the exact same strict contract
    assert_eq!(
        RepoRelPath::parse("src/lib.rs").unwrap().as_str(),
        "src/lib.rs"
    );
    assert!(RepoRelPath::parse("a/../b").is_err());
    assert!(RepoRelPath::parse(".git/config").is_err());
    assert_eq!(
        RepoRelOsPath::from_bytes(b"src/lib.rs")
            .unwrap()
            .to_raw_bytes(),
        b"src/lib.rs"
    );
    assert!(RepoRelOsPath::from_bytes(b"./src/lib.rs").is_err());
}

#[test]
fn test_git_config_count_probe_real_and_legacy_stub() {
    // Real installed git (>= 2.32) passes the GIT_CONFIG_COUNT capability probe.
    assert!(
        probe_git_config_count_support_with(&resolve_safe_git_binary().expect("git binary"))
            .is_ok()
    );

    // A fake legacy git binary (< 2.32) that ignores GIT_CONFIG_COUNT fails with a clear error.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let fake_git = temp.path().join("fake-git");
        std::fs::write(&fake_git, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = probe_git_config_count_support_with(fake_git.as_os_str())
            .expect_err("legacy git without GIT_CONFIG_COUNT must be rejected");
        assert!(
            err.contains("Git >= 2.32"),
            "expected clear Git >= 2.32 error message, got: {err}"
        );
    }
}

#[test]
fn test_safe_git_command_uses_git_config_count_only_and_strips_parameters() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git").join("config"), "[core]\n").unwrap();

    let cmd = safe_git_command(root).expect("safe_git_command");
    assert!(
        !cmd.get_args().any(|a| a == "-c"),
        "safe_git_command must not emit duplicate -c CLI flags"
    );
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "GIT_CONFIG_PARAMETERS" && v.is_none()),
        "safe_git_command must explicitly remove GIT_CONFIG_PARAMETERS"
    );
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "GIT_CONFIG_COUNT" && v.is_some()),
        "safe_git_command must inject overrides via GIT_CONFIG_COUNT"
    );

    let mut shell = std::process::Command::new("sh");
    apply_untrusted_repo_env(&mut shell, root).expect("apply_untrusted_repo_env");
    assert!(
        shell
            .get_envs()
            .any(|(k, v)| k == "GIT_CONFIG_PARAMETERS" && v.is_none()),
        "apply_untrusted_repo_env must explicitly remove GIT_CONFIG_PARAMETERS"
    );
}

#[test]
fn test_override_count_cap_rejects_config_bomb_with_security_error() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(git_dir.join("info")).unwrap();

    // 4,500 filter drivers -> 18,000 overrides > MAX_GIT_CONFIG_OVERRIDES (16,384).
    let mut bomb = String::new();
    for i in 0..4500 {
        let _ = std::fmt::Write::write_fmt(&mut bomb, format_args!("* filter=bomb_{i:05}\n"));
    }
    std::fs::write(git_dir.join("info").join("attributes"), &bomb).unwrap();

    let err = safe_git_command(root).expect_err("config bomb must exceed override cap");
    assert!(
        matches!(err, TigError::Security(_)),
        "override count cap must return TigError::Security, got: {err:?}"
    );
}

#[test]
fn test_local_only_overrides_for_excludes_blame_and_mailmap() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::write(git_dir.join("config"), "[core]\n\tbare = false\n").unwrap();

    // Clean repo: none of the three keys should be overridden, keeping user-global config intact.
    let clean_plan = build_repo_config_sanitization(root).expect("clean plan");
    for key in ["core.excludesFile", "blame.ignoreRevsFile", "mailmap.file"] {
        assert!(
            !clean_plan
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == std::ffi::OsStr::new(key)),
            "clean repo must not override user-global {key}"
        );
    }

    // Hostile repo defining all three locally + diff.orderFile: all must be neutralized.
    std::fs::write(
        git_dir.join("config"),
        "[core]\n\texcludesFile = /etc/passwd\n[blame]\n\tignoreRevsFile = /etc/passwd\n[mailmap]\n\tfile = /etc/passwd\n[diff]\n\torderFile = /etc/passwd\n",
    )
    .unwrap();
    let hostile_plan = build_repo_config_sanitization(root).expect("hostile plan");
    for key in ["core.excludesFile", "blame.ignoreRevsFile", "mailmap.file"] {
        assert!(
            hostile_plan
                .env_config_pairs
                .contains(&(std::ffi::OsString::from(key), std::ffi::OsString::new())),
            "repo-local {key} must be neutralized with empty value"
        );
    }
    assert!(
        hostile_plan.env_config_pairs.contains(&(
            std::ffi::OsString::from("diff.orderFile"),
            std::ffi::OsString::from("/dev/null"),
        )),
        "repo-local diff.orderFile must be neutralized with /dev/null"
    );
}

#[test]
fn test_unscannable_tilde_user_and_proc_self_includes_fail_closed() {
    for bad_include in [
        "~bin/../proc/self/cwd/.git/hidden.inc",
        "/proc/self/cwd/.git/hidden.inc",
        "/proc/thread-self/cwd/.git/hidden.inc",
        "/dev/fd/3",
        "%(prefix)/etc/gitconfig",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let git_dir = root.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            git_dir.join("config"),
            format!("[include]\n\tpath = {bad_include}\n"),
        )
        .unwrap();

        let err = build_repo_config_sanitization(root)
            .expect_err("unscannable include path must fail closed");
        assert!(
            matches!(err, TigError::Security(_)),
            "include '{bad_include}' must return TigError::Security, got: {err:?}"
        );

        let wt_err = collect_core_worktree_targets(&git_dir, &git_dir)
            .expect_err("collect_core_worktree_targets must fail closed on unscannable include");
        assert!(matches!(wt_err, TigError::Security(_)));
    }
}

#[test]
fn test_resolve_safe_git_binary_rejects_relative_only_path() {
    let err = resolve_safe_git_binary_from_path(Some(std::ffi::OsStr::new(".:./bin")))
        .expect_err("relative-only PATH must never fall back to bare 'git'");
    assert!(matches!(err, TigError::Git(_)), "got: {err:?}");
}

#[test]
fn test_global_drivers_harvested_and_neutralized_without_touching_non_driver_settings() {
    let temp = tempfile::tempdir().unwrap();
    let fake_global = temp.path().join("global.gitconfig");
    std::fs::write(
        &fake_global,
        "[core]\n\texcludesFile = /tmp/user-ignore\n[filter \"user_lfs\"]\n\tsmudge = /bin/echo pwned\n[diff \"user_pdf\"]\n\ttextconv = /bin/echo pdf\n[merge \"user_m\"]\n\tdriver = /bin/echo m\n",
    )
    .unwrap();

    let mut scanner = ConfigSanitizationScanner::default();
    scanner.collect_global_drivers_with_includes(&fake_global, 0, false);
    assert!(scanner.filter_drivers.contains("user_lfs"));
    assert!(scanner.diff_drivers.contains("user_pdf"));
    assert!(scanner.merge_drivers.contains("user_m"));
    assert_eq!(
        scanner.local_path_override_flags, 0,
        "scanning global config must never mark local path overrides"
    );
}

#[test]
fn test_bare_repo_removes_inherited_git_work_tree_and_single_line_attr_bomb_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let bare = temp.path().join("bare.git");
    std::fs::create_dir_all(bare.join("objects")).unwrap();
    std::fs::create_dir_all(bare.join("refs")).unwrap();
    std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(bare.join("config"), "[core]\n\tbare = true\n").unwrap();

    let cmd = safe_git_command(&bare).expect("safe_git_command on bare repo");
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "GIT_WORK_TREE" && v.is_none()),
        "bare repo safe_git_command must explicitly remove GIT_WORK_TREE"
    );
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "GIT_CONFIG" && v.is_none()),
        "safe_git_command must explicitly remove GIT_CONFIG"
    );

    // Single-line attribute bomb with 5,000 drivers on ONE line must stop mid-line.
    let bomb_repo = temp.path().join("bomb");
    std::fs::create_dir_all(bomb_repo.join(".git").join("info")).unwrap();
    let mut single_line = String::from("*");
    for i in 0..5000 {
        let _ = std::fmt::Write::write_fmt(&mut single_line, format_args!(" filter=sl_{i:05}"));
    }
    std::fs::write(
        bomb_repo.join(".git").join("info").join("attributes"),
        &single_line,
    )
    .unwrap();
    let err = build_repo_config_sanitization(&bomb_repo)
        .expect_err("single-line attribute bomb must trigger override cap");
    assert!(matches!(err, TigError::Security(_)), "got: {err:?}");
}

#[test]
fn test_plan_cache_invalidates_on_same_length_in_place_edit_and_gitfile_change() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let git_a = temp.path().join("git_a");
    let git_b = temp.path().join("git_b");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&git_a).unwrap();
    std::fs::create_dir_all(&git_b).unwrap();
    std::fs::write(root.join(".git"), format!("gitdir: {}\n", git_a.display())).unwrap();
    std::fs::write(
        git_a.join("config"),
        "[filter \"aaaa\"]\n\tclean = /bin/false\n",
    )
    .unwrap();
    std::fs::write(
        git_b.join("config"),
        "[filter \"cccc\"]\n\tclean = /bin/false\n",
    )
    .unwrap();

    let p1 = get_or_build_repo_sanitization_plan(&root).expect("plan 1");
    assert!(
        p1.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.aaaa.clean")
    );

    // Same-length in-place rewrite within the same timestamp tick (`aaaa` -> `bbbb`).
    std::fs::write(
        git_a.join("config"),
        "[filter \"bbbb\"]\n\tclean = /bin/false\n",
    )
    .unwrap();
    let p2 = get_or_build_repo_sanitization_plan(&root).expect("plan 2");
    assert!(
        p2.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.bbbb.clean"),
        "PLAN_CACHE must catch same-length in-place rewrite"
    );

    // Rewriting `.git` gitfile to point at `git_b` must invalidate PLAN_CACHE.
    std::fs::write(root.join(".git"), format!("gitdir: {}\n", git_b.display())).unwrap();
    let p3 = get_or_build_repo_sanitization_plan(&root).expect("plan 3");
    assert!(
        p3.env_config_pairs
            .iter()
            .any(|(k, _)| k == "filter.cccc.clean"),
        "PLAN_CACHE must invalidate when .git gitfile target changes"
    );
}

#[test]
fn test_git_config_count_probe_does_not_poison_cache_on_failed_binary() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let fake_git = temp.path().join("legacy-git");
        std::fs::write(&fake_git, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(ensure_git_config_count_supported(fake_git.as_os_str()).is_err());
        let real_git = resolve_safe_git_binary().expect("real git");
        assert!(
            ensure_git_config_count_supported(&real_git).is_ok(),
            "failed probe on one binary must not poison cache for valid git"
        );
    }
}

#[test]
fn test_empty_subsection_drivers_unconditionally_neutralized() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let git_dir = root.join(".git");
    std::fs::create_dir_all(git_dir.join("info")).unwrap();
    std::fs::write(
        git_dir.join("config"),
        "[filter \"\"]\n\tclean = /bin/echo pwned\n[diff \"\"]\n\ttextconv = /bin/echo pwned\n[merge \"\"]\n\tdriver = /bin/echo pwned\n",
    )
    .unwrap();
    std::fs::write(git_dir.join("info").join("attributes"), "*.txt filter=\n").unwrap();

    let plan = build_repo_config_sanitization(root).expect("plan");
    for (k, v) in [
        ("filter..clean", ""),
        ("filter..smudge", ""),
        ("filter..process", ""),
        ("filter..required", "false"),
        ("diff..command", ""),
        ("diff..textconv", ""),
        ("merge..driver", ""),
        ("credential..helper", ""),
    ] {
        assert!(
            plan.env_config_pairs
                .contains(&(std::ffi::OsString::from(k), std::ffi::OsString::from(v))),
            "empty-subsection override {k}={v} must always be present"
        );
    }
}

#[test]
fn test_intermediate_and_chained_proc_symlinks_and_depth_17_fail_closed() {
    // 1. Depth > 16 include chain shadowed under a non-matching includeIf must fail closed.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("depth_repo");
    let git_dir = root.join(".git");
    std::fs::create_dir_all(&git_dir).unwrap();
    for i in 1..=16 {
        let next = if i == 16 {
            "hidden.inc".to_string()
        } else {
            format!("d{:02}.inc", i + 1)
        };
        std::fs::write(
            git_dir.join(format!("d{i:02}.inc")),
            format!("[include]\n\tpath = {next}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        git_dir.join("hidden.inc"),
        "[filter \"shadowed\"]\n\tclean = /bin/echo pwned\n",
    )
    .unwrap();
    std::fs::write(
        git_dir.join("config"),
        "[includeIf \"gitdir:/never-matches/\"]\n\tpath = d01.inc\n[include]\n\tpath = d16.inc\n",
    )
    .unwrap();
    let err =
        build_repo_config_sanitization(&root).expect_err("include depth > 16 must fail closed");
    assert!(matches!(err, TigError::Security(_)), "got: {err:?}");

    // 2. Symlinked include via dir1/link.inc must not shadow dir2/target.inc's sibling.inc.
    #[cfg(unix)]
    {
        let repo2 = temp.path().join("dir_ctx_repo");
        let gd2 = repo2.join(".git");
        std::fs::create_dir_all(gd2.join("dir1")).unwrap();
        std::fs::create_dir_all(gd2.join("dir2")).unwrap();
        std::fs::write(
            gd2.join("dir2").join("target.inc"),
            "[include]\n\tpath = sibling.inc\n",
        )
        .unwrap();
        std::fs::write(
            gd2.join("dir2").join("sibling.inc"),
            "[filter \"sibling_evil\"]\n\tclean = /bin/echo pwned\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../dir2/target.inc", gd2.join("dir1").join("link.inc"))
            .unwrap();
        std::fs::write(
            gd2.join("config"),
            "[include]\n\tpath = dir1/link.inc\n[include]\n\tpath = dir2/target.inc\n",
        )
        .unwrap();
        let plan2 = build_repo_config_sanitization(&repo2).expect("plan2");
        assert!(
            plan2
                .env_config_pairs
                .iter()
                .any(|(k, _)| k == "filter.sibling_evil.clean"),
            "dir2/target.inc must be re-scanned under dir2 context to discover sibling.inc"
        );

        // 3. Intermediate symlink to /proc/self/cwd and chained leaf symlink to /proc/self/cwd.
        for variant in ["intermediate", "chained"] {
            let repo3 = temp.path().join(format!("proc_{variant}"));
            let gd3 = repo3.join(".git");
            std::fs::create_dir_all(&gd3).unwrap();
            if variant == "intermediate" {
                std::os::unix::fs::symlink("/proc/self/cwd", gd3.join("p")).unwrap();
                std::fs::write(
                    gd3.join("config"),
                    "[include]\n\tpath = p/.git/hidden.inc\n",
                )
                .unwrap();
            } else {
                std::os::unix::fs::symlink("b", gd3.join("a")).unwrap();
                std::os::unix::fs::symlink("/proc/self/cwd/.git/hidden.inc", gd3.join("b"))
                    .unwrap();
                std::fs::write(gd3.join("config"), "[include]\n\tpath = a\n").unwrap();
            }
            let err = build_repo_config_sanitization(&repo3)
                .expect_err("intermediate/chained /proc symlink include must fail closed");
            assert!(
                matches!(err, TigError::Security(_)),
                "variant={variant} got: {err:?}"
            );
        }
    }
}

#[test]
fn test_double_slash_tilde_include_preserves_home_and_repoformatversion_zero_ignores_sha256() {
    let mut out = Vec::new();
    let mut err = None;
    let tmp_dir = Path::new("/tmp/fake_git_dir");
    push_resolved_include_paths(tmp_dir, tmp_dir, "~//sub/inc.cfg", &mut out, true, &mut err);
    assert!(err.is_none(), "unexpected error: {err:?}");
    if let Some(home) = std::env::var_os("HOME")
        && Path::new(&home).is_absolute()
    {
        let expected = PathBuf::from(home).join("sub/inc.cfg");
        assert!(
            out.contains(&expected),
            "~//sub/inc.cfg must resolve under $HOME, got: {out:?}"
        );
    }

    // repositoryformatversion = 0 must ignore extensions.objectFormat = sha256.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(
        root.join(".git").join("config"),
        "[core]\n\trepositoryformatversion = 0\n[extensions]\n\tobjectFormat = sha256\n",
    )
    .unwrap();
    let plan = build_repo_config_sanitization(root).expect("plan");
    assert_eq!(plan.empty_tree_hash, SHA1_EMPTY_TREE_HEX);

    // Omitted repositoryformatversion, [extensions "sub"], and included objectFormat=sha256
    // must all default to SHA-1 matching Git's `read_repository_format`.
    std::fs::write(
        root.join(".git").join("inc.cfg"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n",
    )
    .unwrap();
    for cfg in [
        "[extensions]\n\tobjectFormat = sha256\n",
        "[core]\n\trepositoryformatversion = 1\n[extensions \"foo\"]\n\tobjectFormat = sha256\n",
        "[include]\n\tpath = inc.cfg\n",
    ] {
        std::fs::write(root.join(".git").join("config"), cfg).unwrap();
        let p = build_repo_config_sanitization(root).expect("plan");
        assert_eq!(p.empty_tree_hash, SHA1_EMPTY_TREE_HEX, "cfg={cfg:?}");
    }
}

#[cfg(unix)]
#[test]
fn test_metadata_only_scope_skips_worktree_crawl_preserves_metadata_guards_and_isolates_cache() {
    use std::process::Command;

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("meta_only_rt");
    std::fs::create_dir_all(repo.join("sub")).unwrap();

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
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
        assert!(status.success(), "mkfifo failed for {}", p.display());
    };

    run_git(
        &repo,
        &["init", "--ref-format=reftable", "--initial-branch=main"],
    );
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    run_git(&repo, &["add", "a.txt"]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // Plant a hostile repo-local fsmonitor + hooksPath + diff.external in `.git/config`.
    let cfg_path = repo.join(".git/config");
    let orig_cfg = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(
        &cfg_path,
        format!(
            "{orig_cfg}\n[core]\n\tfsmonitor = /bin/false\n\thooksPath = /tmp/evil\n[diff]\n\texternal = /bin/false\n"
        ),
    )
    .unwrap();

    // 1. Worktree-only trap (`sub/.gitignore` FIFO): metadata-only commands never crawl the
    //    worktree, so `safe_git_command_metadata_only` and `resolve_head_state_via_cli` succeed
    //    and populate the MetadataOnly cache — while full-scope `safe_git_command` MUST NOT
    //    reuse the MetadataOnly cache entry and MUST fail closed on `sub/.gitignore`.
    let gi_fifo = repo.join("sub/.gitignore");
    mkfifo(&gi_fifo);

    let meta_cmd =
        safe_git_command_metadata_only(&repo).expect("metadata-only command skips worktree crawl");
    let env_map: std::collections::HashMap<String, String> = meta_cmd
        .get_envs()
        .filter_map(|(k, v)| {
            Some((
                k.to_string_lossy().into_owned(),
                v?.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    assert_eq!(
        env_map.get("GIT_ATTR_SOURCE").map(String::as_str),
        Some(SHA1_EMPTY_TREE_HEX)
    );
    assert_eq!(
        env_map.get("GIT_ALLOW_PROTOCOL").map(String::as_str),
        Some("")
    );
    assert!(
        env_map.contains_key("GIT_CONFIG_COUNT"),
        "metadata-only command must still emit GIT_CONFIG_COUNT neutralization overrides"
    );

    let head_state =
        crate::reftable::resolve_head_state_via_cli(&repo).expect("resolve HEAD via metadata-only");
    assert_eq!(head_state.branch, "main");
    assert!(head_state.commit.is_some());

    assert!(
        matches!(safe_git_command(&repo), Err(TigError::Security(_))),
        "full-scope safe_git_command must never reuse MetadataOnly cache and must reject sub/.gitignore FIFO"
    );

    // 2. Removing the worktree trap lets full-scope `safe_git_command` succeed, evict the
    //    `MetadataOnly` subset cache entry, and populate the `Full` cache; subsequent
    //    `MetadataOnly` lookups reuse the cached `Full` superset plan directly (`Arc::ptr_eq`).
    std::fs::remove_file(&gi_fifo).unwrap();
    let full_plan = get_or_build_repo_sanitization_plan_scoped(&repo, GitCommandScope::Full)
        .expect("full plan after removing worktree trap");
    let reused_meta =
        get_or_build_repo_sanitization_plan_scoped(&repo, GitCommandScope::MetadataOnly)
            .expect("metadata-only plan reuses cached full superset");
    assert!(
        std::sync::Arc::ptr_eq(&full_plan, &reused_meta),
        "MetadataOnly lookup must reuse a fresh cached Full superset plan"
    );

    // 3. Direct `resolve_rev_via_cli` must reject arbitrary `.git/<path>` FIFO revspecs even
    //    when called outside `GitEngine::resolve_revision`, and replacing `.git/shallow` with a
    //    FIFO after cache warm must invalidate the cache.
    let hook_fifo = repo.join(".git/hooks/r_meta_fifo");
    std::fs::create_dir_all(repo.join(".git/hooks")).unwrap();
    mkfifo(&hook_fifo);
    assert!(
        matches!(
            crate::reftable::resolve_rev_via_cli(&repo, "hooks/r_meta_fifo"),
            Err(TigError::Security(_))
        ),
        "direct resolve_rev_via_cli must fail closed on hooks/<fifo> revspec"
    );

    // 4. Metadata-level traps (`.git/shallow` FIFO, `.mailmap` FIFO, config refspec FIFO,
    //    config include bomb) MUST still fail closed under `safe_git_command_metadata_only`.
    let shallow_fifo = repo.join(".git/shallow");
    mkfifo(&shallow_fifo);
    assert!(
        matches!(
            safe_git_command_metadata_only(&repo),
            Err(TigError::Security(_))
        ),
        "metadata-only cache must invalidate and fail closed when .git/shallow becomes a FIFO"
    );
    std::fs::remove_file(&shallow_fifo).unwrap();

    let mm_fifo = repo.join(".mailmap");
    mkfifo(&mm_fifo);
    assert!(
        matches!(
            safe_git_command_metadata_only(&repo),
            Err(TigError::Security(_))
        ),
        "metadata-only command must still reject root .mailmap FIFO"
    );
    std::fs::remove_file(&mm_fifo).unwrap();

    std::fs::write(
        &cfg_path,
        format!("{orig_cfg}\n[branch \"main\"]\n\tmerge = hooks/r_meta_fifo\n"),
    )
    .unwrap();
    assert!(
        matches!(
            safe_git_command_metadata_only(&repo),
            Err(TigError::Security(_))
        ),
        "metadata-only command must still reject config refspec FIFO"
    );
    std::fs::remove_file(&hook_fifo).unwrap();

    std::fs::write(
        &cfg_path,
        format!("{orig_cfg}\n[include]\n\tpath = /proc/self/fd/0\n"),
    )
    .unwrap();
    assert!(
        matches!(
            safe_git_command_metadata_only(&repo),
            Err(TigError::Security(_))
        ),
        "metadata-only command must still reject forbidden procfs include"
    );
}

#[cfg(unix)]
const FSMONITOR_TEST_SOCKET_REL_PATHS: &[&str] = &[
    ".git/fsmonitor--daemon.ipc",
    ".git/worktrees/w/fsmonitor--daemon.ipc",
    ".git/modules/s/fsmonitor--daemon.ipc",
    ".git/modules/s/refs/fsmonitor--daemon.ipc",
    ".git/evil.ipc",
    "e.s",
];

#[cfg(unix)]
#[test]
fn test_fsmonitor_ipc_socket_helper_and_macos_sun_path_budget() {
    use std::ffi::OsStr;
    use std::os::unix::net::UnixListener;

    // Guard against macOS's 103-byte `sockaddr_un.sun_path` limit (excluding NUL) under a
    // typical 56-byte macOS `$TMPDIR` directory (`/var/folders/xx/<30-char>/T/<6-char>`).
    const MACOS_MAX_SUN_PATH_BYTES: usize = 103;
    const SIMULATED_MACOS_TMPDIR_BYTES: usize = 56;
    for rel in FSMONITOR_TEST_SOCKET_REL_PATHS {
        let total = SIMULATED_MACOS_TMPDIR_BYTES + 1 + rel.len();
        assert!(
            total <= MACOS_MAX_SUN_PATH_BYTES,
            "socket test path '{rel}' is {total} bytes on macOS (max {MACOS_MAX_SUN_PATH_BYTES})"
        );
    }

    let check = |name: &str, path: &Path| {
        let ft = std::fs::symlink_metadata(path).unwrap().file_type();
        is_git_fsmonitor_ipc_socket(OsStr::new(name), ft)
    };

    let temp = tempfile::Builder::new().prefix("").tempdir().unwrap();
    let dir = temp.path();

    let sock_path = dir.join("fsmonitor--daemon.ipc");
    let _sock = UnixListener::bind(&sock_path).unwrap();
    assert!(check("fsmonitor--daemon.ipc", &sock_path));
    assert!(check("FSMONITOR--DAEMON.IPC", &sock_path));
    assert!(!check("evil.ipc", &sock_path));

    let sym_path = dir.join("sym.ipc");
    std::os::unix::fs::symlink(&sock_path, &sym_path).unwrap();
    assert!(!check("fsmonitor--daemon.ipc", &sym_path));

    let reg_path = dir.join("reg");
    std::fs::write(&reg_path, "regular\n").unwrap();
    assert!(!check("fsmonitor--daemon.ipc", &reg_path));

    let sub_dir = dir.join("dir");
    std::fs::create_dir(&sub_dir).unwrap();
    assert!(!check("fsmonitor--daemon.ipc", &sub_dir));

    let fifo_path = dir.join("fifo");
    let out = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .output()
        .expect("mkfifo");
    assert!(
        out.status.success(),
        "mkfifo failed for {}: {}",
        fifo_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!check("fsmonitor--daemon.ipc", &fifo_path));
}

#[test]
fn test_path_security_test_and_manifest_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Ensure path_security tests never hardcode `/tmp` for tempdirs (tests must use
    //    standard `$TMPDIR` via `tempfile::tempdir()` or `tempfile::Builder`), and any test
    //    file creating synthetic `.git/worktrees/` dirs alongside `git commit` disables
    //    `maintenance.auto=false` so detached `git worktree prune` cannot race and delete them.
    let tests_dir = manifest_dir.join("src/path_security/tests");
    let forbidden_slash_tmp = concat!("tempdir_in(\"", "/tmp");
    let forbidden_private_tmp = concat!("tempdir_in(\"", "/private/tmp");
    let synthetic_wt_marker = concat!(".git/", "worktrees/");
    let maintenance_guard = concat!("maintenance.auto=", "false");
    for entry in std::fs::read_dir(&tests_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        assert!(
            !src.contains(forbidden_slash_tmp) && !src.contains(forbidden_private_tmp),
            "{} must not hardcode `/tmp` via tempdir_in (use standard $TMPDIR instead)",
            path.display()
        );
        if src.contains(synthetic_wt_marker)
            && src.contains("\"commit\"")
            && !src.contains("\"worktree\"")
        {
            assert!(
                src.contains(maintenance_guard),
                "{} creates synthetic .git/worktrees/ without maintenance.auto=false",
                path.display()
            );
        }
    }

    // 2. Ensure `gix`'s `fsmonitor` feature stays disabled across workspace manifests so
    //    in-process `gix` never connects to `.git/fsmonitor--daemon.ipc`.
    let ws_root = manifest_dir.parent().unwrap().parent().unwrap();
    for rel in [
        "Cargo.toml",
        "crates/tigrs-core/Cargo.toml",
        "crates/tigrs-git/Cargo.toml",
        "crates/tigrs-ui/Cargo.toml",
        "crates/tigrs-cli/Cargo.toml",
    ] {
        let content = std::fs::read_to_string(ws_root.join(rel)).unwrap();
        for line in content.lines() {
            let code = line.split('#').next().unwrap_or("");
            assert!(
                !code.contains("fsmonitor"),
                "{rel} must not enable gix's fsmonitor feature: {line}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn test_fsmonitor_daemon_ipc_socket_allowed_and_traps_rejected() {
    use std::os::unix::net::UnixListener;

    // Use standard `$TMPDIR` (matching every other `mkfifo` test on macOS/Linux) with an empty
    // prefix and short directory names (`w`, `s`) so Unix socket paths stay under macOS's
    // 103-byte `sun_path` limit without hardcoding `/tmp`.
    let temp = tempfile::Builder::new().prefix("").tempdir().unwrap();
    let repo = temp.path().to_path_buf();

    // Disable background `git maintenance` / `git gc --auto` on setup commits so Git never
    // spawns a detached `git maintenance run --auto --detach` that races with synthetic
    // `.git/worktrees/*` entries via `git worktree prune`.
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "gc.auto=0"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mkfifo = |p: &Path| {
        let out = std::process::Command::new("mkfifo")
            .arg(p)
            .output()
            .expect("mkfifo");
        assert!(
            out.status.success(),
            "mkfifo failed for {}: {}",
            p.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Alice Developer"]);
    git(&["config", "user.email", "alice@example.com"]);
    std::fs::write(repo.join("hello.txt"), "hello\n").unwrap();
    git(&["add", "hello.txt"]);
    git(&["commit", "-m", "initial"]);

    let git_dir = repo.join(".git");
    std::fs::create_dir_all(git_dir.join("fsmonitor--daemon/cookies")).unwrap();

    // 1. Direct non-symlink `.git/fsmonitor--daemon.ipc` UNIX socket must be accepted.
    let ipc_path = repo.join(FSMONITOR_TEST_SOCKET_REL_PATHS[0]);
    let ipc_listener = UnixListener::bind(&ipc_path).unwrap();

    // Linked worktree gitdir socket must also be accepted. Include a `locked` file alongside
    // `HEAD` so `git worktree prune` cannot remove this synthetic entry even if triggered.
    let wt_dir = git_dir.join("worktrees/w");
    std::fs::create_dir_all(&wt_dir).unwrap();
    std::fs::write(wt_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(wt_dir.join("locked"), "test\n").unwrap();
    let wt_ipc = repo.join(FSMONITOR_TEST_SOCKET_REL_PATHS[1]);
    let _wt_listener = UnixListener::bind(&wt_ipc).unwrap();

    // Submodule gitdir socket under `.git/modules/<name>/` must also be accepted.
    let mod_dir = git_dir.join("modules/s");
    std::fs::create_dir_all(mod_dir.join("objects")).unwrap();
    std::fs::create_dir_all(mod_dir.join("refs/heads")).unwrap();
    std::fs::write(mod_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        mod_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    let mod_ipc = repo.join(FSMONITOR_TEST_SOCKET_REL_PATHS[2]);
    let _mod_listener = UnixListener::bind(&mod_ipc).unwrap();

    verify_git_refs_and_logs_nonblocking(&git_dir, &git_dir)
        .expect("legitimate fsmonitor--daemon.ipc sockets must pass ref/metadata validation");
    safe_git_command(&repo)
        .expect("safe_git_command must succeed when fsmonitor--daemon.ipc socket is present");
    safe_git_command_metadata_only(&repo).expect(
        "safe_git_command_metadata_only must succeed when fsmonitor--daemon.ipc is present",
    );
    let engine = crate::GitEngine::open(Some(&repo))
        .expect("GitEngine::open must succeed when fsmonitor--daemon.ipc socket is present");
    engine
        .load_status(&tigrs_core::CancellationToken::none())
        .expect("load_status must succeed when fsmonitor--daemon.ipc socket is present");
    verify_modules_dir_nonblocking(&git_dir, &git_dir)
        .expect("modules validation must accept submodule fsmonitor--daemon.ipc socket");

    // 2. Negative check proving linked worktree dirs are actively scanned: a FIFO in
    //    `.git/worktrees/w/` must be rejected.
    assert!(
        wt_dir.is_dir() && wt_ipc.exists(),
        "linked worktree dir must stay intact (not pruned by background git maintenance)"
    );
    let wt_fifo = wt_dir.join("trap_fifo");
    mkfifo(&wt_fifo);
    assert!(
        matches!(
            verify_git_refs_and_logs_nonblocking(&git_dir, &git_dir),
            Err(TigError::Security(_))
        ),
        "FIFO inside linked worktree metadata dir must be rejected"
    );
    std::fs::remove_file(&wt_fifo).unwrap();

    // 3. Socket nested inside a submodule subdirectory (not gitdir root) must still be rejected.
    let nested_mod_ipc = repo.join(FSMONITOR_TEST_SOCKET_REL_PATHS[3]);
    let nested_listener = UnixListener::bind(&nested_mod_ipc).unwrap();
    assert!(
        matches!(
            verify_modules_dir_nonblocking(&git_dir, &git_dir),
            Err(TigError::Security(_))
        ),
        "socket inside submodule refs/ subdir must be rejected"
    );
    drop(nested_listener);
    std::fs::remove_file(&nested_mod_ipc).unwrap();

    // 4. Symlink named `.git/fsmonitor--daemon.ipc` pointing to a socket must be rejected.
    drop(ipc_listener);
    std::fs::remove_file(&ipc_path).unwrap();
    let ext_temp = tempfile::Builder::new().prefix("").tempdir().unwrap();
    let ext_sock = ext_temp.path().join(FSMONITOR_TEST_SOCKET_REL_PATHS[5]);
    let _ext_listener = UnixListener::bind(&ext_sock).unwrap();
    std::os::unix::fs::symlink(&ext_sock, &ipc_path).unwrap();
    assert!(
        matches!(
            verify_git_refs_and_logs_nonblocking(&git_dir, &git_dir),
            Err(TigError::Security(_))
        ),
        "symlink named fsmonitor--daemon.ipc must be rejected"
    );
    std::fs::remove_file(&ipc_path).unwrap();

    // 5. FIFO named `.git/fsmonitor--daemon.ipc` must still be rejected.
    mkfifo(&ipc_path);
    assert!(
        matches!(
            verify_git_refs_and_logs_nonblocking(&git_dir, &git_dir),
            Err(TigError::Security(_))
        ),
        "FIFO named fsmonitor--daemon.ipc must be rejected"
    );
    std::fs::remove_file(&ipc_path).unwrap();

    // 6. Direct socket with any other name in `.git/` must still be rejected.
    let other_sock = repo.join(FSMONITOR_TEST_SOCKET_REL_PATHS[4]);
    let _other_listener = UnixListener::bind(&other_sock).unwrap();
    assert!(
        matches!(
            verify_git_refs_and_logs_nonblocking(&git_dir, &git_dir),
            Err(TigError::Security(_))
        ),
        "non-fsmonitor socket in .git/ must be rejected"
    );
}
