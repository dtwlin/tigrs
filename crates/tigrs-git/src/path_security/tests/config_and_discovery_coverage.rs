// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Coverage tests for `path_security::config_scanner`, `path_security::git_discovery`,
//! `path_security::paths`, and `path_security::io_helpers`: target caps, `safe.directory`
//! resets, global include driver harvesting, bare/magic-path discovery parity, relative/parent
//! path guards, and bounded/regular metadata I/O checks.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use tigrs_core::error::TigError;

use super::super::{
    config_scanner::{ConfigSanitizationScanner, ConfigStreamMode},
    git_discovery::{
        ResolvedCommonDir, discover_git_metadata_dirs_with_watched_inner,
        dot_git_satisfies_gix_discover, git_install_prefixes, is_valid_git_dir, resolve_commondir,
        resolve_gitfile, verify_config_includes_nonblocking,
    },
    io_helpers::{
        ConfigReadOutcome, MAX_CONFIG_FILE_BYTES, read_bounded_regular_file,
        read_raw_bytes_checked, verify_regular_git_metadata_file,
    },
    paths::{
        verify_relative_os_path, verify_strict_repo_relative_os_path,
        verify_within_worktree_and_not_git, verify_worktree_os_path_safety,
        verify_worktree_parent_os_path_safety,
    },
};

#[cfg(unix)]
fn mkfifo(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir fifo parent");
    }
    if path.symlink_metadata().is_ok() {
        fs::remove_file(path).expect("remove existing path before mkfifo");
    }
    let status = std::process::Command::new("mkfifo")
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

#[test]
fn test_config_scanner_caps_safe_directory_and_global_includes() {
    let temp = TempDir::new().expect("tempdir");
    let gd = temp.path().join("gd");
    let wt = temp.path().join("wt");
    fs::create_dir_all(&gd).expect("mkdir gd");
    fs::create_dir_all(&wt).expect("mkdir wt");

    // 1. `record_config_ref_target`: duplicate ignored, 4_096 ok, 4_097 err.
    let mut s_ref = ConfigSanitizationScanner::default();
    s_ref.record_config_ref_target("refs/heads/dup".to_string());
    s_ref.record_config_ref_target("refs/heads/dup".to_string());
    assert_eq!(s_ref.config_ref_targets.len(), 1);
    for idx in 1..4_096usize {
        s_ref.record_config_ref_target(format!("refs/heads/b{idx}"));
    }
    assert_eq!(s_ref.security_error, None);
    s_ref.record_config_ref_target("refs/heads/overflow".to_string());
    assert!(
        s_ref
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("4096"))
    );

    // 2. `record_core_worktree_target`: magic path, 256 ok, 257 err.
    #[cfg(unix)]
    {
        let mut s_cw_magic = ConfigSanitizationScanner::default();
        s_cw_magic.record_core_worktree_target(&wt, "/dev/stdin");
        assert!(
            s_cw_magic
                .security_error
                .as_deref()
                .is_some_and(|m| m.contains("forbidden procfs/fd path"))
        );
    }
    let mut core_wt_scanner = ConfigSanitizationScanner::default();
    for idx in 0..256usize {
        core_wt_scanner.record_core_worktree_target(&wt, &format!("wt_{idx}"));
    }
    assert_eq!(core_wt_scanner.security_error, None);
    core_wt_scanner.record_core_worktree_target(&wt, "wt_overflow");
    assert!(
        core_wt_scanner
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("256"))
    );

    // 3. `record_nested_worktree_target`: `wt != gd`, absolute, magic, > 1_024 err.
    let mut nested_wt_scanner = ConfigSanitizationScanner::default();
    nested_wt_scanner.record_nested_worktree_target(&gd, &wt, "rel_wt");
    assert_eq!(nested_wt_scanner.total_nested_worktree_targets, 2);
    let abs_wt = temp.path().join("abs_wt");
    nested_wt_scanner.record_nested_worktree_target(&gd, &wt, abs_wt.to_str().expect("utf8"));
    assert_eq!(nested_wt_scanner.total_nested_worktree_targets, 3);
    assert_eq!(nested_wt_scanner.security_error, None);
    #[cfg(unix)]
    {
        let mut s_nw_magic = ConfigSanitizationScanner::default();
        s_nw_magic.record_nested_worktree_target(&gd, &gd, "/dev/stdin");
        assert!(s_nw_magic.security_error.is_some());
    }
    let mut s_nw_cap = ConfigSanitizationScanner::default();
    for idx in 0..1_024usize {
        s_nw_cap.record_nested_worktree_target(&gd, &gd, &format!("n{idx}"));
    }
    assert_eq!(s_nw_cap.security_error, None);
    s_nw_cap.record_nested_worktree_target(&gd, &gd, "n_overflow");
    assert!(
        s_nw_cap
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("1024"))
    );

    // 4. `record_submodule_gitdir_target`: nested 257 rel err, magic, non-nested 1_025 abs err.
    let mut s_sg_rel = ConfigSanitizationScanner::default();
    for idx in 0..256usize {
        s_sg_rel.record_submodule_gitdir_target(&gd, &gd, &format!("s{idx}"), true);
    }
    assert_eq!(s_sg_rel.security_error, None);
    s_sg_rel.record_submodule_gitdir_target(&gd, &gd, "s_overflow", true);
    assert!(
        s_sg_rel
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("256"))
    );
    #[cfg(unix)]
    {
        let mut s_sg_magic = ConfigSanitizationScanner::default();
        s_sg_magic.record_submodule_gitdir_target(&gd, &gd, "/dev/stdin", false);
        assert!(s_sg_magic.security_error.is_some());
    }
    let mut s_sg_abs = ConfigSanitizationScanner::default();
    for idx in 0..1_024usize {
        let p = temp.path().join(format!("abs_sg_{idx}"));
        s_sg_abs.record_submodule_gitdir_target(&gd, &gd, p.to_str().expect("utf8"), false);
    }
    assert_eq!(s_sg_abs.security_error, None);
    let p_over = temp.path().join("abs_sg_over");
    s_sg_abs.record_submodule_gitdir_target(&gd, &gd, p_over.to_str().expect("utf8"), false);
    assert!(
        s_sg_abs
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("1024"))
    );

    // 5. `scan_git_config_stream`: unclosed quotes and `GlobalOrSystem` `[safe] directory`.
    let mut s_hdr_q = ConfigSanitizationScanner::default();
    let _ = s_hdr_q.scan_git_config_stream(
        &gd,
        &wt,
        &gd,
        "[remote \"unclosed\n",
        &mut Vec::new(),
        0,
        ConfigStreamMode::RepoLocal {
            is_nested_submodule: false,
        },
        false,
        false,
    );
    assert!(
        s_hdr_q
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("section header contains unclosed quote"))
    );

    let mut s_gm_q = ConfigSanitizationScanner::default();
    let _ = s_gm_q.scan_git_config_stream(
        &gd,
        &wt,
        &gd,
        "[submodule \"x\"]\n\tpath = \"nope\n",
        &mut Vec::new(),
        0,
        ConfigStreamMode::GitmodulesOnly,
        false,
        false,
    );
    assert!(
        s_gm_q
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("unclosed quote"))
    );

    let mut safe_cfg = String::from(
        "[safe]\n\tdirectory = /srv/before\n\tdirectory = \"\"\n\tdirectory = \"/srv/a\\nb\"\n",
    );
    for idx in 0..260usize {
        let _ = writeln!(safe_cfg, "\tdirectory = /srv/dir_{idx}");
    }
    let mut s_safe = ConfigSanitizationScanner::default();
    let _ = s_safe.scan_git_config_stream(
        &gd,
        &wt,
        &gd,
        &safe_cfg,
        &mut Vec::new(),
        0,
        ConfigStreamMode::GlobalOrSystem,
        false,
        false,
    );
    assert_eq!(s_safe.security_error, None);
    assert_eq!(s_safe.user_safe_directories.len(), 256);
    assert_eq!(s_safe.user_safe_directories[0], "/srv/dir_0");
    assert!(
        !s_safe
            .user_safe_directories
            .iter()
            .any(|d| d == "/srv/before")
    );
    assert!(
        !s_safe
            .user_safe_directories
            .iter()
            .any(|d| d.contains('\n'))
    );

    // `in_include_if = true` ignores `safe.directory`.
    let mut s_safe_if = ConfigSanitizationScanner::default();
    let _ = s_safe_if.scan_git_config_stream(
        &gd,
        &wt,
        &gd,
        "[safe]\n\tdirectory = /srv/cond\n",
        &mut Vec::new(),
        0,
        ConfigStreamMode::GlobalOrSystem,
        false,
        true,
    );
    assert!(s_safe_if.user_safe_directories.is_empty());

    // 6. `collect_global_drivers_with_includes` and `collect_config_with_includes` depth guard.
    let g_dir = temp.path().join("global_cfg");
    fs::create_dir_all(&g_dir).expect("mkdir global_cfg");
    fs::write(
        g_dir.join("inc.cfg"),
        "[filter \"gfilt\"]\n\tclean = true\n[safe]\n\tdirectory = /srv/uncond\n",
    )
    .expect("write inc.cfg");
    fs::write(
        g_dir.join("inc_if.cfg"),
        "[diff \"gdiff\"]\n\tcommand = true\n[safe]\n\tdirectory = /srv/cond_ignored\n",
    )
    .expect("write inc_if.cfg");
    let root_g = g_dir.join("gitconfig");
    fs::write(
        &root_g,
        "[include]\n\tpath = inc.cfg\n[includeIf \"gitdir:/srv/\"]\n\tpath = inc_if.cfg\n",
    )
    .expect("write gitconfig");

    let mut s_glob = ConfigSanitizationScanner::default();
    s_glob.collect_global_drivers_with_includes(&root_g, 17, false);
    s_glob.collect_global_drivers_with_includes(Path::new("/dev/null"), 0, false);
    s_glob.collect_global_drivers_with_includes(Path::new(""), 0, false);
    assert!(s_glob.filter_drivers.is_empty());

    s_glob.collect_global_drivers_with_includes(&root_g, 0, false);
    assert!(s_glob.filter_drivers.contains("gfilt"));
    assert!(s_glob.diff_drivers.contains("gdiff"));
    assert_eq!(
        s_glob.user_safe_directories,
        vec!["/srv/uncond".to_string()]
    );

    let mut s_loc = ConfigSanitizationScanner::default();
    let _ =
        s_loc.collect_config_with_includes(&gd, &wt, &gd.join("config"), 17, true, false, false);
    assert!(
        s_loc
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("include depth (16)"))
    );
}

#[test]
fn test_git_discovery_magic_paths_dot_git_parity_and_prefixes() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `git_install_prefixes` does not panic and returns deduplicated paths.
    let prefixes = git_install_prefixes();
    let unique: BTreeSet<&PathBuf> = prefixes.iter().collect();
    assert_eq!(prefixes.len(), unique.len());

    // 2. `discover_git_metadata_dirs_with_watched_inner` bare-repo layout checks.
    let plain = temp.path().join("plain_head");
    fs::create_dir_all(&plain).expect("mkdir plain");
    fs::write(plain.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    fs::write(plain.join("config"), "[core]\n\tbare = true\n").expect("write config");
    let canon_plain = plain.canonicalize().expect("canon plain");
    let mut err_plain = None;
    let meta_plain = discover_git_metadata_dirs_with_watched_inner(&plain, false, &mut err_plain);
    assert_eq!(err_plain, None);
    assert!(!meta_plain.dirs.contains(&canon_plain));

    let bare_rt = temp.path().join("bare_rt");
    fs::create_dir_all(bare_rt.join("objects")).expect("mkdir objects");
    fs::create_dir_all(bare_rt.join("reftable")).expect("mkdir reftable");
    fs::write(bare_rt.join("HEAD"), "ref: refs/heads/.invalid\n").expect("write HEAD");
    let canon_bare = bare_rt.canonicalize().expect("canon bare_rt");
    let mut err_bare = None;
    let meta_bare = discover_git_metadata_dirs_with_watched_inner(&bare_rt, false, &mut err_bare);
    assert_eq!(err_bare, None);
    assert!(meta_bare.dirs.contains(&canon_bare));

    // 3. Valid `is_valid_git_dir`, missing `dot_git_satisfies_gix_discover`, `resolve_gitfile`, `resolve_commondir`.
    let valid_gd = temp.path().join("valid_gd");
    fs::create_dir_all(valid_gd.join("objects")).expect("mkdir objects");
    fs::create_dir_all(valid_gd.join("refs")).expect("mkdir refs");
    fs::write(valid_gd.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let empty_common = ResolvedCommonDir {
        authoritative: None,
        scan_dirs: Vec::new(),
    };
    let mut err_v = None;
    assert!(is_valid_git_dir(
        &valid_gd,
        &empty_common,
        &mut err_v,
        &mut Vec::new(),
        &mut Vec::new(),
    ));
    assert_eq!(err_v, None);
    assert!(!dot_git_satisfies_gix_discover(
        &temp.path().join("nonexistent_dot_git"),
        &[],
        &mut err_v,
    ));
    assert!(
        resolve_gitfile(
            &temp.path().join("missing_gitfile"),
            temp.path(),
            &mut err_v,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .authoritative
        .is_none()
    );
    assert!(
        resolve_commondir(&valid_gd, &mut err_v, &mut Vec::new(), &mut Vec::new())
            .authoritative
            .is_none()
    );

    // 4. `verify_config_includes_nonblocking`: depth 17 and NUL byte.
    let cfg_dir = temp.path().join("cfg_dir");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg_dir");
    let nul_cfg = cfg_dir.join("nul.cfg");
    fs::write(&nul_cfg, b"[core]\n\tx = a\0b\n").expect("write nul.cfg");
    assert!(
        verify_config_includes_nonblocking(
            &cfg_dir,
            &nul_cfg,
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
            &mut BTreeMap::new(),
            &mut 0usize,
            17,
        )
        .is_err_and(|m| m.contains("depth/count"))
    );
    assert!(
        verify_config_includes_nonblocking(
            &cfg_dir,
            &nul_cfg,
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
            &mut BTreeMap::new(),
            &mut 0usize,
            0,
        )
        .is_err_and(|m| m.contains("NUL byte"))
    );

    // 5. Unix magic-path and FIFO checks.
    #[cfg(unix)]
    {
        // Bare `commondir` + FIFO `gitdir`.
        let bare_fifo = temp.path().join("bare_fifo");
        fs::create_dir_all(&bare_fifo).expect("mkdir bare_fifo");
        fs::write(bare_fifo.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        fs::write(bare_fifo.join("commondir"), ".\n").expect("write commondir");
        mkfifo(&bare_fifo.join("gitdir"));
        let mut sec_err = None;
        let _ = discover_git_metadata_dirs_with_watched_inner(&bare_fifo, false, &mut sec_err);
        assert!(sec_err.is_some());

        // Bare `HEAD -> /dev/stdin`.
        let bare_magic = temp.path().join("bare_magic");
        fs::create_dir_all(&bare_magic).expect("mkdir bare_magic");
        symlink(Path::new("/dev/stdin"), &bare_magic.join("HEAD"));
        sec_err = None;
        let _ = discover_git_metadata_dirs_with_watched_inner(&bare_magic, false, &mut sec_err);
        assert!(sec_err.is_some());

        // `is_valid_git_dir` with `HEAD -> /dev/stdin` and `objects -> /dev/stdin`.
        let bad_head = temp.path().join("bad_head_gd");
        fs::create_dir_all(&bad_head).expect("mkdir bad_head");
        symlink(Path::new("/dev/stdin"), &bad_head.join("HEAD"));
        sec_err = None;
        assert!(!is_valid_git_dir(
            &bad_head,
            &empty_common,
            &mut sec_err,
            &mut Vec::new(),
            &mut Vec::new(),
        ));
        assert!(sec_err.is_some());

        let bad_obj = temp.path().join("bad_obj_gd");
        fs::create_dir_all(&bad_obj).expect("mkdir bad_obj");
        fs::write(bad_obj.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        symlink(Path::new("/dev/stdin"), &bad_obj.join("objects"));
        sec_err = None;
        assert!(!is_valid_git_dir(
            &bad_obj,
            &empty_common,
            &mut sec_err,
            &mut Vec::new(),
            &mut Vec::new(),
        ));
        assert!(sec_err.is_some());

        // `dot_git_satisfies_gix_discover`: `/dev/stdin`, FIFO gitfile, FIFO `refs/HEAD`.
        sec_err = None;
        assert!(!dot_git_satisfies_gix_discover(
            Path::new("/dev/stdin"),
            &[],
            &mut sec_err,
        ));
        assert!(sec_err.is_some());

        let gf_fifo = temp.path().join("dot_git_fifo");
        mkfifo(&gf_fifo);
        sec_err = None;
        assert!(!dot_git_satisfies_gix_discover(&gf_fifo, &[], &mut sec_err));
        assert!(sec_err.is_some());

        let rh_gd = temp.path().join("refs_head_fifo_gd");
        fs::create_dir_all(rh_gd.join("refs")).expect("mkdir refs");
        fs::write(rh_gd.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        mkfifo(&rh_gd.join("refs/HEAD"));
        sec_err = None;
        assert!(!dot_git_satisfies_gix_discover(
            &rh_gd,
            std::slice::from_ref(&rh_gd),
            &mut sec_err,
        ));
        assert!(sec_err.is_some());

        // `verify_config_includes_nonblocking` symlink to `/dev/stdin`.
        let magic_cfg = cfg_dir.join("magic.cfg");
        symlink(Path::new("/dev/stdin"), &magic_cfg);
        assert!(
            verify_config_includes_nonblocking(
                &cfg_dir,
                &magic_cfg,
                &mut BTreeSet::new(),
                &mut BTreeMap::new(),
                &mut BTreeMap::new(),
                &mut 0usize,
                0,
            )
            .is_err_and(|m| m.contains("forbidden procfs/fd path"))
        );

        // `resolve_gitfile` and `resolve_commondir` trimmed magic path `"/dev/stdin \n"`, FIFO `commondir`.
        let gf_trim = temp.path().join("gitfile_trim_magic");
        fs::write(&gf_trim, b"gitdir: /dev/stdin \n").expect("write trimmed gitfile");
        sec_err = None;
        let _ = resolve_gitfile(
            &gf_trim,
            temp.path(),
            &mut sec_err,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(
            sec_err
                .as_deref()
                .is_some_and(|m| m.contains("forbidden procfs/fd path"))
        );

        let cd_trim = temp.path().join("cd_trim_magic");
        fs::create_dir_all(&cd_trim).expect("mkdir cd_trim");
        fs::write(cd_trim.join("commondir"), b"/dev/stdin \n").expect("write trimmed commondir");
        sec_err = None;
        let _ = resolve_commondir(&cd_trim, &mut sec_err, &mut Vec::new(), &mut Vec::new());
        assert!(
            sec_err
                .as_deref()
                .is_some_and(|m| m.contains("forbidden procfs/fd path"))
        );

        let cd_fifo = temp.path().join("cd_fifo");
        fs::create_dir_all(&cd_fifo).expect("mkdir cd_fifo");
        mkfifo(&cd_fifo.join("commondir"));
        sec_err = None;
        let _ = resolve_commondir(&cd_fifo, &mut sec_err, &mut Vec::new(), &mut Vec::new());
        assert!(sec_err.is_some());
    }
}

#[test]
fn test_paths_and_io_helpers_remaining_guards() {
    let temp = TempDir::new().expect("tempdir");
    let wt = temp.path().join("wt");
    let outside = temp.path().join("outside");
    fs::create_dir_all(wt.join("sub")).expect("mkdir wt/sub");
    fs::create_dir_all(wt.join(".git")).expect("mkdir wt/.git");
    fs::create_dir_all(&outside).expect("mkdir outside");
    let canon_wt = wt.canonicalize().expect("canon wt");
    let dot_git = canon_wt.join(".git");

    // 1. `paths.rs` guards.
    for bad in [".", "..", "a/./b", "a/../b"] {
        assert!(matches!(
            verify_relative_os_path(OsStr::new(bad)),
            Err(TigError::Security(_))
        ));
        assert!(matches!(
            verify_strict_repo_relative_os_path(OsStr::new(bad)),
            Err(TigError::Security(_))
        ));
    }
    assert!(matches!(
        verify_strict_repo_relative_os_path(OsStr::new("")),
        Err(TigError::Security(_))
    ));
    assert!(matches!(
        verify_worktree_parent_os_path_safety(&wt, OsStr::new("")),
        Err(TigError::Security(_))
    ));
    assert_eq!(
        verify_worktree_parent_os_path_safety(&wt, OsStr::new("sub/file.txt"))
            .expect("nested parent ok"),
        canon_wt.join("sub/file.txt")
    );
    assert!(matches!(
        verify_within_worktree_and_not_git(
            &canon_wt.join("sub/.git/hooks"),
            &canon_wt,
            &dot_git,
            "sub/.git/hooks",
        ),
        Err(TigError::Security(_))
    ));
    verify_worktree_os_path_safety(&wt, OsStr::new("sub/file.txt")).expect("normal file ok");

    #[cfg(unix)]
    {
        symlink(&outside.join("secret"), &wt.join("leaf_escape"));
        verify_worktree_parent_os_path_safety(&wt, OsStr::new("leaf_escape"))
            .expect("leaf escaping symlink allowed for parent check");

        symlink(&outside, &wt.join("dir_escape"));
        assert!(matches!(
            verify_worktree_parent_os_path_safety(&wt, OsStr::new("dir_escape/file.txt")),
            Err(TigError::Security(_))
        ));

        symlink(&wt.join(".git/config"), &wt.join("git_link"));
        assert!(matches!(
            verify_worktree_os_path_safety(&wt, OsStr::new("git_link")),
            Err(TigError::Security(_))
        ));
    }

    // 2. `io_helpers.rs` guards.
    let small = temp.path().join("small.txt");
    fs::write(&small, "1234567890").expect("write small");
    verify_regular_git_metadata_file(&small, Some(10)).expect("exact limit ok");
    assert!(
        verify_regular_git_metadata_file(&small, Some(9))
            .is_err_and(|m| m.contains("exceeds maximum safe size"))
    );
    let bounded_err = read_bounded_regular_file(&small, 9).expect_err("over bounded limit");
    assert_eq!(bounded_err.kind(), ErrorKind::InvalidData);

    let sparse_big = temp.path().join("sparse_big.cfg");
    let f = File::create(&sparse_big).expect("create sparse file");
    f.set_len(MAX_CONFIG_FILE_BYTES + 1)
        .expect("set sparse length");
    drop(f);
    assert!(matches!(
        read_raw_bytes_checked(&sparse_big),
        ConfigReadOutcome::SecurityViolation(ref m) if m.contains("exceeds maximum safe size")
    ));

    #[cfg(unix)]
    {
        let fifo = temp.path().join("meta_fifo");
        mkfifo(&fifo);
        let sym_fifo = temp.path().join("sym_meta_fifo");
        symlink(&fifo, &sym_fifo);
        assert!(verify_regular_git_metadata_file(&sym_fifo, None).is_err());
        assert!(matches!(
            read_raw_bytes_checked(&sym_fifo),
            ConfigReadOutcome::SecurityViolation(_)
        ));
    }
}
