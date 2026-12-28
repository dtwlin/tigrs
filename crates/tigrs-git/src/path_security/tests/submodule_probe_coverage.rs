// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Coverage tests for `path_security::submodule_probe`: partial-clone config detection,
//! `.gitmodules` and nested gitdir resolution, locked probe command construction and execution,
//! `.git/modules` traversal (including `lfs/` and `refs/`), active metadata validation,
//! memoized ODB gitlink collection, and locked `git` index/`HEAD` probing.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

use super::super::{
    config_scanner::{ConfigSanitizationScanner, ScannedConfigFile},
    refs_and_objects::verify_objects_and_alternates_nonblocking,
    tree_dag::{MAX_TREE_DAG_DEPTH, MAX_TREE_DAG_UNIQUE_PAIRS, open_hardened_fallback_odb},
};

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::time::{Duration, Instant};
#[cfg(unix)]
use tigrs_core::error::TigError;

#[cfg(unix)]
use super::super::{MAX_GIT_CONFIG_OVERRIDES, command::resolve_safe_git_binary};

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
    fs::write(dir.join("a.txt"), "hello\n").expect("write a.txt");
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

fn make_scanned_cfg(
    raw: &[u8],
    allow_repo_format: bool,
    is_nested_submodule: bool,
) -> ScannedConfigFile {
    ScannedConfigFile {
        worktree_base_dir: PathBuf::from("."),
        file: gix::config::File::try_from(gix::bstr::BStr::new(raw)).expect("parse cfg"),
        allow_repo_format,
        in_include_if: false,
        is_nested_submodule,
    }
}

fn sha1_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(20)
}

fn sha256_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

#[test]
fn test_has_partial_clone_and_gitmodules_and_nested_gitdirs() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `has_partial_clone_config` truth table.
    let cases: &[(&[u8], bool, bool, bool)] = &[
        (
            b"[remote \"origin\"]\n\tpromisor = true\n",
            false,
            false,
            true,
        ),
        (b"[remote \"origin\"]\n\tpromisor = 1\n", false, false, true),
        (
            b"[remote \"origin\"]\n\tpromisor = YES\n",
            false,
            false,
            true,
        ),
        (
            b"[remote \"origin\"]\n\tpromisor = On\n",
            false,
            false,
            true,
        ),
        (
            b"[remote \"origin\"]\n\tpromisor = false\n",
            false,
            false,
            false,
        ),
        (
            b"[remote \"origin\"]\n\tpartialCloneFilter = blob:none\n",
            false,
            false,
            true,
        ),
        (
            b"[remote \"origin\"]\n\tpromisor = true\n",
            false,
            true,
            false,
        ),
        (
            b"[extensions]\n\tpartialClone = origin\n",
            false,
            false,
            false,
        ),
        (
            b"[extensions]\n\tpartialClone = origin\n",
            true,
            false,
            true,
        ),
        (b"[extensions]\n\tpartialClone =   \n", true, false, false),
    ];
    for &(raw, allow_fmt, is_nested, expected) in cases {
        let mut scanner = ConfigSanitizationScanner::default();
        scanner
            .config_files
            .push(make_scanned_cfg(raw, allow_fmt, is_nested));
        assert_eq!(
            scanner.has_partial_clone_config(),
            expected,
            "cfg={}",
            String::from_utf8_lossy(raw)
        );
    }

    // 2. `scan_gitmodules_bytes`: NUL, unclosed quote, valid subsection, pre-existing error.
    let mut s_nul = ConfigSanitizationScanner::default();
    s_nul.scan_gitmodules_bytes(b"[submodule \"lib\0\"]\n", ".gitmodules");
    assert!(
        s_nul
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("NUL byte"))
    );

    let mut s_quote = ConfigSanitizationScanner::default();
    s_quote.scan_gitmodules_bytes(b"[submodule \"lib\"]\n\tpath = \"unclosed\n", ".gitmodules");
    assert!(
        s_quote
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("unclosed quote"))
    );

    let mut s_ok = ConfigSanitizationScanner::default();
    s_ok.scan_gitmodules_bytes(
        b"[submodule \"lib\"]\n\tpath = libs/lib\n\turl = https://example.com/lib.git\n",
        ".gitmodules",
    );
    assert!(s_ok.security_error.is_none());
    assert!(s_ok.submodule_names.contains("lib"));

    let mut s_err = ConfigSanitizationScanner {
        security_error: Some("already failed".to_string()),
        ..Default::default()
    };
    s_err.scan_gitmodules_bytes(b"[submodule \"ignored\"]\n", ".gitmodules");
    assert!(!s_err.submodule_names.contains("ignored"));
    assert_eq!(s_err.security_error.as_deref(), Some("already failed"));

    // 3. `scan_gitmodules_file`: missing and FIFO.
    let mut s_file = ConfigSanitizationScanner::default();
    s_file.scan_gitmodules_file(&temp.path().join("missing_gitmodules"));
    assert!(s_file.security_error.is_none());
    #[cfg(unix)]
    {
        let gm_fifo = temp.path().join("gm_fifo");
        mkfifo(&gm_fifo);
        s_file.scan_gitmodules_file(&gm_fifo);
        assert!(s_file.security_error.is_some());
    }

    // 4. `resolve_nested_submodule_gitdirs_for_wt`: valid, magic, and > 1_024 cap.
    let canon = temp.path().join("gd");
    let common_canon = temp.path().join("cd");
    let wt = temp.path().join("wt");
    fs::create_dir_all(&wt).expect("mkdir wt");

    let mut s_rel = ConfigSanitizationScanner::default();
    s_rel
        .nested_submodule_gitdir_rels
        .entry(canon.clone())
        .or_default()
        .insert(PathBuf::from("mods/a"));
    s_rel
        .nested_submodule_gitdir_rels
        .entry(common_canon.clone())
        .or_default()
        .insert(PathBuf::from("mods/b"));
    s_rel.resolve_nested_submodule_gitdirs_for_wt(&canon, &common_canon, &wt);
    assert!(s_rel.security_error.is_none());
    assert_eq!(s_rel.submodule_gitdir_targets.len(), 2);

    #[cfg(unix)]
    {
        let mut s_magic = ConfigSanitizationScanner::default();
        s_magic
            .nested_submodule_gitdir_rels
            .entry(canon.clone())
            .or_default()
            .insert(PathBuf::from("/dev/stdin"));
        s_magic.resolve_nested_submodule_gitdirs_for_wt(&canon, &canon, &wt);
        assert!(
            s_magic
                .security_error
                .as_deref()
                .is_some_and(|m| m.contains("forbidden procfs/fd path"))
        );
    }

    let mut s_cap = ConfigSanitizationScanner::default();
    let rels = s_cap
        .nested_submodule_gitdir_rels
        .entry(canon.clone())
        .or_default();
    for idx in 0..1_025usize {
        rels.insert(PathBuf::from(format!("m_{idx:04}")));
    }
    s_cap.resolve_nested_submodule_gitdirs_for_wt(&canon, &canon, &wt);
    assert!(
        s_cap
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("1024"))
    );

    // 5. `scan_nested_git_entry` depth > 8 guard.
    let mut s_depth = ConfigSanitizationScanner::default();
    s_depth.scan_nested_git_entry(&wt.join(".git"), &wt, 9);
    assert!(
        s_depth
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("depth (8)"))
    );
}

#[cfg(unix)]
#[test]
fn test_locked_probe_command_build_and_execution_guards() {
    let temp = TempDir::new().expect("tempdir");
    let git_dir = temp.path().join("gd");
    let common_dir = temp.path().join("cd");
    let wt_root = temp.path().join("wt");
    fs::create_dir_all(&git_dir).expect("mkdir gd");
    fs::create_dir_all(&common_dir).expect("mkdir cd");
    fs::create_dir_all(&wt_root).expect("mkdir wt");

    let git_bin = resolve_safe_git_binary().expect("resolve git");
    let mut scanner = ConfigSanitizationScanner::default();
    scanner
        .user_safe_directories
        .push("/srv/safe-repo".to_string());
    scanner.filter_drivers.insert("myfilt".to_string());
    scanner.diff_drivers.insert("mydiff".to_string());

    let cmd = scanner
        .build_locked_probe_git_command(&git_bin, &git_dir, &common_dir, Some(&wt_root))
        .expect("build locked probe command");

    let mut env_map: HashMap<OsString, Option<OsString>> = HashMap::new();
    for (k, v) in cmd.get_envs() {
        env_map.insert(k.to_os_string(), v.map(std::ffi::OsStr::to_os_string));
    }
    assert_eq!(
        env_map.get(&OsString::from("GIT_COMMON_DIR")),
        Some(&Some(common_dir.as_os_str().to_os_string()))
    );
    assert_eq!(
        env_map.get(&OsString::from("GIT_WORK_TREE")),
        Some(&Some(wt_root.as_os_str().to_os_string()))
    );
    assert_eq!(
        env_map.get(&OsString::from("GIT_CONFIG_PARAMETERS")),
        Some(&None)
    );
    let count: usize = env_map
        .get(&OsString::from("GIT_CONFIG_COUNT"))
        .and_then(Option::as_ref)
        .and_then(|v| v.to_str())
        .and_then(|s| s.parse().ok())
        .expect("GIT_CONFIG_COUNT integer");
    let mut cfg_pairs: Vec<(String, String)> = Vec::with_capacity(count);
    for idx in 0..count {
        let k = env_map
            .get(&OsString::from(format!("GIT_CONFIG_KEY_{idx}")))
            .and_then(Option::as_ref)
            .expect("key")
            .to_string_lossy()
            .into_owned();
        let v = env_map
            .get(&OsString::from(format!("GIT_CONFIG_VALUE_{idx}")))
            .and_then(Option::as_ref)
            .expect("value")
            .to_string_lossy()
            .into_owned();
        cfg_pairs.push((k, v));
    }
    assert!(cfg_pairs.contains(&("safe.directory".to_string(), "/srv/safe-repo".to_string())));
    assert!(cfg_pairs.contains(&("filter.myfilt.clean".to_string(), String::new())));
    assert!(cfg_pairs.contains(&("diff.mydiff.command".to_string(), String::new())));

    // `MAX_GIT_CONFIG_OVERRIDES` overflow.
    let mut huge = ConfigSanitizationScanner::default();
    for idx in 0..=(MAX_GIT_CONFIG_OVERRIDES / 3) {
        huge.filter_drivers.insert(format!("f{idx}"));
    }
    let over = huge.build_locked_probe_git_command(&git_bin, &git_dir, &git_dir, None);
    assert!(matches!(over, Err(TigError::Security(ref m)) if m.contains("override cap")));

    // `run_locked_probe_command` guards.
    let future = Instant::now() + Duration::from_secs(10);
    if let Some(past) = Instant::now().checked_sub(Duration::from_secs(1)) {
        let expired = ConfigSanitizationScanner::run_locked_probe_command(
            Command::new("true"),
            None,
            64,
            past,
        );
        assert!(expired.is_err_and(|m| m.contains("timeout budget")));
    }

    let missing = ConfigSanitizationScanner::run_locked_probe_command(
        Command::new(temp.path().join("no_such_binary")),
        None,
        64,
        future,
    );
    assert!(missing.is_err_and(|m| m.contains("Failed to spawn")));

    let echoed = ConfigSanitizationScanner::run_locked_probe_command(
        Command::new("cat"),
        Some(b"probe-input\n"),
        64,
        future,
    )
    .expect("cat stdin");
    assert_eq!(echoed, b"probe-input\n");

    let failed = ConfigSanitizationScanner::run_locked_probe_command(
        Command::new("false"),
        None,
        64,
        future,
    );
    assert!(failed.is_err_and(|m| m.contains("failed with status")));

    let mut big_cmd = Command::new("sh");
    big_cmd.args(["-c", "printf '0123456789abcdef'"]);
    let too_big = ConfigSanitizationScanner::run_locked_probe_command(big_cmd, None, 8, future);
    assert!(too_big.is_err_and(|m| m.contains("exceeds maximum safe size")));
}

#[test]
fn test_scan_modules_dir_and_verify_active_git_dir_metadata() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `scan_modules_dir` quick exits: depth > 8, missing, regular file.
    let mut s_quick = ConfigSanitizationScanner::default();
    s_quick.scan_modules_dir(&temp.path().join("missing"), 0);
    assert!(s_quick.security_error.is_none());
    let reg_file = temp.path().join("not_a_dir");
    fs::write(&reg_file, "x").expect("write regular file");
    s_quick.scan_modules_dir(&reg_file, 0);
    assert!(s_quick.security_error.is_none());
    s_quick.scan_modules_dir(&temp.path().join("missing"), 9);
    assert!(
        s_quick
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("depth (8)"))
    );

    // 2. Outer `rel_depth > 16`.
    let deep_mods = temp.path().join("deep_mods");
    let mut cur = deep_mods.clone();
    for idx in 0..18usize {
        cur = cur.join(format!("d{idx}"));
    }
    fs::create_dir_all(&cur).expect("mkdir deep_mods");
    let mut s_deep = ConfigSanitizationScanner::default();
    s_deep.scan_modules_dir(&deep_mods, 0);
    assert!(
        s_deep
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("depth limit"))
    );

    // 3. Valid module gitdir with flat dirs, `objects/` flat subdirs, embedded `refs/` and `lfs/` configs.
    let mods = temp.path().join("mods");
    let sample_mod = mods.join("mod1");
    for rel in [
        "hooks",
        "reftable",
        "info",
        "branches",
        "objects/pack/multi-pack-index.d",
        "objects/info/commit-graphs",
        "objects/ab",
        "refs/remotes/origin",
        "refs/hidden",
        "lfs/objects/aa/bb",
        "lfs/sneaky",
    ] {
        fs::create_dir_all(sample_mod.join(rel)).expect("mkdir mod1 subdir");
    }
    fs::write(sample_mod.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    fs::write(
        sample_mod.join("refs/remotes/origin/HEAD"),
        "ref: refs/remotes/origin/main\n",
    )
    .expect("write origin HEAD");
    fs::write(sample_mod.join("objects/ab/0123"), "loose").expect("write loose stub");
    fs::write(sample_mod.join("lfs/objects/aa/bb/file"), "lfsdata").expect("write lfs blob");
    fs::write(
        sample_mod.join("refs/hidden/config"),
        "[filter \"sneaky\"]\n\tclean = true\n",
    )
    .expect("write refs hidden config");
    fs::write(
        sample_mod.join("lfs/sneaky/config"),
        "[diff \"lfsdiff\"]\n\tcommand = true\n",
    )
    .expect("write lfs sneaky config");
    let mut s_valid = ConfigSanitizationScanner::default();
    s_valid.scan_modules_dir(&mods, 0);
    assert_eq!(s_valid.security_error, None);
    assert!(s_valid.filter_drivers.contains("sneaky"));
    assert!(s_valid.diff_drivers.contains("lfsdiff"));

    // 4. `lfs` depth > 8.
    let lfs_deep = temp.path().join("lfs_deep");
    let lm = lfs_deep.join("m");
    fs::create_dir_all(lm.join("objects")).expect("mkdir objects");
    fs::create_dir_all(lm.join("refs")).expect("mkdir refs");
    fs::write(lm.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let mut lfs_cur = lm.join("lfs");
    for idx in 0..10usize {
        lfs_cur = lfs_cur.join(format!("l{idx}"));
    }
    fs::create_dir_all(&lfs_cur).expect("mkdir deep lfs");
    let mut s_lfs = ConfigSanitizationScanner::default();
    s_lfs.scan_modules_dir(&lfs_deep, 0);
    assert!(
        s_lfs
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("lfs exceeds"))
    );

    // 5. `refs` depth > 16.
    let refs_deep = temp.path().join("refs_deep");
    let rm = refs_deep.join("m");
    fs::create_dir_all(rm.join("objects")).expect("mkdir objects");
    fs::write(rm.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let mut refs_cur = rm.join("refs");
    for idx in 0..18usize {
        refs_cur = refs_cur.join(format!("r{idx}"));
    }
    fs::create_dir_all(&refs_cur).expect("mkdir deep refs");
    let mut s_refs = ConfigSanitizationScanner::default();
    s_refs.scan_modules_dir(&refs_deep, 0);
    assert!(
        s_refs
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("refs/logs exceeds"))
    );

    // 6. Magic `/dev/stdin` symlinks at root, `modules/trap`, `refs/trap`, `lfs/trap`.
    #[cfg(unix)]
    {
        let root_trap = temp.path().join("mods_root_trap");
        symlink(Path::new("/dev/stdin"), &root_trap);
        let mut s_rt = ConfigSanitizationScanner::default();
        s_rt.scan_modules_dir(&root_trap, 0);
        assert!(s_rt.security_error.is_some());

        for (case_name, trap_rel) in [
            ("outer", "trap"),
            ("refs", "m/refs/trap"),
            ("lfs", "m/lfs/trap"),
        ] {
            let base = temp.path().join(format!("mods_magic_{case_name}"));
            let mdir = base.join("m");
            fs::create_dir_all(mdir.join("objects")).expect("mkdir objects");
            fs::create_dir_all(mdir.join("refs")).expect("mkdir refs");
            fs::create_dir_all(mdir.join("lfs")).expect("mkdir lfs");
            fs::write(mdir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
            symlink(Path::new("/dev/stdin"), &base.join(trap_rel));
            let mut sc = ConfigSanitizationScanner::default();
            sc.scan_modules_dir(&base, 0);
            assert!(
                sc.security_error
                    .as_deref()
                    .is_some_and(|m| m.contains("forbidden procfs/fd path")),
                "case {case_name}: {:?}",
                sc.security_error
            );
        }
    }

    // 7. `verify_active_git_dir_metadata`.
    let empty_gd = temp.path().join("empty_gd");
    fs::create_dir_all(&empty_gd).expect("mkdir empty_gd");
    let mut sm = ConfigSanitizationScanner::default();
    assert!(
        sm.verify_active_git_dir_metadata(&empty_gd, &empty_gd)
            .is_none()
    );
    assert!(sm.security_error.is_none());

    let decoy_gd = temp.path().join("decoy_gd");
    fs::create_dir_all(decoy_gd.join("objects")).expect("mkdir decoy objects");
    fs::write(decoy_gd.join("HEAD"), "ref: refs/heads/main\n").expect("write decoy HEAD");
    assert!(
        sm.verify_active_git_dir_metadata(&decoy_gd, &decoy_gd)
            .is_none()
    );
    assert!(sm.security_error.is_none());

    let rt_gd = temp.path().join("rt_gd");
    fs::create_dir_all(rt_gd.join("objects")).expect("mkdir rt objects");
    fs::create_dir_all(rt_gd.join("refs")).expect("mkdir rt refs");
    fs::write(rt_gd.join("HEAD"), "ref: refs/heads/.invalid\n").expect("write rt HEAD");
    let res_rt = sm
        .verify_active_git_dir_metadata(&rt_gd, &rt_gd)
        .expect("reftable sentinel valid");
    assert!(!res_rt.0);
    assert!(res_rt.1);
    assert!(sm.security_error.is_none());

    #[cfg(unix)]
    {
        let sym_ok = temp.path().join("sym_ok_gd");
        fs::create_dir_all(sym_ok.join("objects")).expect("mkdir objects");
        fs::create_dir_all(sym_ok.join("refs")).expect("mkdir refs");
        symlink(Path::new("refs/heads/main"), &sym_ok.join("HEAD"));
        let mut sc_ok = ConfigSanitizationScanner::default();
        assert!(
            sc_ok
                .verify_active_git_dir_metadata(&sym_ok, &sym_ok)
                .is_some()
        );

        let sym_bad = temp.path().join("sym_bad_gd");
        fs::create_dir_all(sym_bad.join("objects")).expect("mkdir objects");
        fs::create_dir_all(sym_bad.join("refs")).expect("mkdir refs");
        symlink(Path::new("config"), &sym_bad.join("HEAD"));
        let mut sc_bad = ConfigSanitizationScanner::default();
        assert!(
            sc_bad
                .verify_active_git_dir_metadata(&sym_bad, &sym_bad)
                .is_none()
        );
        assert!(sc_bad.security_error.is_none());

        let sym_magic = temp.path().join("sym_magic_gd");
        fs::create_dir_all(&sym_magic).expect("mkdir sym_magic");
        symlink(Path::new("/dev/stdin"), &sym_magic.join("HEAD"));
        let mut sc_magic = ConfigSanitizationScanner::default();
        assert!(
            sc_magic
                .verify_active_git_dir_metadata(&sym_magic, &sym_magic)
                .is_none()
        );
        assert!(sc_magic.security_error.is_some());

        let fifo_gd = temp.path().join("fifo_gd");
        fs::create_dir_all(&fifo_gd).expect("mkdir fifo_gd");
        mkfifo(&fifo_gd.join("HEAD"));
        let mut sc_fifo = ConfigSanitizationScanner::default();
        assert!(
            sc_fifo
                .verify_active_git_dir_metadata(&fifo_gd, &fifo_gd)
                .is_none()
        );
        assert!(sc_fifo.security_error.is_some());
    }
}

#[test]
fn test_collect_gitlinks_from_odb_tree_and_locked_git_probe() {
    let temp = TempDir::new().expect("tempdir");

    // 1. `collect_gitlinks_from_odb_tree` diamond memo reuse and budget/partial guards.
    let r_odb = temp.path().join("odb_repo");
    init_repo(&r_odb, &[]);
    let gd_odb = r_odb.join(".git");
    let obj_dirs_odb =
        verify_objects_and_alternates_nonblocking(&gd_odb, &gd_odb).expect("obj dirs");
    let gl_hex = sha1_hex(0x22);
    let leaf_hex = run_git_stdin(
        &r_odb,
        &["mktree"],
        format!("160000 commit {gl_hex}\tgl\n").as_bytes(),
    );
    let root_hex = run_git_stdin(
        &r_odb,
        &["mktree"],
        format!("040000 tree {leaf_hex}\td1\n040000 tree {leaf_hex}\td2\n").as_bytes(),
    );
    let root_oid = gix::ObjectId::from_hex(root_hex.as_bytes()).expect("root oid");
    let odb = open_hardened_fallback_odb(&gd_odb.join("objects"), gix::hash::Kind::Sha1)
        .expect("open odb");

    let mut scanner = ConfigSanitizationScanner::default();
    let mut out = BTreeSet::new();
    let mut visited = 0usize;
    let mut memo = HashMap::new();
    scanner.collect_gitlinks_from_odb_tree(
        &odb,
        root_oid,
        &obj_dirs_odb,
        b"pkg",
        &mut out,
        &mut visited,
        &mut memo,
        0,
        false,
    );
    assert_eq!(scanner.security_error, None);
    assert_eq!(visited, 2, "shared diamond leaf must be visited only once");
    assert!(out.contains(b"pkg/d1/gl".as_slice()));
    assert!(out.contains(b"pkg/d2/gl".as_slice()));

    // Empty tree shortcut does not increment `visited`.
    let empty_tree = gix::ObjectId::empty_tree(gix::hash::Kind::Sha1);
    scanner.collect_gitlinks_from_odb_tree(
        &odb,
        empty_tree,
        &obj_dirs_odb,
        b"",
        &mut out,
        &mut visited,
        &mut memo,
        0,
        false,
    );
    assert_eq!(visited, 2);
    assert_eq!(scanner.security_error, None);

    // Depth limit.
    let mut s_depth = ConfigSanitizationScanner::default();
    s_depth.collect_gitlinks_from_odb_tree(
        &odb,
        root_oid,
        &obj_dirs_odb,
        b"",
        &mut BTreeSet::new(),
        &mut 0usize,
        &mut HashMap::new(),
        MAX_TREE_DAG_DEPTH + 1,
        false,
    );
    assert!(s_depth.security_error.is_some());

    // Visited-tree budget limit.
    let mut s_vis = ConfigSanitizationScanner::default();
    let mut at_budget = MAX_TREE_DAG_UNIQUE_PAIRS;
    s_vis.collect_gitlinks_from_odb_tree(
        &odb,
        root_oid,
        &obj_dirs_odb,
        b"",
        &mut BTreeSet::new(),
        &mut at_budget,
        &mut HashMap::new(),
        0,
        false,
    );
    assert!(s_vis.security_error.is_some());

    // Missing OID: partial vs non-partial.
    let missing_oid = gix::ObjectId::from_hex(sha1_hex(0x99).as_bytes()).expect("missing oid");
    let mut s_miss_partial = ConfigSanitizationScanner::default();
    s_miss_partial.collect_gitlinks_from_odb_tree(
        &odb,
        missing_oid,
        &obj_dirs_odb,
        b"",
        &mut BTreeSet::new(),
        &mut 0usize,
        &mut HashMap::new(),
        0,
        true,
    );
    assert_eq!(s_miss_partial.security_error, None);

    let mut s_miss_strict = ConfigSanitizationScanner::default();
    s_miss_strict.collect_gitlinks_from_odb_tree(
        &odb,
        missing_oid,
        &obj_dirs_odb,
        b"",
        &mut BTreeSet::new(),
        &mut 0usize,
        &mut HashMap::new(),
        0,
        false,
    );
    assert!(s_miss_strict.security_error.is_some());

    // `total_gitlinks_discovered` cap (4_096).
    let mut s_cap = ConfigSanitizationScanner {
        total_gitlinks_discovered: 4_096,
        ..Default::default()
    };
    s_cap.collect_gitlinks_from_odb_tree(
        &odb,
        root_oid,
        &obj_dirs_odb,
        b"",
        &mut BTreeSet::new(),
        &mut 0usize,
        &mut HashMap::new(),
        0,
        false,
    );
    assert!(
        s_cap
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("4096"))
    );

    // 2. Case A: SHA-1 sparse index `040000` containing gitlink + stage-2 unmerged `.gitmodules`.
    let r_a = temp.path().join("case_a");
    init_repo(&r_a, &[]);
    let gd_a = r_a.join(".git");
    let sparse_tree_a = run_git_stdin(
        &r_a,
        &["mktree"],
        format!("160000 commit {gl_hex}\tgl\n").as_bytes(),
    );
    let gm_blob_a = run_git_stdin(
        &r_a,
        &["hash-object", "-w", "--stdin"],
        b"[submodule \"unmerged_sub\"]\n\tpath = unmerged\n\turl = https://example.com/u.git\n",
    );
    run_git(
        &r_a,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r_a,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{sparse_tree_a},sparse_dir"),
        ],
    );
    run_git_stdin(
        &r_a,
        &["update-index", "--index-info"],
        format!("100644 {gm_blob_a} 2\t.gitmodules\n").as_bytes(),
    );
    let obj_dirs_a = verify_objects_and_alternates_nonblocking(&gd_a, &gd_a).expect("obj dirs a");
    let mut s_a = ConfigSanitizationScanner::default();
    let mut gitlinks_a = BTreeSet::new();
    s_a.probe_index_and_head_via_locked_git(
        &gd_a,
        &gd_a,
        &r_a,
        None,
        &obj_dirs_a,
        true,
        false,
        &mut gitlinks_a,
    );
    assert_eq!(s_a.security_error, None);
    assert!(gitlinks_a.contains(b"sparse_dir/gl".as_slice()));
    assert!(s_a.submodule_names.contains("unmerged_sub"));

    // 3. Case B: oversized and missing stage-2 `.gitmodules`, plus missing SHA-1 sparse tree.
    let r_b = temp.path().join("case_b");
    init_repo(&r_b, &[]);
    let gd_b = r_b.join(".git");
    let gm_blob_b = run_git_stdin(
        &r_b,
        &["hash-object", "-w", "--stdin"],
        b"[submodule \"b\"]\n\tpath = b\n",
    );
    run_git_stdin(
        &r_b,
        &["update-index", "--index-info"],
        format!("100644 {gm_blob_b} 2\t.gitmodules\n").as_bytes(),
    );
    let obj_dirs_b = verify_objects_and_alternates_nonblocking(&gd_b, &gd_b).expect("obj dirs b");
    write_loose_object_bytes(
        &gd_b.join("objects"),
        &gm_blob_b,
        &encode_truncated_zlib_header(b"blob 9999999\0x"),
    );
    let mut s_b_over = ConfigSanitizationScanner::default();
    s_b_over.probe_index_and_head_via_locked_git(
        &gd_b,
        &gd_b,
        &r_b,
        None,
        &obj_dirs_b,
        true,
        false,
        &mut BTreeSet::new(),
    );
    assert!(
        s_b_over
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("exceeds maximum safe size"))
    );

    fs::remove_file(
        gd_b.join("objects")
            .join(&gm_blob_b[..2])
            .join(&gm_blob_b[2..]),
    )
    .expect("remove stage-2 .gitmodules blob");
    let mut s_b_miss = ConfigSanitizationScanner::default();
    s_b_miss.probe_index_and_head_via_locked_git(
        &gd_b,
        &gd_b,
        &r_b,
        None,
        &obj_dirs_b,
        true,
        false,
        &mut BTreeSet::new(),
    );
    assert!(
        s_b_miss
            .security_error
            .as_deref()
            .is_some_and(|m| m.contains("could not be found"))
    );

    let mut s_b_miss_partial = ConfigSanitizationScanner::default();
    s_b_miss_partial.config_files.push(make_scanned_cfg(
        b"[remote \"origin\"]\n\tpromisor = true\n",
        false,
        false,
    ));
    s_b_miss_partial.probe_index_and_head_via_locked_git(
        &gd_b,
        &gd_b,
        &r_b,
        None,
        &obj_dirs_b,
        true,
        false,
        &mut BTreeSet::new(),
    );
    assert_eq!(s_b_miss_partial.security_error, None);

    // Missing SHA-1 sparse `040000` tree: strict fails, partial succeeds.
    run_git(&r_b, &["read-tree", "--empty"]);
    let sparse_tree_b = run_git_stdin(
        &r_b,
        &["mktree"],
        format!("160000 commit {}\tsub\n", sha1_hex(0x33)).as_bytes(),
    );
    run_git(
        &r_b,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r_b,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{sparse_tree_b},miss_sparse"),
        ],
    );
    fs::remove_file(
        gd_b.join("objects")
            .join(&sparse_tree_b[..2])
            .join(&sparse_tree_b[2..]),
    )
    .expect("remove sparse tree object");
    let mut s_st_strict = ConfigSanitizationScanner::default();
    s_st_strict.probe_index_and_head_via_locked_git(
        &gd_b,
        &gd_b,
        &r_b,
        None,
        &obj_dirs_b,
        true,
        false,
        &mut BTreeSet::new(),
    );
    assert!(s_st_strict.security_error.is_some());

    let mut s_st_partial = ConfigSanitizationScanner::default();
    s_st_partial.config_files.push(make_scanned_cfg(
        b"[remote \"origin\"]\n\tpromisor = true\n",
        false,
        false,
    ));
    s_st_partial.probe_index_and_head_via_locked_git(
        &gd_b,
        &gd_b,
        &r_b,
        None,
        &obj_dirs_b,
        true,
        false,
        &mut BTreeSet::new(),
    );
    assert_eq!(s_st_partial.security_error, None);

    // 4. Case C: SHA-256 sparse index `040000` containing gitlink.
    let r_c = temp.path().join("case_c_sha256");
    init_repo(&r_c, &["--object-format=sha256"]);
    let gd_c = r_c.join(".git");
    let sparse_tree_c = run_git_stdin(
        &r_c,
        &["mktree"],
        format!("160000 commit {}\tgl256\n", sha256_hex(0x44)).as_bytes(),
    );
    run_git(
        &r_c,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    run_git(
        &r_c,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("040000,{sparse_tree_c},sp256"),
        ],
    );
    let obj_dirs_c = verify_objects_and_alternates_nonblocking(&gd_c, &gd_c).expect("obj dirs c");
    let mut s_c = ConfigSanitizationScanner::default();
    let mut gitlinks_c = BTreeSet::new();
    s_c.probe_index_and_head_via_locked_git(
        &gd_c,
        &gd_c,
        &r_c,
        None,
        &obj_dirs_c,
        true,
        false,
        &mut gitlinks_c,
    );
    assert_eq!(s_c.security_error, None);
    assert!(gitlinks_c.contains(b"sp256/gl256".as_slice()));

    // 5. Case D: SHA-1 partial-clone `HEAD^{tree}` in-process branch with `gix_repo = None`.
    let r_d = temp.path().join("case_d_partial_head");
    init_repo(&r_d, &[]);
    let gd_d = r_d.join(".git");
    run_git(
        &r_d,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{gl_hex},deps/lib"),
        ],
    );
    run_git(&r_d, &["commit", "-m", "add gitlink"]);
    let obj_dirs_d = verify_objects_and_alternates_nonblocking(&gd_d, &gd_d).expect("obj dirs d");
    let mut s_d = ConfigSanitizationScanner::default();
    s_d.config_files.push(make_scanned_cfg(
        b"[remote \"origin\"]\n\tpromisor = true\n",
        false,
        false,
    ));
    let mut gitlinks_d = BTreeSet::new();
    s_d.probe_index_and_head_via_locked_git(
        &gd_d,
        &gd_d,
        &r_d,
        None,
        &obj_dirs_d,
        false,
        true,
        &mut gitlinks_d,
    );
    assert_eq!(s_d.security_error, None);
    assert!(gitlinks_d.contains(b"deps/lib".as_slice()));
}
