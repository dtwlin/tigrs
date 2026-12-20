// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Cross-platform (Linux + macOS) CLI binary integration tests.
//!
//! Covers non-PTY command invocations, version/help/completions/man output,
//! error exit codes, piped non-TTY fast-fail behavior, and `Config::default_config_path()`
//! environment precedence (`TIGRS_CONFIG` -> `XDG_CONFIG_HOME` -> `HOME`).

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

const TIGRS_BIN: &str = env!("CARGO_BIN_EXE_tigrs");

fn isolated_cmd(home: &Path) -> Command {
    let xdg_config = home.join(".config");
    let xdg_data = home.join(".local/share");
    let _ = std::fs::create_dir_all(&xdg_config);
    let _ = std::fs::create_dir_all(&xdg_data);
    let mut cmd = Command::new(TIGRS_BIN);
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_DATA_HOME", xdg_data)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("TIGRS_CONFIG")
        .env_remove("TIGRS_HISTORY")
        .env_remove("TIGRS_LANG")
        .env_remove("TIGRS_FRAME_STATS");
    cmd
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Portable Tester")
        .env("GIT_AUTHOR_EMAIL", "portable@example.com")
        .env("GIT_COMMITTER_NAME", "Portable Tester")
        .env("GIT_COMMITTER_EMAIL", "portable@example.com")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn create_temp_repo() -> TempDir {
    let dir = TempDir::new().expect("temp repo");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Portable Tester"]);
    git(
        dir.path(),
        &["config", "user.email", "portable@example.com"],
    );
    std::fs::write(dir.path().join("README.md"), "hello portable\n").expect("write README");
    git(dir.path(), &["add", "README.md"]);
    git(dir.path(), &["commit", "-m", "initial portable commit"]);
    dir
}

#[test]
fn test_portable_version_help_completions_and_man() {
    let home = TempDir::new().expect("temp home");
    let expected_ver = format!("tigrs {}\n", tigrs_core::APP_VERSION);

    for argv in [
        &["--version"][..],
        &["-v"][..],
        &["-V"][..],
        &["version"][..],
    ] {
        let out = isolated_cmd(home.path())
            .args(argv)
            .output()
            .expect("run version");
        assert!(out.status.success(), "argv {argv:?} failed");
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected_ver);
    }

    for argv in [
        &["-h"][..],
        &["--help"][..],
        &["main", "--help"][..],
        &["log", "--help"][..],
        &["grep", "--help"][..],
        &["completions", "--help"][..],
        &["man", "--help"][..],
    ] {
        let out = isolated_cmd(home.path())
            .args(argv)
            .output()
            .expect("run help");
        assert!(out.status.success(), "argv {argv:?} failed");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Usage:"),
            "argv {argv:?} missing Usage:"
        );
    }

    // Completions: default (bash), all 5 positional shells, and `-s zsh`
    for argv in [
        &["completions"][..],
        &["completions", "bash"][..],
        &["completions", "zsh"][..],
        &["completions", "fish"][..],
        &["completions", "elvish"][..],
        &["completions", "powershell"][..],
        &["completions", "-s", "zsh"][..],
    ] {
        let out = isolated_cmd(home.path())
            .args(argv)
            .output()
            .expect("run completions");
        assert!(out.status.success(), "completions {argv:?} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("tigrs"),
            "completions {argv:?} missing tigrs"
        );
    }

    // Unsupported shell and conflicting `-s` + positional fail with non-zero exit
    let bad_shell = isolated_cmd(home.path())
        .args(["completions", "tcsh"])
        .output()
        .expect("run invalid completions");
    assert_eq!(bad_shell.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_shell.stderr).contains("unsupported shell"),
        "expected unsupported shell diagnostic"
    );

    let conflict_shell = isolated_cmd(home.path())
        .args(["completions", "-s", "bash", "zsh"])
        .output()
        .expect("run conflicting completions");
    assert!(!conflict_shell.status.success());

    // Man page generation
    let man_out = isolated_cmd(home.path())
        .arg("man")
        .output()
        .expect("run man");
    assert!(man_out.status.success());
    let man_text = String::from_utf8_lossy(&man_out.stdout);
    assert!(man_text.contains(".TH tigrs 1"));
    assert!(man_text.contains("SUBCOMMANDS"));
}

#[test]
fn test_portable_error_exits_and_piped_non_tty_fast_fail() {
    let home = TempDir::new().expect("temp home");
    let repo = create_temp_repo();
    let non_git = TempDir::new().expect("non-git dir");
    let repo_str = repo.path().to_str().expect("utf8 path");
    let non_git_str = non_git.path().to_str().expect("utf8 path");

    // Conflicting flags
    let conflict = isolated_cmd(home.path())
        .args(["--read-only", "--update-mode", "-C", repo_str, "status"])
        .output()
        .expect("run conflict");
    assert!(!conflict.status.success());

    // Invalid --lang lists all supported language codes
    let bad_lang = isolated_cmd(home.path())
        .args(["--lang", "klingon", "-C", repo_str, "status"])
        .output()
        .expect("run bad lang");
    assert_eq!(bad_lang.status.code(), Some(1));
    let bad_lang_err = String::from_utf8_lossy(&bad_lang.stderr);
    for code in [
        "auto", "en", "zh-CN", "zh-TW", "es", "ja", "fr", "de", "pt-BR",
    ] {
        assert!(
            bad_lang_err.contains(code),
            "stderr missing {code}: {bad_lang_err}"
        );
    }

    // Invalid explicit config file (-c)
    let broken_cfg = home.path().join("broken.toml");
    std::fs::write(&broken_cfg, "[view]\ncommit_order = \"bogus\"\n").unwrap();
    let bad_cfg_out = isolated_cmd(home.path())
        .args(["-c", broken_cfg.to_str().unwrap(), "-C", repo_str, "status"])
        .output()
        .expect("run broken -c");
    assert_eq!(bad_cfg_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_cfg_out.stderr).contains("Configuration error"));

    // Repository and subcommand error exits
    for argv in [
        vec!["-C", "/nonexistent/tigrs/path", "status"],
        vec!["-C", non_git_str, "status"],
        vec!["-C", repo_str, "grep"],
        vec!["-C", repo_str, "show", "no_such_rev"],
        vec!["-C", repo_str, "blob", "HEAD", "no_such_file.rs"],
        vec!["-C", repo_str, "blame", "HEAD", "no_such_file.rs"],
        vec!["-C", repo_str, "tree", "HEAD", "no_such_dir"],
        vec!["-C", repo_str, "log", "no_such_branch"],
    ] {
        let out = isolated_cmd(home.path())
            .args(&argv)
            .output()
            .expect("run error case");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {argv:?}, got {:?}",
            out.status
        );
        assert!(
            !out.stderr.is_empty(),
            "expected diagnostic on stderr for {argv:?}"
        );
    }

    // Piped stdin with non-TTY stdout fails fast with exit 1 instead of hanging
    let mut child = isolated_cmd(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn piped non-tty");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"piped line\n");
    }
    let piped_out = child.wait_with_output().expect("wait piped non-tty");
    assert_eq!(piped_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&piped_out.stderr).contains("Standard output is not a terminal"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&piped_out.stderr)
    );
}

#[test]
fn test_portable_default_config_env_precedence_and_relative_rejection() {
    let root = TempDir::new().expect("temp root");
    let custom_cfg = root.path().join("custom_tigrs.toml");
    let xdg_root = root.path().join("xdg");
    let xdg_cfg = xdg_root.join("tigrs/config.toml");
    let home_root = root.path().join("home");
    let home_cfg = home_root.join(".config/tigrs/config.toml");

    std::fs::create_dir_all(xdg_cfg.parent().unwrap()).unwrap();
    std::fs::create_dir_all(home_cfg.parent().unwrap()).unwrap();

    // Plant distinct invalid enum values so `load_default` warns with the exact file chosen
    std::fs::write(
        &custom_cfg,
        "[view]\ncommit_order = \"from_tigrs_config\"\n",
    )
    .unwrap();
    std::fs::write(&xdg_cfg, "[view]\ncommit_order = \"from_xdg_config\"\n").unwrap();
    std::fs::write(&home_cfg, "[view]\ncommit_order = \"from_home_config\"\n").unwrap();

    let run_piped_stderr = |tigrs_cfg: Option<&str>, xdg: Option<&str>, home: Option<&str>| {
        let mut cmd = Command::new(TIGRS_BIN);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("TIGRS_CONFIG")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("HOME")
            .env_remove("TIGRS_LANG");
        if let Some(v) = tigrs_cfg {
            cmd.env("TIGRS_CONFIG", v);
        }
        if let Some(v) = xdg {
            cmd.env("XDG_CONFIG_HOME", v);
        }
        if let Some(v) = home {
            cmd.env("HOME", v);
        }
        let mut child = cmd.spawn().expect("spawn tigrs");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait tigrs");
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    // 1. Absolute TIGRS_CONFIG wins over XDG_CONFIG_HOME and HOME
    let err1 = run_piped_stderr(
        Some(custom_cfg.to_str().unwrap()),
        Some(xdg_root.to_str().unwrap()),
        Some(home_root.to_str().unwrap()),
    );
    assert!(
        err1.contains("from_tigrs_config"),
        "expected TIGRS_CONFIG precedence, got:\n{err1}"
    );

    // 2. Relative TIGRS_CONFIG is ignored; absolute XDG_CONFIG_HOME wins over HOME
    let err2 = run_piped_stderr(
        Some("relative/config.toml"),
        Some(xdg_root.to_str().unwrap()),
        Some(home_root.to_str().unwrap()),
    );
    assert!(
        err2.contains("from_xdg_config"),
        "expected XDG_CONFIG_HOME precedence over relative TIGRS_CONFIG, got:\n{err2}"
    );

    // 3. Relative XDG_CONFIG_HOME is ignored; absolute HOME/.config/tigrs/config.toml is used
    let err3 = run_piped_stderr(
        Some("   "),
        Some("relative/xdg"),
        Some(home_root.to_str().unwrap()),
    );
    assert!(
        err3.contains("from_home_config"),
        "expected HOME fallback, got:\n{err3}"
    );

    // 4. All relative/unset produces no config warning (falls back cleanly to Config::default())
    let err4 = run_piped_stderr(Some("rel"), Some("rel_xdg"), Some("rel_home"));
    assert!(
        !err4.contains("tigrs warning:"),
        "relative env vars must not trigger config warnings, got:\n{err4}"
    );
}
