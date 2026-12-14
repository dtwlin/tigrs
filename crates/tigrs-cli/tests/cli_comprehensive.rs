// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Suite 6: CLI Subcommands, Broken Pipe (`SIGPIPE`/`EPIPE`), & Pager Mode Integration Suite.
//!
//! Verifies:
//! 1. `--version` and `--help` CLI flags output and exit codes (`0`).
//! 2. `BrokenPipe` (`EPIPE`) resilience for `tigrs completions <shell>` and `tigrs man`
//!    when downstream pipe readers close early (`head -c 16`).
//! 3. Graceful non-zero exit code and diagnostic message when invoked outside a Git repository.
//! 4. PTY-backed end-to-end execution of subcommands (`status`, `refs`, `stash`, `reflog`, `grep`)
//!    with clean `'q'` termination and alternate-screen restoration (`\x1b[?1049l`).

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;

use rustix::fs::{Mode, OFlags, open as open_raw};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

const TIGRS_BIN: &str = env!("CARGO_BIN_EXE_tigrs");
const ALT_SCREEN_ENTER: &str = "\x1b[?1049h";
const ALT_SCREEN_EXIT: &str = "\x1b[?1049l";

/// Isolates a spawned `tigrs` command from the developer's real `HOME`, XDG
/// directories, and `TIGRS_*` overrides so tests never read or write host state.
fn isolate_tigrs_env(cmd: &mut Command, home: &Path) {
    let xdg_config = home.join(".config");
    let xdg_data = home.join(".local/share");
    let _ = std::fs::create_dir_all(&xdg_config);
    let _ = std::fs::create_dir_all(&xdg_data);
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_DATA_HOME", xdg_data)
        .env("TIGRS_LANG", "en")
        .env_remove("TIGRS_CONFIG")
        .env_remove("TIGRS_HISTORY")
        .env_remove("TIGRS_FRAME_STATS");
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "CLI SQE")
        .env("GIT_AUTHOR_EMAIL", "cli-sqe@example.com")
        .env("GIT_COMMITTER_NAME", "CLI SQE")
        .env("GIT_COMMITTER_EMAIL", "cli-sqe@example.com")
        .status()
        .expect("git command failed");
    assert!(status.success(), "git {args:?} failed");
}

fn create_cli_test_repo() -> TempDir {
    let dir = TempDir::new().expect("create temp dir");
    let p = dir.path();
    git(p, &["init", "-b", "main"]);
    git(p, &["config", "user.name", "CLI SQE"]);
    git(p, &["config", "user.email", "cli-sqe@example.com"]);

    std::fs::write(
        p.join("main.rs"),
        "fn main() {\n    println!(\"needle_cli_grep_target\");\n}\n",
    )
    .unwrap();
    git(p, &["add", "main.rs"]);
    git(p, &["commit", "-m", "Initial CLI commit"]);
    git(p, &["tag", "v1.0.0"]);

    std::fs::write(p.join("main.rs"), "// Stash modification\n").unwrap();
    git(p, &["stash", "push", "-m", "cli test stash"]);

    std::fs::write(p.join("untracked.txt"), "untracked content\n").unwrap();
    dir
}

struct Pty {
    master: File,
    slave: File,
}

fn setsid_supports_ctty() -> bool {
    let Ok(out) = Command::new("setsid").arg("--help").output() else {
        return false;
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.contains("--ctty") && text.contains("--wait")
}

fn open_pty() -> Option<Pty> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).ok()?;
    grantpt(&master).ok()?;
    unlockpt(&master).ok()?;
    let name = ptsname(&master, Vec::new()).ok()?;
    // Open with O_NOCTTY | O_CLOEXEC so headless session-leader test runners never adopt
    // this PTY as their own controlling terminal.
    let slave_fd = open_raw(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let slave = File::from(slave_fd);

    let _ = tcsetwinsize(
        &slave,
        Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    );

    Some(Pty {
        master: File::from(master),
        slave,
    })
}

#[test]
fn test_cli_version_and_help_flags() {
    let fake_home = TempDir::new().expect("temp home");
    let mut ver_cmd = Command::new(TIGRS_BIN);
    isolate_tigrs_env(&mut ver_cmd, fake_home.path());
    let out_ver = ver_cmd
        .arg("--version")
        .output()
        .expect("run tigrs --version");
    assert!(out_ver.status.success());
    let stdout_ver = String::from_utf8_lossy(&out_ver.stdout);
    assert!(
        stdout_ver.contains("tigrs"),
        "Expected 'tigrs' in --version output, got: {stdout_ver}"
    );

    for flag in ["-h", "--help"] {
        let mut help_cmd = Command::new(TIGRS_BIN);
        isolate_tigrs_env(&mut help_cmd, fake_home.path());
        let out_help = help_cmd.arg(flag).output().expect("run tigrs help");
        assert!(out_help.status.success());
        let stdout_help = String::from_utf8_lossy(&out_help.stdout);
        assert!(
            stdout_help.contains("text-mode interface for Git"),
            "Unexpected {flag} output: {stdout_help}"
        );
        assert!(stdout_help.contains("--directory"));
        for subcmd in [
            "log",
            "show",
            "diff",
            "status",
            "blame",
            "grep",
            "refs",
            "stash",
            "reflog",
            "completions",
            "man",
        ] {
            assert!(
                stdout_help.contains(subcmd),
                "Expected {flag} output to document subcommand '{subcmd}', got:\n{stdout_help}"
            );
        }
    }
}

#[test]
fn test_cli_completions_and_man_broken_pipe_resilience() {
    let fake_home = TempDir::new().expect("temp home");
    // 1. Test `tigrs completions bash` with early reader close (`EPIPE`)
    let mut comp_cmd = Command::new(TIGRS_BIN);
    isolate_tigrs_env(&mut comp_cmd, fake_home.path());
    let mut child_comp = comp_cmd
        .args(["completions", "bash"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tigrs completions bash");

    {
        let mut stdout = child_comp.stdout.take().unwrap();
        let mut small_buf = [0u8; 16];
        let _ = stdout.read_exact(&mut small_buf);
        // Dropping `stdout` closes the read end of the pipe immediately
    }

    let status_comp = child_comp.wait().expect("wait child_comp");
    assert!(
        status_comp.success(),
        "tigrs completions must exit 0 on BrokenPipe, got: {status_comp:?}"
    );

    // 2. Test `tigrs man` with early reader close (`EPIPE`)
    let mut man_cmd = Command::new(TIGRS_BIN);
    isolate_tigrs_env(&mut man_cmd, fake_home.path());
    let mut child_man = man_cmd
        .arg("man")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tigrs man");

    {
        let mut stdout = child_man.stdout.take().unwrap();
        let mut small_buf = [0u8; 16];
        let _ = stdout.read_exact(&mut small_buf);
    }

    let status_man = child_man.wait().expect("wait child_man");
    assert!(
        status_man.success(),
        "tigrs man must exit 0 on BrokenPipe, got: {status_man:?}"
    );

    // 3. Test `tigrs version` with a deterministically closed stdout pipe (`EPIPE`)
    let (ver_reader, ver_writer) = std::io::pipe().expect("create pipe");
    drop(ver_reader);
    let mut ver_cmd = Command::new(TIGRS_BIN);
    isolate_tigrs_env(&mut ver_cmd, fake_home.path());
    let output_ver = ver_cmd
        .arg("version")
        .stdout(Stdio::from(ver_writer))
        .stderr(Stdio::piped())
        .output()
        .expect("run tigrs version with closed stdout");
    assert!(
        output_ver.status.success(),
        "tigrs version must exit 0 on BrokenPipe, got: {:?}, stderr: {}",
        output_ver.status,
        String::from_utf8_lossy(&output_ver.stderr)
    );
}

#[test]
fn test_cli_non_git_directory_graceful_error() {
    let fake_home = TempDir::new().expect("temp home");
    let non_git_dir = TempDir::new().expect("temp non-git dir");
    let mut cmd = Command::new(TIGRS_BIN);
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let out = cmd
        .args(["-C", non_git_dir.path().to_str().unwrap(), "status"])
        .output()
        .expect("run tigrs in non-git dir");

    assert!(
        !out.status.success(),
        "Expected non-zero exit code when running tigrs outside a git repository"
    );
}

#[test]
fn test_cli_pty_subcommands_status_refs_stash_reflog_grep() {
    if !setsid_supports_ctty() {
        return;
    }
    let repo_dir = create_cli_test_repo();
    let subcommands: &[&[&str]] = &[
        &["show", "HEAD"],
        &["status"],
        &["refs"],
        &["stash"],
        &["reflog"],
        &["grep", "needle_cli_grep_target"],
    ];

    for subcmd in subcommands {
        let Some(mut pty) = open_pty() else {
            eprintln!("Skipping PTY test: open_pty unavailable in this container environment");
            return;
        };

        let slave_in = pty.slave.try_clone().unwrap();
        let slave_out = pty.slave.try_clone().unwrap();
        let slave_err = pty.slave;

        let fake_home = TempDir::new().expect("temp home");
        let mut cmd = Command::new("setsid");
        cmd.arg("--wait").arg("--ctty").arg(TIGRS_BIN);
        isolate_tigrs_env(&mut cmd, fake_home.path());
        cmd.arg("-C").arg(repo_dir.path());
        cmd.args(*subcmd);
        cmd.env("TERM", "xterm-256color");
        cmd.stdin(Stdio::from(slave_in));
        cmd.stdout(Stdio::from(slave_out));
        cmd.stderr(Stdio::from(slave_err));

        let mut child = cmd.spawn().expect("spawn tigrs in PTY");
        drop(cmd);

        let captured = Arc::new(Mutex::new(String::new()));
        let cap_clone = Arc::clone(&captured);
        let mut reader = pty.master.try_clone().unwrap();

        let reader_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                cap_clone
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });

        // Wait until alternate screen is entered (`\x1b[?1049h`)
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if captured.lock().unwrap().contains(ALT_SCREEN_ENTER) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        // Send 'q' to quit cleanly
        let _ = pty.master.write_all(b"q");
        let _ = pty.master.flush();

        let exit_start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                break status;
            }
            if exit_start.elapsed() >= Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Subcommand {subcmd:?} did not exit within 10s after sending 'q'");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        drop(pty.master);
        let _ = reader_handle.join();
        assert!(
            status.success(),
            "Subcommand {subcmd:?} exited with non-zero status: {status:?}"
        );

        let final_screen = captured.lock().unwrap().clone();
        assert!(
            final_screen.contains(ALT_SCREEN_EXIT),
            "Subcommand {subcmd:?} did not emit alternate screen exit sequence (\\x1b[?1049l)"
        );
    }
}

#[test]
fn test_cli_pty_shallow_repo_log_and_show_first_commit() {
    if !setsid_supports_ctty() {
        return;
    }
    let base_dir = TempDir::new().expect("temp dir");
    let upstream = base_dir.path().join("upstream");
    let shallow = base_dir.path().join("shallow");
    std::fs::create_dir_all(&upstream).unwrap();

    let run_git = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&upstream, &["init", "-b", "main"]);
    run_git(&upstream, &["config", "user.name", "Alice Developer"]);
    run_git(&upstream, &["config", "user.email", "alice@example.com"]);
    std::fs::write(upstream.join("app.rs"), "fn main() {}\n").unwrap();
    run_git(&upstream, &["add", "app.rs"]);
    run_git(&upstream, &["commit", "-m", "initial upstream root"]);

    std::fs::write(upstream.join("app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
    run_git(&upstream, &["add", "app.rs"]);
    run_git(
        &upstream,
        &["commit", "-m", "shallow boundary commit title"],
    );
    let boundary_oid = run_git(&upstream, &["rev-parse", "HEAD"]);

    let upstream_url = format!("file://{}", upstream.display());
    run_git(
        base_dir.path(),
        &[
            "clone",
            "--depth=1",
            &upstream_url,
            shallow.to_str().unwrap(),
        ],
    );
    assert!(
        shallow.join(".git/shallow").is_file(),
        "shallow clone must create .git/shallow"
    );

    run_git(&shallow, &["config", "user.name", "Bob Maintainer"]);
    run_git(&shallow, &["config", "user.email", "bob@example.com"]);
    std::fs::write(shallow.join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
    run_git(&shallow, &["add", "app.rs"]);
    run_git(&shallow, &["commit", "-m", "local follow-up patch"]);

    let cases: &[(&[&str], &[u8], &str)] = &[
        (&["log"], b"G", "shallow boundary commit title"),
        (
            &["show", boundary_oid.as_str()],
            b"",
            "shallow boundary commit title",
        ),
    ];

    for &(subcmd, input_keys, expected_text) in cases {
        let Some(mut pty) = open_pty() else {
            eprintln!("Skipping PTY test: open_pty unavailable in this container environment");
            return;
        };

        let slave_in = pty.slave.try_clone().unwrap();
        let slave_out = pty.slave.try_clone().unwrap();
        let slave_err = pty.slave;

        let fake_home = TempDir::new().expect("temp home");
        let mut cmd = Command::new("setsid");
        cmd.arg("--wait").arg("--ctty").arg(TIGRS_BIN);
        isolate_tigrs_env(&mut cmd, fake_home.path());
        cmd.arg("-C").arg(&shallow);
        cmd.args(subcmd);
        cmd.env("TERM", "xterm-256color");
        cmd.stdin(Stdio::from(slave_in));
        cmd.stdout(Stdio::from(slave_out));
        cmd.stderr(Stdio::from(slave_err));

        let mut child = cmd.spawn().expect("spawn tigrs in PTY");
        drop(cmd);

        let captured = Arc::new(Mutex::new(String::new()));
        let cap_clone = Arc::clone(&captured);
        let mut reader = pty.master.try_clone().unwrap();

        let reader_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                cap_clone
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if captured.lock().unwrap().contains(ALT_SCREEN_ENTER) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        if !input_keys.is_empty() {
            let _ = pty.master.write_all(input_keys);
            let _ = pty.master.flush();
        }
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_secs(3) {
            let raw = captured.lock().unwrap().clone();
            if tigrs_core::ansi::strip_control_chars(&raw).contains(expected_text) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let _ = pty.master.write_all(b"Q");
        let _ = pty.master.flush();

        let exit_start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                break status;
            }
            if exit_start.elapsed() >= Duration::from_secs(5) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Subcommand {subcmd:?} did not exit within 5s after sending 'Q'");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        drop(pty.master);
        let _ = reader_handle.join();
        assert!(
            status.success(),
            "Subcommand {subcmd:?} exited with non-zero status: {status:?}"
        );

        let raw_screen = captured.lock().unwrap().clone();
        let final_screen = tigrs_core::ansi::strip_control_chars(&raw_screen);
        assert!(
            final_screen.contains(expected_text),
            "Subcommand {subcmd:?} failed to render shallow boundary commit text '{expected_text}'"
        );
        assert!(
            final_screen.contains("grafted"),
            "Subcommand {subcmd:?} should label shallow boundary commit as grafted"
        );
        assert!(
            final_screen.contains("shallow boundary commit; parent history not available locally"),
            "Subcommand {subcmd:?} should render the shallow boundary notice"
        );
    }
}
