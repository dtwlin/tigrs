// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Pseudo-terminal (PTY) integration tests verifying CLI subcommand modes and terminal handling.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags, open as open_raw};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

const ALT_SCREEN: &str = "\x1b[?1049h";

struct Pty {
    master: File,
    slave: File,
}

fn open_pty() -> Option<Pty> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).ok()?;
    grantpt(&master).ok()?;
    unlockpt(&master).ok()?;
    let name = ptsname(&master, Vec::new()).ok()?;
    // Open with O_NOCTTY | O_CLOEXEC so the test runner never adopts this PTY
    // as its own controlling terminal when running as a headless session leader.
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

fn wait_child_bounded(
    child: &mut std::process::Child,
    screen: &Screen,
    context: &str,
) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait().expect("poll child") {
            Some(status) => return status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{context} did not exit within timeout; output: {:?}",
                    screen.contents()
                );
            }
            None => std::thread::sleep(Duration::from_millis(30)),
        }
    }
}

struct Screen {
    buf: Arc<Mutex<String>>,
}

impl Screen {
    fn capture(mut master: File) -> Self {
        let buf = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = master.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut sink) = sink.lock() {
                    sink.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });
        Self { buf }
    }

    fn contents(&self) -> String {
        self.buf.lock().map(|b| b.clone()).unwrap_or_default()
    }

    fn wait_for(&self, marker: &str, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.contents().matches(marker).count() >= count {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

fn tool_exists(name: &str) -> bool {
    let Ok(out) = Command::new(name).arg("--help").output() else {
        return false;
    };
    if name == "setsid" {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return text.contains("--ctty") && text.contains("--wait");
    }
    true
}

fn init_comprehensive_repo(dir: &std::path::Path) {
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    };
    run(&["init", "-q", "."]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test User"]);
    std::fs::write(
        dir.join("hello.txt"),
        "first line\nneedle: hello world\nthird line\n",
    )
    .expect("write file");
    std::fs::write(dir.join("other.txt"), "another file content\n").expect("write file");
    run(&["add", "."]);
    run(&["commit", "-qm", "initial commit"]);

    // Create a tag
    run(&["tag", "v1.0"]);

    // Create a second commit
    std::fs::write(
        dir.join("hello.txt"),
        "first line\nneedle: hello world updated\nthird line\n",
    )
    .expect("modify file");
    run(&["commit", "-a", "-qm", "second commit"]);

    // Create a branch
    run(&["branch", "feature"]);

    // Create a stash
    std::fs::write(dir.join("hello.txt"), "stashed modification\n").expect("modify for stash");
    run(&["stash", "push", "-qm", "wip stash"]);

    // Leave an unstaged modification so status view has rows
    std::fs::write(dir.join("hello.txt"), "unstaged change\n").expect("modify for status");
}

fn isolate_tigrs_env(cmd: &mut Command, home: &std::path::Path) {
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

fn test_subcommand_in_pty(args: &[&str], repo_dir: &std::path::Path) {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let fake_home = tempfile::tempdir().expect("temp home");
    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    cmd.arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .args(args)
        .current_dir(repo_dir)
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .env_remove("TIG_EDITOR")
        .env_remove("EDITOR")
        .env_remove("GIT_EDITOR");

    let mut child = cmd.spawn().expect("spawn tigrs under setsid");
    drop(cmd);
    drop(pty.slave);

    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let quit = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    if !screen.wait_for(ALT_SCREEN, 1, Duration::from_secs(10)) {
        quit(&mut child);
        panic!(
            "tigrs {args:?} never painted first frame; output: {:?}",
            screen.contents()
        );
    }

    // Send 'q' to quit cleanly
    master.write_all(b"q").expect("send quit key");
    master.flush().expect("flush");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait().expect("poll child") {
            Some(status) => {
                assert!(
                    status.success(),
                    "tigrs {args:?} exited with failure status: {status}"
                );
                break;
            }
            None if Instant::now() >= deadline => {
                quit(&mut child);
                panic!(
                    "tigrs {args:?} did not exit within timeout; output: {:?}",
                    screen.contents()
                );
            }
            None => std::thread::sleep(Duration::from_millis(30)),
        }
    }
}

#[test]
fn test_pty_all_subcommand_views() {
    let dir = tempfile::tempdir().expect("temp dir");
    init_comprehensive_repo(dir.path());

    // 0. Default main view (no subcommand) and `+line` initial line jump
    test_subcommand_in_pty(&[], dir.path());
    test_subcommand_in_pty(&["+2"], dir.path());

    // 1. Default log mode
    test_subcommand_in_pty(&["log"], dir.path());

    // 2. Status view
    test_subcommand_in_pty(&["status"], dir.path());

    // 3. Show (diff) view
    test_subcommand_in_pty(&["show", "HEAD"], dir.path());

    // 4. Tree view
    test_subcommand_in_pty(&["tree", "HEAD"], dir.path());

    // 5. Blob view
    test_subcommand_in_pty(&["blob", "HEAD", "hello.txt"], dir.path());

    // 6. Blame view
    test_subcommand_in_pty(&["blame", "hello.txt"], dir.path());

    // 7. Refs view
    test_subcommand_in_pty(&["refs"], dir.path());

    // 8. Stash view
    test_subcommand_in_pty(&["stash"], dir.path());

    // 9. Reflog view
    test_subcommand_in_pty(&["reflog"], dir.path());

    // 10. Grep view
    test_subcommand_in_pty(&["grep", "needle"], dir.path());

    // 11. Debug frame stats flag with log mode
    test_subcommand_in_pty(&["--debug-frame-stats", "log"], dir.path());
}

#[test]
fn test_pty_piped_mode() {
    if !tool_exists("setsid") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let fake_home = tempfile::tempdir().expect("temp home");

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg("sh")
        .arg("-c")
        .arg(format!(
            "echo 'test piped line' | '{}'",
            env!("CARGO_BIN_EXE_tigrs")
        ))
        .current_dir(dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs piped under setsid");

    drop(cmd);
    drop(pty.slave);

    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let quit = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    if !screen.wait_for(ALT_SCREEN, 1, Duration::from_secs(10)) {
        quit(&mut child);
        panic!(
            "tigrs in piped mode never painted first frame; output: {:?}",
            screen.contents()
        );
    }

    // Send 'q' to quit cleanly
    master.write_all(b"q").expect("send quit key");
    master.flush().expect("flush");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait().expect("poll child") {
            Some(status) => {
                assert!(
                    status.success(),
                    "tigrs in piped mode exited with failure status: {status}"
                );
                break;
            }
            None if Instant::now() >= deadline => {
                quit(&mut child);
                panic!(
                    "tigrs in piped mode did not exit within timeout; output: {:?}",
                    screen.contents()
                );
            }
            None => std::thread::sleep(Duration::from_millis(30)),
        }
    }
}

#[test]
fn test_pty_piped_stdin_with_explicit_log_subcommand_opens_log_view() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let dir = tempfile::tempdir().expect("temp dir");
    init_comprehensive_repo(dir.path());
    let fake_home = tempfile::tempdir().expect("temp home");

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg("sh")
        .arg("-c")
        .arg(format!(
            "printf 'PIPED_SENTINEL_DO_NOT_SHOW\\n' | '{}' log",
            env!("CARGO_BIN_EXE_tigrs")
        ))
        .current_dir(dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs log with piped stdin");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let quit = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    if !screen.wait_for(ALT_SCREEN, 1, Duration::from_secs(10)) {
        quit(&mut child);
        panic!("tigrs log with piped stdin never painted first frame");
    }

    // Wait for content to paint
    let _ = screen.wait_for("second commit", 1, Duration::from_secs(5));

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs log with piped stdin");
    assert!(status.success(), "tigrs log failed: {status}");

    let raw = screen.contents();
    let clean = tigrs_core::ansi::strip_control_chars(&raw);
    assert!(
        clean.contains("second commit"),
        "explicit `tigrs log` with piped stdin must open LogView showing commit history, got:\n{clean}"
    );
    assert!(
        !clean.contains("PIPED_SENTINEL_DO_NOT_SHOW"),
        "explicit `tigrs log` with piped stdin must not enter piped mode, got:\n{clean}"
    );
}

#[test]
fn test_pty_piped_mode_preserves_non_utf8_and_long_lines_in_pager() {
    if !tool_exists("setsid") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let fake_home = tempfile::tempdir().expect("temp home");
    let input_path = dir.path().join("piped_input.bin");

    // Build payload with valid UTF-8, invalid UTF-8 bytes, a >64 KiB single line,
    // and a trailing marker line that must still be readable.
    let mut payload = Vec::new();
    payload.extend_from_slice(b"first_valid_line\n");
    payload.extend_from_slice(b"non_utf8_\xff\xfe_marker\n");
    payload.extend(std::iter::repeat_n(b'A', 70 * 1024));
    payload.push(b'\n');
    payload.extend_from_slice(b"final_after_long_line_marker\n");
    std::fs::write(&input_path, &payload).expect("write piped payload");

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg("sh")
        .arg("-c")
        .arg(format!(
            "'{}' < '{}'",
            env!("CARGO_BIN_EXE_tigrs"),
            input_path.display()
        ))
        .current_dir(dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs piped with non-utf8 + long line");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let quit = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    if !screen.wait_for(ALT_SCREEN, 1, Duration::from_secs(10)) {
        quit(&mut child);
        panic!("tigrs piped mode never painted first frame");
    }

    // Jump to bottom to inspect the trailing marker after non-UTF-8 and >64 KiB lines
    let _ = master.write_all(b"G");
    let _ = master.flush();
    let _ = screen.wait_for("final_after_long_line_marker", 1, Duration::from_secs(5));

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs piped mode");
    assert!(status.success(), "tigrs piped mode failed: {status}");

    let raw = screen.contents();
    let clean = tigrs_core::ansi::strip_control_chars(&raw);
    assert!(
        clean.contains("final_after_long_line_marker"),
        "piped mode must not truncate after non-UTF-8 or >64 KiB lines, got:\n{clean}"
    );
    assert!(
        !clean.contains("[main]"),
        "piped mode should open PagerView rather than MainView, got:\n{clean}"
    );
}

#[test]
fn test_pty_main_view_propagates_revwalk_error_to_nonzero_exit() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let fake_home = tempfile::tempdir().expect("temp home");
    init_comprehensive_repo(dir.path());

    // Keep the worktree clean so `MainView` transitions deterministically from
    // `"Loading commits..."` to `"No commits found."` once the revwalk worker errors and exits.
    let checkout_st = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["checkout", "--", "hello.txt"])
        .current_dir(dir.path())
        .status()
        .expect("clean worktree");
    assert!(checkout_st.success());

    // Delete the root commit loose object (without a shallow file) so HEAD resolves
    // cleanly, but the background revwalk encounters a missing parent object.
    let root_out = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["rev-list", "--max-parents=0", "HEAD"])
        .current_dir(dir.path())
        .output()
        .expect("find root commit");
    assert!(root_out.status.success());
    let root_hex = String::from_utf8_lossy(&root_out.stdout).trim().to_string();
    let root_obj = dir
        .path()
        .join(".git/objects")
        .join(&root_hex[..2])
        .join(&root_hex[2..]);
    assert!(root_obj.is_file(), "expected loose root commit object");
    std::fs::remove_file(&root_obj).expect("remove root commit object");

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .current_dir(dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs on corrupt repo");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let quit = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    if !screen.wait_for(ALT_SCREEN, 1, Duration::from_secs(10)) {
        quit(&mut child);
        panic!("tigrs never painted first frame on corrupt repo");
    }

    // Wait until the background revwalk worker terminates with the missing-parent error
    // (dropping `tx` flips `MainView` from `"Loading commits..."` to `"No commits found."`).
    if !screen.wait_for("No commits found.", 1, Duration::from_secs(5)) {
        quit(&mut child);
        panic!(
            "background revwalk did not finish on corrupt repo, screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );
    }

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs on corrupt repo");
    assert!(
        !status.success(),
        "tigrs must exit non-zero when background revwalk reports a walk_error, got: {status}"
    );
}

#[test]
fn test_pty_round18_ambient_git_dir_and_index_do_not_hijack_target_repo() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let root = tempfile::tempdir().expect("temp root");
    let fake_home = tempfile::tempdir().expect("temp home");
    let r1 = root.path().join("repo_target");
    let r2 = root.path().join("repo_ambient");
    std::fs::create_dir_all(&r1).unwrap();
    std::fs::create_dir_all(&r2).unwrap();

    let run_git = |dir: &std::path::Path, args: &[&str]| -> String {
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
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    run_git(&r1, &["init", "-b", "main"]);
    std::fs::write(r1.join("target.txt"), "v1\n").unwrap();
    run_git(&r1, &["add", "target.txt"]);
    run_git(&r1, &["commit", "-m", "target initial"]);
    std::fs::write(r1.join("target.txt"), "v2_modified\n").unwrap();

    run_git(&r2, &["init", "-b", "main"]);
    std::fs::write(r2.join("ambient.txt"), "clean_r2\n").unwrap();
    run_git(&r2, &["add", "ambient.txt"]);
    run_git(&r2, &["commit", "-m", "ambient initial"]);

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .arg("-C")
        .arg(&r1)
        .arg("status")
        .env("GIT_DIR", r2.join(".git"))
        .env("GIT_COMMON_DIR", r2.join(".git"))
        .env("GIT_INDEX_FILE", r2.join(".git/index"))
        .env("GIT_OBJECT_DIRECTORY", r2.join(".git/objects"))
        .env("TERM", "xterm-256color")
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .spawn()
        .expect("spawn tigrs status with ambient GIT_DIR/GIT_INDEX_FILE");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    if !screen.wait_for("target.txt", 1, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "tigrs -C r1 status did not show target.txt under ambient GIT_DIR=r2/.git, screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );
    }

    // Move to target.txt if needed and press `u` to stage it via Tier-2 git subprocess.
    master.write_all(b"u").expect("send stage");
    master.flush().expect("flush");
    let stage_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < stage_deadline {
        let st = run_git(&r1, &["status", "--porcelain"]);
        if st.starts_with("M  target.txt") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs -C r1 status with ambient env");
    assert!(status.success(), "tigrs exited non-zero: {status}");

    let r1_status = run_git(&r1, &["status", "--porcelain"]);
    assert!(
        r1_status.starts_with("M  target.txt"),
        "expected target.txt to be staged in r1, got r1 status: {r1_status:?}"
    );
    let r2_status = run_git(&r2, &["status", "--porcelain"]);
    assert!(
        r2_status.trim().is_empty(),
        "ambient GIT_DIR/GIT_INDEX_FILE repo r2 must remain completely untouched, got: {r2_status:?}"
    );
    let _ = run_git(&r2, &["fsck", "--full"]);
}

#[test]
fn test_pty_round19_ambient_glob_and_icase_pathspecs_do_not_break_tigrs() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let root = tempfile::tempdir().expect("temp root");
    let fake_home = tempfile::tempdir().expect("temp home");
    let run_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .current_dir(root.path())
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    run_git(&["init", "-b", "main"]);
    std::fs::write(root.path().join("alpha.txt"), "v1\n").unwrap();
    run_git(&["add", "alpha.txt"]);
    run_git(&["commit", "-m", "initial"]);
    std::fs::write(root.path().join("alpha.txt"), "v2_edited\n").unwrap();

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .arg("-C")
        .arg(root.path())
        .arg("status")
        .env("GIT_GLOB_PATHSPECS", "1")
        .env("GIT_ICASE_PATHSPECS", "1")
        .env("TERM", "xterm-256color")
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .spawn()
        .expect("spawn tigrs status with ambient GIT_GLOB_PATHSPECS/GIT_ICASE_PATHSPECS");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    if !screen.wait_for("alpha.txt", 1, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "tigrs status did not show alpha.txt under ambient GIT_GLOB_PATHSPECS=1, screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );
    }

    master.write_all(b"u").expect("send stage");
    master.flush().expect("flush");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if run_git(&["status", "--porcelain"]).starts_with("M  alpha.txt") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs status with glob/icase env");
    assert!(status.success(), "tigrs exited non-zero: {status}");

    let st = run_git(&["status", "--porcelain"]);
    assert!(
        st.starts_with("M  alpha.txt"),
        "expected alpha.txt staged under ambient GIT_GLOB_PATHSPECS/GIT_ICASE_PATHSPECS, got: {st:?}"
    );
}

#[test]
fn test_pty_read_only_status_honors_global_excludes_file_and_read_only_symlink_worktree() {
    #[cfg(unix)]
    struct RestorePermissions {
        path: std::path::PathBuf,
        mode: u32,
    }
    #[cfg(unix)]
    impl Drop for RestorePermissions {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
        }
    }

    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let root = tempfile::tempdir().expect("temp root");
    let fake_home = tempfile::tempdir().expect("temp home");
    let repo_dir = root.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Alice Developer")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice Developer")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .current_dir(&repo_dir)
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

    run_git(&["init", "-b", "main"]);
    std::fs::write(repo_dir.join("tracked.txt"), "hello\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("tracked.txt", repo_dir.join("tracked_link")).unwrap();
    #[cfg(unix)]
    run_git(&["add", "tracked.txt", "tracked_link"]);
    #[cfg(not(unix))]
    run_git(&["add", "tracked.txt"]);
    run_git(&["commit", "-m", "initial"]);

    // Global ignore file configured via GIT_CONFIG_GLOBAL (Source::User).
    let global_ignore = root.path().join("global_ignore");
    std::fs::write(&global_ignore, "*.local\n").unwrap();
    let global_gitconfig = root.path().join("gitconfig");
    std::fs::write(
        &global_gitconfig,
        format!("[core]\n\texcludesFile = {}\n", global_ignore.display()),
    )
    .unwrap();

    // One globally-ignored file (must NOT appear) and one genuine untracked file (MUST appear).
    std::fs::write(repo_dir.join("secret.local"), "ignored\n").unwrap();
    std::fs::write(repo_dir.join("visible_untracked.txt"), "show me\n").unwrap();

    // Lock the worktree root read-only (0555) so any `probe_symlink` attempt fails with EACCES
    // and would falsely report `tracked_link` as modified.
    #[cfg(unix)]
    let _ro_guard = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&repo_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        RestorePermissions {
            path: repo_dir.clone(),
            mode: 0o755,
        }
    };

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let mut child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .arg("-C")
        .arg(&repo_dir)
        .arg("--read-only")
        .arg("status")
        .env("GIT_CONFIG_GLOBAL", &global_gitconfig)
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("TERM", "xterm-256color")
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .spawn()
        .expect("spawn tigrs --read-only status");

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    if !screen.wait_for("visible_untracked.txt", 1, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "tigrs --read-only status did not render visible_untracked.txt, screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );
    }

    let raw_screen = screen.contents();
    let rendered = tigrs_core::ansi::strip_control_chars(&raw_screen);
    assert!(
        !rendered.contains("secret.local"),
        "globally ignored secret.local must not appear in tigrs status, screen:\n{rendered}"
    );
    assert!(
        !rendered.contains("tracked_link"),
        "clean symlink in read-only worktree must not be falsely flagged as dirty, screen:\n{rendered}"
    );

    // Trigger an explicit reload (`R` -> `purge_worktree_caches` -> `gix::Repository::reload`)
    // and verify promoted `core.symlinks` + global `core.excludesFile` survive the reload.
    let pre_refresh_len = raw_screen.len();
    master.write_all(b"R").expect("send refresh");
    master.flush().expect("flush refresh");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if screen.contents().len() > pre_refresh_len {
            std::thread::sleep(Duration::from_millis(250));
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let post_refresh_raw = screen.contents();
    let post_refresh_rendered = tigrs_core::ansi::strip_control_chars(&post_refresh_raw);
    assert!(
        !post_refresh_rendered.contains("secret.local"),
        "globally ignored secret.local must remain hidden after `R` reload, screen:\n{post_refresh_rendered}"
    );
    assert!(
        !post_refresh_rendered.contains("tracked_link"),
        "clean symlink in 0555 worktree must remain clean after `R` reload, screen:\n{post_refresh_rendered}"
    );

    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush");
    let status = wait_child_bounded(&mut child, &screen, "tigrs --read-only status");
    assert!(status.success(), "tigrs exited non-zero: {status}");
}

#[test]
fn test_pty_piped_and_redirected_stdin_handover_rebinds_child_stdin_to_tty_and_allows_editor() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }

    // Part A: Piped pager mode (`printf ... | tigrs`) running interactive `:!sh`
    // must give the child `/dev/tty` on fd 0 rather than the exhausted pipe.
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let fake_home = tempfile::tempdir().expect("temp home");
        let marker_path = dir.path().join("piped_handover_marker.txt");
        let input_path = dir.path().join("piped_input.txt");
        std::fs::write(&input_path, "piped line 1\npiped line 2\n").unwrap();

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let mut child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "'{}' < '{}'",
                env!("CARGO_BIN_EXE_tigrs"),
                input_path.display()
            ))
            .current_dir(dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn tigrs piped mode for handover test");

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        if !screen.wait_for("piped line 1", 1, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "piped tigrs did not paint pager view; screen:\n{}",
                tigrs_core::ansi::strip_control_chars(&screen.contents())
            );
        }

        // Launch a foreground `:!` command that checks `test -t 0` and reads a line from stdin.
        let prompt_cmd = format!(
            ":!sh -c 'if test -t 0; then IFS= read -r line; printf \"TTY=yes:%s\\n\" \"$line\" > \"{}\"; else printf \"TTY=no\\n\" > \"{}\"; fi'\r",
            marker_path.display(),
            marker_path.display(),
        );
        master
            .write_all(prompt_cmd.as_bytes())
            .expect("send prompt command");
        master.flush().expect("flush prompt");

        // Wait briefly for the child shell to start and block on `read -r`, then type a line on the PTY.
        std::thread::sleep(Duration::from_millis(300));
        master
            .write_all(b"hello-from-tty\r")
            .expect("send line to child tty");
        master.flush().expect("flush child line");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if marker_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        master.write_all(b"Q").expect("send quit");
        master.flush().expect("flush quit");
        let status = wait_child_bounded(&mut child, &screen, "piped handover tigrs");
        assert!(status.success(), "piped handover tigrs exited: {status}");

        let marker = std::fs::read_to_string(&marker_path).unwrap_or_default();
        assert_eq!(
            marker.trim(),
            "TTY=yes:hello-from-tty",
            "foreground `:!` in piped mode must attach `/dev/tty` to child stdin"
        );
    }

    // Part B: Repo view with redirected stdin (`tigrs status </dev/null`) must allow
    // pressing `e` to launch `$EDITOR` with `/dev/tty` on fd 0 instead of refusing with
    // "Cannot open editor in piped mode".
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let repo_dir = tempfile::tempdir().expect("temp repo");
        let fake_home = tempfile::tempdir().expect("temp home");
        init_comprehensive_repo(repo_dir.path());
        let editor_marker = fake_home.path().join("editor_tty_marker.txt");
        let editor_script = fake_home.path().join("fake_editor.sh");
        std::fs::write(
            &editor_script,
            format!(
                "#!/bin/sh\nif test -t 0; then\n  printf 'EDITOR_TTY=yes:%s\\n' \"$*\" > '{}'\nelse\n  printf 'EDITOR_TTY=no:%s\\n' \"$*\" > '{}'\nfi\n",
                editor_marker.display(),
                editor_marker.display(),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&editor_script, std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let mut child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "'{}' status < /dev/null",
                env!("CARGO_BIN_EXE_tigrs")
            ))
            .current_dir(repo_dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .env("TIG_EDITOR", &editor_script)
            .env_remove("EDITOR")
            .env_remove("GIT_EDITOR")
            .spawn()
            .expect("spawn tigrs status </dev/null");

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        if !screen.wait_for("modified hello.txt", 1, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "tigrs status </dev/null did not focus hello.txt; screen:\n{}",
                tigrs_core::ansi::strip_control_chars(&screen.contents())
            );
        }

        // `StatusView` opens directly focused on `hello.txt`; press `e` to launch $EDITOR.
        master.write_all(b"e").expect("press e to edit hello.txt");
        master.flush().expect("flush");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if editor_marker.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        master.write_all(b"Q").expect("send quit");
        master.flush().expect("flush quit");
        let status = wait_child_bounded(&mut child, &screen, "tigrs status </dev/null editor");
        assert!(status.success(), "tigrs status </dev/null exited: {status}");

        let marker = std::fs::read_to_string(&editor_marker).unwrap_or_default();
        assert!(
            marker.starts_with("EDITOR_TTY=yes:") && marker.contains("hello.txt"),
            "pressing `e` in `tigrs status </dev/null` must invoke $EDITOR with TTY stdin on hello.txt, got: {marker:?}; screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );
    }
}

#[test]
fn test_pty_piped_mode_plus_line_jump_and_sigterm_exit_code() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }

    // Part A: `tigrs +35` in piped pager mode jumps directly to line 35 of 40.
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let fake_home = tempfile::tempdir().expect("temp home");
        let input_path = dir.path().join("numbered.txt");
        let mut body = String::new();
        for i in 1..=40 {
            use std::fmt::Write as _;
            let _ = writeln!(body, "numbered_row_{i:02}");
        }
        std::fs::write(&input_path, body).expect("write numbered lines");

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let mut child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "'{}' +35 < '{}'",
                env!("CARGO_BIN_EXE_tigrs"),
                input_path.display()
            ))
            .current_dir(dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn tigrs +35 piped");

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        if !screen.wait_for("numbered_row_35", 1, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "piped `tigrs +35` did not render numbered_row_35; screen:\n{}",
                tigrs_core::ansi::strip_control_chars(&screen.contents())
            );
        }

        let raw = screen.contents();
        let clean = tigrs_core::ansi::strip_control_chars(&raw);
        assert!(
            clean.contains("line 35 of 40"),
            "piped `tigrs +35` should position cursor on line 35 of 40, got:\n{clean}"
        );

        master.write_all(b"Q").expect("send quit");
        master.flush().expect("flush");
        let status = wait_child_bounded(&mut child, &screen, "piped tigrs +35");
        assert!(status.success(), "piped tigrs +35 exited: {status}");
    }

    // Part B: SIGTERM terminates cleanly, restores the alternate screen (`\x1b[?1049l`),
    // and exits with POSIX signal code 128 + 15 = 143.
    {
        use rustix::process::{Pid, Signal, kill_process};

        let Some(pty) = open_pty() else {
            return;
        };
        let repo_dir = tempfile::tempdir().expect("temp repo");
        let fake_home = tempfile::tempdir().expect("temp home");
        init_comprehensive_repo(repo_dir.path());
        let pid_file = fake_home.path().join("tigrs.pid");

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let mut child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "printf '%s\\n' \"$$\" > '{}'; exec '{}' status",
                pid_file.display(),
                env!("CARGO_BIN_EXE_tigrs")
            ))
            .current_dir(repo_dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn tigrs for SIGTERM test");

        drop(cmd);
        drop(pty.slave);
        let _master_keepalive = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        if !screen.wait_for("hello.txt", 1, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "tigrs status did not render before SIGTERM; screen:\n{}",
                tigrs_core::ansi::strip_control_chars(&screen.contents())
            );
        }

        let pid_raw: i32 = std::fs::read_to_string(&pid_file)
            .expect("read pid file")
            .trim()
            .parse()
            .expect("parse pid");
        let target_pid = Pid::from_raw(pid_raw).expect("valid pid");
        kill_process(target_pid, Signal::TERM).expect("send SIGTERM");

        let status = wait_child_bounded(&mut child, &screen, "tigrs SIGTERM");
        assert_eq!(
            status.code(),
            Some(128 + 15),
            "SIGTERM must exit with 128 + SIGTERM (143), got: {status:?}"
        );
        assert!(
            screen.wait_for("\x1b[?1049l", 1, Duration::from_secs(2)),
            "SIGTERM exit must restore alternate screen (\\x1b[?1049l)"
        );
    }
}

/// Ensures child PTY processes are killed and reaped even if an assertion panics.
struct PtyChildGuard(Option<std::process::Child>);

impl PtyChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn wait_bounded(mut self, screen: &Screen, context: &str) -> std::process::ExitStatus {
        let mut child = self.0.take().expect("child already waited");
        wait_child_bounded(&mut child, screen, context)
    }
}

impl Drop for PtyChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn test_pty_mouse_default_capture_context_menu_hover_and_post_close_click_and_drag() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let repo_dir = tempfile::tempdir().expect("temp repo");
    let fake_home = tempfile::tempdir().expect("temp home");
    init_comprehensive_repo(repo_dir.path());

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .current_dir(repo_dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs default mouse PTY");
    let guard = PtyChildGuard::new(child);

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    // 1. Default startup emits +1000 +1002 +1006 and NO ?1003h idle hover tracking.
    assert!(
        screen.wait_for("initial commit", 1, Duration::from_secs(10)),
        "tigrs did not paint commit rows; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );
    assert!(
        screen.wait_for("Unstaged changes", 1, Duration::from_secs(10)),
        "tigrs did not paint warmup Unstaged changes row; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );
    // Allow `commit_presented_hits()` + `set_hit_revision()` to publish after the flush.
    std::thread::sleep(Duration::from_millis(40));
    let startup_raw = screen.contents();
    assert!(
        startup_raw.contains("\x1b[?1000h\x1b[?1002h\x1b[?1006h"),
        "default startup must enable SGR button+drag capture (+1000 +1002 +1006)"
    );
    assert!(
        !startup_raw.contains("\x1b[?1003h"),
        "normal browsing must NEVER enable ?1003h idle hover motion"
    );

    // 2. Right-click on row 3 (1-based SGR row 3 = second commit / commit row) opens context menu
    //    and enables ?1003h hover tracking strictly during Browse.
    let rearm_before = startup_raw
        .matches("\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h")
        .count();
    master
        .write_all(b"\x1b[<2;10;3M\x1b[<2;10;3m")
        .expect("send right click");
    master.flush().expect("flush");

    assert!(
        screen.wait_for("\x1b[?1003h", 1, Duration::from_secs(5)),
        "opening context menu must enable ?1003h hover tracking; raw len={}",
        screen.contents().len()
    );
    assert!(
        screen.wait_for("Options", 1, Duration::from_secs(5)),
        "context menu must render Options entry; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );

    // Send an unpressed hover motion event while the context menu is open.
    master
        .write_all(b"\x1b[<35;12;5M")
        .expect("send hover motion");
    master.flush().expect("flush");

    // 3. Click outside context menu (col 78, row 22) -> dismisses menu AND emits -1003 +1000 +1002 +1006.
    master
        .write_all(b"\x1b[<0;78;22M\x1b[<0;78;22m")
        .expect("send outside click");
    master.flush().expect("flush");

    assert!(
        screen.wait_for(
            "\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h",
            rearm_before + 1,
            Duration::from_secs(5)
        ),
        "closing context menu must disable ?1003l and re-arm +1000 +1002 +1006"
    );

    // 4. Verify a SECOND normal click AND a split-divider drag still work after closing the menu!
    // Click commit row 4 (1-based row 4) and press Enter to open horizontal split diff (80x24 -> secondary at 0-based y=8, 1-based row 9).
    master
        .write_all(b"\x1b[<0;10;4M\x1b[<0;10;4m")
        .expect("send post-close normal click");
    master.flush().expect("flush");
    std::thread::sleep(Duration::from_millis(80));
    master.write_all(b"\r").expect("open split diff");
    master.flush().expect("flush");

    assert!(
        screen.wait_for("[diff]", 1, Duration::from_secs(5)),
        "post-close click + Enter must open split [diff]; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );

    // Drag the horizontal split lower title bar from 1-based row 9 down to row 12 (24 - 11 = 13 rows -> 54%).
    master
        .write_all(b"\x1b[<0;15;9M")
        .expect("arm horizontal divider drag");
    master.flush().expect("flush");
    std::thread::sleep(Duration::from_millis(40));
    master
        .write_all(b"\x1b[<32;15;12M")
        .expect("drag horizontal divider");
    master.flush().expect("flush");
    assert!(
        screen.wait_for("% ", 1, Duration::from_secs(5)),
        "post-close divider drag must paint live size guide badge; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );
    master
        .write_all(b"\x1b[<0;15;12m")
        .expect("release horizontal divider");
    master.flush().expect("flush");

    // 5. Clean quit disables mouse capture (-1003 -1002 -1000 -1006) and restores alt screen.
    master.write_all(b"Q").expect("quit");
    master.flush().expect("flush");
    let status = guard.wait_bounded(&screen, "default mouse PTY");
    assert!(status.success(), "default mouse PTY failed: {status}");

    assert!(
        screen.wait_for("\x1b[?1049l", 1, Duration::from_secs(2)),
        "clean exit must restore alternate screen"
    );
    let final_raw = screen.contents();
    assert!(
        final_raw.contains("\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1015l\x1b[?1006l"),
        "clean exit must disable all mouse capture modes"
    );
}

#[test]
fn test_pty_no_mouse_flag_live_toggle_and_piped_mode() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }

    // Part A: `--no-mouse` emits zero mouse-enable sequences; live `:set mouse = on` / `off` toggles capture cleanly.
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let repo_dir = tempfile::tempdir().expect("temp repo");
        let fake_home = tempfile::tempdir().expect("temp home");
        init_comprehensive_repo(repo_dir.path());

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg(env!("CARGO_BIN_EXE_tigrs"))
            .args(["--no-mouse", "status"])
            .current_dir(repo_dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn tigrs --no-mouse status");
        let guard = PtyChildGuard::new(child);

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        assert!(
            screen.wait_for("hello.txt", 1, Duration::from_secs(10)),
            "--no-mouse status did not paint"
        );
        let before_toggle = screen.contents();
        assert!(
            !before_toggle.contains("\x1b[?1000h")
                && !before_toggle.contains("\x1b[?1002h")
                && !before_toggle.contains("\x1b[?1003h")
                && !before_toggle.contains("\x1b[?1006h"),
            "--no-mouse must emit zero mouse-enable escape sequences on startup"
        );

        // Live toggle ON via `:set mouse = on`.
        master
            .write_all(b":set mouse = on\r")
            .expect("enable mouse live");
        master.flush().expect("flush");
        assert!(
            screen.wait_for(
                "\x1b[?1000h\x1b[?1002h\x1b[?1006h",
                1,
                Duration::from_secs(5)
            ),
            ":set mouse = on must emit +1000 +1002 +1006"
        );

        // Live toggle OFF via `:set mouse = off`.
        master
            .write_all(b":set mouse = off\r")
            .expect("disable mouse live");
        master.flush().expect("flush");
        assert!(
            screen.wait_for(
                "\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l",
                1,
                Duration::from_secs(5)
            ),
            ":set mouse = off must emit -1003 -1002 -1000 -1006"
        );

        master.write_all(b"Q").expect("quit");
        master.flush().expect("flush");
        let status = guard.wait_bounded(&screen, "--no-mouse live toggle");
        assert!(status.success(), "--no-mouse live toggle failed: {status}");
    }

    // Part B: Piped pager mode respects `--no-mouse` (zero mouse-enable sequences).
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let fake_home = tempfile::tempdir().expect("temp home");

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "printf 'piped_no_mouse_1\\npiped_no_mouse_2\\n' | '{}' --no-mouse",
                env!("CARGO_BIN_EXE_tigrs")
            ))
            .current_dir(dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn piped --no-mouse");
        let guard = PtyChildGuard::new(child);

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        assert!(
            screen.wait_for("piped_no_mouse_1", 1, Duration::from_secs(10)),
            "piped --no-mouse did not paint"
        );
        let raw = screen.contents();
        assert!(
            !raw.contains("\x1b[?1000h")
                && !raw.contains("\x1b[?1002h")
                && !raw.contains("\x1b[?1003h")
                && !raw.contains("\x1b[?1006h"),
            "piped --no-mouse must emit zero mouse-enable sequences"
        );

        master.write_all(b"Q").expect("quit");
        master.flush().expect("flush");
        let status = guard.wait_bounded(&screen, "piped --no-mouse");
        assert!(status.success(), "piped --no-mouse failed: {status}");
    }

    // Part C: Piped pager mode enables default mouse capture and responds to wheel scroll.
    {
        let Some(pty) = open_pty() else {
            return;
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let fake_home = tempfile::tempdir().expect("temp home");
        let input_path = dir.path().join("pager_lines.txt");
        let mut content = String::new();
        for i in 1..=30 {
            use std::fmt::Write as _;
            let _ = writeln!(content, "pager_row_{i:02}");
        }
        std::fs::write(&input_path, &content).expect("write pager lines");

        let mut cmd = Command::new("setsid");
        isolate_tigrs_env(&mut cmd, fake_home.path());
        let child = cmd
            .arg("--wait")
            .arg("--ctty")
            .arg("sh")
            .arg("-c")
            .arg(format!(
                "'{}' < '{}'",
                env!("CARGO_BIN_EXE_tigrs"),
                input_path.display()
            ))
            .current_dir(dir.path())
            .stdin(pty.slave.try_clone().expect("clone pts"))
            .stdout(pty.slave.try_clone().expect("clone pts"))
            .stderr(pty.slave.try_clone().expect("clone pts"))
            .env("TERM", "xterm-256color")
            .spawn()
            .expect("spawn piped default mouse");
        let guard = PtyChildGuard::new(child);

        drop(cmd);
        drop(pty.slave);
        let mut master = pty.master.try_clone().expect("clone pty master");
        let screen = Screen::capture(pty.master);

        assert!(
            screen.wait_for("pager_row_01", 1, Duration::from_secs(10)),
            "piped default mouse did not paint"
        );
        let startup = screen.contents();
        assert!(startup.contains("\x1b[?1000h\x1b[?1002h\x1b[?1006h"));
        assert!(!startup.contains("\x1b[?1003h"));

        // Send SGR wheel down (`65`) at (5, 3) -> moves cursor down by default mouse_scroll = 3 (line 1 -> line 4).
        master
            .write_all(b"\x1b[<65;5;3M")
            .expect("send SGR wheel down");
        master.flush().expect("flush");
        assert!(
            screen.wait_for("line 4 of 30", 1, Duration::from_secs(5)),
            "piped pager wheel down must scroll by default mouse_scroll=3; screen:\n{}",
            tigrs_core::ansi::strip_control_chars(&screen.contents())
        );

        master.write_all(b"Q").expect("quit");
        master.flush().expect("flush");
        let status = guard.wait_bounded(&screen, "piped default mouse");
        assert!(status.success(), "piped default mouse failed: {status}");
        assert!(
            screen.wait_for("\x1b[?1049l", 1, Duration::from_secs(2)),
            "piped default mouse must restore alternate screen on exit"
        );
        assert!(
            screen
                .contents()
                .contains("\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1015l\x1b[?1006l"),
            "piped default mouse must disable capture on exit"
        );
    }
}

/// Minimal RFC 4648 standard base64 decoder for verifying OSC 52 clipboard payloads in PTY E2E tests.
fn decode_base64_str(input: &str) -> String {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(bytes.len() % 4, 0, "invalid base64 length: {input:?}");
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut idx = 0usize;
    while idx + 3 < bytes.len() {
        let b0 = val(bytes[idx]).expect("valid base64 char 0");
        let b1 = val(bytes[idx + 1]).expect("valid base64 char 1");
        out.push((b0 << 2) | (b1 >> 4));
        if bytes[idx + 2] != b'=' {
            let b2 = val(bytes[idx + 2]).expect("valid base64 char 2");
            out.push((b1 << 4) | (b2 >> 2));
            if bytes[idx + 3] != b'=' {
                let b3 = val(bytes[idx + 3]).expect("valid base64 char 3");
                out.push((b2 << 6) | b3);
            }
        }
        idx += 4;
    }
    String::from_utf8(out).expect("valid UTF-8 base64 payload")
}

/// Finds the 1-based terminal row containing `needle` by scanning ANSI CUP (`\x1b[<row>;<col>H`)
/// positioning sequences emitted by `tigrs` on an 80x24 PTY.
fn find_pty_row_containing(raw: &str, needle: &str) -> Option<u16> {
    let mut rows = vec![String::new(); 25];
    let mut cur_row: usize = 1;
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                let start = i;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    let final_b = bytes[i];
                    if final_b == b'H' || final_b == b'f' {
                        let params = &raw[start..i];
                        let row_str = params.split(';').next().unwrap_or("1");
                        cur_row = row_str.parse::<usize>().unwrap_or(1).clamp(1, 24);
                    }
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() && bytes[i] != 0x07 {
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                i = i.saturating_add(1);
            } else {
                i += 2;
            }
            continue;
        }
        let ch = raw[i..].chars().next()?;
        if !ch.is_control() && cur_row < rows.len() {
            rows[cur_row].push(ch);
        }
        i += ch.len_utf8();
    }
    rows.iter()
        .enumerate()
        .skip(1)
        .find(|(_, line)| line.contains(needle))
        .map(|(r, _)| u16::try_from(r).unwrap())
}

#[test]
fn test_pty_diff_mouse_drag_selects_and_emits_osc52_clean_multiline_code() {
    if !tool_exists("setsid") || !tool_exists("git") {
        return;
    }
    let Some(pty) = open_pty() else {
        return;
    };

    let repo_dir = tempfile::tempdir().expect("temp repo");
    let fake_home = tempfile::tempdir().expect("temp home");
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .current_dir(repo_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run git");
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q", "."]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    std::fs::write(
        repo_dir.path().join("sample.rs"),
        "fn alpha() {\n    let x = 10;\n    let y = 20;\n}\n",
    )
    .expect("write sample.rs");
    run_git(&["add", "sample.rs"]);
    run_git(&["commit", "-qm", "add alpha"]);

    // Enable line numbers so the test proves they are stripped from the copied selection.
    let cfg_dir = fake_home.path().join(".config").join("tigrs");
    std::fs::create_dir_all(&cfg_dir).expect("create config dir");
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[view]\nline_number = true\ndiff_layout = \"unified\"\n",
    )
    .expect("write config.toml");

    let mut cmd = Command::new("setsid");
    isolate_tigrs_env(&mut cmd, fake_home.path());
    let child = cmd
        .arg("--wait")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_tigrs"))
        .args(["show", "HEAD"])
        .current_dir(repo_dir.path())
        .stdin(pty.slave.try_clone().expect("clone pts"))
        .stdout(pty.slave.try_clone().expect("clone pts"))
        .stderr(pty.slave.try_clone().expect("clone pts"))
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("spawn tigrs show HEAD");
    let guard = PtyChildGuard::new(child);

    drop(cmd);
    drop(pty.slave);
    let mut master = pty.master.try_clone().expect("clone pty master");
    let screen = Screen::capture(pty.master);

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let raw = screen.contents();
        let stripped = tigrs_core::ansi::strip_control_chars(&raw);
        if stripped.contains("let y = 20;") && stripped.contains("[diff] line 1 of") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let initial_raw = screen.contents();
    let initial_clean = tigrs_core::ansi::strip_control_chars(&initial_raw);
    assert!(
        initial_clean.contains("let y = 20;") && initial_clean.contains("   3 +    let y = 20;"),
        "tigrs show HEAD did not paint sample.rs diff with line numbers; screen:\n{initial_clean}"
    );
    let r_alpha = find_pty_row_containing(&initial_raw, "fn alpha() {")
        .expect("must locate 1-based row of `fn alpha() {`");
    let r_y = find_pty_row_containing(&initial_raw, "let y = 20;")
        .expect("must locate 1-based row of `let y = 20;`");
    assert!(
        r_y > r_alpha,
        "expected let y row ({r_y}) below fn alpha row ({r_alpha})"
    );

    // Drag from the line-number gutter (col 2) of `fn alpha() {` down to col 40 of `let y = 20;`
    // and release -> must auto-copy 3 clean code lines via OSC 52 (`\x1b]52;c;<b64>\x07`).
    let drag_seq = format!("\x1b[<0;2;{r_alpha}M\x1b[<32;40;{r_y}M\x1b[<0;40;{r_y}m");
    master
        .write_all(drag_seq.as_bytes())
        .expect("send SGR drag sequence");
    master.flush().expect("flush drag sequence");

    assert!(
        screen.wait_for("\x1b]52;c;", 1, Duration::from_secs(5)),
        "mouse drag release in DiffView must emit OSC 52 clipboard sequence; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );
    assert!(
        screen.wait_for("Copied 3 lines", 1, Duration::from_secs(5)),
        "status bar must confirm 3 copied lines; screen:\n{}",
        tigrs_core::ansi::strip_control_chars(&screen.contents())
    );

    let after_raw = screen.contents();
    let osc_prefix = "\x1b]52;c;";
    let osc_start = after_raw.rfind(osc_prefix).expect("OSC 52 start") + osc_prefix.len();
    let osc_end = after_raw[osc_start..]
        .find('\x07')
        .expect("OSC 52 BEL terminator")
        + osc_start;
    let decoded = decode_base64_str(&after_raw[osc_start..osc_end]);
    assert_eq!(
        decoded, "fn alpha() {\n    let x = 10;\n    let y = 20;",
        "OSC 52 clipboard payload must contain exact clean multi-line code without line numbers or +/- signs"
    );

    // Plain Esc clears selection WITHOUT closing DiffView, then `Q` exits cleanly.
    master.write_all(b"\x1b").expect("send Esc");
    master.flush().expect("flush Esc");
    std::thread::sleep(Duration::from_millis(120));
    master.write_all(b"Q").expect("send quit");
    master.flush().expect("flush quit");
    let status = guard.wait_bounded(&screen, "diff code selection PTY");
    assert!(status.success(), "diff code selection PTY exited: {status}");
}
