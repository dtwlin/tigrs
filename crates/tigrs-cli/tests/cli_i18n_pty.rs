// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! End-to-end CLI and PTY integration tests for multi-language (i18n) support,
//! locale precedence, charset & VT console gating, non-global `--lang`, piped
//! mode localization, restart-to-apply persistence, and zero-leak save isolation.

#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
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

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "I18n Tester")
        .env("GIT_AUTHOR_EMAIL", "i18n-tester@example.com")
        .env("GIT_COMMITTER_NAME", "I18n Tester")
        .env("GIT_COMMITTER_EMAIL", "i18n-tester@example.com")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("git command failed");
    assert!(status.success(), "git {args:?} failed");
}

fn create_i18n_test_repo() -> TempDir {
    let dir = TempDir::new().expect("create temp repo");
    let p = dir.path();
    git(p, &["init", "-b", "main"]);
    git(p, &["config", "user.name", "I18n Tester"]);
    git(p, &["config", "user.email", "i18n-tester@example.com"]);

    std::fs::write(
        p.join("main.rs"),
        "fn main() {\n    // flag literal: --lang\n    println!(\"hello\");\n}\n",
    )
    .expect("write main.rs");
    git(p, &["add", "main.rs"]);
    git(p, &["commit", "-m", "Initial i18n test commit"]);

    std::fs::write(p.join("untracked.txt"), "untracked file for status\n")
        .expect("write untracked.txt");
    dir
}

struct Pty {
    master: File,
    slave: File,
}

fn open_pty(cols: u16, rows: u16) -> Option<Pty> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).ok()?;
    grantpt(&master).ok()?;
    unlockpt(&master).ok()?;
    let name = ptsname(&master, Vec::new()).ok()?;
    // Open slave with `O_NOCTTY | O_CLOEXEC` so a session-leader / headless test process
    // never steals the slave PTY as its own controlling terminal (which would make
    // `setsid --ctty` fail with EPERM).
    let slave_fd = open_raw(
        OsStr::from_bytes(name.as_bytes()),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let slave = File::from(slave_fd);
    let _ = tcsetwinsize(
        &slave,
        Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    );
    Some(Pty {
        master: File::from(master),
        slave,
    })
}

fn setsid_supports_ctty() -> bool {
    Command::new("setsid")
        .arg("--help")
        .output()
        .is_ok_and(|out| {
            out.status.success() && {
                let text = String::from_utf8_lossy(&out.stdout);
                let err = String::from_utf8_lossy(&out.stderr);
                (text.contains("--wait") || err.contains("--wait"))
                    && (text.contains("--ctty") || err.contains("--ctty"))
            }
        })
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn strip_ansi(raw: &str) -> String {
    tigrs_core::ansi::strip_control_chars(raw).into_owned()
}

fn decode_slice(buf: &Mutex<Vec<u8>>, from: usize) -> String {
    let guard = buf.lock().expect("lock capture");
    let start = from.min(guard.len());
    String::from_utf8_lossy(&guard[start..]).into_owned()
}

fn apply_isolated_env(cmd: &mut Command, home: &Path, cwd: &Path) {
    let xdg_config = home.join(".config");
    let xdg_data = home.join(".local/share");
    let _ = std::fs::create_dir_all(&xdg_config);
    let _ = std::fs::create_dir_all(&xdg_data);
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_DATA_HOME", xdg_data)
        .env("TERM", "xterm-256color")
        .env("COLUMNS", "120")
        .env("LINES", "30")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("TIGRS_CONFIG")
        .env_remove("TIGRS_HISTORY")
        .env_remove("TIGRS_FRAME_STATS")
        .env_remove("TIGRS_LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_CTYPE")
        .env_remove("LC_MESSAGES")
        .env_remove("LANGUAGE")
        .env_remove("LANG");
}

fn base_isolated_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(TIGRS_BIN);
    apply_isolated_env(&mut cmd, home, cwd);
    cmd
}

fn write_user_config(home: &Path, contents: &str) {
    let dir = home.join(".config/tigrs");
    std::fs::create_dir_all(&dir).expect("create config dir");
    std::fs::write(dir.join("config.toml"), contents).expect("write config.toml");
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Spawns a prepared `Command` wired to `pty`, captures raw bytes (avoiding UTF-8
/// chunk boundary splits), waits for `wait_needle`, drives per-keystroke assertions
/// scoped strictly to output emitted after each keystroke, quits cleanly with `Q`,
/// and returns the full ANSI-stripped transcript.
fn drive_pty_session(
    pty: Pty,
    mut cmd: Command,
    label: &str,
    wait_needle: &str,
    keys: &[(&[u8], Option<&str>)],
) -> String {
    let slave_in = pty.slave.try_clone().expect("clone slave stdin");
    let slave_out = pty.slave.try_clone().expect("clone slave stdout");
    let slave_err = pty.slave;
    cmd.stdin(Stdio::from(slave_in))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err));

    let child = cmd.spawn().expect("spawn tigrs in PTY");
    // Drop `cmd` immediately so the parent closes its copies of the slave PTY FDs.
    drop(cmd);
    let mut guard = ChildGuard(child);

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap_clone = Arc::clone(&captured);
    let mut reader = pty.master.try_clone().expect("clone master reader");
    let mut writer = pty.master;

    let reader_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            if let Ok(mut sink) = cap_clone.lock() {
                sink.extend_from_slice(&buf[..n]);
            }
        }
    });

    let wait_for_text = |needle: &str, from_offset: usize, timeout: Duration| -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            let raw = decode_slice(&captured, from_offset);
            if raw.contains(needle) || strip_ansi(&raw).contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    };

    assert!(
        wait_for_text(ALT_SCREEN_ENTER, 0, Duration::from_secs(6)),
        "{label}: never entered alt screen; output:\n{}",
        strip_ansi(&decode_slice(&captured, 0))
    );
    assert!(
        wait_for_text(wait_needle, 0, Duration::from_secs(6)),
        "{label}: never rendered {wait_needle:?}; screen:\n{}",
        strip_ansi(&decode_slice(&captured, 0))
    );

    for &(seq, expect_after) in keys {
        let mark = captured.lock().expect("lock capture").len();
        writer.write_all(seq).expect("write keys to PTY");
        writer.flush().expect("flush PTY");
        if let Some(needle) = expect_after {
            assert!(
                wait_for_text(needle, mark, Duration::from_secs(6)),
                "{label}: never rendered {needle:?} after keys {seq:?}; delta:\n{}\nfull screen:\n{}",
                strip_ansi(&decode_slice(&captured, mark)),
                strip_ansi(&decode_slice(&captured, 0))
            );
        } else {
            std::thread::sleep(Duration::from_millis(80));
        }
    }

    // Quit cleanly with plain `Q` (callers that opened a modal close it first via `q`).
    let _ = writer.write_all(b"Q");
    let _ = writer.flush();

    let exit_start = Instant::now();
    let status = loop {
        if let Some(st) = guard.0.try_wait().expect("poll child") {
            break st;
        }
        if exit_start.elapsed() >= Duration::from_secs(6) {
            let _ = guard.0.kill();
            let _ = guard.0.wait();
            panic!(
                "{label}: did not exit cleanly after 'Q'; screen:\n{}",
                strip_ansi(&decode_slice(&captured, 0))
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(writer);
    // All slave PTY descriptors are closed after the child exits, so the reader
    // deterministically drains any remaining buffered bytes and reaches EOF/EIO.
    let _ = reader_handle.join();

    let text = strip_ansi(&decode_slice(&captured, 0));
    assert!(
        status.success(),
        "{label}: exited with failure status {status}; output:\n{text}"
    );
    text
}

/// Runs `tigrs` inside a PTY with custom args and env overrides, returning `None`
/// only when `/dev/ptmx` cannot be opened in a restricted environment.
#[must_use]
fn run_tigrs_pty(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    wait_needle: &str,
    keys: &[(&[u8], Option<&str>)],
) -> Option<String> {
    if !setsid_supports_ctty() {
        return None;
    }
    let pty = open_pty(120, 30)?;
    // Use `setsid --wait --ctty` so `/dev/tty` inside `tigrs` attaches to this
    // 120x30 test PTY rather than inheriting the host terminal's dimensions or stdin.
    let mut cmd = Command::new("setsid");
    apply_isolated_env(&mut cmd, home, cwd);
    cmd.arg("--wait").arg("--ctty").arg(TIGRS_BIN).args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let label = format!("tigrs {args:?} (envs={envs:?})");
    Some(drive_pty_session(pty, cmd, &label, wait_needle, keys))
}

/// Runs `tigrs` in piped pager mode under `setsid --wait --ctty` so `/dev/tty`
/// attaches cleanly to the test PTY while stdin receives `piped_input`.
#[must_use]
fn run_tigrs_piped_pty(
    home: &Path,
    cwd: &Path,
    shell_pipeline: &str,
    envs: &[(&str, &str)],
    wait_needle: &str,
) -> Option<String> {
    if !setsid_supports_ctty() {
        return None;
    }
    let pty = open_pty(120, 30)?;
    let mut cmd = Command::new("setsid");
    apply_isolated_env(&mut cmd, home, cwd);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.arg("--wait")
        .arg("--ctty")
        .arg("sh")
        .arg("-c")
        .arg(shell_pipeline);
    let label = format!("piped `{shell_pipeline}` (envs={envs:?})");
    Some(drive_pty_session(pty, cmd, &label, wait_needle, &[]))
}

#[test]
fn test_invalid_lang_flag_exits_nonzero_in_repo_and_piped_modes() {
    let repo = create_i18n_test_repo();
    let home = TempDir::new().expect("temp home");

    // 1. Repository mode invalid `--lang`.
    let out = base_isolated_cmd(home.path(), repo.path())
        .args(["--lang", "invalid"])
        .output()
        .expect("run tigrs --lang invalid");
    assert_eq!(
        out.status.code(),
        Some(1),
        "invalid --lang must exit with code 1, got {:?}",
        out.status
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    for code in ["en", "zh-CN", "zh-TW", "es", "ja", "fr", "de", "pt-BR"] {
        assert!(
            stderr.contains(code),
            "invalid --lang stderr missing supported code {code:?}:\n{stderr}"
        );
    }

    // 2. Piped stdin mode invalid `--lang` also fails fast with exit code 1.
    let mut child = base_isolated_cmd(home.path(), repo.path())
        .args(["--lang", "invalid"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn piped tigrs --lang invalid");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"diff --git a/x b/x\n");
    }
    let piped_out = child.wait_with_output().expect("wait piped child");
    assert_eq!(
        piped_out.status.code(),
        Some(1),
        "invalid --lang in piped mode must exit with code 1, got {:?}",
        piped_out.status
    );
    let piped_stderr = String::from_utf8_lossy(&piped_out.stderr);
    assert!(
        piped_stderr.contains("pt-BR") && piped_stderr.contains("zh-CN"),
        "piped invalid --lang stderr missing supported codes:\n{piped_stderr}"
    );
}

#[test]
fn test_pty_lang_flag_env_autodetect_charset_vt_gate_and_non_global_grep() {
    let repo = create_i18n_test_repo();

    // 1. `--lang zh-CN` renders Chinese UI chrome.
    {
        let home = TempDir::new().expect("home");
        let Some(_) = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["--lang", "zh-CN", "status"],
            &[("LC_ALL", "en_US.UTF-8")],
            "未跟踪的文件",
            &[],
        ) else {
            return;
        };
    }

    // 2. `TIGRS_LANG=es` renders Spanish UI chrome.
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "en_US.UTF-8"), ("TIGRS_LANG", "es")],
            "Archivos sin seguimiento",
            &[],
        )
        .expect("pty");
    }

    // 3. Invalid `TIGRS_LANG=invalid` launches cleanly with status warning + fallback.
    // Wait for the bottom status-bar warning (`TIGRS_LANG`) so the full initial frame has painted.
    {
        let home = TempDir::new().expect("home");
        let text = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "en_US.UTF-8"), ("TIGRS_LANG", "invalid")],
            "TIGRS_LANG",
            &[],
        )
        .expect("pty");
        assert!(
            text.contains("Untracked files"),
            "invalid TIGRS_LANG should fall back to English; screen:\n{text}"
        );
    }

    // 4. `LC_ALL=ja_JP.UTF-8` auto-detects Japanese.
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "ja_JP.UTF-8")],
            "追跡されていないファイル",
            &[],
        )
        .expect("pty");
    }

    // 5. `LANGUAGE=zh_TW:zh_CN:en` with UTF-8 base locale picks Traditional Chinese.
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LANG", "en_US.UTF-8"), ("LANGUAGE", "zh_TW:zh_CN:en")],
            "未追蹤的檔案",
            &[],
        )
        .expect("pty");
    }

    // 6. Non-UTF-8 `LANG=ja_JP.eucJP` falls back to English (UTF-8 charset gate).
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LANG", "ja_JP.eucJP")],
            "Untracked files",
            &[],
        )
        .expect("pty");
    }

    // 7. `LANG=pt_PT.UTF-8` normalizes cleanly to `pt-BR`.
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LANG", "pt_PT.UTF-8")],
            "Arquivos não rastreados",
            &[],
        )
        .expect("pty");
    }

    // 8. `TERM=linux` console gate: CJK falls back to En, `LANGUAGE` skips CJK to pick Latin,
    // and Latin locales (`de_DE.UTF-8`) are allowed on Linux console.
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("TERM", "linux"), ("LANG", "zh_CN.UTF-8")],
            "Untracked files",
            &[],
        )
        .expect("pty");

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[
                ("TERM", "linux"),
                ("LANG", "en_US.UTF-8"),
                ("LANGUAGE", "zh_CN:fr_FR:en"),
            ],
            "Fichiers non suivis",
            &[],
        )
        .expect("pty");

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("TERM", "linux"), ("LANG", "de_DE.UTF-8")],
            "Unversionierte Dateien",
            &[],
        )
        .expect("pty");

        // VTE GUI terminals (`vte-256color`) must NOT be blocked by the VT console guard!
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("TERM", "vte-256color"), ("LANG", "zh_CN.UTF-8")],
            "未跟踪的文件",
            &[],
        )
        .expect("pty");
    }

    // 9. `tigrs grep --lang` proves `--lang` is non-global and does not eat grep's pattern!
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["grep", "--lang"],
            &[("LC_ALL", "en_US.UTF-8")],
            "[grep] '--lang'",
            &[],
        )
        .expect("pty");
    }

    // 10. `tigrs --lang zh-CN -- main.rs` preserves pathspec while rendering Chinese chrome.
    // Wait for the streamed commit subject (not just "个提交" which appears on the 0-commit loading frame).
    {
        let home = TempDir::new().expect("home");
        let text = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["--lang", "zh-CN", "--", "main.rs"],
            &[("LC_ALL", "en_US.UTF-8")],
            "Initial i18n test commit",
            &[],
        )
        .expect("pty");
        assert!(
            text.contains("个提交"),
            "pathspec main.rs did not render Chinese main-view chrome; screen:\n{text}"
        );
    }

    // 11. `tigrs -C <dir> --lang=zh-CN status` works when launched outside the repository.
    {
        let home = TempDir::new().expect("home");
        let repo_str = repo.path().to_str().expect("utf8 repo path");
        let _ = run_tigrs_pty(
            home.path(),
            home.path(),
            &["-C", repo_str, "--lang=zh-CN", "status"],
            &[("LC_ALL", "en_US.UTF-8")],
            "未跟踪的文件",
            &[],
        )
        .expect("pty");
    }
}

#[test]
fn test_pty_config_overrides_warnings_and_piped_mode_i18n() {
    let repo = create_i18n_test_repo();

    // 1. Seed `config.toml` with `language = "de"` and verify `TIGRS_LANG=C`,
    // `TIGRS_LANG=auto`, and `--lang auto` override config cleanly.
    {
        let home = TempDir::new().expect("home");
        write_user_config(home.path(), "[general]\nlanguage = \"de\"\n");

        let Some(_) = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "ja_JP.UTF-8"), ("TIGRS_LANG", "C")],
            "Untracked files",
            &[],
        ) else {
            return;
        };

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "ja_JP.UTF-8"), ("TIGRS_LANG", "auto")],
            "追跡されていないファイル",
            &[],
        )
        .expect("pty");

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["--lang", "auto", "status"],
            &[("LC_ALL", "ja_JP.UTF-8")],
            "追跡されていないファイル",
            &[],
        )
        .expect("pty");
    }

    // 2. Invalid `general.language` in `config.toml` falls back cleanly and shows status warning.
    // Wait directly for `klingon` on the status bar so the full initial frame has painted.
    {
        let home = TempDir::new().expect("home");
        write_user_config(home.path(), "[general]\nlanguage = \"klingon\"\n");
        let text = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["status"],
            &[("LC_ALL", "en_US.UTF-8")],
            "klingon",
            &[],
        )
        .expect("pty");
        assert!(
            text.contains("Untracked files") && text.contains("language"),
            "invalid config.toml general.language must fall back and warn; screen:\n{text}"
        );
    }

    // 3. Piped mode (`printf ... | tigrs --lang zh-CN`) renders Chinese pager chrome.
    {
        let home = TempDir::new().expect("home");
        let pipeline = format!(
            "printf 'piped hello\\n' | {} --lang zh-CN",
            shell_single_quote(TIGRS_BIN)
        );
        if let Some(text) = run_tigrs_piped_pty(
            home.path(),
            home.path(),
            &pipeline,
            &[("LC_ALL", "en_US.UTF-8")],
            "第 1/1 行",
        ) {
            assert!(
                text.contains("piped hello"),
                "piped mode content missing; screen:\n{text}"
            );
        }
    }
}

#[test]
fn test_pty_interactive_language_save_relaunch_and_zero_leak_overrides() {
    let repo = create_i18n_test_repo();

    // Part A: Open Options -> Tab 1 -> move down 3 rows to Language -> press Space twice
    // (Auto -> en -> zh-CN) -> verify "Restart tigrs to apply" -> save (`p`) -> quit (`q`) -> relaunch in zh-CN!
    {
        let home = TempDir::new().expect("home");
        let Some(_) = run_tigrs_pty(
            home.path(),
            repo.path(),
            &[],
            &[("LC_ALL", "C.UTF-8")],
            "Initial i18n test commit",
            &[
                (b"o", Some("Options & Config")),
                (b"1", Some("Language")),
                (b"jjj", Some("Auto (English)")),
                (b" ", Some("English")),
                (b" ", Some("Restart tigrs to apply")),
                (b"p", Some("Saved 1 modified option")),
                (b"q", Some("Saved 1 modified option")),
            ],
        ) else {
            return;
        };

        let cfg_path = home.path().join(".config/tigrs/config.toml");
        let saved = std::fs::read_to_string(&cfg_path).expect("read saved config.toml");
        assert!(
            saved.contains("language = \"zh-CN\""),
            "expected language = \"zh-CN\" in config.toml:\n{saved}"
        );

        // Relaunch with the same HOME/XDG_CONFIG_HOME -> UI now renders in Simplified Chinese!
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &[],
            &[("LC_ALL", "C.UTF-8")],
            "已加载",
            &[],
        )
        .expect("pty");
    }

    // Part B: Launch `tigrs --lang fr --read-only`, open `o` (Tab 3 History & Graph),
    // move down 7 rows to `id` and press Space, save (`p`), quit (`q`) -> verify NEITHER
    // `language = "fr"` NOR `read_only = true` leaked!
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["--lang", "fr", "--read-only"],
            &[("LC_ALL", "C.UTF-8")],
            "commits chargés",
            &[
                (b"o", Some("Options")),
                (b"jjjjjjj ", Some("● Colonne SHA commit")),
                (b"p", Some("option")),
                (b"q", Some("option")),
            ],
        )
        .expect("pty");

        let cfg_path = home.path().join(".config/tigrs/config.toml");
        let saved = std::fs::read_to_string(&cfg_path).expect("read saved config.toml");
        assert!(
            saved.contains("id = true"),
            "expected unrelated id = true to be saved:\n{saved}"
        );
        assert!(
            !saved.contains("language = \"fr\""),
            "CLI --lang fr leaked into config.toml:\n{saved}"
        );
        assert!(
            !saved.contains("read_only = true"),
            "CLI --read-only leaked into config.toml:\n{saved}"
        );
    }

    // Part C: Pre-seed non-default `language = "de"` and `read_only = true`, launch with
    // `--lang fr --update-mode`, toggle unrelated `id`, save (`p`), and verify the
    // saved config preserves BOTH `language = "de"` and `read_only = true` without leaking!
    {
        let home = TempDir::new().expect("home");
        write_user_config(
            home.path(),
            "[general]\nlanguage = \"de\"\nread_only = true\n",
        );

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &["--lang", "fr", "--update-mode"],
            &[("LC_ALL", "C.UTF-8")],
            "commits chargés",
            &[
                (b"o", Some("Options")),
                (b"jjjjjjj ", Some("● Colonne SHA commit")),
                (b"p", Some("option")),
                (b"q", Some("option")),
            ],
        )
        .expect("pty");

        let cfg_path = home.path().join(".config/tigrs/config.toml");
        let saved = std::fs::read_to_string(&cfg_path).expect("read saved config.toml");
        assert!(
            saved.contains("id = true"),
            "expected unrelated id = true to be saved:\n{saved}"
        );
        assert!(
            saved.contains("language = \"de\""),
            "non-default on-disk language = \"de\" was overwritten:\n{saved}"
        );
        assert!(
            saved.contains("read_only = true"),
            "non-default on-disk read_only = true was overwritten by --update-mode:\n{saved}"
        );
        assert!(
            !saved.contains("language = \"fr\""),
            "CLI --lang fr leaked into config.toml:\n{saved}"
        );
    }

    // Part D: Pre-seed `language = "de"`, launch with `TIGRS_LANG=es`, toggle `id`,
    // save (`p`), and verify `TIGRS_LANG=es` does not overwrite `language = "de"`.
    {
        let home = TempDir::new().expect("home");
        write_user_config(home.path(), "[general]\nlanguage = \"de\"\n");

        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &[],
            &[("LC_ALL", "C.UTF-8"), ("TIGRS_LANG", "es")],
            "commits cargados",
            &[
                (b"o", Some("Opciones")),
                (b"jjjjjjj ", Some("● Columna SHA")),
                (b"p", Some("opci")),
                (b"q", Some("opci")),
            ],
        )
        .expect("pty");

        let cfg_path = home.path().join(".config/tigrs/config.toml");
        let saved = std::fs::read_to_string(&cfg_path).expect("read saved config.toml");
        assert!(
            saved.contains("language = \"de\""),
            "non-default on-disk language = \"de\" was overwritten by TIGRS_LANG=es:\n{saved}"
        );
        assert!(
            !saved.contains("language = \"es\""),
            "TIGRS_LANG=es leaked into config.toml:\n{saved}"
        );
    }

    // Part E: Launch on `TERM=linux` (where `supports_unicode_box == false`), open `o`,
    // toggle unrelated `id`, save (`p`) -> must NOT leak `line_graphics = "ascii"`!
    {
        let home = TempDir::new().expect("home");
        let _ = run_tigrs_pty(
            home.path(),
            repo.path(),
            &[],
            &[("TERM", "linux"), ("LC_ALL", "C.UTF-8")],
            "Initial i18n test commit",
            &[
                (b"o", Some("Options & Config")),
                (b"jjjjjjj ", Some("* Commit SHA Column")),
                (b"p", Some("Saved 1 modified option")),
                (b"q", Some("Saved 1 modified option")),
            ],
        )
        .expect("pty");

        let cfg_path = home.path().join(".config/tigrs/config.toml");
        let saved = std::fs::read_to_string(&cfg_path).expect("read saved config.toml");
        assert!(
            saved.contains("id = true"),
            "expected id = true saved on TERM=linux:\n{saved}"
        );
        assert!(
            !saved.contains("line_graphics = \"ascii\""),
            "ephemeral TERM=linux line_graphics downgrade leaked into config.toml:\n{saved}"
        );
    }
}
