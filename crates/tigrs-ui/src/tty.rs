// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Terminal management, dual-stream TTY controller, and RAII cleanup guard.
//!
//! Enforces:
//! - Dual-Stream TTY: supports piped stdin while binding control to `/dev/tty`.
//! - Child Process Handover: `TtyHandoverGuard` pauses the input reader, drains
//!   buffered input, restores cooked mode, runs the child in the terminal's
//!   foreground process group, cooperates with job control while waiting, and
//!   restores the TUI on return.
//! - 64 KB batched `BufWriter` stdout flush + FD hygiene assertions.
//! - Panic-safe restoration of terminal attributes via RAII [`Drop`].

use crossbeam_channel::{Receiver, bounded};
use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
    size as term_size,
};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, getpid, kill_process, waitpid};
use rustix::termios::{QueueSelector, isatty, tcflush};
use std::io::{BufWriter, Stdout, Write, stdin, stdout};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tigrs_core::error::{Result, TigError};

pub(crate) mod input;

pub(crate) use input::{
    AppliedMouseCapture, MouseCaptureMode, MouseProtocolState, ReaderControl, ReaderSyncState,
    send_interruptible, tty_fd_hung_up, write_mouse_disable_all,
};

/// Default capacity for the stdout buffered writer (64 KB).
pub const TTY_BUF_CAPACITY: usize = 64 * 1024;

/// Tracks whether the interactive TUI currently owns the terminal (raw mode + alternate screen),
/// gating the panic hook so escape sequences are never written when panicking before TUI entry.
static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Clears `O_NONBLOCK` on standard input and output file descriptions if set by an external child.
pub fn ensure_blocking_stdio() {
    let sin = stdin();
    if let Ok(flags) = fcntl_getfl(&sin)
        && flags.contains(OFlags::NONBLOCK)
    {
        let _ = fcntl_setfl(&sin, flags & !OFlags::NONBLOCK);
    }
    let sout = stdout();
    if let Ok(flags) = fcntl_getfl(&sout)
        && flags.contains(OFlags::NONBLOCK)
    {
        let _ = fcntl_setfl(&sout, flags & !OFlags::NONBLOCK);
    }
}

/// Wrapper around `BufWriter<Stdout>` that retries `WouldBlock` on `flush` after restoring
/// blocking stdio flags, keeping mouse protocol transitions resilient to external non-blocking
/// stdio mutations by child processes or terminal multiplexers.
struct BlockingStdioWriter<'a>(&'a mut BufWriter<Stdout>);

impl Write for BlockingStdioWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.flush() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                ensure_blocking_stdio();
                self.0.flush()
            }
            Err(err) => Err(err),
        }
    }
}

/// Controller managing terminal raw mode, alternate screen buffers, and batched flushing.
pub struct TtyController {
    writer: BufWriter<Stdout>,
    is_piped: bool,
    active: bool,
    screen_generation: u64,
    mouse_proto: MouseProtocolState,
}

impl TtyController {
    /// Creates an inactive `TtyController` for deterministic unit tests without touching termios.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_inactive_for_test(is_piped: bool) -> Self {
        Self {
            writer: BufWriter::with_capacity(64, stdout()),
            is_piped,
            active: false,
            screen_generation: 0,
            mouse_proto: MouseProtocolState::default(),
        }
    }

    /// Initializes the terminal controller, enabling raw mode and alternate screen.
    ///
    /// Mouse tracking is disabled by default to preserve native terminal text selection.
    pub fn enter() -> Result<Self> {
        Self::enter_with_options(false)
    }

    /// Initializes the terminal controller with explicit mouse capture configuration.
    pub fn enter_with_options(enable_mouse: bool) -> Result<Self> {
        if !isatty(std::io::stdout()) {
            return Err(TigError::Terminal(
                "Standard output is not a terminal (interactive TUI requires a TTY)".to_string(),
            ));
        }
        if std::env::var("TERM").ok().as_deref() == Some("dumb") {
            return Err(TigError::Terminal(
                "Interactive TUI is not supported on TERM=dumb".to_string(),
            ));
        }

        ensure_blocking_stdio();
        let is_piped = !isatty(std::io::stdin());

        enable_raw_mode()
            .map_err(|err| TigError::Terminal(format!("Failed to enable raw mode: {err}")))?;

        let mut writer = BufWriter::with_capacity(TTY_BUF_CAPACITY, stdout());
        let initial_mode = if enable_mouse {
            MouseCaptureMode::ButtonsAndDrag
        } else {
            MouseCaptureMode::Off
        };
        let mut mouse_proto = MouseProtocolState::new(
            initial_mode,
            AppliedMouseCapture::Known(MouseCaptureMode::Off),
        );
        let res = execute!(writer, EnterAlternateScreen, Hide).and_then(|()| {
            if enable_mouse {
                mouse_proto
                    .transition_to(&mut writer, true, initial_mode)
                    .map(|_| ())
            } else {
                writer.flush()
            }
        });

        if let Err(err) = res {
            let _ = write_teardown_sequences(&mut writer, enable_mouse);
            let _ = writer.flush();
            let _ = disable_raw_mode();
            return Err(TigError::Terminal(format!(
                "Failed to enter alternate screen: {err}"
            )));
        }
        TUI_ACTIVE.store(true, Ordering::Relaxed);

        Ok(Self {
            writer,
            is_piped,
            active: true,
            screen_generation: 1,
            mouse_proto,
        })
    }

    /// Returns `true` if input was piped to stdin (e.g. `git log | tigrs`).
    #[inline]
    #[must_use]
    pub fn is_piped(&self) -> bool {
        self.is_piped
    }

    /// Returns a mutable reference to the 64 KB buffered stdout writer.
    #[inline]
    pub fn writer(&mut self) -> &mut BufWriter<Stdout> {
        &mut self.writer
    }

    /// Flushes all pending escape sequences and characters to the physical terminal.
    pub fn flush(&mut self) -> Result<()> {
        match self.writer.flush() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                ensure_blocking_stdio();
                self.writer.flush().map_err(TigError::Io)
            }
            Err(err) => Err(TigError::Io(err)),
        }
    }

    /// Retrieves the current terminal dimensions (columns, rows), falling back to
    /// `$COLUMNS` / `$LINES` and then `80×24` when `TIOCGWINSZ` reports `0`.
    pub fn size(&self) -> Result<(u16, u16)> {
        let (raw_w, raw_h) = term_size().unwrap_or((0, 0));
        let w = if raw_w > 0 {
            raw_w
        } else {
            std::env::var("COLUMNS")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(80)
        };
        let h = if raw_h > 0 {
            raw_h
        } else {
            std::env::var("LINES")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(24)
        };
        Ok((w, h))
    }

    /// Temporarily suspends the TUI (e.g. for child process handover or SIGTSTP).
    ///
    /// Restores cooked mode, shows the cursor, and exits the alternate screen buffer.
    pub fn suspend(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }

        let needs_disable = self.mouse_proto.needs_teardown_disable();
        self.mouse_proto.on_suspend_or_leave();
        let _ = write_teardown_sequences(&mut self.writer, needs_disable);
        let _ = self.writer.flush();
        // We already left the alternate screen and disabled mouse reporting, so mark the TUI
        // inactive even if `disable_raw_mode()` subsequently fails (preventing error-recovery
        // callers from re-enabling mouse tracking on the normal screen).
        self.active = false;
        TUI_ACTIVE.store(false, Ordering::Relaxed);
        let mut disable_res = disable_raw_mode();
        for _ in 0..5 {
            match &disable_res {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    disable_res = disable_raw_mode();
                }
                _ => break,
            }
        }
        disable_res
            .map_err(|err| TigError::Terminal(format!("Failed to disable raw mode: {err}")))?;
        Ok(())
    }

    /// Resumes the TUI after a suspension, re-enabling raw mode and the alternate screen.
    ///
    /// Re-entering the alternate screen gives a *blank* buffer, so this bumps
    /// [`Self::screen_generation`] to tell the renderer that nothing it
    /// previously painted is still on screen.
    pub fn resume(&mut self) -> Result<()> {
        if self.active {
            return Ok(());
        }
        self.force_resume()
    }

    /// Unconditionally re-applies raw mode, alternate screen, cursor hide, and mouse capture,
    /// and increments [`Self::screen_generation`].
    ///
    /// Used on `SIGCONT` (`UiSignal::Resume`), which may arrive after an external `SIGSTOP`
    /// where [`Self::suspend`] never ran (`self.active` was still `true`), or after job-control
    /// suspension where the parent shell modified `termios`.
    pub fn force_resume(&mut self) -> Result<()> {
        ensure_blocking_stdio();
        // Reset crossterm's cached raw-mode state first: after an external `SIGSTOP` → `SIGCONT`,
        // `suspend()` never ran so crossterm still thinks raw mode is active and `enable_raw_mode()`
        // would return `Ok(())` without calling `tcsetattr`, stranding the TUI in cooked/echo mode.
        // Retry on `EINTR` so a concurrent signal (e.g. `SIGWINCH`) cannot leave crossterm's
        // cached prior-termios state uncleared.
        for _ in 0..5 {
            match disable_raw_mode() {
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(()) | Err(_) => break,
            }
        }
        let mut last_err = None;
        for _ in 0..5 {
            match enable_raw_mode() {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    last_err = Some(err);
                }
                Err(err) => {
                    last_err = Some(err);
                    break;
                }
            }
        }
        if let Some(err) = last_err {
            return Err(TigError::Terminal(format!(
                "Failed to re-enable raw mode: {err}"
            )));
        }
        let enter_res =
            execute!(self.writer, EnterAlternateScreen, Hide).and_then(|()| self.writer.flush());
        if let Err(err) = enter_res {
            let _ = write_teardown_sequences(&mut self.writer, false);
            let _ = self.writer.flush();
            for _ in 0..5 {
                match disable_raw_mode() {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Ok(()) | Err(_) => break,
                }
            }
            self.active = false;
            TUI_ACTIVE.store(false, Ordering::Relaxed);
            self.mouse_proto.on_suspend_or_leave();
            return Err(TigError::Terminal(format!(
                "Failed to re-enter alternate screen: {err}"
            )));
        }
        self.active = true;
        TUI_ACTIVE.store(true, Ordering::Relaxed);
        self.screen_generation = self.screen_generation.wrapping_add(1);
        let mut blocking_writer = BlockingStdioWriter(&mut self.writer);
        self.mouse_proto
            .apply_after_resume(&mut blocking_writer)
            .map_err(|err| TigError::Terminal(format!("Failed to restore mouse capture: {err}")))?;
        Ok(())
    }

    /// Suspends the TUI and stops the process for job control (`SIGTSTP` or `Ctrl-Z`).
    ///
    /// Pauses `input_reader`, restores the terminal to cooked normal-screen mode, and raises
    /// `SIGSTOP` (which cannot be caught by `signal_hook`, avoiding a self-signal loop).
    /// When `SIGCONT` later wakes the process, `kill_process` returns and the TUI is
    /// immediately restored.
    pub fn suspend_for_job_control(&mut self, input_reader: &InputReader) -> Result<()> {
        self.suspend_for_job_control_with_control(input_reader)
    }

    /// Internal variant of [`Self::suspend_for_job_control`] accepting any [`ReaderControl`].
    pub(crate) fn suspend_for_job_control_with_control(
        &mut self,
        input_reader: &dyn ReaderControl,
    ) -> Result<()> {
        input_reader.pause_reader();
        if let Err(err) = self.suspend() {
            let _ = self.resume();
            input_reader.resume_reader();
            return Err(err);
        }
        let _ = kill_process(getpid(), Signal::STOP);
        flush_terminal_input();
        let res = self.force_resume();
        input_reader.resume_reader();
        res
    }

    /// Returns `true` if raw mode and alternate screen are currently active.
    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns `true` if mouse event capture is currently active on the terminal.
    #[inline]
    #[must_use]
    pub fn is_mouse_enabled(&self) -> bool {
        self.mouse_proto.is_enabled(self.active)
    }

    /// Returns the last confirmed applied mouse tracking mode.
    #[inline]
    #[must_use]
    pub(crate) fn applied_mouse_mode(&self) -> AppliedMouseCapture {
        self.mouse_proto.applied()
    }

    /// Transitions terminal mouse reporting to `mode`, committing state only after write + flush.
    pub(crate) fn set_mouse_mode(&mut self, mode: MouseCaptureMode) -> Result<bool> {
        let mut blocking_writer = BlockingStdioWriter(&mut self.writer);
        self.mouse_proto
            .transition_to(&mut blocking_writer, self.active, mode)
            .map_err(|err| TigError::Terminal(format!("Failed to update mouse capture: {err}")))
    }

    /// Dynamically enables or disables terminal mouse event capture.
    pub fn set_mouse_capture(&mut self, enable: bool) -> Result<()> {
        let mode = if enable {
            MouseCaptureMode::ButtonsAndDrag
        } else {
            MouseCaptureMode::Off
        };
        self.set_mouse_mode(mode).map(|_| ())
    }

    /// Identifies the current contents of the alternate screen buffer.
    #[inline]
    #[must_use]
    pub fn screen_generation(&self) -> u64 {
        self.screen_generation
    }
}

impl Drop for TtyController {
    fn drop(&mut self) {
        if self.active {
            let needs_disable = self.mouse_proto.needs_teardown_disable();
            self.mouse_proto.on_suspend_or_leave();
            let _ = write_teardown_sequences(&mut self.writer, needs_disable);
            let _ = self.writer.flush();
            let _ = disable_raw_mode();
            self.active = false;
            TUI_ACTIVE.store(false, Ordering::Relaxed);
        }
    }
}

/// Emits terminal teardown escape sequences, closing any active DEC 2026
/// synchronized update and resetting SGR attributes before disabling mouse
/// reporting (when needed), showing the cursor, and leaving the alternate screen.
fn write_teardown_sequences(writer: &mut impl Write, disable_mouse: bool) -> std::io::Result<()> {
    writer.write_all(b"\x1b[?2026l\x1b[0m")?;
    if disable_mouse {
        write_mouse_disable_all(writer, true)?;
    }
    execute!(writer, Show, LeaveAlternateScreen)
}

/// Installs a process-wide panic hook to guarantee terminal restoration on fatal
/// panics before printing diagnostic output to stderr.
///
/// Caught background worker panics inside [`tigrs_core::ComputePool::spawn`] are
/// suppressed here so they never tear down the active alternate screen or leak
/// raw stderr output; they are surfaced cleanly in the TUI status bar instead.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if tigrs_core::pool::is_caught_worker_panic() {
            return;
        }
        if TUI_ACTIVE.swap(false, Ordering::Relaxed) {
            const RESTORE_SEQ: &[u8] =
                b"\x1b[?2026l\x1b[0m\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1015l\x1b[?1006l\x1b[?25h\x1b[?1049l";
            if let Ok(mut tty_file) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
                let _ = tty_file.write_all(RESTORE_SEQ);
                let _ = tty_file.flush();
            } else {
                let _ = std::io::stdout().write_all(RESTORE_SEQ);
                let _ = std::io::stdout().flush();
            }
            let _ = disable_raw_mode();
        }
        default_hook(info);
    }));
}

/// Enforces file descriptor hygiene in debug builds.
///
/// Enumerates `/proc/self/fd` and verifies that all open descriptors beyond
/// standard I/O (0, 1, 2) have `O_CLOEXEC` set (via `/proc/self/fdinfo/<fd>`),
/// ensuring that no internal packfile, socket, or pipe descriptors are leaked
/// across the `exec` boundary into child processes like `$EDITOR` or `git`.
#[cfg(all(debug_assertions, target_os = "linux"))]
pub fn assert_fd_hygiene() {
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };

    let mut leaky_fds = Vec::new();
    for entry in entries.flatten() {
        if let Ok(fd_num) = entry.file_name().to_string_lossy().parse::<i32>() {
            // Standard streams are allowed
            if fd_num <= 2 {
                continue;
            }
            let target = std::fs::read_link(entry.path())
                .map_or_else(|_| String::new(), |p| p.display().to_string());

            // Check if this descriptor belongs to a Git repository, packfile, index, config, or tigrs tempfile
            if target.contains(".git")
                || target.contains("pack-")
                || target.contains("objects")
                || target.contains("refs/")
                || target.contains("reftable")
                || target.contains("worktrees")
                || target.ends_with("/HEAD")
                || target.ends_with("/index")
                || target.contains("tigrs")
            {
                let fdinfo_path = format!("/proc/self/fdinfo/{fd_num}");
                if let Ok(info) = std::fs::read_to_string(&fdinfo_path) {
                    for line in info.lines() {
                        if let Some(flags_str) = line.strip_prefix("flags:") {
                            let flags_str = flags_str.trim();
                            if let Ok(flags) =
                                u64::from_str_radix(flags_str.trim_start_matches('0'), 8)
                            {
                                const O_CLOEXEC_BIT: u64 = 0o2_000_000;
                                if (flags & O_CLOEXEC_BIT) == 0 {
                                    leaky_fds.push((fd_num, target.clone(), flags));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assert!(
        leaky_fds.is_empty(),
        "FD hygiene violation: repository/tigrs descriptors without O_CLOEXEC found: {leaky_fds:?}"
    );
}

/// Enforces file descriptor hygiene on non-Linux or release builds (no-op).
#[cfg(not(all(debug_assertions, target_os = "linux")))]
pub fn assert_fd_hygiene() {}

/// Background terminal input event reader supporting cooperative pause/resume for TTY handover.
pub struct InputReader {
    rx: Receiver<Event>,
    state: Arc<(Mutex<ReaderSyncState>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Sends an event to `tx` without ever blocking indefinitely while `pause()` or `Drop`
/// is waiting on the reader thread (avoiding full-channel AB-BA deadlocks).
///
/// Returns `false` if the receiver has disconnected or the reader is shutting down.
fn send_event_interruptible(
    tx: &crossbeam_channel::Sender<Event>,
    ev: Event,
    state: &(Mutex<ReaderSyncState>, Condvar),
) -> bool {
    send_interruptible(tx, ev, state, false)
}

impl InputReader {
    /// Spawns a background thread that polls for terminal events and sends them through a bounded channel.
    #[must_use]
    pub fn spawn() -> Self {
        let (tx, rx) = bounded::<Event>(128);
        let state = Arc::new((Mutex::new(ReaderSyncState::default()), Condvar::new()));
        let state_clone = Arc::clone(&state);

        let thread = std::thread::Builder::new()
            .name("tigrs-input".to_string())
            .spawn(move || {
                // Guarantee `pause()` waiters are always woken even if the thread unwinds.
                let _on_exit = scopeguard::guard(Arc::clone(&state_clone), |st| {
                    let (lock, cvar) = &*st;
                    let mut guard = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.shutdown = true;
                    guard.is_parked = true;
                    cvar.notify_all();
                });

                // When stdin is piped, open `/dev/tty` once for periodic hangup probes
                // instead of opening/closing it 20 times per second.
                let stdin_is_tty = isatty(stdin());
                let dev_tty = if stdin_is_tty {
                    None
                } else {
                    std::fs::File::open("/dev/tty").ok()
                };
                let mut last_hangup_check = std::time::Instant::now();

                loop {
                    {
                        let (lock, cvar) = &*state_clone;
                        let mut guard = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.shutdown {
                            break;
                        }
                        if guard.paused {
                            guard.is_parked = true;
                            cvar.notify_all();
                            while guard.paused && !guard.shutdown {
                                guard = cvar
                                    .wait(guard)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                            guard.is_parked = false;
                            if guard.shutdown {
                                break;
                            }
                        }
                    }

                    // Poll with a 50ms slice to keep idle wakeups low while ensuring
                    // deterministic parking on handover and prompt join on drop.
                    match event::poll(Duration::from_millis(50)) {
                        Ok(true) => {
                            let is_paused = state_clone
                                .0
                                .lock()
                                .map_or(true, |g| g.paused || g.shutdown);
                            if is_paused {
                                continue;
                            }
                            if let Ok(ev) = event::read() {
                                let still_active =
                                    state_clone.0.lock().is_ok_and(|g| !g.paused && !g.shutdown);
                                if still_active && !send_event_interruptible(&tx, ev, &state_clone)
                                {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        Ok(false) => {
                            // Periodically detect a hung-up/revoked controlling terminal
                            // (`EIO`/`ENXIO`/`ENOTTY`) in case `SIGHUP` was blocked or ignored.
                            if last_hangup_check.elapsed() >= Duration::from_millis(500) {
                                last_hangup_check = std::time::Instant::now();
                                let hung_up = if stdin_is_tty {
                                    tty_fd_hung_up(stdin())
                                } else if let Some(ref tty) = dev_tty {
                                    tty_fd_hung_up(tty)
                                } else {
                                    false
                                };
                                if hung_up {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .ok();

        if thread.is_none() {
            let (lock, cvar) = &*state;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.shutdown = true;
            guard.is_parked = true;
            cvar.notify_all();
        }

        Self { rx, state, thread }
    }

    /// Temporarily pauses reading events from the terminal, waiting deterministically
    /// until the background reader thread confirms it is parked outside `event::poll`/`read`.
    pub fn pause(&self) {
        let (lock, cvar) = &*self.state;
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.paused = true;
            cvar.notify_all();
        }
        // Drain before waiting so a worker blocked on a full channel immediately unblocks.
        self.drain();
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !guard.is_parked && !guard.shutdown {
                guard = cvar
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        self.drain();
    }

    /// Resumes reading events from the terminal.
    pub fn resume(&self) {
        self.drain();
        let (lock, cvar) = &*self.state;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.paused = false;
        cvar.notify_all();
    }

    /// Discards all pending events currently queued in the channel.
    pub fn drain(&self) {
        while self.rx.try_recv().is_ok() {}
    }

    /// Returns a reference to the receiver channel yielding terminal events.
    #[inline]
    #[must_use]
    pub fn receiver(&self) -> &Receiver<Event> {
        &self.rx
    }

    /// Returns whether the reader is currently paused.
    #[inline]
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state.0.lock().is_ok_and(|g| g.paused)
    }
}

impl ReaderControl for InputReader {
    fn pause_reader(&self) {
        self.pause();
    }

    fn resume_reader(&self) {
        self.resume();
    }
}

impl Drop for InputReader {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            cvar.notify_all();
        }
        // Drain queued events so a worker sending into a full channel unblocks promptly.
        self.drain();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// RAII guard that hands the terminal over to an interactive child process
/// (editor, pager, `git` command) and restores the TUI afterwards.
///
/// # Job control
///
/// The child deliberately runs **in tigrs' own process group**, and therefore
/// in the terminal's foreground process group. This mirrors how `git` launches
/// `$EDITOR` and how upstream Tig's `open_external_viewer()` behaves.
///
/// An earlier revision isolated the child in a new process group and moved the
/// terminal to it with `tcsetpgrp()`. That is what an interactive *shell* does,
/// but a shell may only do it because it keeps `SIGTTOU` blocked. A process
/// that is not in the terminal's foreground process group and neither blocks
/// nor ignores `SIGTTOU` is sent `SIGTTOU` by `tcsetpgrp()` (POSIX.1-2017 XSH
/// §11.1.4), whose default disposition *stops* the process. So the instant the
/// child exited and tigrs tried to take the terminal back, tigrs suspended
/// itself: the shell printed `Stopped`, reclaimed the terminal, and the user
/// was dropped at a prompt — indistinguishable from tigrs having quit. Without
/// job control (orphaned process group) the same call fails with `EIO`
/// instead, leaving tigrs alive but permanently backgrounded with its TUI torn
/// down. Blocking `SIGTTOU` around the call requires `pthread_sigmask`, which
/// is not reachable from a `#![forbid(unsafe_code)]` crate, so the foreground
/// process group is never given away in the first place.
///
/// Because the child shares tigrs' process group, terminal-generated signals
/// (`SIGINT` from Ctrl-C, `SIGTSTP` from Ctrl-Z) are delivered to tigrs as
/// well as to the child. tigrs catches those (see [`crate::signal`]) so they
/// can never terminate it, and the event loop discards whatever was queued
/// while the child owned the screen.
pub struct TtyHandoverGuard<'a> {
    controller: &'a mut TtyController,
    reader: Option<&'a dyn ReaderControl>,
    active: bool,
}

impl<'a> TtyHandoverGuard<'a> {
    /// Enters terminal handover mode: pauses the input reader thread, drains
    /// buffered input, and restores cooked mode on the normal screen buffer.
    pub fn enter(
        controller: &'a mut TtyController,
        reader: Option<&'a InputReader>,
    ) -> Result<Self> {
        Self::enter_with_control(controller, reader.map(|r| r as &'a dyn ReaderControl))
    }

    /// Internal variant of [`Self::enter`] accepting any [`ReaderControl`] handle.
    pub(crate) fn enter_with_control(
        controller: &'a mut TtyController,
        reader: Option<&'a dyn ReaderControl>,
    ) -> Result<Self> {
        // 1. Pause input reader thread if present and drain pending events so
        //    the child, not tigrs, receives the user's keystrokes.
        if let Some(r) = reader {
            r.pause_reader();
        }
        let reader_rollback = scopeguard::guard(reader, |opt_r| {
            if let Some(r) = opt_r {
                r.resume_reader();
            }
        });

        // 2. Restore cooked mode and exit alternate screen
        controller.suspend()?;

        // Disarm rollback guard now that TtyHandoverGuard owns cleanup in Drop
        let _ = scopeguard::ScopeGuard::into_inner(reader_rollback);

        Ok(Self {
            controller,
            reader,
            active: true,
        })
    }

    /// Returns `true` if the guard is currently active (terminal handed over).
    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Runs an interactive child process to completion with the terminal handed
    /// over to it, cooperating with job control while waiting.
    pub fn execute_command(&mut self, mut cmd: Command) -> Result<ExitStatus> {
        assert_fd_hygiene();

        // When standard input is piped or redirected (e.g. `git diff | tigrs` or
        // `tigrs status </dev/null`), interactive children such as editors or `:!sh`
        // would inherit the exhausted pipe / `/dev/null` on fd 0 and immediately see
        // EOF. Rebind child stdin to `/dev/tty` so handover stays interactive.
        if self.controller.is_piped() {
            let tty_in = std::fs::OpenOptions::new()
                .read(true)
                .open("/dev/tty")
                .map_err(|err| {
                    TigError::Terminal(format!(
                        "Failed to open /dev/tty for interactive command: {err}"
                    ))
                })?;
            cmd.stdin(std::process::Stdio::from(tty_in));
        }

        // The child inherits tigrs' process group on purpose; see the type
        // documentation for why the foreground process group is never moved.
        let mut child = cmd.spawn().map_err(TigError::Io)?;
        wait_with_job_control(&mut child)
    }

    /// Disarms the guard without restoring raw mode or the alternate screen.
    ///
    /// Used when an interactive child command with `RunFlags::EXIT` succeeds and the
    /// process is exiting immediately, avoiding an unnecessary alt-screen flash.
    pub fn disarm(&mut self) {
        self.active = false;
    }

    /// Restores the TUI and resumes the input reader.
    ///
    /// Idempotent: calling it twice, or letting [`Drop`] call it, is a no-op
    /// after the first successful restore.
    pub fn reclaim(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        // Mark inactive up front so a failure part-way through is not retried
        // by `Drop` on an already half-restored terminal.
        self.active = false;

        // Discard anything the user typed after the child stopped reading:
        // those bytes were aimed at the child, and replaying them as tigrs
        // keybindings could trigger destructive actions (a stray `q` would
        // quit outright).
        flush_terminal_input();

        // Resume TUI raw mode and alternate screen, and unconditionally unpark the
        // input reader thread so a non-EIO resume failure never leaves keyboard input
        // permanently wedged on its condvar.
        let resume_res = self.controller.resume();
        if let Some(r) = self.reader {
            r.resume_reader();
        }
        if let Err(err) = resume_res {
            // When running in background test runners or non-controlling process groups,
            // tcsetattr returns EIO (os error 5); tolerate EIO under test or non-foreground contexts.
            if let TigError::Terminal(ref msg) = err {
                if !msg.contains("os error 5") {
                    return Err(err);
                }
            } else {
                return Err(err);
            }
        }

        Ok(())
    }
}

impl Drop for TtyHandoverGuard<'_> {
    fn drop(&mut self) {
        let _ = self.reclaim();
    }
}

/// Discards unread bytes sitting in the terminal's input queue on `fd`,
/// guarding against `SIGTTOU` when invoked from a background process group.
fn flush_terminal_input_fd<Fd: rustix::fd::AsFd>(fd: Fd) -> bool {
    if !isatty(&fd) {
        return false;
    }
    if rustix::termios::tcgetpgrp(&fd).is_ok_and(|fg| fg != rustix::process::getpgrp()) {
        return false;
    }
    tcflush(&fd, QueueSelector::IFlush).is_ok()
}

/// Discards unread bytes sitting in the terminal's input queue.
///
/// Falls back to `/dev/tty` when standard input is piped so piped TUI sessions
/// also discard stray post-handover input.
fn flush_terminal_input() {
    let stdin = stdin();
    if isatty(&stdin) {
        let _ = flush_terminal_input_fd(&stdin);
    } else if let Ok(tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
        let _ = flush_terminal_input_fd(&tty);
    }
}

/// Waits for an interactive child process, cooperating with terminal job control.
///
/// [`Child::wait`] only reports termination. If the child suspends itself —
/// Ctrl-Z inside the editor, or a `SIGTTIN`/`SIGTTOU` stop — it would block
/// forever on a stopped process that nothing can resume, wedging both tigrs and
/// the terminal. Waiting with `WUNTRACED` surfaces the stop, and tigrs then
/// stops itself with `SIGSTOP` so the entire job is stopped: the shell notices,
/// prints `Stopped`, and takes the terminal back. A later `fg` continues the
/// whole process group, so the child resumes and this loop keeps waiting.
///
/// `SIGSTOP` rather than `SIGTSTP` is raised deliberately: tigrs catches
/// `SIGTSTP` to restore the terminal before suspending, and here the terminal
/// is already in its cooked, normal-screen state.
fn wait_with_job_control(child: &mut Child) -> Result<ExitStatus> {
    let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) else {
        return child.wait().map_err(TigError::Io);
    };

    loop {
        let status = match waitpid(Some(pid), WaitOptions::UNTRACED) {
            Ok(Some((_, status))) => status,
            // `None` cannot happen without `WNOHANG`; an interrupted wait and a
            // spurious wake are both simply retried.
            Ok(None) | Err(Errno::INTR) => continue,
            Err(err) => return Err(TigError::Io(err.into())),
        };

        if status.stopped() {
            let _ = kill_process(getpid(), Signal::STOP);
            continue;
        }

        // The child has been reaped here rather than through `Child::wait`;
        // dropping `Child` afterwards is a no-op.
        return Ok(ExitStatus::from_raw(status.as_raw()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns `true` only when `/dev/tty` is openable AND our process group is
    /// its foreground process group (`tcgetpgrp == getpgrp`). Calling
    /// `tcsetattr` (`enable_raw_mode`) or `read` on `/dev/tty` from a
    /// background process group (e.g. `timeout cargo test` or `cargo test &`)
    /// causes the kernel to stop the entire test runner with `SIGTTOU`/`SIGTTIN`.
    fn has_foreground_controlling_tty() -> bool {
        let Ok(tty) = std::fs::File::open("/dev/tty") else {
            return false;
        };
        let Ok(fg_pgrp) = rustix::termios::tcgetpgrp(&tty) else {
            return false;
        };
        fg_pgrp == rustix::process::getpgrp()
    }

    #[test]
    fn test_fd_hygiene_assertion() {
        // Must run cleanly without failing
        assert_fd_hygiene();
    }

    #[test]
    fn test_input_reader_pause_and_resume() {
        if !has_foreground_controlling_tty() {
            return;
        }
        let reader = InputReader::spawn();
        assert!(!reader.is_paused());

        reader.pause();
        assert!(reader.is_paused());

        reader.resume();
        assert!(!reader.is_paused());
    }

    #[test]
    fn test_tty_handover_guard_lifecycle() {
        if !has_foreground_controlling_tty() {
            return;
        }
        if let Ok(mut tty) = TtyController::enter() {
            let reader = InputReader::spawn();
            let mut guard =
                TtyHandoverGuard::enter(&mut tty, Some(&reader)).expect("Handover enter");
            assert!(guard.is_active());
            assert!(reader.is_paused());

            let status = guard
                .execute_command(Command::new("true"))
                .expect("Execute true");
            assert!(status.success());

            guard.reclaim().expect("Handover reclaim");
            assert!(!guard.is_active());
            assert!(!reader.is_paused());

            // Reclaiming twice (explicitly, then via `Drop`) must be harmless.
            guard.reclaim().expect("Second reclaim is a no-op");
        }
    }

    /// The child must stay in tigrs' process group.
    ///
    /// Moving it into a new one means the terminal has to be handed over with
    /// `tcsetpgrp()` and, crucially, taken back the same way once the child
    /// exits — and taking it back from a background process group raises
    /// `SIGTTOU`, which stops tigrs and looks to the user exactly like tigrs
    /// quit when they left the editor.
    #[test]
    fn test_child_runs_in_tigrs_process_group() {
        let dir = tempfile::tempdir().expect("temp dir");
        let out = dir.path().join("pgid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!("ps -o pgid= -p $$ > {}", out.display()));

        let mut child = cmd.spawn().expect("spawn reporter");
        let status = wait_with_job_control(&mut child).expect("wait for reporter");
        assert!(status.success());

        let reported: u32 = std::fs::read_to_string(&out)
            .expect("read pgid")
            .trim()
            .parse()
            .expect("parse pgid");
        let ours = rustix::process::getpgrp().as_raw_nonzero().get();
        assert_eq!(
            reported,
            u32::try_from(ours).expect("pgid fits in u32"),
            "child must inherit tigrs' process group"
        );
    }

    #[test]
    fn test_wait_with_job_control_reports_exit_code() {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 7")
            .spawn()
            .expect("spawn");
        let status = wait_with_job_control(&mut child).expect("wait");
        assert!(!status.success());
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn test_wait_with_job_control_reports_termination_signal() {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("kill -TERM $$")
            .spawn()
            .expect("spawn");
        let status = wait_with_job_control(&mut child).expect("wait");
        assert!(!status.success());
        assert_eq!(status.code(), None, "signalled child has no exit code");
        assert_eq!(status.signal(), Some(15));
    }

    #[test]
    fn test_flush_terminal_input_is_safe_without_a_tty() {
        // Under the test harness stdin is usually not a terminal; the helper
        // must degrade to a no-op rather than erroring.
        flush_terminal_input();
    }

    #[test]
    fn test_fd_hygiene_with_git_file() {
        let temp = tempfile::tempdir().unwrap();
        let git_dir = temp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        let index_file = git_dir.join("index");
        std::fs::write(&index_file, b"test index").unwrap();

        let _file = std::fs::File::open(&index_file).unwrap();
        assert_fd_hygiene();
    }

    #[test]
    fn test_panic_hook_installation() {
        install_panic_hook();
    }

    #[test]
    fn test_tty_mouse_state() {
        if !has_foreground_controlling_tty() {
            return;
        }
        if let Ok(mut tty) = TtyController::enter_with_options(false) {
            assert!(!tty.is_mouse_enabled());
            assert!(tty.set_mouse_capture(true).is_ok());
            assert!(tty.is_mouse_enabled());
            assert!(tty.set_mouse_capture(false).is_ok());
            assert!(!tty.is_mouse_enabled());
        }
    }

    #[test]
    fn test_input_reader_pause_waits_until_reader_is_actually_parked() {
        let (_tx, rx) = bounded::<Event>(4);
        let state = Arc::new((Mutex::new(ReaderSyncState::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let finished_in_flight_read = Arc::new(AtomicBool::new(false));
        let worker_flag = Arc::clone(&finished_in_flight_read);

        // Simulate an in-flight `event::read()` that takes 250ms (longer than the buggy 200ms
        // wait_timeout bailout) before parking.
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*worker_state;
            // Wait until pause() sets `paused = true`
            {
                let mut g = lock.lock().unwrap();
                while !g.paused && !g.shutdown {
                    g = cvar.wait(g).unwrap();
                }
            }
            std::thread::sleep(Duration::from_millis(250));
            worker_flag.store(true, Ordering::SeqCst);
            let mut g = lock.lock().unwrap();
            g.is_parked = true;
            cvar.notify_all();
        });

        let reader = InputReader {
            rx,
            state,
            thread: Some(handle),
        };
        reader.pause();
        assert!(
            finished_in_flight_read.load(Ordering::SeqCst),
            "pause() must not return before the background reader finishes in-flight I/O and parks"
        );
        drop(reader);
    }

    #[test]
    fn test_input_reader_drop_joins_worker_thread() {
        let (_tx, rx) = bounded::<Event>(4);
        let state = Arc::new((Mutex::new(ReaderSyncState::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::clone(&exited);

        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*worker_state;
            let mut g = lock.lock().unwrap();
            while !g.shutdown {
                g = cvar.wait(g).unwrap();
            }
            drop(g);
            std::thread::sleep(Duration::from_millis(30));
            worker_exited.store(true, Ordering::SeqCst);
        });

        let reader = InputReader {
            rx,
            state,
            thread: Some(handle),
        };
        drop(reader);
        assert!(
            exited.load(Ordering::SeqCst),
            "Drop for InputReader must join the background reader thread before returning"
        );
    }

    #[test]
    fn test_teardown_sequences_emit_sync_end_and_sgr_reset() {
        let mut buf_plain = Vec::new();
        write_teardown_sequences(&mut buf_plain, false).expect("plain teardown");
        assert!(
            buf_plain.starts_with(b"\x1b[?2026l\x1b[0m"),
            "teardown must close DEC 2026 sync output and reset SGR first; got {:?}",
            String::from_utf8_lossy(&buf_plain)
        );

        let mut buf_mouse = Vec::new();
        write_teardown_sequences(&mut buf_mouse, true).expect("mouse teardown");
        assert!(buf_mouse.starts_with(b"\x1b[?2026l\x1b[0m"));
        assert!(buf_mouse.len() > buf_plain.len());
    }

    #[test]
    fn test_input_reader_pause_and_drop_never_deadlock_when_channel_is_full() {
        let (tx, rx) = bounded::<Event>(1);
        // Pre-fill the channel so the next send blocks if not interruptible.
        tx.send(Event::FocusGained).unwrap();

        let state = Arc::new((Mutex::new(ReaderSyncState::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let entered_send = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered_send);

        let handle = std::thread::spawn(move || {
            let _on_exit = scopeguard::guard(Arc::clone(&worker_state), |st| {
                let (lock, cvar) = &*st;
                let mut g = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                g.shutdown = true;
                g.is_parked = true;
                cvar.notify_all();
            });
            worker_entered.store(true, Ordering::SeqCst);
            // Attempt to send into a full channel while pause()/drop() is called concurrently.
            let _ = send_event_interruptible(&tx, Event::FocusLost, &worker_state);
            let (lock, cvar) = &*worker_state;
            let mut g = lock.lock().unwrap();
            if g.paused {
                g.is_parked = true;
                cvar.notify_all();
                while g.paused && !g.shutdown {
                    g = cvar.wait(g).unwrap();
                }
            }
        });

        while !entered_send.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(15));

        let reader = InputReader {
            rx,
            state,
            thread: Some(handle),
        };
        reader.pause();
        drop(reader);
    }

    #[test]
    fn test_input_reader_pause_returns_immediately_when_spawn_failed() {
        let (_tx, rx) = bounded::<Event>(1);
        let state = Arc::new((
            Mutex::new(ReaderSyncState {
                paused: false,
                is_parked: true,
                shutdown: true,
            }),
            Condvar::new(),
        ));
        let reader = InputReader {
            rx,
            state,
            thread: None,
        };
        reader.pause();
        assert!(reader.is_paused());
    }

    #[test]
    fn test_round19_reclaim_unparks_input_reader_even_when_controller_resume_fails() {
        let (_tx, rx) = bounded::<Event>(1);
        let state = Arc::new((
            Mutex::new(ReaderSyncState {
                paused: true,
                is_parked: true,
                shutdown: true,
            }),
            Condvar::new(),
        ));
        let reader = InputReader {
            rx,
            state,
            thread: None,
        };
        let mut controller = TtyController {
            active: false,
            is_piped: false,
            mouse_proto: MouseProtocolState::default(),
            screen_generation: 0,
            writer: std::io::BufWriter::with_capacity(64, std::io::stdout()),
        };
        let mut guard = TtyHandoverGuard {
            controller: &mut controller,
            reader: Some(&reader),
            active: true,
        };
        // Even if `controller.resume()` fails (e.g. ENOTTY in headless CI), `reclaim()`
        // MUST unpark `InputReader` so the event loop never deadlocks on a parked reader.
        let _ = guard.reclaim();
        assert!(
            !reader.is_paused(),
            "TtyHandoverGuard::reclaim() must unconditionally unpark InputReader"
        );
    }

    #[test]
    fn test_inactive_controller_handover_disarm_and_flush_non_tty() {
        use std::sync::atomic::AtomicUsize;

        struct CountingReader {
            pauses: AtomicUsize,
            resumes: AtomicUsize,
        }
        impl ReaderControl for CountingReader {
            fn pause_reader(&self) {
                self.pauses.fetch_add(1, Ordering::SeqCst);
            }
            fn resume_reader(&self) {
                self.resumes.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut ctrl = TtyController::new_inactive_for_test(false);
        assert!(!ctrl.is_active());
        assert!(!ctrl.is_piped());
        assert_eq!(ctrl.screen_generation(), 0);
        assert!(!ctrl.is_mouse_enabled());
        assert_eq!(ctrl.applied_mouse_mode(), AppliedMouseCapture::Unknown);
        ctrl.suspend().expect("suspend on inactive is no-op");
        ctrl.flush().expect("flush on empty buffer succeeds");
        ctrl.set_mouse_capture(true).expect("inactive mouse on");
        assert!(ctrl.is_mouse_enabled());
        ctrl.set_mouse_capture(false).expect("inactive mouse off");
        assert!(!ctrl.is_mouse_enabled());
        let (w, h) = ctrl.size().expect("size returns positive dims");
        assert!(w > 0 && h > 0);

        // resume() when already active is a no-op (reset active before Drop so Drop emits nothing).
        ctrl.active = true;
        ctrl.resume().expect("resume on active is no-op");
        ctrl.active = false;

        // enter_with_control -> execute_command -> disarm skips resume_reader on reclaim/Drop.
        let mock_reader = CountingReader {
            pauses: AtomicUsize::new(0),
            resumes: AtomicUsize::new(0),
        };
        {
            let mut guard = TtyHandoverGuard::enter_with_control(&mut ctrl, Some(&mock_reader))
                .expect("enter inactive handover");
            assert!(guard.is_active());
            assert_eq!(mock_reader.pauses.load(Ordering::SeqCst), 1);
            let st = guard.execute_command(Command::new("true")).expect("true");
            assert!(st.success());
            let missing_err =
                guard.execute_command(Command::new("/nonexistent-tigrs-test-binary-0000"));
            assert!(matches!(missing_err, Err(TigError::Io(_))));
            guard.disarm();
            assert!(!guard.is_active());
            guard.reclaim().expect("disarmed reclaim is no-op");
        }
        assert_eq!(mock_reader.resumes.load(Ordering::SeqCst), 0);

        // Without a foreground controlling TTY, reclaim() propagates non-EIO error and still resumes reader.
        if !has_foreground_controlling_tty() {
            let mut guard = TtyHandoverGuard::enter_with_control(&mut ctrl, Some(&mock_reader))
                .expect("enter second handover");
            let res = guard.reclaim();
            assert!(!guard.is_active());
            assert_eq!(mock_reader.resumes.load(Ordering::SeqCst), 1);
            // Under ENOTTY (macOS=25, Linux=25) reclaim returns Err; under EIO (5) it returns Ok.
            let _ = res;
        }

        // flush_terminal_input_fd returns false on a non-TTY file descriptor.
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(!flush_terminal_input_fd(&dev_null));

        // Dormant InputReader trait methods and receiver accessor.
        let (_tx, rx) = bounded::<Event>(1);
        let state = Arc::new((
            Mutex::new(ReaderSyncState {
                paused: false,
                is_parked: true,
                shutdown: true,
            }),
            Condvar::new(),
        ));
        let reader = InputReader {
            rx,
            state,
            thread: None,
        };
        assert!(reader.receiver().is_empty());
        reader.pause_reader();
        assert!(reader.is_paused());
        reader.resume_reader();
        assert!(!reader.is_paused());
    }
}
