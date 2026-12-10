// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Asynchronous signal coordination for window resize and process lifecycle.
//!
//! Enforces POSIX signal handling with zero unsafe code by leveraging
//! safe signal iteration over self-pipe/socketpair IPC.

use crossbeam_channel::{Receiver, Sender, bounded};
use signal_hook::consts::{SIGCONT, SIGHUP, SIGINT, SIGTERM, SIGTSTP, SIGWINCH};
use signal_hook::iterator::{Handle, Signals};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use std::thread::JoinHandle;
use tigrs_core::error::{Result, TigError};

const FLAG_RESIZE: u8 = 1 << 0;
const FLAG_SUSPEND: u8 = 1 << 1;
const FLAG_RESUME: u8 = 1 << 2;
const FLAG_QUIT: u8 = 1 << 3;

/// Process-wide record of the fatal signal (`SIGINT`, `SIGTERM`, `SIGHUP`) that caused
/// the interactive TUI loop to exit, allowing `main` to return `128 + signo`.
static LAST_EXIT_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Records the signal number that triggered application termination.
pub fn record_exit_signal(signo: i32) {
    LAST_EXIT_SIGNAL.store(signo, Ordering::SeqCst);
}

/// Takes and clears the recorded termination signal number, if any.
pub fn take_last_exit_signal() -> Option<i32> {
    let sig = LAST_EXIT_SIGNAL.swap(0, Ordering::SeqCst);
    (sig != 0).then_some(sig)
}

/// Signal events dispatched to the UI event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiSignal {
    /// Terminal window was resized (`SIGWINCH`).
    Resize,
    /// Process suspend requested (`SIGTSTP`).
    Suspend,
    /// Process execution resumed (`SIGCONT`).
    Resume,
    /// Immediate termination requested (`SIGINT`, `SIGTERM`, `SIGHUP`).
    Quit,
}

/// Coordinates OS signals and dispatches them via coalesced atomic flags plus a bounded wakeup channel.
pub struct SignalCoordinator {
    wakeup_tx: Sender<()>,
    wakeup_rx: Receiver<()>,
    pending_flags: Arc<AtomicU8>,
    handle: Handle,
    thread: Option<JoinHandle<()>>,
    /// Sticky signal number for non-interactive termination (`SIGTERM` or `SIGHUP`),
    /// preserved across [`Self::drain`] after child handover.
    terminated_signo: Arc<AtomicI32>,
    /// Most recent termination signal number (`SIGINT`, `SIGTERM`, or `SIGHUP`).
    last_quit_signo: Arc<AtomicI32>,
}

impl SignalCoordinator {
    /// Starts the signal coordinator thread listening for POSIX lifecycle signals.
    pub fn new() -> Result<Self> {
        let mut signals = Signals::new([SIGWINCH, SIGTSTP, SIGCONT, SIGHUP, SIGINT, SIGTERM])
            .map_err(|err| {
                TigError::Terminal(format!("Failed to register signal handlers: {err}"))
            })?;

        let handle = signals.handle();
        let (wakeup_tx, wakeup_rx) = bounded::<()>(1);
        let thread_sender = wakeup_tx.clone();
        let pending_flags = Arc::new(AtomicU8::new(0));
        let flags_clone = Arc::clone(&pending_flags);
        let terminated_signo = Arc::new(AtomicI32::new(0));
        let last_quit_signo = Arc::new(AtomicI32::new(0));
        let term_clone = Arc::clone(&terminated_signo);
        let quit_clone = Arc::clone(&last_quit_signo);

        let thread = std::thread::Builder::new()
            .name("tigrs-sig".to_string())
            .spawn(move || {
                for signal in &mut signals {
                    let bit = match signal {
                        SIGWINCH => FLAG_RESIZE,
                        SIGTSTP => FLAG_SUSPEND,
                        SIGCONT => FLAG_RESUME,
                        SIGHUP | SIGTERM => {
                            term_clone.store(signal, Ordering::SeqCst);
                            quit_clone.store(signal, Ordering::SeqCst);
                            FLAG_QUIT
                        }
                        SIGINT => {
                            let _ = quit_clone.compare_exchange(
                                0,
                                signal,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            );
                            FLAG_QUIT
                        }
                        _ => continue,
                    };

                    // Coalesce signals into O(1) bitflags and send a single bounded(1) wakeup.
                    // Distinct signal classes (e.g. SIGTERM arriving during a SIGWINCH burst)
                    // can never overwrite or drop each other.
                    // Never `break` on `FLAG_QUIT`: during an interactive child handover
                    // (`$EDITOR`, `:!cmd`), Ctrl-C sends SIGINT to the shared foreground process
                    // group; breaking here would disconnect `wakeup_rx` after `drain()` and cause
                    // `select!` in the main loop to spin at 100% CPU.
                    flags_clone.fetch_or(bit, Ordering::SeqCst);
                    let _ = thread_sender.try_send(());
                }
            })
            .map_err(|err| TigError::Terminal(format!("Failed to spawn signal thread: {err}")))?;

        Ok(Self {
            wakeup_tx,
            wakeup_rx,
            pending_flags,
            handle,
            thread: Some(thread),
            terminated_signo,
            last_quit_signo,
        })
    }

    /// Returns the bounded wakeup receiver channel for `select!` integration.
    ///
    /// Call [`Self::take_pending`] after receiving a wakeup notification to retrieve
    /// all coalesced [`UiSignal`] events in priority order.
    pub fn receiver(&self) -> &Receiver<()> {
        &self.wakeup_rx
    }

    /// Atomically takes and clears all pending coalesced signals in priority order
    /// (`Quit`, `Suspend`, `Resume`, `Resize`).
    #[must_use]
    pub fn take_pending(&self) -> Vec<UiSignal> {
        let bits = self.pending_flags.swap(0, Ordering::SeqCst);
        let mut out = Vec::with_capacity(4);
        if bits & FLAG_QUIT != 0 {
            out.push(UiSignal::Quit);
        }
        if bits & FLAG_SUSPEND != 0 {
            out.push(UiSignal::Suspend);
        }
        if bits & FLAG_RESUME != 0 {
            out.push(UiSignal::Resume);
        }
        if bits & FLAG_RESIZE != 0 {
            out.push(UiSignal::Resize);
        }
        out
    }

    /// Returns the signal number (`SIGINT`, `SIGTERM`, `SIGHUP`) that triggered `UiSignal::Quit`.
    pub fn exit_signal(&self) -> Option<i32> {
        let sig = self.last_quit_signo.load(Ordering::SeqCst);
        (sig != 0).then_some(sig)
    }

    /// Discards interactive signal events (`SIGINT`, `SIGTSTP`, `SIGWINCH`) queued during handover,
    /// while preserving genuine process termination signals (`SIGTERM`, `SIGHUP`).
    pub fn drain(&self) {
        self.pending_flags.store(0, Ordering::SeqCst);
        while self.wakeup_rx.try_recv().is_ok() {}
        let term_sig = self.terminated_signo.load(Ordering::SeqCst);
        if term_sig != 0 {
            self.last_quit_signo.store(term_sig, Ordering::SeqCst);
            self.pending_flags.fetch_or(FLAG_QUIT, Ordering::SeqCst);
            let _ = self.wakeup_tx.try_send(());
        } else {
            self.last_quit_signo.store(0, Ordering::SeqCst);
        }
    }
}

impl Drop for SignalCoordinator {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ui_signal_variants() {
        assert_eq!(UiSignal::Resize, UiSignal::Resize);
        assert_ne!(UiSignal::Resize, UiSignal::Quit);
        assert_eq!(UiSignal::Suspend, UiSignal::Suspend);
        assert_eq!(UiSignal::Resume, UiSignal::Resume);
        let cloned = UiSignal::Quit;
        assert_eq!(cloned, UiSignal::Quit);

        // Debug format representation
        assert_eq!(format!("{:?}", UiSignal::Resize), "Resize");
        assert_eq!(format!("{:?}", UiSignal::Suspend), "Suspend");
        assert_eq!(format!("{:?}", UiSignal::Resume), "Resume");
        assert_eq!(format!("{:?}", UiSignal::Quit), "Quit");
    }

    #[test]
    fn test_signal_coordinator_lifecycle() {
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");
        assert!(coordinator.receiver().is_empty());
        // Dropping must close handle and join worker thread cleanly
        drop(coordinator);
    }

    #[test]
    fn test_sequential_signal_coordinators() {
        // Verify multiple coordinator lifecycles in sequence cleanly teardown and re-register
        for _ in 0..3 {
            let coordinator = SignalCoordinator::new().expect("sequential signal coordinator");
            assert!(coordinator.receiver().is_empty());
            drop(coordinator);
        }
    }

    #[test]
    fn test_drain_discards_queued_signals() {
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        // Stand in for a Ctrl-C the user aimed at an editor running in tigrs'
        // process group: the signal reaches tigrs too and must not survive the
        // handover as a queued quit request.
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::WINCH)
            .expect("raise SIGWINCH");

        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("signal delivered");
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Resize]);

        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::WINCH)
            .expect("raise SIGWINCH again");
        // Give the signal thread a moment to enqueue before draining.
        std::thread::sleep(std::time::Duration::from_millis(50));

        coordinator.drain();
        assert!(coordinator.receiver().is_empty());
        assert!(coordinator.take_pending().is_empty());

        // Test SIGCONT delivery
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::CONT)
            .expect("raise SIGCONT");
        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("signal delivered");
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Resume]);
    }

    #[test]
    fn test_sigwinch_burst_never_drops_subsequent_signal() {
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");
        let pid = rustix::process::getpid();

        // Send >64 SIGWINCH signals with tiny pauses so the signal thread reads and
        // coalesces them without the consumer draining — previously overflowed bounded(64).
        for _ in 0..80 {
            rustix::process::kill_process(pid, rustix::process::Signal::WINCH)
                .expect("raise SIGWINCH");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        // Now send SIGCONT (representing a distinct critical signal such as SIGTERM/SIGCONT).
        rustix::process::kill_process(pid, rustix::process::Signal::CONT).expect("raise SIGCONT");
        std::thread::sleep(std::time::Duration::from_millis(50));

        assert!(coordinator.receiver().try_recv().is_ok());
        let pending = coordinator.take_pending();
        assert!(
            pending.contains(&UiSignal::Resume),
            "SIGWINCH burst must never drop a subsequent distinct signal (got {pending:?})"
        );
        assert!(pending.contains(&UiSignal::Resize));
    }
}
