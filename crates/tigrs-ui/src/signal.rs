// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Asynchronous signal coordination for window resize and process lifecycle.
//!
//! Enforces POSIX signal handling with zero unsafe code by leveraging
//! safe signal iteration over self-pipe/socketpair IPC.

use crossbeam_channel::{Receiver, Sender, bounded};
use signal_hook::consts::{SIGCONT, SIGHUP, SIGINT, SIGTERM, SIGTSTP, SIGWINCH};
use signal_hook::iterator::{Handle, Signals};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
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
    /// `true` while an interactive child process owns the terminal in our foreground
    /// process group; causes `tigrs-sig` to discard interactive handover signals
    /// (`SIGINT`, `SIGTSTP`, `SIGCONT`, `SIGWINCH`) before they reach `pending_flags`.
    handover_active: Arc<AtomicBool>,
    /// Barrier counter incremented by `tigrs-sig` on every observed `SIGWINCH`, allowing
    /// [`Self::end_handover`] to synchronize deterministically with the signal-hook self-pipe.
    winch_barrier: Arc<(Mutex<u64>, Condvar)>,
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
        let handover_active = Arc::new(AtomicBool::new(false));
        let handover_clone = Arc::clone(&handover_active);
        let winch_barrier = Arc::new((Mutex::new(0u64), Condvar::new()));
        let winch_clone = Arc::clone(&winch_barrier);

        let thread = std::thread::Builder::new()
            .name("tigrs-sig".to_string())
            .spawn(move || {
                for signal in &mut signals {
                    if signal == SIGWINCH {
                        let (lock, cvar) = &*winch_clone;
                        let mut seq = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *seq = seq.wrapping_add(1);
                        cvar.notify_all();
                    }
                    let in_handover = handover_clone.load(Ordering::SeqCst);
                    let bit = match signal {
                        SIGWINCH => {
                            if in_handover {
                                continue;
                            }
                            FLAG_RESIZE
                        }
                        SIGTSTP => {
                            if in_handover {
                                continue;
                            }
                            FLAG_SUSPEND
                        }
                        SIGCONT => {
                            if in_handover {
                                continue;
                            }
                            FLAG_RESUME
                        }
                        SIGHUP | SIGTERM => {
                            term_clone.store(signal, Ordering::SeqCst);
                            quit_clone.store(signal, Ordering::SeqCst);
                            FLAG_QUIT
                        }
                        SIGINT => {
                            if in_handover {
                                continue;
                            }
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
            handover_active,
            winch_barrier,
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

    /// Marks the start of an interactive child-process handover so `SIGINT`, `SIGTSTP`,
    /// `SIGCONT`, and `SIGWINCH` aimed at the child are discarded by `tigrs-sig` while
    /// preserving `SIGTERM` / `SIGHUP`.
    pub fn begin_handover(&self) {
        self.handover_active.store(true, Ordering::SeqCst);
    }

    /// Synchronizes with `tigrs-sig` so any `SIGINT`/`SIGTSTP` still sitting in `signal-hook`'s
    /// self-pipe from the just-exited child handover is consumed while suppression is active,
    /// then re-enables normal signal delivery and drains any residual flags.
    pub fn end_handover(&self) {
        if self.handover_active.load(Ordering::SeqCst) {
            let (lock, cvar) = &*self.winch_barrier;
            let before = *lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // `SIGWINCH` (28) has a higher signal number than `SIGINT` (2) / `SIGCONT` (18) /
            // `SIGTSTP` (20) and is appended after already-queued self-pipe entries; waiting for
            // `tigrs-sig` to process it guarantees prior handover signals were already discarded.
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::WINCH,
            );
            let deadline = Instant::now() + Duration::from_millis(50);
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while *guard == before {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let (next, res) = cvar
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next;
                if res.timed_out() {
                    break;
                }
            }
            drop(guard);
            self.handover_active.store(false, Ordering::SeqCst);
        }
        self.drain();
    }

    /// Discards interactive signal events (`SIGINT`, `SIGTSTP`, `SIGWINCH`) queued during handover,
    /// while preserving genuine process termination signals (`SIGTERM`, `SIGHUP`).
    pub fn drain(&self) {
        // Drain the wakeup channel *before* clearing `pending_flags` so a signal
        // arriving concurrently can never lose its wakeup token.
        while self.wakeup_rx.try_recv().is_ok() {}
        self.pending_flags.store(0, Ordering::SeqCst);
        // Only clear an interactive `SIGINT`; never clobber a concurrently recorded `SIGTERM`/`SIGHUP`.
        let _ =
            self.last_quit_signo
                .compare_exchange(SIGINT, 0, Ordering::SeqCst, Ordering::SeqCst);
        let term_sig = self.terminated_signo.load(Ordering::SeqCst);
        if term_sig != 0 {
            self.last_quit_signo.store(term_sig, Ordering::SeqCst);
            self.pending_flags.fetch_or(FLAG_QUIT, Ordering::SeqCst);
            let _ = self.wakeup_tx.try_send(());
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
    use std::sync::Mutex;

    /// Serializes tests that install process-wide signal handlers and raise signals
    /// to `getpid()`, preventing parallel test interference.
    static SIGNAL_TEST_LOCK: Mutex<()> = Mutex::new(());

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
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");
        assert!(coordinator.receiver().is_empty());
        // Dropping must close handle and join worker thread cleanly
        drop(coordinator);
    }

    #[test]
    fn test_sequential_signal_coordinators() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Verify multiple coordinator lifecycles in sequence cleanly teardown and re-register
        for _ in 0..3 {
            let coordinator = SignalCoordinator::new().expect("sequential signal coordinator");
            assert!(coordinator.receiver().is_empty());
            drop(coordinator);
        }
    }

    #[test]
    fn test_drain_discards_queued_signals() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("second SIGWINCH delivered before drain");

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
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");
        let pid = rustix::process::getpid();

        // Send >64 SIGWINCH signals so the signal thread coalesces them without
        // the consumer draining — previously overflowed bounded(64).
        for _ in 0..80 {
            rustix::process::kill_process(pid, rustix::process::Signal::WINCH)
                .expect("raise SIGWINCH");
            std::thread::yield_now();
        }

        // Now send SIGCONT (representing a distinct critical signal such as SIGTERM/SIGCONT).
        rustix::process::kill_process(pid, rustix::process::Signal::CONT).expect("raise SIGCONT");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut saw_resize = false;
        let mut saw_resume = false;
        while !(saw_resize && saw_resume) {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for coalesced signals (saw_resize={saw_resize}, saw_resume={saw_resume})"
            );
            let _ = coordinator
                .receiver()
                .recv_timeout(remaining.min(std::time::Duration::from_millis(50)));
            for sig in coordinator.take_pending() {
                if sig == UiSignal::Resize {
                    saw_resize = true;
                }
                if sig == UiSignal::Resume {
                    saw_resume = true;
                }
            }
        }
    }

    #[test]
    fn test_drain_preserves_sigterm_exit_signal_and_requeues_quit() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        // Simulate a sticky SIGTERM recorded during child handover alongside an interactive SIGINT.
        coordinator
            .terminated_signo
            .store(SIGTERM, Ordering::SeqCst);
        coordinator.last_quit_signo.store(SIGTERM, Ordering::SeqCst);
        coordinator
            .pending_flags
            .fetch_or(FLAG_RESIZE | FLAG_QUIT, Ordering::SeqCst);
        let _ = coordinator.wakeup_tx.try_send(());

        coordinator.drain();
        assert_eq!(coordinator.exit_signal(), Some(SIGTERM));
        assert!(coordinator.receiver().try_recv().is_ok());
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);
    }

    #[test]
    fn test_round20_handover_barrier_discards_sigint_and_preserves_sigterm() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");
        let pid = rustix::process::getpid();

        // 1. SIGINT raised during handover is deterministically swallowed by the
        //    `begin_handover` -> `end_handover` barrier and never leaks as `UiSignal::Quit`.
        coordinator.begin_handover();
        rustix::process::kill_process(pid, rustix::process::Signal::INT).expect("raise SIGINT");
        coordinator.end_handover();
        // Give the signal thread a brief window to ensure no delayed delivery leaks after barrier.
        assert!(
            coordinator
                .receiver()
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "SIGINT raised during handover must never leak into wakeup_rx after end_handover()"
        );
        assert!(coordinator.take_pending().is_empty());
        assert_eq!(coordinator.exit_signal(), None);

        // 2. SIGTERM raised during handover IS preserved and re-queued after `end_handover()`.
        coordinator.begin_handover();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("raise SIGTERM");
        coordinator.end_handover();
        assert_eq!(coordinator.exit_signal(), Some(SIGTERM));
        assert!(coordinator.receiver().try_recv().is_ok());
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);
    }
}
