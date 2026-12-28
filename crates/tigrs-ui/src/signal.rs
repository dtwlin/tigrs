// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Asynchronous signal coordination for window resize and process lifecycle.
//!
//! Enforces POSIX signal handling with zero unsafe code by leveraging
//! safe signal iteration over self-pipe/socketpair IPC.

use crossbeam_channel::{Receiver, Sender, bounded};
use signal_hook::consts::{SIGCONT, SIGHUP, SIGINT, SIGTERM, SIGTSTP, SIGWINCH};
use signal_hook::iterator::backend::{Handle, SignalDelivery};
use signal_hook::iterator::exfiltrator::SignalOnly;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tigrs_core::error::{Result, TigError};

/// Safety ceiling for waiting on `tigrs-sig` to complete a full `pending()` drain
/// during [`SignalCoordinator::end_handover`]. Under normal operation the self-pipe
/// wakeup completes in microseconds; a multi-second ceiling avoids premature timeouts
/// on heavily loaded CI runners without risking an indefinite hang.
const HANDOVER_BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

/// Synchronization state shared between [`SignalCoordinator::end_handover`] and `tigrs-sig`.
struct BarrierState {
    completed: u64,
    closed: bool,
}

/// Ensures any waiter blocked in [`SignalCoordinator::end_handover`] wakes immediately
/// if `tigrs-sig` exits or unwinds.
struct CloseBarrierOnExit(Arc<(Mutex<BarrierState>, Condvar)>);

impl Drop for CloseBarrierOnExit {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        cvar.notify_all();
    }
}

/// Blocks until at least one wakeup byte arrives on the signal self-pipe (or `EINTR`
/// interrupts the `read`), returning `false` on EOF or fatal I/O error.
fn wait_for_pipe_byte(read: &mut UnixStream) -> bool {
    let mut buf = [0u8; 1];
    match read.read(&mut buf) {
        Ok(n) => n > 0,
        Err(err) if err.kind() == ErrorKind::Interrupted => true,
        Err(_) => false,
    }
}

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
    /// Monotonic barrier epoch requested by [`Self::end_handover`]; `tigrs-sig` advances
    /// [`Self::sync_done`] only after completing a full `0..128` `SignalDelivery::pending()`
    /// scan observed at or after this epoch.
    sync_req: Arc<AtomicU64>,
    /// Completed barrier epoch and exit flag notified by `tigrs-sig`.
    sync_done: Arc<(Mutex<BarrierState>, Condvar)>,
    /// Non-blocking clone of the self-pipe write end used by [`Self::end_handover`] to
    /// wake `tigrs-sig` deterministically without injecting synthetic OS signals.
    wake_pipe: UnixStream,
}

impl SignalCoordinator {
    /// Starts the signal coordinator thread listening for POSIX lifecycle signals.
    pub fn new() -> Result<Self> {
        let (read, write) = UnixStream::pair().map_err(|err| {
            TigError::Terminal(format!("Failed to create signal self-pipe: {err}"))
        })?;
        let wake_pipe = write.try_clone().map_err(|err| {
            TigError::Terminal(format!("Failed to clone signal wakeup pipe: {err}"))
        })?;
        wake_pipe.set_nonblocking(true).map_err(|err| {
            TigError::Terminal(format!(
                "Failed to configure non-blocking signal wakeup pipe: {err}"
            ))
        })?;
        let mut delivery = SignalDelivery::with_pipe(
            read,
            write,
            SignalOnly,
            [SIGWINCH, SIGTSTP, SIGCONT, SIGHUP, SIGINT, SIGTERM],
        )
        .map_err(|err| TigError::Terminal(format!("Failed to register signal handlers: {err}")))?;

        let handle = delivery.handle();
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
        let sync_req = Arc::new(AtomicU64::new(0));
        let sync_req_clone = Arc::clone(&sync_req);
        let sync_done = Arc::new((
            Mutex::new(BarrierState {
                completed: 0,
                closed: false,
            }),
            Condvar::new(),
        ));
        let sync_done_clone = Arc::clone(&sync_done);

        let thread = std::thread::Builder::new()
            .name("tigrs-sig".to_string())
            .spawn(move || {
                let _exit_guard = CloseBarrierOnExit(Arc::clone(&sync_done_clone));
                let mut completed = 0u64;

                loop {
                    if delivery.handle().is_closed() {
                        break;
                    }

                    // Only block on the self-pipe when no barrier epoch is pending.
                    // If `end_handover()` bumped `sync_req` while the previous `pending()`
                    // pass flushed its wake byte, we immediately run a fresh full scan.
                    if sync_req_clone.load(Ordering::SeqCst) == completed {
                        if !wait_for_pipe_byte(delivery.get_read_mut()) {
                            break;
                        }
                        if delivery.handle().is_closed() {
                            break;
                        }
                    }

                    // Snapshot the barrier epoch BEFORE scanning `delivery.pending()`.
                    // Every signal whose handler stored into `PendingSignals` prior to this
                    // epoch increment is guaranteed to be visited in this full `0..128` pass.
                    let epoch = sync_req_clone.load(Ordering::SeqCst);
                    for signal in delivery.pending() {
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

                    if epoch > completed {
                        completed = epoch;
                        let (lock, cvar) = &*sync_done_clone;
                        let mut state = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.completed = completed;
                        cvar.notify_all();
                    }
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
            sync_req,
            sync_done,
            wake_pipe,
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

    /// Synchronizes with `tigrs-sig` so any `SIGINT`/`SIGTSTP`/`SIGCONT`/`SIGWINCH` still
    /// sitting in `signal-hook`'s `PendingSignals` slots from the just-exited child handover
    /// is drained while suppression is active, then re-enables normal signal delivery and
    /// drains any residual flags.
    pub fn end_handover(&self) {
        if self.handover_active.load(Ordering::SeqCst) {
            let target = self.sync_req.fetch_add(1, Ordering::SeqCst) + 1;
            // Wake `tigrs-sig` directly over the self-pipe (non-blocking; `WouldBlock` means
            // unread wakeup bytes are already buffered for `tigrs-sig`).
            let _ = (&self.wake_pipe).write(&[1u8]);

            let (lock, cvar) = &*self.sync_done;
            let deadline = Instant::now() + HANDOVER_BARRIER_TIMEOUT;
            let mut state = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while state.completed < target && !state.closed {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let (next, res) = cvar
                    .wait_timeout(state, rem)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state = next;
                if res.timed_out() {
                    break;
                }
            }
            drop(state);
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

/// Serializes tests that install process-wide signal handlers or interact with
/// `SignalCoordinator` / `LAST_EXIT_SIGNAL`, preventing parallel test interference.
#[cfg(test)]
pub(crate) static SIGNAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

        // Use `signal_hook::low_level::raise` (POSIX thread-directed `raise(3)`) so the
        // signal handler executes synchronously on this thread *during* the handover window
        // rather than being scheduled asynchronously onto a descheduled sibling test thread
        // by process-directed `kill(getpid(), ...)`.

        // 1. SIGINT raised during handover is deterministically swallowed by the
        //    `begin_handover` -> `end_handover` barrier and never leaks as `UiSignal::Quit`.
        coordinator.begin_handover();
        signal_hook::low_level::raise(SIGINT).expect("raise SIGINT");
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
        signal_hook::low_level::raise(SIGTERM).expect("raise SIGTERM");
        coordinator.end_handover();
        assert_eq!(coordinator.exit_signal(), Some(SIGTERM));
        assert!(coordinator.receiver().try_recv().is_ok());
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);
    }

    #[test]
    fn test_handover_barrier_stress_repeated_signals_under_cpu_load() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        // Spin background worker threads to mimic heavily loaded 2-vCPU CI runners
        // where `tigrs-sig` competes for CPU slices and `PendingSignals` scans overlap.
        let stop = Arc::new(AtomicBool::new(false));
        let spinners: Vec<_> = (0..4)
            .map(|_| {
                let stop_flag = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut acc = 0u64;
                    while !stop_flag.load(Ordering::Relaxed) {
                        acc = acc.wrapping_add(1);
                        if acc.is_multiple_of(1024) {
                            std::thread::yield_now();
                        }
                    }
                    std::hint::black_box(acc);
                })
            })
            .collect();

        for iter in 0..50 {
            coordinator.begin_handover();
            // Raise SIGWINCH before SIGINT (plus SIGTSTP/SIGCONT) to regress-test against
            // the old SIGWINCH-coalescing and mid-scan PendingSignals races.
            signal_hook::low_level::raise(SIGWINCH).expect("raise SIGWINCH");
            signal_hook::low_level::raise(SIGINT).expect("raise SIGINT");
            signal_hook::low_level::raise(SIGTSTP).expect("raise SIGTSTP");
            signal_hook::low_level::raise(SIGCONT).expect("raise SIGCONT");
            coordinator.end_handover();

            assert!(
                coordinator.receiver().try_recv().is_err(),
                "handover signal leaked immediately after end_handover on iteration {iter}"
            );
            assert!(
                coordinator.take_pending().is_empty(),
                "pending flags leaked after end_handover on iteration {iter}"
            );
            assert_eq!(
                coordinator.exit_signal(),
                None,
                "exit_signal leaked after end_handover on iteration {iter}"
            );
        }

        // Brief settle check after the entire burst to ensure no delayed leakage.
        assert!(
            coordinator
                .receiver()
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "delayed signal leaked into wakeup_rx after stress burst"
        );
        assert!(coordinator.take_pending().is_empty());
        assert_eq!(coordinator.exit_signal(), None);

        stop.store(true, Ordering::Relaxed);
        for handle in spinners {
            let _ = handle.join();
        }
    }

    #[test]
    fn test_handover_barrier_preserves_sigterm_alongside_suppressed_sigint() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        coordinator.begin_handover();
        signal_hook::low_level::raise(SIGWINCH).expect("raise SIGWINCH");
        signal_hook::low_level::raise(SIGINT).expect("raise SIGINT");
        signal_hook::low_level::raise(SIGTERM).expect("raise SIGTERM");
        coordinator.end_handover();

        assert_eq!(coordinator.exit_signal(), Some(SIGTERM));
        assert!(coordinator.receiver().try_recv().is_ok());
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);
    }

    #[test]
    fn test_handover_barrier_no_spurious_resize_and_restores_normal_delivery() {
        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        // An empty handover barrier must not inject synthetic SIGWINCH / Resize events.
        coordinator.begin_handover();
        coordinator.end_handover();
        assert!(
            coordinator
                .receiver()
                .recv_timeout(std::time::Duration::from_millis(30))
                .is_err(),
            "empty handover must not inject spurious wakeup events"
        );
        assert!(coordinator.take_pending().is_empty());

        // Normal signal delivery must resume immediately after `end_handover()`.
        signal_hook::low_level::raise(SIGWINCH).expect("raise post-handover SIGWINCH");
        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("post-handover SIGWINCH must be delivered");
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Resize]);

        // record_exit_signal sets the global exit signal atomic without panicking
        record_exit_signal(SIGTERM);
        assert_eq!(take_last_exit_signal(), Some(SIGTERM));
        assert_eq!(take_last_exit_signal(), None);
    }

    #[test]
    fn test_signal_priority_pipe_eof_drain_sigint_and_closed_barrier() {
        // wait_for_pipe_byte: returns true on written byte, false on EOF.
        let (mut rd, mut wr) = UnixStream::pair().expect("unix stream pair");
        wr.write_all(&[1u8]).expect("write wake byte");
        assert!(wait_for_pipe_byte(&mut rd));
        drop(wr);
        assert!(!wait_for_pipe_byte(&mut rd));

        let _guard = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let coordinator = SignalCoordinator::new().expect("create signal coordinator");

        // All four flags set simultaneously drain in strict priority order.
        coordinator.pending_flags.store(
            FLAG_RESIZE | FLAG_RESUME | FLAG_SUSPEND | FLAG_QUIT,
            Ordering::SeqCst,
        );
        assert_eq!(
            coordinator.take_pending(),
            vec![
                UiSignal::Quit,
                UiSignal::Suspend,
                UiSignal::Resume,
                UiSignal::Resize,
            ]
        );
        assert!(coordinator.take_pending().is_empty());

        // end_handover when not in handover skips barrier and drains interactive SIGINT.
        coordinator.last_quit_signo.store(SIGINT, Ordering::SeqCst);
        coordinator.pending_flags.store(FLAG_QUIT, Ordering::SeqCst);
        coordinator.end_handover();
        assert_eq!(coordinator.exit_signal(), None);
        assert!(coordinator.take_pending().is_empty());

        // Non-handover SIGINT sets exit_signal to SIGINT and queues Quit without clobbering SIGTERM.
        signal_hook::low_level::raise(SIGINT).expect("raise SIGINT");
        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("SIGINT wakeup");
        assert_eq!(coordinator.exit_signal(), Some(SIGINT));
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);
        coordinator.drain();
        assert_eq!(coordinator.exit_signal(), None);

        // SIGHUP raised during handover is preserved and re-queued like SIGTERM.
        coordinator.begin_handover();
        signal_hook::low_level::raise(SIGHUP).expect("raise SIGHUP");
        coordinator.end_handover();
        assert_eq!(coordinator.exit_signal(), Some(SIGHUP));
        assert!(coordinator.receiver().try_recv().is_ok());
        assert_eq!(coordinator.take_pending(), vec![UiSignal::Quit]);

        // Subsequent non-handover SIGINT must NOT overwrite SIGHUP in last_quit_signo.
        signal_hook::low_level::raise(SIGINT).expect("raise SIGINT after SIGHUP");
        coordinator
            .receiver()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("SIGINT wakeup after SIGHUP");
        assert_eq!(coordinator.exit_signal(), Some(SIGHUP));
        let _ = coordinator.take_pending();

        // CloseBarrierOnExit wakes end_handover immediately without waiting for timeout.
        coordinator.handover_active.store(true, Ordering::SeqCst);
        {
            let _exit = CloseBarrierOnExit(Arc::clone(&coordinator.sync_done));
        }
        coordinator.end_handover();
        assert!(!coordinator.handover_active.load(Ordering::SeqCst));
    }
}
