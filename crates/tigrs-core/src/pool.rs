// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Rayon Compute Pool and Thread Budget Manager.
//!
//! Enforces:
//! - Thread Budget: UI/render (1) + Input Reader/IO (1) + Rayon pool `clamp(N - 2, 2, 16)`.
//!   Reserves two threads for UI rendering and terminal I/O while maintaining a floor of 2
//!   compute workers to avoid head-of-line starvation and capping at 16 workers on high-core hosts.
//! - Clean, safe abstractions for CPU-bound computations (diff, graph parsing, blame, search).

use crate::cancel::CancellationToken;
use crate::error::{Result, TigError};
use rayon::{ThreadPool, ThreadPoolBuilder};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Global compute pool instance initialized according to system thread budget.
static GLOBAL_COMPUTE_POOL: OnceLock<ComputePool> = OnceLock::new();

thread_local! {
    static CAUGHT_WORKER_PANIC_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct CaughtWorkerGuard;

impl CaughtWorkerGuard {
    fn enter() -> Self {
        CAUGHT_WORKER_PANIC_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for CaughtWorkerGuard {
    fn drop(&mut self) {
        CAUGHT_WORKER_PANIC_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Returns `true` when the current thread is inside a [`ComputePool::spawn`] `catch_unwind`
/// boundary, allowing process-wide TUI panic hooks to skip terminal teardown and stderr
/// output for caught background worker panics.
#[must_use]
pub fn is_caught_worker_panic() -> bool {
    CAUGHT_WORKER_PANIC_DEPTH.with(|depth| depth.get() > 0)
}

/// Calculates the default worker thread budget: `clamp(N - 2, 2, 16)` where `N` is the
/// system logical core count.
///
/// - 1 thread reserved for UI and terminal rendering
/// - 1 thread reserved for Input reading and I/O coordination
/// - Remainder dedicated to compute workers (floor of 2 to prevent single-task head-of-line
///   starvation, capped at 16 to avoid oversubscribing memory caches on many-core hosts)
#[must_use]
pub(crate) fn default_compute_threads() -> usize {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    cores.saturating_sub(2).clamp(2, 16)
}

/// Sends `msg` on a bounded channel without indefinitely parking a Rayon worker thread.
///
/// If the channel is full, yields to the Rayon work-stealing scheduler and checks
/// `token` for cancellation before retrying. Returns `false` if the channel
/// disconnected or cancellation was requested.
pub fn send_or_yield<T>(
    tx: &crossbeam_channel::Sender<T>,
    mut msg: T,
    token: &CancellationToken,
) -> bool {
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(crossbeam_channel::TrySendError::Disconnected(_)) => return false,
            Err(crossbeam_channel::TrySendError::Full(returned)) => {
                if token.is_cancelled() {
                    return false;
                }
                msg = returned;
                #[cfg(feature = "loom")]
                {
                    // Under Loom DPOR, yield directly to Loom's scheduler rather than
                    // invoking Rayon/OS sleep timers so every thread interleaving is explored.
                    loom::thread::yield_now();
                }
                #[cfg(not(feature = "loom"))]
                match rayon::yield_now() {
                    Some(rayon::Yield::Executed) => {}
                    Some(rayon::Yield::Idle) | None => {
                        match tx.send_timeout(msg, std::time::Duration::from_millis(2)) {
                            Ok(()) => return true,
                            Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => {
                                return false;
                            }
                            Err(crossbeam_channel::SendTimeoutError::Timeout(returned)) => {
                                if token.is_cancelled() {
                                    return false;
                                }
                                msg = returned;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Compute worker pool for CPU-bound git operations.
pub struct ComputePool {
    pool: ThreadPool,
    has_panic: Arc<AtomicBool>,
    last_panic: Arc<Mutex<Option<String>>>,
    panic_tx: crossbeam_channel::Sender<()>,
    panic_rx: crossbeam_channel::Receiver<()>,
}

impl ComputePool {
    /// Creates a new compute pool with `num_threads` worker threads.
    pub(crate) fn new(num_threads: usize) -> Result<Self> {
        let num_threads = num_threads.max(1);
        let pool = ThreadPoolBuilder::new()
            .num_threads(num_threads)
            .thread_name(|idx| format!("tigrs-worker-{idx}"))
            .build()
            .map_err(|err| TigError::Internal(format!("Failed to build compute pool: {err}")))?;
        let (panic_tx, panic_rx) = crossbeam_channel::bounded(1);

        Ok(Self {
            pool,
            has_panic: Arc::new(AtomicBool::new(false)),
            last_panic: Arc::new(Mutex::new(None)),
            panic_tx,
            panic_rx,
        })
    }

    /// Returns the number of worker threads in this pool.
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn num_threads(&self) -> usize {
        self.pool.current_num_threads()
    }

    /// Runs a computation inside this pool.
    pub fn install<OP, R>(&self, op: OP) -> R
    where
        OP: FnOnce() -> R + Send,
        R: Send,
    {
        self.pool.install(op)
    }

    /// Spawns an asynchronous task onto this pool.
    ///
    /// Panics inside `op` are caught so worker threads stay alive and raw stderr output
    /// never corrupts the active terminal screen; retrieve the sanitized single-line message
    /// via [`Self::take_last_panic`] and wake event loops via [`Self::panic_receiver`].
    ///
    /// # Panics / Blocking
    ///
    /// The closure MUST NOT block on a channel, lock, or syscall for an unbounded
    /// time. Rayon workers are a fixed, small budget (`clamp(N - 2, 2, 16)`);
    /// a parked worker is a permanently lost slot. Use [`send_or_yield`] for channel
    /// sends and pass a [`CancellationToken`] into any long loop.
    pub fn spawn<OP>(&self, op: OP)
    where
        OP: FnOnce() + Send + 'static,
    {
        let has_panic = Arc::clone(&self.has_panic);
        let last_panic = Arc::clone(&self.last_panic);
        let panic_tx = self.panic_tx.clone();
        self.pool.spawn(move || {
            let _guard = CaughtWorkerGuard::enter();
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(op)) {
                let raw = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown background worker panic");
                let clean: String = crate::ansi::strip_control_chars(raw)
                    .chars()
                    .map(|c| {
                        if matches!(c, '\n' | '\r' | '\t') {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
                let clean = clean.trim().to_string();
                let msg = if clean.is_empty() {
                    "unknown background worker panic".to_string()
                } else {
                    clean
                };
                *last_panic.lock().unwrap_or_else(PoisonError::into_inner) = Some(msg);
                has_panic.store(true, Ordering::Release);
                let _ = panic_tx.try_send(());
            }
        });
    }

    /// Returns a coalesced `bounded(1)` wakeup receiver notified whenever a spawned worker panics.
    #[must_use]
    pub fn panic_receiver(&self) -> &crossbeam_channel::Receiver<()> {
        &self.panic_rx
    }

    /// Returns and clears the most recent sanitized single-line worker panic message, if any.
    ///
    /// Uses an atomic fast-path so polling in the UI event loop never acquires a lock
    /// in the common no-panic case.
    #[must_use]
    pub fn take_last_panic(&self) -> Option<String> {
        if !self.has_panic.load(Ordering::Acquire) {
            return None;
        }
        let _ = self.panic_rx.try_recv();
        if !self.has_panic.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.last_panic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// Retrieves the global compute pool reference, initializing with default budget if not already done.
///
/// # Panics
///
/// Panics if the compute pool cannot be created. This is treated as fatal:
/// the application cannot function without background compute.
#[must_use]
pub fn global_compute_pool() -> &'static ComputePool {
    GLOBAL_COMPUTE_POOL.get_or_init(|| {
        ComputePool::new(default_compute_threads()).expect("Global compute pool must initialize")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_default_compute_threads_bounded() {
        let threads = default_compute_threads();
        assert!(
            (2..=16).contains(&threads),
            "Thread count must stay within clamp(N - 2, 2, 16), got {threads}"
        );
    }

    #[test]
    #[cfg(not(feature = "loom"))]
    fn test_send_or_yield_non_blocking_with_cancellation() {
        let pool = ComputePool::new(1).expect("Must create 1-thread pool");
        let (tx, rx) = crossbeam_channel::bounded::<usize>(2);
        let (src, token) = CancellationToken::new();
        let side_flag = Arc::new(AtomicBool::new(false));
        let side_flag_clone = Arc::clone(&side_flag);

        let tx_clone = tx.clone();
        let token_clone = token.clone();
        pool.spawn(move || {
            for i in 0..50 {
                if !send_or_yield(&tx_clone, i, &token_clone) {
                    break;
                }
            }
        });

        // Concurrently spawn a second task on the same 1-thread pool while the first yields on full channel
        pool.spawn(move || {
            side_flag_clone.store(true, Ordering::SeqCst);
        });

        // Drain a few items and verify the second task runs thanks to rayon::yield_now()
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !side_flag.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            let _ = rx.try_recv();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            side_flag.load(Ordering::SeqCst),
            "Second task should execute on 1-thread pool while first task yields"
        );
        src.cancel();
    }

    #[test]
    fn test_compute_pool_install() {
        let pool = ComputePool::new(2).expect("Must create pool");
        assert_eq!(pool.num_threads(), 2);

        let sum: usize = pool.install(|| (1..=100).sum());
        assert_eq!(sum, 5050);
    }

    #[test]
    fn test_compute_pool_spawn_and_clean_panic_delivery() {
        let pool = ComputePool::new(2).expect("Must create pool");
        let counter = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&counter);

        let (tx, rx) = std::sync::mpsc::channel();
        pool.spawn(move || {
            c.fetch_add(42, Ordering::SeqCst);
            tx.send(()).unwrap();
        });

        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 42);
        assert!(pool.take_last_panic().is_none());

        // Outside a spawned worker, panic-hook suppression must be inactive.
        assert!(!is_caught_worker_panic());

        // Trigger a controlled multi-line panic containing ANSI escapes, newlines, and tabs;
        // verify the wakeup channel fires immediately, hook suppression is active during spawn,
        // and the captured message is sanitized to a single line.
        let hook_guard_observed = Arc::new(AtomicBool::new(false));
        let hook_guard_clone = Arc::clone(&hook_guard_observed);
        pool.spawn(move || {
            hook_guard_clone.store(is_caught_worker_panic(), Ordering::SeqCst);
            panic!("worker boom\nline2\t\x1b[2Jend");
        });

        pool.panic_receiver()
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("panic wakeup channel must fire immediately");
        assert!(hook_guard_observed.load(Ordering::SeqCst));
        let caught = pool.take_last_panic();
        assert_eq!(caught.as_deref(), Some("worker boom line2 end"));
        assert!(pool.take_last_panic().is_none());
        assert!(!is_caught_worker_panic());
    }

    #[test]
    fn test_global_compute_pool() {
        let pool = global_compute_pool();
        assert!(pool.num_threads() >= 1);
        let val = pool.install(|| "compute_ok");
        assert_eq!(val, "compute_ok");
    }

    #[test]
    fn test_compute_pool_zero_threads_clamps_to_one_and_panic_payload_variants() {
        let pool = ComputePool::new(0).expect("0 threads must clamp to 1");
        assert_eq!(pool.num_threads(), 1);

        // 1. Owned String panic payload (format!)
        pool.spawn(|| {
            let code = 503;
            panic!("owned error {code}\r\nnext");
        });
        pool.panic_receiver()
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("owned panic wakeup");
        assert_eq!(
            pool.take_last_panic().as_deref(),
            Some("owned error 503 next")
        );

        // 2. Non-string panic payload falls back to default message
        pool.spawn(|| {
            std::panic::panic_any(42usize);
        });
        pool.panic_receiver()
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("non-string panic wakeup");
        assert_eq!(
            pool.take_last_panic().as_deref(),
            Some("unknown background worker panic")
        );

        // 3. Control/whitespace-only panic payload sanitizes to empty -> falls back to default message
        pool.spawn(|| {
            panic!("\x1b[2J \t\r\n");
        });
        pool.panic_receiver()
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("control-only panic wakeup");
        assert_eq!(
            pool.take_last_panic().as_deref(),
            Some("unknown background worker panic")
        );

        // 4. Pool remains healthy after catching multiple panics
        assert_eq!(pool.install(|| 7 * 6), 42);
    }

    #[test]
    #[cfg(not(feature = "loom"))]
    fn test_send_or_yield_disconnected_cancelled_and_external_thread_timeout_paths() {
        // Immediate disconnect returns false
        let (tx_disc, rx_disc) = crossbeam_channel::bounded::<usize>(1);
        drop(rx_disc);
        assert!(!send_or_yield(&tx_disc, 1, &CancellationToken::none()));

        // Full channel with already-cancelled token returns false immediately
        let (tx_full, _rx_full) = crossbeam_channel::bounded::<usize>(1);
        tx_full.send(1).unwrap();
        let (src, tok) = CancellationToken::new();
        src.cancel();
        assert!(!send_or_yield(&tx_full, 2, &tok));

        // Non-rayon thread hits `rayon::yield_now() == None` -> `send_timeout`, then observes disconnect
        let (tx_wait, rx_wait) = crossbeam_channel::bounded::<usize>(1);
        tx_wait.send(10).unwrap();
        let (started_tx, started_rx) = crossbeam_channel::bounded::<()>(1);
        let sender = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            send_or_yield(&tx_wait, 20, &CancellationToken::none())
        });
        started_rx.recv().unwrap();
        drop(rx_wait);
        assert!(!sender.join().unwrap());

        // Non-rayon thread hits `send_timeout` and succeeds once receiver drains
        let (tx_ok, rx_ok) = crossbeam_channel::bounded::<usize>(1);
        tx_ok.send(100).unwrap();
        let (ready_tx, ready_rx) = crossbeam_channel::bounded::<()>(1);
        let sender_ok = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            send_or_yield(&tx_ok, 200, &CancellationToken::none())
        });
        ready_rx.recv().unwrap();
        assert_eq!(rx_ok.recv().unwrap(), 100);
        assert_eq!(rx_ok.recv().unwrap(), 200);
        assert!(sender_ok.join().unwrap());

        // Non-rayon thread hits `send_timeout` Timeout and aborts once cancelled mid-wait
        let (tx_cancel, _rx_cancel) = crossbeam_channel::bounded::<usize>(1);
        tx_cancel.send(1).unwrap();
        let (src2, tok2) = CancellationToken::new();
        let (go_tx, go_rx) = crossbeam_channel::bounded::<()>(1);
        let sender_cancel = std::thread::spawn(move || {
            go_tx.send(()).unwrap();
            send_or_yield(&tx_cancel, 2, &tok2)
        });
        go_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        src2.cancel();
        assert!(!sender_cancel.join().unwrap());
    }
}
