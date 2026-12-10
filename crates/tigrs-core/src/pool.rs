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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Global compute pool instance initialized according to system thread budget.
static GLOBAL_COMPUTE_POOL: OnceLock<ComputePool> = OnceLock::new();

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
    #[cfg_attr(not(test), allow(dead_code))]
    num_threads: usize,
    has_panic: Arc<AtomicBool>,
    last_panic: Arc<Mutex<Option<String>>>,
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

        Ok(Self {
            pool,
            num_threads,
            has_panic: Arc::new(AtomicBool::new(false)),
            last_panic: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns the number of worker threads in this pool.
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn num_threads(&self) -> usize {
        self.num_threads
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
    /// never corrupts the active terminal screen; retrieve the sanitized message via
    /// [`Self::take_last_panic`].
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
        self.pool.spawn(move || {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(op)) {
                let raw = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown background worker panic");
                let clean = crate::ansi::strip_control_chars(raw).into_owned();
                *last_panic.lock().unwrap_or_else(PoisonError::into_inner) = Some(clean);
                has_panic.store(true, Ordering::Release);
            }
        });
    }

    /// Returns and clears the most recent sanitized worker panic message, if any.
    ///
    /// Uses an atomic fast-path so polling in the UI event loop never acquires a lock
    /// in the common no-panic case.
    #[must_use]
    pub fn take_last_panic(&self) -> Option<String> {
        if !self.has_panic.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.last_panic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// Initializes the global compute pool with the default thread budget if not already initialized.
fn init_global_compute_pool(num_threads: Option<usize>) -> Result<&'static ComputePool> {
    if let Some(pool) = GLOBAL_COMPUTE_POOL.get() {
        return Ok(pool);
    }
    let budget = num_threads.unwrap_or_else(default_compute_threads);
    let created = ComputePool::new(budget)?;
    let _ = GLOBAL_COMPUTE_POOL.set(created);
    Ok(GLOBAL_COMPUTE_POOL
        .get()
        .expect("GLOBAL_COMPUTE_POOL initialized"))
}

/// Retrieves the global compute pool reference, initializing with default budget if not already done.
///
/// # Panics
///
/// Panics if the compute pool cannot be created. This is treated as fatal:
/// the application cannot function without background compute.
#[must_use]
pub fn global_compute_pool() -> &'static ComputePool {
    init_global_compute_pool(None).expect("Global compute pool must initialize")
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

        // Trigger a controlled panic containing ANSI escapes and verify it is captured & sanitized.
        pool.spawn(|| {
            panic!("worker boom\x1b[2J");
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut caught = None;
        while std::time::Instant::now() < deadline {
            if let Some(msg) = pool.take_last_panic() {
                caught = Some(msg);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(caught.as_deref(), Some("worker boom"));
        assert!(pool.take_last_panic().is_none());
    }

    #[test]
    fn test_global_compute_pool() {
        let pool = global_compute_pool();
        assert!(pool.num_threads() >= 1);
        let val = pool.install(|| "compute_ok");
        assert_eq!(val, "compute_ok");
    }
}
