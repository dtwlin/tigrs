// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Concurrency, permutation, and multi-threaded stress testing for cancellation tokens
//! and `send_or_yield` backpressure.
//!
//! When compiled with `--features loom`, runs deterministic Loom model checking over
//! `CancellationSource::cancel`, `CancellationSource::reset`, and `send_or_yield`.
//! When compiled under standard `cargo test`, runs multi-threaded OS thread stress tests.

#[cfg(feature = "loom")]
#[test]
fn test_loom_cancellation_reset_permutations() {
    loom::model(|| {
        let (mut source, old_token) = tigrs_core::CancellationToken::new();

        let t_old = loom::thread::spawn(move || {
            let _ = old_token.is_cancelled();
            old_token
        });

        let new_token = source.reset();
        let old_after = t_old.join().unwrap();
        assert!(
            old_after.is_cancelled(),
            "old token must remain permanently cancelled after source.reset()"
        );
        assert!(
            !new_token.is_cancelled(),
            "fresh token from source.reset() must start uncancelled"
        );

        let t_cancel = loom::thread::spawn(move || {
            source.cancel();
        });
        let t_new = loom::thread::spawn(move || {
            let _ = new_token.is_cancelled();
            new_token
        });

        t_cancel.join().unwrap();
        let new_after = t_new.join().unwrap();
        assert!(new_after.is_cancelled());
    });
}

#[cfg(feature = "loom")]
#[test]
fn test_loom_send_or_yield_concurrent_cancellation() {
    loom::model(|| {
        let (source, token) = tigrs_core::CancellationToken::new();
        let (tx, _rx) = crossbeam_channel::bounded::<usize>(1);
        // Pre-fill the bounded channel so `send_or_yield` enters the full-channel path
        // and must observe cancellation from the concurrent thread to return `false`.
        tx.try_send(0).unwrap();

        let t_cancel = loom::thread::spawn(move || {
            source.cancel();
        });
        let t_send = loom::thread::spawn(move || tigrs_core::send_or_yield(&tx, 1, &token));

        t_cancel.join().unwrap();
        let sent = t_send.join().unwrap();
        assert!(
            !sent,
            "send_or_yield on a full channel must abort and return false once cancelled"
        );
    });
}

#[cfg(feature = "loom")]
#[test]
fn test_loom_is_never_cancelled_vs_cancel_drop_and_reset() {
    loom::model(|| {
        let (mut source, token) = tigrs_core::CancellationToken::new();

        let t_check = loom::thread::spawn(move || {
            let never = token.is_never_cancelled();
            let cancelled = token.is_cancelled();
            // A token observed as never-cancelled must NEVER also be cancelled.
            assert!(
                !(never && cancelled),
                "cancelled token must never report is_never_cancelled() == true"
            );
            (never, token)
        });

        let _fresh = source.reset();
        drop(source);

        let (observed_never, tok_after) = t_check.join().unwrap();
        assert!(
            !observed_never,
            "token cancelled via source.reset() must never observe is_never_cancelled() == true"
        );
        assert!(tok_after.is_cancelled());
        assert!(!tok_after.is_never_cancelled());
    });
}

#[cfg(not(feature = "loom"))]
mod os_concurrency_stress {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use tigrs_core::{CancellationToken, global_compute_pool, send_or_yield};

    #[test]
    fn test_multithreaded_cancellation_visibility_and_reset() {
        for _ in 0..50 {
            let (mut source, token) = CancellationToken::new();
            let observed_cancel = Arc::new(AtomicUsize::new(0));

            let mut readers = Vec::with_capacity(8);
            for _ in 0..8 {
                let tok = token.clone();
                let obs = Arc::clone(&observed_cancel);
                readers.push(thread::spawn(move || {
                    while !tok.is_cancelled() {
                        thread::yield_now();
                    }
                    obs.fetch_add(1, Ordering::SeqCst);
                }));
            }

            thread::yield_now();
            let fresh_token = source.reset();
            assert!(!fresh_token.is_cancelled());

            for r in readers {
                r.join().expect("reader thread should not panic");
            }
            assert_eq!(observed_cancel.load(Ordering::SeqCst), 8);
            assert!(token.is_cancelled());
            assert!(!fresh_token.is_cancelled());
        }
    }

    #[test]
    fn test_compute_pool_rapid_cancellation_and_send_or_yield_backpressure() {
        let pool = global_compute_pool();
        let completed = Arc::new(AtomicUsize::new(0));
        let aborted = Arc::new(AtomicUsize::new(0));

        // Test bounded backpressure with send_or_yield under rapid cancellation
        for i in 0..150 {
            let (source, token) = CancellationToken::new();
            let (tx, rx) = crossbeam_channel::bounded::<usize>(2);
            let comp = Arc::clone(&completed);
            let abrt = Arc::clone(&aborted);
            let tok_clone = token.clone();

            pool.spawn(move || {
                for step in 0..20 {
                    if !send_or_yield(&tx, step, &tok_clone) {
                        abrt.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
                comp.fetch_add(1, Ordering::Relaxed);
            });

            if i % 2 == 0 {
                // Cancel while channel might be full or filling
                source.cancel();
            } else {
                // Drain channel
                while rx.recv().is_ok() {}
            }
        }

        // Verify the pool remains healthy and responsive after rapid cancellation storms
        let (tx_final, rx_final) = crossbeam_channel::bounded(1);
        pool.spawn(move || {
            let _ = tx_final.send(42usize);
        });
        assert_eq!(rx_final.recv().unwrap(), 42);
    }
}
