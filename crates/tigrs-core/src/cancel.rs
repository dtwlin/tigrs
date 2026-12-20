// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Cooperative cancellation tokens for asynchronous backpressure.
//!
//! Provides lock-free coordination between UI navigation events and background
//! worker threads (revwalk streaming, diff generation, grep search, blame).

use crate::error::{Result, TigError};

#[cfg(feature = "loom")]
use loom::sync::Arc;
#[cfg(feature = "loom")]
use loom::sync::atomic::AtomicBool;

#[cfg(not(feature = "loom"))]
use std::sync::Arc;
#[cfg(not(feature = "loom"))]
use std::sync::atomic::AtomicBool;

use std::sync::atomic::Ordering;

/// A thread-safe token used by worker loops to detect cancellation requests.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    /// `None` represents a static "never cancelled" token (zero heap allocations on
    /// [`CancellationToken::none`] and [`Clone::clone`]).
    cancelled: Option<Arc<AtomicBool>>,
}

impl CancellationToken {
    /// Creates a new cancellation token in the uncancelled state.
    pub fn new() -> (CancellationSource, Self) {
        let flag = Arc::new(AtomicBool::new(false));
        (
            CancellationSource {
                cancelled: Arc::clone(&flag),
            },
            Self {
                cancelled: Some(flag),
            },
        )
    }

    /// Creates a dummy cancellation token that is never cancelled without heap allocation.
    #[must_use]
    pub const fn none() -> Self {
        Self { cancelled: None }
    }

    /// Returns `true` if no external [`CancellationSource`] exists that could ever trigger this token.
    #[inline]
    #[must_use]
    pub fn is_never_cancelled(&self) -> bool {
        match &self.cancelled {
            None => true,
            Some(flag) => Arc::strong_count(flag) == 1 && !flag.load(Ordering::Acquire),
        }
    }

    /// Returns `true` if cancellation has been requested.
    #[inline]
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Returns `Err(TigError::Cancelled)` if cancellation was requested, otherwise `Ok(())`.
    #[inline]
    pub fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(TigError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Clones the underlying `Arc<AtomicBool>` for third-party cancellation integrations.
    #[inline]
    #[must_use]
    pub fn clone_flag(&self) -> Arc<AtomicBool> {
        match &self.cancelled {
            Some(flag) => Arc::clone(flag),
            None => Arc::new(AtomicBool::new(false)),
        }
    }
}

/// The controller handle capable of triggering cancellation.
#[derive(Debug, Clone)]
pub struct CancellationSource {
    cancelled: Arc<AtomicBool>,
}

impl CancellationSource {
    /// Triggers cancellation, notifying all clones of the associated [`CancellationToken`].
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Cancels existing tokens and resets this source with a fresh cancellation flag.
    pub fn reset(&mut self) -> CancellationToken {
        self.cancelled.store(true, Ordering::SeqCst);
        self.cancelled = Arc::new(AtomicBool::new(false));
        self.token()
    }

    /// Returns `true` if cancellation has been requested.
    #[inline]
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Returns a new child token linked to this cancellation source.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        CancellationToken {
            cancelled: Some(Arc::clone(&self.cancelled)),
        }
    }
}

#[cfg(all(test, not(feature = "loom")))]
mod tests {
    use super::*;

    #[test]
    fn test_cancellation() {
        let (mut source, token) = CancellationToken::new();
        assert!(!token.is_cancelled());
        assert!(!token.is_never_cancelled());
        assert!(token.check_cancelled().is_ok());

        source.cancel();
        assert!(token.is_cancelled());
        assert!(matches!(token.check_cancelled(), Err(TigError::Cancelled)));

        let new_token = source.reset();
        // Old token remains permanently cancelled
        assert!(token.is_cancelled());
        // New token is active
        assert!(!new_token.is_cancelled());
        assert!(new_token.check_cancelled().is_ok());
    }

    #[test]
    fn test_cancellation_none_clone_stays_never_cancelled() {
        let none_token = CancellationToken::none();
        let cloned1 = none_token.clone();
        let cloned2 = cloned1.clone();
        assert!(none_token.is_never_cancelled());
        assert!(cloned1.is_never_cancelled());
        assert!(cloned2.is_never_cancelled());
        assert!(!cloned2.is_cancelled());
        assert!(cloned2.check_cancelled().is_ok());
        assert!(!cloned2.clone_flag().load(Ordering::Relaxed));
    }

    #[test]
    fn test_cancellation_multithreaded_and_source_drop() {
        let (source, token) = CancellationToken::new();
        let token_clone1 = token.clone();
        let token_clone2 = token.clone();

        let handle = std::thread::spawn(move || {
            while !token_clone1.is_cancelled() {
                std::hint::spin_loop();
            }
            token_clone1.check_cancelled()
        });

        // Ensure multiple cancel calls are idempotent
        source.cancel();
        source.cancel();

        assert!(token_clone2.is_cancelled());
        let res = handle.join().expect("thread should join");
        assert!(matches!(res, Err(TigError::Cancelled)));

        // Dropping an uncancelled source makes the sole remaining token never-cancelled.
        let (uncancelled_source, sole_token) = CancellationToken::new();
        assert!(!sole_token.is_never_cancelled());
        drop(uncancelled_source);
        assert!(sole_token.is_never_cancelled());
    }

    #[test]
    fn test_cancellation_source_and_token_methods() {
        let (source, token) = CancellationToken::new();
        assert!(!source.is_cancelled());
        let flag_clone = token.clone_flag();
        assert!(!flag_clone.load(Ordering::Relaxed));

        let token2 = source.token();
        assert!(!token2.is_cancelled());

        source.cancel();
        assert!(source.is_cancelled());
        assert!(flag_clone.load(Ordering::Relaxed));
        assert!(token.is_cancelled());
        assert!(token2.is_cancelled());
    }

    #[test]
    fn test_cancelled_sole_token_is_not_never_cancelled_and_cloned_source_keeps_live() {
        // Dropping a CANCELLED source must NOT make the sole remaining token report is_never_cancelled()
        let (source, token) = CancellationToken::new();
        source.cancel();
        drop(source);
        assert!(token.is_cancelled());
        assert!(!token.is_never_cancelled());

        // Cloning the source keeps is_never_cancelled() false until ALL sources are dropped
        let (source_a, token_live) = CancellationToken::new();
        let source_b = source_a.clone();
        drop(source_a);
        assert!(!token_live.is_never_cancelled());
        drop(source_b);
        assert!(token_live.is_never_cancelled());

        // Resetting a cancelled source clears source.is_cancelled() and yields a live uncancelled token
        let (mut reset_src, old_tok) = CancellationToken::new();
        reset_src.cancel();
        assert!(reset_src.is_cancelled());
        let fresh_tok = reset_src.reset();
        assert!(!reset_src.is_cancelled());
        assert!(old_tok.is_cancelled());
        assert!(!fresh_tok.is_cancelled());
        assert!(!fresh_tok.is_never_cancelled());
    }
}
