// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Asynchronous worker task payloads, request slots, bounded caches, and cancellation management.

use super::layout::ViewKind;
use crate::view::{ChangesKind, DiffView};
use clru::CLruCache;
use std::cell::RefCell;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;
use tigrs_core::cancel::{CancellationSource, CancellationToken};
use tigrs_core::error::Result;

/// Maximum number of generation-scoped uncommitted section diffs retained in [`TaskCoordinator`].
pub const CHANGES_DIFF_CACHE_CAPACITY: usize = 16;

/// Maximum number of generation-scoped per-file status item diffs retained in [`TaskCoordinator`].
pub const STATUS_ITEM_DIFF_CACHE_CAPACITY: usize = 64;

/// Target of a debounced or background diff computation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DiffRequestTarget {
    /// Commit diff by object ID.
    Commit(tigrs_git::ObjectId),
    /// Working-tree status section diff (`Staged`, `Unstaged`, or `Untracked`).
    Changes(ChangesKind),
    /// Individual working-tree status item diff in `StatusView`.
    StatusItem(tigrs_git::StatusItem),
    /// Explicit `StatusView` section header diff preserving `Unmerged` vs `Unstaged`
    /// separation and optional raw untracked directory prefix.
    StatusSection {
        /// Selected section header in `StatusView`.
        section: tigrs_git::StatusSection,
        /// `true` when `Unstaged` excludes unmerged entries (matching `StatusView` Enter).
        excludes_unmerged: bool,
        /// Optional raw untracked directory prefix filter.
        untracked_dir_prefix: Option<Vec<u8>>,
    },
}

impl DiffRequestTarget {
    /// Returns the commit ID if this target is a `DiffRequestTarget::Commit`.
    #[inline]
    #[must_use]
    pub const fn commit_oid(&self) -> Option<tigrs_git::ObjectId> {
        match self {
            Self::Commit(oid) => Some(*oid),
            Self::Changes(_) | Self::StatusItem(_) | Self::StatusSection { .. } => None,
        }
    }

    /// Returns the `ChangesKind` if this target is a `DiffRequestTarget::Changes`.
    #[inline]
    #[must_use]
    pub const fn changes_kind(&self) -> Option<ChangesKind> {
        match self {
            Self::Changes(kind) => Some(*kind),
            Self::Commit(_) | Self::StatusItem(_) | Self::StatusSection { .. } => None,
        }
    }

    /// Returns the `StatusItem` if this target is a `DiffRequestTarget::StatusItem`.
    #[inline]
    #[must_use]
    pub const fn status_item(&self) -> Option<&tigrs_git::StatusItem> {
        match self {
            Self::StatusItem(item) => Some(item),
            Self::Commit(_) | Self::Changes(_) | Self::StatusSection { .. } => None,
        }
    }
}

impl PartialEq<tigrs_git::ObjectId> for DiffRequestTarget {
    fn eq(&self, other: &tigrs_git::ObjectId) -> bool {
        matches!(self, Self::Commit(oid) if oid == other)
    }
}

/// Result of an asynchronous commit or working-tree diff computation.
#[derive(Debug)]
pub struct DiffWorkerResponse {
    /// Algebraic target that produced this diff (`Commit`, `Changes`, or `StatusItem`).
    pub target: DiffRequestTarget,
    /// Render key used when building `precomputed_view`, for `DiffDocumentCache` insertion.
    pub render_key: Option<crate::diff::DiffRenderKey>,
    /// Whether this response originated from background speculative prefetch (`true`) rather than an active UI request.
    pub is_prefetch: bool,
    /// Generation counter when `Changes` or `StatusItem` was computed, for cache insertion.
    pub generation: u64,
    /// Generation of the `changes_report` snapshot used to build a `DiffRequestTarget::Changes`
    /// diff (`None` when not applicable or unstamped). Prevents a worker dispatched during a
    /// watcher debounce window from poisoning `changes_diff_cache` at the newer generation.
    pub report_generation: Option<u64>,
    /// Monotonic request ID for epoch tracking.
    pub request_id: u64,
    /// Resulting diff (`Arc<CommitDiff>`) or engine error.
    pub result: Result<Arc<tigrs_git::CommitDiff>>,
    /// Optional pre-built `DiffView` constructed off-thread on the worker pool.
    pub precomputed_view: Option<DiffView>,
}

/// Navigation context for an asynchronous file blame computation.
#[derive(Debug, Clone)]
pub enum BlameNavKind {
    /// Initial blame load or direct open.
    Initial,
    /// Navigating to parent commit (`Parent` / `,` action) with target cursor row.
    Parent {
        /// Target parent commit object ID.
        commit_id: tigrs_git::ObjectId,
        /// Repository-relative file path at the parent revision.
        path: String,
        /// Target 0-based cursor row to focus after loading.
        cursor: usize,
        /// Current viewport height in rows for scroll clamping.
        visible_height: usize,
    },
    /// Navigating back in history (`Back` action) to a previous history entry.
    Back {
        /// Previous blame navigation stack entry to restore.
        prev_entry: crate::view::BlameHistoryEntry,
        /// Current viewport height in rows for scroll clamping.
        visible_height: usize,
    },
}

/// Result of an asynchronous file blame computation.
#[derive(Debug)]
pub struct BlameWorkerResponse {
    /// Target commit object ID (if any).
    pub commit_id: Option<tigrs_git::ObjectId>,
    /// Target file path.
    pub path: String,
    /// Monotonic request ID for epoch tracking.
    pub request_id: u64,
    /// Navigation context (initial, parent, or back).
    pub nav: BlameNavKind,
    /// Resulting blame or engine error.
    pub result: Result<Arc<tigrs_git::BlameResult>>,
}

/// Result batch from asynchronous `LogView` diffstat streaming.
#[derive(Debug)]
pub struct LogWorkerResponse {
    /// Monotonic request ID for epoch tracking.
    pub request_id: u64,
    /// Batch of computed commit diffs and optional ref names.
    pub diffs: Vec<(Arc<tigrs_git::CommitDiff>, Option<Vec<String>>)>,
    /// `true` on the final batch (or EOF sentinel) of a streaming log load.
    pub is_final: bool,
}

/// Result of an asynchronous `:grep` repository search executed on `ComputePool`.
#[derive(Debug)]
pub struct GrepWorkerResponse {
    /// Original search pattern entered by the user.
    pub pattern: String,
    /// Monotonic request ID for epoch tracking.
    pub request_id: u64,
    /// Resulting matches or subprocess/security error.
    pub result: Result<Vec<tigrs_git::grep::GrepMatch>>,
}

/// Payload produced by an asynchronous `Action::Refresh` worker.
#[derive(Debug)]
pub enum RefreshWorkerPayload {
    /// Refreshed working-tree status when `StatusView` was focused.
    Status {
        /// Newly scanned worktree status report.
        report: Result<tigrs_git::StatusReport>,
        /// Cursor index captured before the refresh started.
        old_cursor: usize,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed reference list when `RefsView` was focused.
    Refs {
        /// Newly listed repository references.
        refs: Result<Vec<tigrs_git::RefEntry>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed stash list when `StashView` was focused.
    Stash {
        /// Newly listed repository stashes.
        stashes: Result<Vec<tigrs_git::StashEntry>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed reflog entries when `ReflogView` was focused.
    Reflog {
        /// Reference name whose reflog was reloaded (e.g. `"HEAD"`).
        ref_name: String,
        /// Newly listed reflog entries.
        entries: Result<Vec<tigrs_git::ReflogEntry>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed blob content when `BlobView` was focused.
    Blob {
        /// Commit OID associated with the blob view.
        commit_oid: tigrs_git::ObjectId,
        /// Repository-relative file path associated with the blob view.
        path: String,
        /// Backing source used to load this blob view.
        source: crate::view::BlobSource,
        /// Newly read blob content.
        blob: Result<Arc<tigrs_git::BlobContent>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed grep matches when `GrepView` was focused.
    Grep {
        /// Search pattern re-executed against the repository.
        pattern: String,
        /// Whether this grep view is scoped to the invocation subdirectory prefix.
        scope_to_prefix: bool,
        /// Newly computed grep matches.
        matches: Result<Vec<tigrs_git::grep::GrepMatch>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// Refreshed blame annotation when `BlameView` was focused.
    Blame {
        /// Commit OID blamed.
        commit_oid: tigrs_git::ObjectId,
        /// Repository-relative file path blamed.
        path: String,
        /// Newly computed blame result.
        result: Result<Arc<tigrs_git::BlameResult>>,
        /// Optional working-tree status report when a buried dynamic diff or status view needs reconciliation.
        status_report: Option<tigrs_git::StatusReport>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
    /// General background worktree status refresh (for `MainView` changes rows + open `DiffView`).
    /// Yields `Ok(None)` on bare repositories where no working tree exists.
    General {
        /// Newly scanned worktree status report (`None` on bare repositories).
        report: Result<Option<tigrs_git::StatusReport>>,
        /// Viewport height captured before the refresh started.
        visible_height: usize,
    },
}

/// Result of an asynchronous `Action::Refresh` operation.
#[derive(Debug)]
pub struct RefreshWorkerResponse {
    /// Monotonic request ID for epoch tracking.
    pub request_id: u64,
    /// Repository generation captured when this refresh worker started, used to reject
    /// stale pre-mutation responses after staging, editor handover, or watcher events.
    pub generation: u64,
    /// View-specific refresh payload.
    pub payload: RefreshWorkerPayload,
}

/// Result of an asynchronous `MainView` reference badge (`list_refs`) load.
#[derive(Debug)]
pub struct RefsWorkerResponse {
    /// Monotonic request ID for stale-response rejection.
    pub request_id: u64,
    /// Loaded repository reference entries.
    pub refs: Vec<tigrs_git::RefEntry>,
    /// Current `HEAD` commit ID, if resolved.
    pub head_commit: Option<tigrs_git::ObjectId>,
    /// Merge-base commit ID between `HEAD` and its upstream tracking ref, if resolved.
    pub upstream_merge_base: Option<tigrs_git::ObjectId>,
}

/// Single-slot cancellation handle that automatically cancels any superseded
/// task when reset or cleared.
#[derive(Default)]
pub struct CancelSlot(Option<CancellationSource>);

impl CancelSlot {
    /// Cancels any active task in this slot and returns a fresh [`CancellationToken`].
    #[inline]
    pub fn reset(&mut self) -> CancellationToken {
        self.cancel();
        let (src, tok) = CancellationToken::new();
        self.0 = Some(src);
        tok
    }

    /// Cancels any active task in this slot without allocating a new token.
    #[inline]
    pub fn cancel(&mut self) {
        if let Some(old) = self.0.take() {
            old.cancel();
        }
    }
}

/// Encapsulates channel sender, monotonic request ID, and cancellation source
/// for an asynchronous background task domain.
pub struct AsyncTaskSlot<T> {
    /// Channel sender used by background workers to deliver results back to the UI loop.
    pub tx: Option<crossbeam_channel::Sender<T>>,
    /// Monotonically increasing epoch ID for the currently active request.
    pub active_request_id: u64,
    /// Active cancellation slot for aborting an in-flight worker task.
    pub cancel: CancelSlot,
}

impl<T> Default for AsyncTaskSlot<T> {
    fn default() -> Self {
        Self {
            tx: None,
            active_request_id: 0,
            cancel: CancelSlot::default(),
        }
    }
}

impl<T> AsyncTaskSlot<T> {
    /// Returns whether a channel sender is configured for this slot.
    #[inline]
    #[must_use]
    pub fn has_sender(&self) -> bool {
        self.tx.is_some()
    }

    /// Cancels any active request in this slot, increments the monotonic request ID,
    /// and returns `(request_id, cancellation_token, sender)`.
    pub fn begin_request(
        &mut self,
    ) -> (u64, CancellationToken, Option<crossbeam_channel::Sender<T>>) {
        self.cancel_in_flight();
        let tok = self.cancel.reset();
        (self.active_request_id, tok, self.tx.clone())
    }

    /// Cancels any active request in this slot and returns a fresh `CancellationToken`
    /// without incrementing `active_request_id`.
    #[inline]
    pub fn reset_cancel(&mut self) -> CancellationToken {
        self.cancel.reset()
    }

    /// Cancels any in-flight request in this slot and invalidates its `request_id`.
    #[inline]
    pub fn cancel_in_flight(&mut self) {
        self.cancel.cancel();
        self.active_request_id = self.active_request_id.wrapping_add(1);
    }

    /// Returns whether `request_id` matches the currently active request in this slot.
    #[inline]
    #[must_use]
    pub fn is_current(&self, request_id: u64) -> bool {
        self.active_request_id == request_id
    }
}

/// Manages active [`CancelSlot`] handles for background domains without a dedicated [`AsyncTaskSlot`],
/// automatically cancelling superseded tasks when a newer request is dispatched.
#[derive(Default)]
pub struct ActiveTaskCancels {
    /// Active cancellation slot for working-tree status scanning.
    pub status_cancel: CancelSlot,
    /// Active cancellation slot for idle speculative diff prefetching.
    pub prefetch_cancel: CancelSlot,
    /// Active cancellation slot for background uncommitted-section diff warmup.
    pub changes_warmup_cancel: CancelSlot,
}

impl ActiveTaskCancels {
    /// Cancels any previous status scan and returns a fresh `CancellationToken`.
    #[inline]
    pub fn reset_status(&mut self) -> CancellationToken {
        self.status_cancel.reset()
    }

    /// Cancels any previous speculative prefetch and returns a fresh `CancellationToken`.
    #[inline]
    pub fn reset_prefetch(&mut self) -> CancellationToken {
        self.prefetch_cancel.reset()
    }

    /// Cancels any previous uncommitted-section diff warmup and returns a fresh `CancellationToken`.
    #[inline]
    pub fn reset_changes_warmup(&mut self) -> CancellationToken {
        self.changes_warmup_cancel.reset()
    }

    /// Cancels any in-flight speculative prefetch.
    #[inline]
    pub fn cancel_prefetch(&mut self) {
        self.prefetch_cancel.cancel();
    }

    /// Cancels background tasks associated with a specific view kind when closed.
    pub fn cancel_for_view(&mut self, kind: ViewKind) {
        if kind == ViewKind::Status {
            self.status_cancel.cancel();
        }
    }

    /// Cancels all active background task sources managed here.
    pub fn cancel_all(&mut self) {
        self.status_cancel.cancel();
        self.prefetch_cancel.cancel();
        self.changes_warmup_cancel.cancel();
    }
}

/// Outcome delivered by the bounded context-menu preparation/validation worker.
#[derive(Debug)]
pub(crate) enum ContextMenuTaskOutcome {
    /// Result of capturing an open-time Status-row worktree/index baseline.
    StatusBaseline(std::result::Result<Box<crate::context_menu::StatusBaselineSnapshot>, String>),
    /// Result of preparing a destructive Discard confirmation snapshot.
    PreparedDiscard(std::result::Result<Box<crate::context_menu::PreparedConfirmDiscard>, String>),
    /// Result of revalidating a mutation immediately before execution.
    ValidatedMutation {
        /// Armed operation that was validated.
        op: Box<crate::app::actions::staging::CheckedMutationOp>,
        /// `Ok(())` if live Git state still matched the reviewed/confirmed snapshot.
        result: std::result::Result<(), String>,
    },
}

/// Response sent over the capacity-1 context-menu worker channel.
#[derive(Debug)]
pub(crate) struct ContextMenuTaskResponse {
    /// Menu instance ID the request belonged to (late replies after close/reopen are discarded).
    pub menu_id: u64,
    /// Monotonic request ID within [`ContextMenuTaskSlot`].
    pub request_id: u64,
    /// Worker outcome (`None` when cancelled/unwound before finishing).
    pub outcome: Option<ContextMenuTaskOutcome>,
}

/// Shared latest-request-wins response slot paired with a capacity-1 wakeup channel,
/// ensuring cancelled/stale workers can never drop or overwrite a newer live worker's reply.
pub(crate) type LatestContextMenuSlot = Arc<std::sync::Mutex<Option<ContextMenuTaskResponse>>>;

/// Bounded background worker slot for context-menu baseline & revalidation.
#[derive(Default)]
pub(crate) struct ContextMenuTaskSlot {
    /// Wakeup channel sender (`bounded::<()>(1)`), monotonic request ID, and cancellation handle.
    pub task: AsyncTaskSlot<()>,
    /// Shared latest-request-wins response slot paired with `task.tx`.
    pub latest_slot: Option<LatestContextMenuSlot>,
    /// Currently executing worker's request ID (`None` when idle).
    pub running_request_id: Option<u64>,
}

impl ContextMenuTaskSlot {
    /// Initializes the latest-request-wins response slot and capacity-1 wakeup channel,
    /// returning the wakeup receiver for the main event loop's `select!`.
    pub(crate) fn init_channel(&mut self) -> crossbeam_channel::Receiver<()> {
        let (tx, rx) = crossbeam_channel::bounded::<()>(1);
        self.task.tx = Some(tx);
        self.latest_slot = Some(Arc::new(std::sync::Mutex::new(None)));
        rx
    }

    /// Publishes `resp` into `slot` only when no fresher request ID is already stored,
    /// then nudges `wake_tx` without blocking.
    pub(crate) fn publish_response(
        slot: &LatestContextMenuSlot,
        wake_tx: &crossbeam_channel::Sender<()>,
        resp: ContextMenuTaskResponse,
    ) {
        if let Ok(mut guard) = slot.lock() {
            let accept = guard
                .as_ref()
                .is_none_or(|existing| resp.request_id >= existing.request_id);
            if accept {
                *guard = Some(resp);
                let _ = wake_tx.try_send(());
            }
        }
    }

    /// Takes the latest queued worker response, if any.
    pub(crate) fn take_latest(&self) -> Option<ContextMenuTaskResponse> {
        self.latest_slot
            .as_ref()
            .and_then(|s| s.lock().ok().and_then(|mut g| g.take()))
    }

    /// Begins a new async worker request, returning `(req_id, token, wake_tx, latest_slot)`
    /// when the event loop has initialized the async channel.
    pub(crate) fn begin_async(
        &mut self,
    ) -> Option<(
        u64,
        CancellationToken,
        crossbeam_channel::Sender<()>,
        LatestContextMenuSlot,
    )> {
        if !self.task.has_sender() {
            return None;
        }
        let slot = self.latest_slot.clone()?;
        let (req_id, token, tx_opt) = self.task.begin_request();
        let wake_tx = tx_opt?;
        self.running_request_id = Some(req_id);
        Some((req_id, token, wake_tx, slot))
    }

    /// Cancels any active context-menu worker request, invalidates its ID, and discards any queued reply.
    pub(crate) fn cancel_and_invalidate(&mut self) {
        self.task.cancel_in_flight();
        self.running_request_id = None;
        if let Some(ref slot) = self.latest_slot
            && let Ok(mut guard) = slot.lock()
        {
            *guard = None;
        }
    }

    /// Releases `running_request_id` when the matching worker completes.
    pub(crate) fn mark_completed(&mut self, request_id: u64) {
        if self.running_request_id == Some(request_id) {
            self.running_request_id = None;
        }
    }
}

/// Owned snapshot describing a pending Tree/Grep → Blob split preview load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlobPreviewIntent {
    /// Previewing a file or submodule entry selected in `TreeView`.
    Tree {
        /// Tree commit OID.
        commit_id: tigrs_git::ObjectId,
        /// Selected tree entry kind (blob, executable, symlink, or submodule commit).
        entry_kind: tigrs_git::TreeEntryKind,
        /// Selected tree entry OID.
        entry_oid: tigrs_git::ObjectId,
        /// Repository-relative path of the selected entry.
        path: String,
        /// Owner/child instance epoch preventing stale installation after close/reopen.
        owner_epoch: u64,
    },
    /// Previewing a worktree (or HEAD fallback) file selected in `GrepView`.
    Grep {
        /// Repository-relative path of the selected match.
        path: String,
        /// 1-based match line number.
        line_num: usize,
        /// Whether this load was forced (e.g. after refresh/handover, clearing `BlobView` on error).
        force: bool,
        /// Owner/child instance epoch preventing stale installation after close/reopen.
        owner_epoch: u64,
    },
}

impl BlobPreviewIntent {
    /// Returns the expected split owner view kind for this preview intent.
    #[inline]
    pub(crate) const fn owner_kind(&self) -> ViewKind {
        match self {
            Self::Tree { .. } => ViewKind::Tree,
            Self::Grep { .. } => ViewKind::Grep,
        }
    }

    /// Returns the owner/child instance epoch recorded when this intent was created.
    #[inline]
    pub(crate) const fn owner_epoch(&self) -> u64 {
        match self {
            Self::Tree { owner_epoch, .. } | Self::Grep { owner_epoch, .. } => *owner_epoch,
        }
    }
}

/// Result delivered by the single-in-flight Tree/Grep → Blob preview worker.
#[derive(Debug)]
pub(crate) struct BlobPreviewResponse {
    /// Monotonic request ID assigned when this job was launched.
    pub request_id: u64,
    /// Repository generation captured when the job started.
    pub generation: u64,
    /// Original preview intent snapshot.
    pub intent: BlobPreviewIntent,
    /// Resolved commit OID (or null OID when worktree-only without HEAD), loaded blob,
    /// and whether the blob came from the live working tree (`true`) or Git object store (`false`).
    /// `None` indicates early cancellation or panic unwind before completing a read.
    pub payload: Option<Result<(tigrs_git::ObjectId, Arc<tigrs_git::BlobContent>, bool)>>,
}

/// Bounded single-in-flight coordinator for Tree/Grep → Blob split preview reads.
///
/// Guarantees at most ONE submitted Rayon job at any moment plus ONE replaceable pending
/// intent, preventing click/scroll bursts from enqueuing unbounded pool closures.
#[derive(Default)]
pub(crate) struct BlobPreviewSlot {
    /// Underlying async task slot (`tx` has capacity 1).
    pub task: AsyncTaskSlot<BlobPreviewResponse>,
    /// Physically running worker's `request_id` (`None` when idle).
    pub running_request_id: Option<u64>,
    /// Latest queued intent waiting for the running worker to finish and release the slot.
    pub pending_intent: Option<BlobPreviewIntent>,
    /// Monotonic owner/child instance generation incremented on close/reopen/owner change.
    pub owner_epoch: u64,
}

impl BlobPreviewSlot {
    /// Invalidates any in-flight job, clears any pending intent, and bumps `owner_epoch`
    /// when `bump_owner` is `true` (e.g. closing or replacing Tree/Grep/Blob).
    pub(crate) fn cancel_and_clear(&mut self, bump_owner: bool) {
        self.pending_intent = None;
        self.task.cancel_in_flight();
        if bump_owner {
            self.owner_epoch = self.owner_epoch.wrapping_add(1);
        }
    }

    /// Schedules `intent` immediately if idle, or cancels the running job and stores `intent`
    /// as the single replaceable pending intent when busy.
    ///
    /// Returns `Some((request_id, token, sender, intent))` when the caller should spawn the
    /// single worker job now, or `None` when busy (caller waits for completion notification).
    pub(crate) fn schedule_or_queue(
        &mut self,
        intent: BlobPreviewIntent,
    ) -> Option<(
        u64,
        CancellationToken,
        crossbeam_channel::Sender<BlobPreviewResponse>,
        BlobPreviewIntent,
    )> {
        if self.running_request_id.is_some() {
            self.task.cancel_in_flight();
            self.pending_intent = Some(intent);
            return None;
        }
        let (req_id, token, tx_opt) = self.task.begin_request();
        let tx = tx_opt?;
        self.running_request_id = Some(req_id);
        self.pending_intent = None;
        Some((req_id, token, tx, intent))
    }

    /// Marks `completed_request_id` physically finished, releasing the running slot even if
    /// the completed response was already superseded/cancelled.
    pub(crate) fn mark_completed(&mut self, completed_request_id: u64) {
        if self.running_request_id == Some(completed_request_id) {
            self.running_request_id = None;
        }
    }
}

/// Coordinates all background worker slots, cancellation tokens, debounced targets,
/// and bounded diff caches for [`super::AppState`].
pub struct TaskCoordinator {
    /// Async task slot for background blame computations.
    pub blame_task: AsyncTaskSlot<BlameWorkerResponse>,
    /// Async task slot for foreground commit and working-tree diff computations.
    pub diff_task: AsyncTaskSlot<DiffWorkerResponse>,
    /// Async task slot for background log diffstat streaming.
    pub log_task: AsyncTaskSlot<LogWorkerResponse>,
    /// Async task slot for background `:grep` execution.
    pub grep_task: AsyncTaskSlot<GrepWorkerResponse>,
    /// Async task slot for background `Action::Refresh` execution.
    pub refresh_task: AsyncTaskSlot<RefreshWorkerResponse>,
    /// Async task slot for background `MainView` ref-badge (`list_refs`) loads.
    pub refs_task: AsyncTaskSlot<RefsWorkerResponse>,
    /// Single-in-flight async preview slot for Tree/Grep → Blob split previews.
    pub(crate) blob_preview: BlobPreviewSlot,
    /// Single-in-flight async worker slot for context-menu baseline and revalidation checks.
    pub(crate) context_menu_task: ContextMenuTaskSlot,
    /// Dedicated channel sender for idle speculative prefetch and section warmup results,
    /// isolated from foreground [`Self::diff_task`] so speculative work never contends with navigation.
    pub prefetch_tx: Option<crossbeam_channel::Sender<DiffWorkerResponse>>,
    /// Active cancellation sources for status scans, speculative prefetch, and changes warmup.
    pub cancels: ActiveTaskCancels,
    /// Pending commit or section diff target awaiting debounce expiry: (`target`, deadline, `request_id`).
    pub pending_diff_target: Option<(DiffRequestTarget, Instant, u64)>,
    /// Request ID of a currently spawned foreground `diff_task` worker (`None` when idle).
    pub in_flight_diff_request_id: Option<u64>,
    /// Repository generation captured when [`Self::pending_diff_target`] was armed, used to
    /// drop stale worktree targets if a mutation bumped generation before debounce expiry.
    pub pending_diff_armed_gen: Option<u64>,
    /// Pending speculative diff prefetch target awaiting idle debounce expiry: (`commit_id`, deadline).
    pub pending_speculative_prefetch: Option<(tigrs_git::ObjectId, Instant)>,
    /// Most recent worktree status scan, used to build the main view's uncommitted-changes rows.
    pub changes_report: Option<tigrs_git::StatusReport>,
    /// Repository generation at which [`Self::changes_report`] was scanned, if known.
    /// Used to prevent caching/stamping stale-report section diffs during watcher debounce windows.
    pub changes_report_generation: Option<u64>,
    /// Bounded LRU cache of generation-scoped uncommitted section diffs and their `DiffView`s.
    pub changes_diff_cache: CLruCache<(ChangesKind, u64), (Arc<tigrs_git::CommitDiff>, DiffView)>,
    /// Bounded LRU cache of generation-scoped per-file `StatusItem` `DiffView`s.
    pub status_item_diff_cache:
        CLruCache<(tigrs_git::StatusItem, u64, crate::diff::DiffRenderKey), DiffView>,
    /// Bounded LRU cache of laid-out `Arc<DiffDocument>`s keyed by `(ObjectId, DiffRenderKey)`.
    pub diff_document_cache: RefCell<crate::diff::DiffDocumentCache>,
    /// Coalesced flag indicating commit history views (`MainView`, `LogView`) must reload.
    pub pending_history_reload: bool,
    /// Coalesced flag indicating `MainView` ref badges must be loaded asynchronously.
    pub pending_main_refs_reload: bool,
    /// True inside [`super::run_app_with_state`], where history reloads stream asynchronously.
    pub async_history_reload: bool,
    /// Cancellation handle for any in-flight history reload worker spawned by the event loop.
    pub history_reload_cancel: Option<CancellationSource>,
    /// Selected commit/changes row preserved across an asynchronous `MainView` history reload,
    /// cleared immediately if the user explicitly navigates while batches are streaming.
    pub pending_reload_main_selection: Option<(Option<ChangesKind>, Option<tigrs_git::ObjectId>)>,
    /// Selected commit ID preserved across an asynchronous `LogView` history reload,
    /// cleared immediately if the user explicitly navigates while batches are streaming.
    pub pending_reload_log_commit: Option<tigrs_git::ObjectId>,
    /// Selected diffstat file path within [`Self::pending_reload_log_commit`] preserved across
    /// an asynchronous `LogView` history reload.
    pub pending_reload_log_file: Option<String>,
}

impl Default for TaskCoordinator {
    fn default() -> Self {
        Self {
            blame_task: AsyncTaskSlot::default(),
            diff_task: AsyncTaskSlot::default(),
            log_task: AsyncTaskSlot::default(),
            grep_task: AsyncTaskSlot::default(),
            refresh_task: AsyncTaskSlot::default(),
            refs_task: AsyncTaskSlot::default(),
            blob_preview: BlobPreviewSlot::default(),
            context_menu_task: ContextMenuTaskSlot::default(),
            prefetch_tx: None,
            cancels: ActiveTaskCancels::default(),
            pending_diff_target: None,
            in_flight_diff_request_id: None,
            pending_diff_armed_gen: None,
            pending_speculative_prefetch: None,
            changes_report: None,
            changes_report_generation: None,
            changes_diff_cache: CLruCache::new(
                NonZeroUsize::new(CHANGES_DIFF_CACHE_CAPACITY).expect("non-zero cache capacity"),
            ),
            status_item_diff_cache: CLruCache::new(
                NonZeroUsize::new(STATUS_ITEM_DIFF_CACHE_CAPACITY)
                    .expect("non-zero cache capacity"),
            ),
            diff_document_cache: RefCell::new(crate::diff::DiffDocumentCache::default()),
            pending_history_reload: false,
            pending_main_refs_reload: false,
            async_history_reload: false,
            history_reload_cancel: None,
            pending_reload_main_selection: None,
            pending_reload_log_commit: None,
            pending_reload_log_file: None,
        }
    }
}

impl TaskCoordinator {
    /// Clears any pending `LogView` commit/file selection restore target.
    pub fn clear_pending_reload_log(&mut self) {
        self.pending_reload_log_commit = None;
        self.pending_reload_log_file = None;
    }
    /// Evicts entries from [`Self::changes_diff_cache`] and [`Self::status_item_diff_cache`]
    /// whose repository generation does not match `generation`.
    pub fn retain_generation(&mut self, generation: u64) {
        let stale_changes: Vec<_> = self
            .changes_diff_cache
            .iter()
            .filter_map(|(k, _)| (k.1 != generation).then_some(*k))
            .collect();
        for k in stale_changes {
            let _ = self.changes_diff_cache.pop(&k);
        }

        let stale_items: Vec<_> = self
            .status_item_diff_cache
            .iter()
            .filter(|&(k, _)| k.1 != generation)
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_items {
            let _ = self.status_item_diff_cache.pop(&k);
        }
    }

    /// Cancels background tasks associated with a specific view kind when closed.
    pub fn cancel_for_view(&mut self, kind: ViewKind) {
        match kind {
            ViewKind::Main => self.refs_task.cancel_in_flight(),
            ViewKind::Diff => {
                self.pending_diff_target = None;
                self.pending_diff_armed_gen = None;
                self.diff_task.cancel_in_flight();
            }
            ViewKind::Blame => self.blame_task.cancel_in_flight(),
            ViewKind::Log => self.log_task.cancel_in_flight(),
            ViewKind::Grep => {
                self.grep_task.cancel_in_flight();
                self.blob_preview.cancel_and_clear(true);
            }
            ViewKind::Tree | ViewKind::Blob => {
                self.blob_preview.cancel_and_clear(true);
            }
            _ => {}
        }
        self.cancels.cancel_for_view(kind);
    }

    /// Cancels all active background tasks across every slot and cancel source.
    pub fn cancel_all(&mut self) {
        self.pending_diff_target = None;
        self.pending_diff_armed_gen = None;
        self.pending_speculative_prefetch = None;
        self.diff_task.cancel_in_flight();
        self.blame_task.cancel_in_flight();
        self.log_task.cancel_in_flight();
        self.grep_task.cancel_in_flight();
        self.refresh_task.cancel_in_flight();
        self.refs_task.cancel_in_flight();
        self.blob_preview.cancel_and_clear(true);
        self.context_menu_task.cancel_and_invalidate();
        if let Some(ref src) = self.history_reload_cancel {
            src.cancel();
        }
        self.cancels.cancel_all();
    }
}
