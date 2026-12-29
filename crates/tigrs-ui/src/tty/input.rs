// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Mouse terminal protocol transitions, atomic input gating, and bounded packet batching.
//!
//! Keeps `tigrs-input` as the sole polling/reading thread, filtering disabled or off-menu
//! pointer noise and coalescing compatible wheel, drag, and hover bursts before waking the UI.

use crossbeam_channel::{Receiver, Sender, bounded};
use crossterm::event::{self, Event, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rustix::io::Errno;
use rustix::termios::{isatty, tcgetattr};
use std::io::{self, Write, stdin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Maximum raw events consumed in a single zero-timeout batch burst on `tigrs-input`.
pub(crate) const MAX_BURST_RAW_EVENTS: usize = 64;

/// Bounded packet channel capacity between `tigrs-input` and the UI event loop.
pub(crate) const INPUT_CHANNEL_CAPACITY: usize = 128;

/// Terminal mouse reporting mode managed by [`super::TtyController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub(crate) enum MouseCaptureMode {
    /// Mouse reporting disabled (preserves native terminal selection).
    #[default]
    Off = 0,
    /// Button press/release, wheel, active drag, and SGR coordinates (`?1000h ?1002h ?1006h`).
    /// Unpressed pointer motion (`?1003h`) is disabled so idle cursor motion causes zero I/O.
    ButtonsAndDrag = 1,
    /// Full pointer motion (`?1003h`) in addition to buttons/drag/SGR; used only while a
    /// visible right-click context menu is in Browse phase.
    WithHover = 2,
}

impl MouseCaptureMode {
    /// Decodes the 2-bit tag packed into [`InputGate`].
    #[inline]
    const fn from_bits(bits: u64) -> Self {
        match bits & 0b11 {
            1 => Self::ButtonsAndDrag,
            2 => Self::WithHover,
            _ => Self::Off,
        }
    }

    /// Clamps `WithHover` down to the non-popup base mode (`ButtonsAndDrag` or `Off`).
    #[inline]
    pub(crate) const fn base_mode(self) -> Self {
        match self {
            Self::Off => Self::Off,
            Self::ButtonsAndDrag | Self::WithHover => Self::ButtonsAndDrag,
        }
    }
}

/// Last known mouse reporting mode confirmed written and flushed to the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AppliedMouseCapture {
    /// Terminal state is known to match this exact mode.
    Known(MouseCaptureMode),
    /// Terminal state is uncertain (fresh alt-screen, resume, or after an I/O failure).
    #[default]
    Unknown,
}

/// Emits the exact escape sequences required to transition mouse tracking from `from` to `to`.
///
/// Returns `Ok(true)` if any bytes were written, or `Ok(false)` if `from == Known(to)`.
pub(crate) fn write_mouse_mode_transition(
    writer: &mut impl Write,
    from: AppliedMouseCapture,
    to: MouseCaptureMode,
) -> io::Result<bool> {
    if from == AppliedMouseCapture::Known(to) {
        return Ok(false);
    }
    let seq: &[u8] = match (from, to) {
        (AppliedMouseCapture::Known(MouseCaptureMode::Off), MouseCaptureMode::ButtonsAndDrag) => {
            b"\x1b[?1000h\x1b[?1002h\x1b[?1006h"
        }
        (
            AppliedMouseCapture::Known(MouseCaptureMode::ButtonsAndDrag),
            MouseCaptureMode::WithHover,
        ) => b"\x1b[?1003h",
        (
            AppliedMouseCapture::Known(MouseCaptureMode::WithHover) | AppliedMouseCapture::Unknown,
            MouseCaptureMode::ButtonsAndDrag,
        ) => b"\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h",
        (
            AppliedMouseCapture::Known(MouseCaptureMode::Off) | AppliedMouseCapture::Unknown,
            MouseCaptureMode::WithHover,
        ) => b"\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?1003h",
        (
            AppliedMouseCapture::Known(
                MouseCaptureMode::ButtonsAndDrag | MouseCaptureMode::WithHover,
            )
            | AppliedMouseCapture::Unknown,
            MouseCaptureMode::Off,
        ) => b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l",
        (AppliedMouseCapture::Known(_), _) => unreachable!("handled by equality check above"),
    };
    writer.write_all(seq)?;
    Ok(true)
}

/// Emits defensive mouse-disable escape sequences (used on teardown/recovery).
pub(crate) fn write_mouse_disable_all(
    writer: &mut impl Write,
    include_urxvt_1015: bool,
) -> io::Result<()> {
    if include_urxvt_1015 {
        writer.write_all(b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1015l\x1b[?1006l")
    } else {
        writer.write_all(b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l")
    }
}

/// Separates requested from applied terminal mouse protocol state so partial write/flush
/// failures never leave `tigrs` claiming an unapplied mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct MouseProtocolState {
    requested: MouseCaptureMode,
    applied: AppliedMouseCapture,
}

impl MouseProtocolState {
    /// Creates initial protocol state with `requested` and `applied`.
    #[inline]
    pub(crate) const fn new(requested: MouseCaptureMode, applied: AppliedMouseCapture) -> Self {
        Self { requested, applied }
    }

    /// Returns the last requested capture mode.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn requested(self) -> MouseCaptureMode {
        self.requested
    }

    /// Returns the last confirmed applied capture mode.
    #[inline]
    pub(crate) const fn applied(self) -> AppliedMouseCapture {
        self.applied
    }

    /// Returns `true` when mouse capture is currently confirmed enabled (or requested while inactive).
    #[inline]
    pub(crate) const fn is_enabled(self, active: bool) -> bool {
        if active {
            matches!(
                self.applied,
                AppliedMouseCapture::Known(
                    MouseCaptureMode::ButtonsAndDrag | MouseCaptureMode::WithHover
                )
            )
        } else {
            !matches!(self.requested, MouseCaptureMode::Off)
        }
    }

    /// Returns `true` if teardown should defensively emit mouse-disable sequences.
    #[inline]
    pub(crate) const fn needs_teardown_disable(self) -> bool {
        !matches!(
            self.applied,
            AppliedMouseCapture::Known(MouseCaptureMode::Off)
        ) || !matches!(self.requested, MouseCaptureMode::Off)
    }

    /// Marks the terminal state unknown and clamps any hover mode back to the base mode.
    #[inline]
    pub(crate) fn on_suspend_or_leave(&mut self) {
        self.requested = self.requested.base_mode();
        self.applied = AppliedMouseCapture::Unknown;
    }

    /// Applies the transition toward `target` onto `writer` (when `active` is `true`),
    /// committing `applied` only after both write and flush succeed.
    ///
    /// Returns `Ok(true)` if terminal state changed, `Ok(false)` if already applied or inactive.
    /// On I/O failure, marks `applied` unknown and performs one best-effort disable reset.
    pub(crate) fn transition_to<W: Write>(
        &mut self,
        writer: &mut W,
        active: bool,
        target: MouseCaptureMode,
    ) -> io::Result<bool> {
        self.requested = target;
        if !active {
            self.applied = AppliedMouseCapture::Unknown;
            return Ok(false);
        }
        if self.applied == AppliedMouseCapture::Known(target) {
            return Ok(false);
        }
        let write_res =
            write_mouse_mode_transition(writer, self.applied, target).and_then(|wrote| {
                if wrote {
                    writer.flush().map(|()| true)
                } else {
                    Ok(false)
                }
            });
        match write_res {
            Ok(changed) => {
                self.applied = AppliedMouseCapture::Known(target);
                Ok(changed)
            }
            Err(err) => {
                self.applied = AppliedMouseCapture::Unknown;
                if write_mouse_disable_all(writer, false)
                    .and_then(|()| writer.flush())
                    .is_ok()
                {
                    self.applied = AppliedMouseCapture::Known(MouseCaptureMode::Off);
                }
                Err(err)
            }
        }
    }

    /// Re-applies the base mode (`Off` or `ButtonsAndDrag`) on a fresh/resumed alternate screen.
    /// Never resurrects `WithHover` across suspend/resume, and defensively disables mouse
    /// reporting when `base == Off` unless `applied` was already confirmed `Known(Off)`.
    pub(crate) fn apply_after_resume<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        let prev_applied = self.applied;
        let base = self.requested.base_mode();
        self.requested = base;
        self.applied = AppliedMouseCapture::Unknown;
        if base == MouseCaptureMode::Off {
            if prev_applied == AppliedMouseCapture::Known(MouseCaptureMode::Off) {
                self.applied = AppliedMouseCapture::Known(MouseCaptureMode::Off);
                return Ok(());
            }
            match write_mouse_disable_all(writer, false).and_then(|()| writer.flush()) {
                Ok(()) => {
                    self.applied = AppliedMouseCapture::Known(MouseCaptureMode::Off);
                    return Ok(());
                }
                Err(err) => {
                    self.applied = AppliedMouseCapture::Unknown;
                    return Err(err);
                }
            }
        }
        match write_mouse_mode_transition(writer, AppliedMouseCapture::Unknown, base)
            .and_then(|_| writer.flush())
        {
            Ok(()) => {
                self.applied = AppliedMouseCapture::Known(base);
                Ok(())
            }
            Err(err) => {
                self.applied = AppliedMouseCapture::Unknown;
                if write_mouse_disable_all(writer, false)
                    .and_then(|()| writer.flush())
                    .is_ok()
                {
                    self.applied = AppliedMouseCapture::Known(MouseCaptureMode::Off);
                }
                Err(err)
            }
        }
    }
}

/// Lock-free atomic snapshot shared from the UI thread to `tigrs-input`.
///
/// Packs `(epoch << 2) | mode_bits` into one `AtomicU64` so mode and generation are always
/// observed atomically together, plus a separate `hit_revision` updated when a rendered frame
/// finishes flushing.
pub(crate) struct InputGate {
    mode_and_epoch: AtomicU64,
    hit_revision: AtomicU64,
}

impl InputGate {
    /// Creates a new input gate initialized to `(mode, epoch = 1)` and `hit_revision = 0`.
    #[must_use]
    pub(crate) const fn new(initial_mode: MouseCaptureMode) -> Self {
        let packed = (1u64 << 2) | (initial_mode as u64);
        Self {
            mode_and_epoch: AtomicU64::new(packed),
            hit_revision: AtomicU64::new(0),
        }
    }

    /// Atomically advances the capture epoch and publishes `mode`, returning the new epoch.
    pub(crate) fn set_mode(&self, mode: MouseCaptureMode) -> u64 {
        loop {
            let cur = self.mode_and_epoch.load(Ordering::Acquire);
            let next_epoch = (cur >> 2).wrapping_add(1).max(1) & ((1u64 << 62) - 1);
            let next_epoch = next_epoch.max(1);
            let next = (next_epoch << 2) | (mode as u64);
            if self
                .mode_and_epoch
                .compare_exchange_weak(cur, next, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return next_epoch;
            }
        }
    }

    /// Reads the current `(mode, epoch)` snapshot atomically.
    #[inline]
    pub(crate) fn snapshot_mode_epoch(&self) -> (MouseCaptureMode, u64) {
        let packed = self.mode_and_epoch.load(Ordering::Acquire);
        (MouseCaptureMode::from_bits(packed), packed >> 2)
    }

    /// Publishes a presented hit-map revision (`0` marks hits invalid / in-transition).
    #[inline]
    pub(crate) fn set_hit_revision(&self, rev: u64) {
        self.hit_revision.store(rev, Ordering::Release);
    }

    /// Reads the current presented hit-map revision (`0` when none/invalid).
    #[inline]
    pub(crate) fn hit_revision(&self) -> u64 {
        self.hit_revision.load(Ordering::Acquire)
    }
}

/// Extrema of pointer coordinates visited across a coalesced drag run.
///
/// Preserves evidence that the pointer moved off its starting cell or left a pressed control
/// even when the final drag sample returns to the starting coordinate inside one burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DragRunBounds {
    /// Minimum zero-based column seen during the coalesced drag run.
    pub min_col: u16,
    /// Maximum zero-based column seen during the coalesced drag run.
    pub max_col: u16,
    /// Minimum zero-based row seen during the coalesced drag run.
    pub min_row: u16,
    /// Maximum zero-based row seen during the coalesced drag run.
    pub max_row: u16,
}

impl DragRunBounds {
    /// Initializes bounds from a single `(col, row)` cell.
    #[inline]
    pub(crate) const fn point(col: u16, row: u16) -> Self {
        Self {
            min_col: col,
            max_col: col,
            min_row: row,
            max_row: row,
        }
    }

    /// Expands bounds to include `(col, row)`.
    #[inline]
    pub(crate) fn extend(&mut self, col: u16, row: u16) {
        self.min_col = self.min_col.min(col);
        self.max_col = self.max_col.max(col);
        self.min_row = self.min_row.min(row);
        self.max_row = self.max_row.max(row);
    }

    /// Returns `true` if any cell in this run differed from `col` horizontally.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn moved_x_from(self, col: u16) -> bool {
        self.min_col != col || self.max_col != col
    }

    /// Returns `true` if any cell in this run differed from `row` vertically.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn moved_y_from(self, row: u16) -> bool {
        self.min_row != row || self.max_row != row
    }

    /// Returns `true` if any cell in this run differed from `(col, row)`.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn left_cell(self, col: u16, row: u16) -> bool {
        self.moved_x_from(col) || self.moved_y_from(row)
    }
}

/// Coalesced terminal input packet delivered from `tigrs-input` to the UI event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InputPacket {
    /// Owned terminal event (never cloned to route pastes or keys).
    pub event: Event,
    /// Monotonic timestamp recorded when the raw event was read from the terminal.
    pub observed_at: Instant,
    /// Capture generation active when this event was read.
    pub epoch: u64,
    /// Presented hit-map revision active when this event was read (`0` when unpresented/invalid).
    pub hit_revision: u64,
    /// Coalesced notch count (`1..=64`; strictly `1` for non-wheel events).
    pub count: u8,
    /// Extrema visited across a coalesced `MouseEventKind::Drag` run, if applicable.
    pub drag_bounds: Option<DragRunBounds>,
}

impl InputPacket {
    /// Builds a single unbatched packet for tests and raw-event callers.
    #[inline]
    pub(crate) fn single(
        event: Event,
        observed_at: Instant,
        epoch: u64,
        hit_revision: u64,
    ) -> Self {
        let drag_bounds = match event {
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Drag(_),
                column,
                row,
                ..
            }) => Some(DragRunBounds::point(column, row)),
            _ => None,
        };
        Self {
            event,
            observed_at,
            epoch,
            hit_revision,
            count: 1,
            drag_bounds,
        }
    }

    /// Returns `true` if this packet is a discretionary popup hover event (`Moved`).
    #[inline]
    pub(crate) const fn is_discretionary_hover(&self) -> bool {
        matches!(
            self.event,
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Moved,
                ..
            })
        )
    }
}

/// Raw terminal event source abstraction enabling deterministic unit tests of [`PacketBatcher`].
pub(crate) trait EventSource {
    /// Waits up to `timeout` for an available terminal event.
    fn poll(&mut self, timeout: Duration) -> io::Result<bool>;
    /// Reads the next terminal event.
    fn read(&mut self) -> io::Result<Event>;
    /// Returns the monotonic read timestamp.
    fn now(&self) -> Instant;
}

/// Production [`EventSource`] backed by `crossterm::event`.
struct CrosstermEventSource;

impl EventSource for CrosstermEventSource {
    fn poll(&mut self, timeout: Duration) -> io::Result<bool> {
        event::poll(timeout)
    }

    fn read(&mut self) -> io::Result<Event> {
        event::read()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Classification of batchable mouse events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchKind {
    Wheel {
        kind: MouseEventKind,
        col: u16,
        row: u16,
        mods: KeyModifiers,
    },
    Drag {
        button: MouseButton,
        mods: KeyModifiers,
    },
    Hover {
        mods: KeyModifiers,
    },
}

fn classify_batchable(ev: &Event) -> Option<BatchKind> {
    let Event::Mouse(m) = ev else {
        return None;
    };
    match m.kind {
        MouseEventKind::ScrollUp
        | MouseEventKind::ScrollDown
        | MouseEventKind::ScrollLeft
        | MouseEventKind::ScrollRight => Some(BatchKind::Wheel {
            kind: m.kind,
            col: m.column,
            row: m.row,
            mods: m.modifiers,
        }),
        MouseEventKind::Drag(button) => Some(BatchKind::Drag {
            button,
            mods: m.modifiers,
        }),
        MouseEventKind::Moved => Some(BatchKind::Hover { mods: m.modifiers }),
        MouseEventKind::Down(_) | MouseEventKind::Up(_) => None,
    }
}

/// Returns `true` if `ev` should be dropped immediately on `tigrs-input` under `mode`.
#[inline]
fn should_drop_event(ev: &Event, mode: MouseCaptureMode) -> bool {
    let Event::Mouse(m) = ev else {
        return false;
    };
    match mode {
        MouseCaptureMode::Off => true,
        MouseCaptureMode::ButtonsAndDrag => matches!(m.kind, MouseEventKind::Moved),
        MouseCaptureMode::WithHover => false,
    }
}

/// Stateful reader-side filter and zero-latency burst coalescer.
///
/// Owns lookahead preservation so the first incompatible event terminating a burst is never
/// lost or re-timestamped, and clears lookahead cleanly whenever the reader parks.
#[derive(Default)]
pub(crate) struct PacketBatcher {
    lookahead: Option<InputPacket>,
}

impl PacketBatcher {
    /// Creates an empty batcher.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { lookahead: None }
    }

    /// Discards any buffered lookahead packet (must be called before acknowledging `is_parked`).
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.lookahead = None;
    }

    /// Reads one raw event from `source`, tagging it with read-time `(observed_at, epoch, hit_revision)`
    /// and filtering noise according to `gate`.
    fn read_filtered<S: EventSource>(
        source: &mut S,
        gate: &InputGate,
    ) -> io::Result<Option<InputPacket>> {
        let ev = source.read()?;
        let observed_at = source.now();
        let (mode, epoch) = gate.snapshot_mode_epoch();
        let hit_revision = gate.hit_revision();
        if should_drop_event(&ev, mode) {
            return Ok(None);
        }
        Ok(Some(InputPacket::single(
            ev,
            observed_at,
            epoch,
            hit_revision,
        )))
    }

    /// Produces the next filtered/coalesced [`InputPacket`] (or `Ok(None)` if the initial poll
    /// timed out, only noise arrived, or `should_stop` returned `true`).
    pub(crate) fn next_packet<S, F>(
        &mut self,
        source: &mut S,
        gate: &InputGate,
        initial_poll: Duration,
        mut should_stop: F,
    ) -> io::Result<Option<InputPacket>>
    where
        S: EventSource,
        F: FnMut() -> bool,
    {
        if should_stop() {
            self.clear();
            return Ok(None);
        }

        // Step 1: obtain the leading packet from lookahead or a fresh poll/read.
        let mut current = if let Some(pkt) = self.lookahead.take() {
            // Re-check current mode in case capture was disabled while this lookahead waited.
            let (cur_mode, _) = gate.snapshot_mode_epoch();
            if should_drop_event(&pkt.event, cur_mode) {
                return Ok(None);
            }
            pkt
        } else {
            if !source.poll(initial_poll)? {
                return Ok(None);
            }
            if should_stop() {
                self.clear();
                return Ok(None);
            }
            let Some(pkt) = Self::read_filtered(source, gate)? else {
                return Ok(None);
            };
            pkt
        };

        let Some(lead_kind) = classify_batchable(&current.event) else {
            // Non-batchable events (Key, Paste, Resize, Down, Up, Focus*) emit immediately.
            return Ok(Some(current));
        };

        // Step 2: drain at most MAX_BURST_RAW_EVENTS total raw events using zero-timeout polls.
        let mut raw_consumed = 1usize;
        while raw_consumed < MAX_BURST_RAW_EVENTS {
            if should_stop() {
                self.clear();
                return Ok(None);
            }
            match source.poll(Duration::ZERO) {
                Ok(true) => {}
                Ok(false) | Err(_) => break,
            }
            if should_stop() {
                self.clear();
                return Ok(None);
            }
            let next_pkt = match Self::read_filtered(source, gate) {
                Ok(Some(pkt)) => pkt,
                Ok(None) => {
                    // Filtered noise still counts toward the burst budget so a noise flood
                    // cannot loop indefinitely inside one batch call.
                    raw_consumed += 1;
                    continue;
                }
                Err(_) => break,
            };
            raw_consumed += 1;

            let compatible = next_pkt.epoch == current.epoch
                && next_pkt.hit_revision == current.hit_revision
                && classify_batchable(&next_pkt.event) == Some(lead_kind);

            if !compatible {
                self.lookahead = Some(next_pkt);
                break;
            }

            match lead_kind {
                BatchKind::Wheel { .. } => {
                    if usize::from(current.count) >= MAX_BURST_RAW_EVENTS {
                        self.lookahead = Some(next_pkt);
                        break;
                    }
                    current.count = current.count.saturating_add(1);
                    current.observed_at = next_pkt.observed_at;
                }
                BatchKind::Drag { .. } => {
                    if let Event::Mouse(m) = next_pkt.event {
                        let bounds = current
                            .drag_bounds
                            .get_or_insert_with(|| DragRunBounds::point(m.column, m.row));
                        bounds.extend(m.column, m.row);
                        current.event = Event::Mouse(m);
                        current.observed_at = next_pkt.observed_at;
                    }
                }
                BatchKind::Hover { .. } => {
                    current.event = next_pkt.event;
                    current.observed_at = next_pkt.observed_at;
                }
            }
        }

        Ok(Some(current))
    }
}

/// Shared synchronization state between a background reader thread and pause/drop callers.
#[derive(Default)]
pub(crate) struct ReaderSyncState {
    pub paused: bool,
    pub is_parked: bool,
    pub shutdown: bool,
}

/// Sends a value on a bounded channel without ever deadlocking while `pause()` or `Drop`
/// is waiting on the reader thread.
pub(crate) fn send_interruptible<T>(
    tx: &Sender<T>,
    mut item: T,
    state: &(Mutex<ReaderSyncState>, Condvar),
    drop_if_full: bool,
) -> bool {
    loop {
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(crossbeam_channel::TrySendError::Disconnected(_)) => return false,
            Err(crossbeam_channel::TrySendError::Full(returned)) => {
                if drop_if_full {
                    return true;
                }
                let still_active = state.0.lock().is_ok_and(|g| !g.paused && !g.shutdown);
                if !still_active {
                    return state.0.lock().is_ok_and(|g| !g.shutdown);
                }
                match tx.send_timeout(returned, Duration::from_millis(10)) {
                    Ok(()) => return true,
                    Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => return false,
                    Err(crossbeam_channel::SendTimeoutError::Timeout(returned)) => {
                        item = returned;
                    }
                }
            }
        }
    }
}

/// Returns `true` for `tcgetattr` errnos indicating a hung-up, revoked, or non-TTY descriptor.
///
/// On macOS/BSD (XNU), `TIOCGETA` on `/dev/null` and certain revoked character devices returns
/// `ENODEV` ("Operation not supported by device") rather than `ENOTTY`.
#[inline]
const fn is_tty_hangup_errno(err: Errno) -> bool {
    matches!(err, Errno::IO | Errno::NXIO | Errno::NOTTY | Errno::NODEV)
}

/// Checks whether an already-opened controlling TTY fd has hung up (`EIO`/`ENXIO`/`ENOTTY`/`ENODEV`).
pub(crate) fn tty_fd_hung_up<Fd: rustix::fd::AsFd>(fd: Fd) -> bool {
    tcgetattr(&fd).is_err_and(is_tty_hangup_errno)
}

/// Internal pause/resume interface shared by [`super::InputReader`] and [`PacketInputReader`].
pub(crate) trait ReaderControl {
    fn pause_reader(&self);
    fn resume_reader(&self);
}

/// Background terminal reader yielding filtered, coalesced [`InputPacket`]s for `run_app_with_state`.
///
/// Shares the single `tigrs-input` thread contract with [`super::InputReader`] without modifying
/// the public `InputReader::receiver() -> &Receiver<Event>` API.
pub(crate) struct PacketInputReader {
    rx: Receiver<InputPacket>,
    state: Arc<(Mutex<ReaderSyncState>, Condvar)>,
    gate: Arc<InputGate>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PacketInputReader {
    /// Spawns the `tigrs-input` thread in packet mode with `initial_mode`.
    #[must_use]
    pub(crate) fn spawn(initial_mode: MouseCaptureMode) -> Self {
        let (tx, rx) = bounded::<InputPacket>(INPUT_CHANNEL_CAPACITY);
        let state = Arc::new((Mutex::new(ReaderSyncState::default()), Condvar::new()));
        let gate = Arc::new(InputGate::new(initial_mode));
        let state_clone = Arc::clone(&state);
        let gate_clone = Arc::clone(&gate);

        let thread = std::thread::Builder::new()
            .name("tigrs-input".to_string())
            .spawn(move || {
                let _on_exit = scopeguard::guard(Arc::clone(&state_clone), |st| {
                    let (lock, cvar) = &*st;
                    let mut guard = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.shutdown = true;
                    guard.is_parked = true;
                    cvar.notify_all();
                });

                let stdin_is_tty = isatty(stdin());
                let dev_tty = if stdin_is_tty {
                    None
                } else {
                    std::fs::File::open("/dev/tty").ok()
                };
                let mut last_hangup_check = Instant::now();
                let mut source = CrosstermEventSource;
                let mut batcher = PacketBatcher::new();

                loop {
                    {
                        let (lock, cvar) = &*state_clone;
                        let mut guard = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.shutdown {
                            batcher.clear();
                            break;
                        }
                        if guard.paused {
                            // Clear lookahead/partial burst BEFORE acknowledging `is_parked`
                            // so draining the receiver cannot leave stale packets behind.
                            batcher.clear();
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

                    let stop_check = || {
                        state_clone
                            .0
                            .lock()
                            .map_or(true, |g| g.paused || g.shutdown)
                    };

                    match batcher.next_packet(
                        &mut source,
                        &gate_clone,
                        Duration::from_millis(50),
                        stop_check,
                    ) {
                        Ok(Some(pkt)) => {
                            let still_active =
                                state_clone.0.lock().is_ok_and(|g| !g.paused && !g.shutdown);
                            if !still_active {
                                batcher.clear();
                                continue;
                            }
                            let drop_if_full = pkt.is_discretionary_hover();
                            if !send_interruptible(&tx, pkt, &state_clone, drop_if_full) {
                                break;
                            }
                        }
                        Ok(None) => {
                            if last_hangup_check.elapsed() >= Duration::from_millis(500) {
                                last_hangup_check = Instant::now();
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

        Self {
            rx,
            state,
            gate,
            thread,
        }
    }

    /// Creates a dormant reader (`thread: None`) for deterministic unit tests without touching `/dev/tty`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_dormant_for_test(initial_mode: MouseCaptureMode) -> Self {
        let (_tx, rx) = bounded::<InputPacket>(INPUT_CHANNEL_CAPACITY);
        let state = Arc::new((
            Mutex::new(ReaderSyncState {
                paused: false,
                is_parked: true,
                shutdown: true,
            }),
            Condvar::new(),
        ));
        Self {
            rx,
            state,
            gate: Arc::new(InputGate::new(initial_mode)),
            thread: None,
        }
    }

    /// Returns the shared atomic [`InputGate`] controlling mode, epoch, and hit revision.
    #[inline]
    pub(crate) fn gate(&self) -> &InputGate {
        &self.gate
    }

    /// Returns the packet receiver channel.
    #[inline]
    pub(crate) fn receiver(&self) -> &Receiver<InputPacket> {
        &self.rx
    }

    /// Pauses reading, clears reader-local lookahead, and drains queued packets.
    pub(crate) fn pause(&self) {
        let (lock, cvar) = &*self.state;
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.paused = true;
            cvar.notify_all();
        }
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

    /// Drains queued packets and resumes the background reader thread.
    pub(crate) fn resume(&self) {
        self.drain();
        let (lock, cvar) = &*self.state;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.paused = false;
        cvar.notify_all();
    }

    /// Discards all packets currently sitting in the bounded channel.
    pub(crate) fn drain(&self) {
        while self.rx.try_recv().is_ok() {}
    }
}

impl ReaderControl for PacketInputReader {
    fn pause_reader(&self) {
        self.pause();
    }

    fn resume_reader(&self) {
        self.resume();
    }
}

impl Drop for PacketInputReader {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            cvar.notify_all();
        }
        self.drain();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent};
    use std::collections::VecDeque;

    struct ScriptedSource {
        items: VecDeque<(Event, Instant)>,
        last_time: Instant,
    }

    impl ScriptedSource {
        fn new(base: Instant, events: Vec<(Event, u64)>) -> Self {
            let items = events
                .into_iter()
                .map(|(ev, ms)| (ev, base + Duration::from_millis(ms)))
                .collect();
            Self {
                items,
                last_time: base,
            }
        }
    }

    impl EventSource for ScriptedSource {
        fn poll(&mut self, _timeout: Duration) -> io::Result<bool> {
            Ok(!self.items.is_empty())
        }

        fn read(&mut self) -> io::Result<Event> {
            let (ev, ts) = self
                .items
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty"))?;
            self.last_time = ts;
            Ok(ev)
        }

        fn now(&self) -> Instant {
            self.last_time
        }
    }

    struct FailingWriter {
        buf: Vec<u8>,
        fail_write_after: Option<usize>,
        fail_flush: bool,
        written_calls: usize,
    }

    impl FailingWriter {
        fn new(fail_write_after: Option<usize>, fail_flush: bool) -> Self {
            Self {
                buf: Vec::new(),
                fail_write_after,
                fail_flush,
                written_calls: 0,
            }
        }
    }

    impl Write for FailingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.written_calls += 1;
            if let Some(limit) = self.fail_write_after
                && self.written_calls >= limit
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected write fail",
                ));
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected flush fail",
                ));
            }
            Ok(())
        }
    }

    struct FailOnlyFirstWrite {
        calls: usize,
        buf: Vec<u8>,
    }

    impl Write for FailOnlyFirstWrite {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "first write fail",
                ));
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn mouse(kind: MouseEventKind, col: u16, row: u16, mods: KeyModifiers) -> Event {
        Event::Mouse(MouseEvent {
            kind,
            column: col,
            row,
            modifiers: mods,
        })
    }

    #[test]
    fn test_mouse_mode_transitions_all_pairs_and_idempotency() {
        let mut buf = Vec::new();
        assert!(
            !write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::Off),
                MouseCaptureMode::Off
            )
            .unwrap()
        );
        assert!(buf.is_empty());

        // Off -> ButtonsAndDrag: +1000 +1002 +1006 (no +1003!)
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::Off),
                MouseCaptureMode::ButtonsAndDrag
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1000h\x1b[?1002h\x1b[?1006h");

        // ButtonsAndDrag -> WithHover: +1003 only
        buf.clear();
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::ButtonsAndDrag),
                MouseCaptureMode::WithHover
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1003h");

        // WithHover -> ButtonsAndDrag: explicitly reselects +1000 +1002 +1006 after -1003
        buf.clear();
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::WithHover),
                MouseCaptureMode::ButtonsAndDrag
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h");

        // Off -> WithHover
        buf.clear();
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::Off),
                MouseCaptureMode::WithHover
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?1003h");

        // WithHover -> Off
        buf.clear();
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Known(MouseCaptureMode::WithHover),
                MouseCaptureMode::Off
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l");

        // Unknown -> ButtonsAndDrag must emit even when requested matches base
        buf.clear();
        assert!(
            write_mouse_mode_transition(
                &mut buf,
                AppliedMouseCapture::Unknown,
                MouseCaptureMode::ButtonsAndDrag
            )
            .unwrap()
        );
        assert_eq!(buf, b"\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h");
    }

    #[test]
    fn test_protocol_state_does_not_commit_on_write_or_flush_failure() {
        let mut proto = MouseProtocolState::new(
            MouseCaptureMode::Off,
            AppliedMouseCapture::Known(MouseCaptureMode::Off),
        );

        // Flush failure must not commit ButtonsAndDrag
        let mut w_flush_fail = FailingWriter::new(None, true);
        let err = proto.transition_to(&mut w_flush_fail, true, MouseCaptureMode::ButtonsAndDrag);
        assert!(err.is_err());
        assert_eq!(proto.applied(), AppliedMouseCapture::Unknown);
        assert!(!proto.is_enabled(true));

        // Write failure on enable must not commit; when the recovery disable write also fails,
        // applied remains Unknown.
        let mut w_write_fail = FailingWriter::new(Some(1), false);
        let err = proto.transition_to(&mut w_write_fail, true, MouseCaptureMode::ButtonsAndDrag);
        assert!(err.is_err());
        assert_eq!(proto.applied(), AppliedMouseCapture::Unknown);

        // When the enable write fails once and the recovery disable reset succeeds, applied becomes Known(Off).
        let mut w_recover = FailOnlyFirstWrite {
            calls: 0,
            buf: Vec::new(),
        };
        let err = proto.transition_to(&mut w_recover, true, MouseCaptureMode::ButtonsAndDrag);
        assert!(err.is_err());
        assert_eq!(
            proto.applied(),
            AppliedMouseCapture::Known(MouseCaptureMode::Off)
        );
        assert_eq!(
            w_recover.buf,
            b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l"
        );

        // Valid transition commits, suspend drops WithHover back to base mode and marks Unknown
        let mut ok_writer = Vec::new();
        assert!(
            proto
                .transition_to(&mut ok_writer, true, MouseCaptureMode::WithHover)
                .unwrap()
        );
        assert_eq!(
            proto.applied(),
            AppliedMouseCapture::Known(MouseCaptureMode::WithHover)
        );
        proto.on_suspend_or_leave();
        assert_eq!(proto.requested(), MouseCaptureMode::ButtonsAndDrag);
        assert_eq!(proto.applied(), AppliedMouseCapture::Unknown);

        // Resume re-applies base mode only (never WithHover)
        ok_writer.clear();
        proto.apply_after_resume(&mut ok_writer).unwrap();
        assert_eq!(
            proto.applied(),
            AppliedMouseCapture::Known(MouseCaptureMode::ButtonsAndDrag)
        );
        assert_eq!(ok_writer, b"\x1b[?1003l\x1b[?1000h\x1b[?1002h\x1b[?1006h");
    }

    #[test]
    fn test_off_menu_moves_produce_zero_packets() {
        let base = Instant::now();
        let events: Vec<_> = (0..10_000)
            .map(|i| {
                (
                    mouse(
                        MouseEventKind::Moved,
                        (i % 120) as u16,
                        (i % 40) as u16,
                        KeyModifiers::NONE,
                    ),
                    i as u64,
                )
            })
            .collect();
        let mut src = ScriptedSource::new(base, events);
        let gate = InputGate::new(MouseCaptureMode::ButtonsAndDrag);
        let mut batcher = PacketBatcher::new();
        let mut emitted = Vec::new();
        while !src.items.is_empty() {
            if let Some(pkt) = batcher
                .next_packet(&mut src, &gate, Duration::ZERO, || false)
                .unwrap()
            {
                emitted.push(pkt);
            }
        }
        assert!(
            emitted.is_empty(),
            "10,000 off-menu Moved events must emit 0 packets, got {}",
            emitted.len()
        );
    }

    #[test]
    fn test_wheel_batching_cap_cell_isolation_and_direction_ordering() {
        let base = Instant::now();
        let gate = InputGate::new(MouseCaptureMode::ButtonsAndDrag);
        gate.set_hit_revision(7);

        // 50 identical notches -> 1 packet with count=50
        let ev50: Vec<_> = (0..50)
            .map(|i| {
                (
                    mouse(MouseEventKind::ScrollDown, 10, 5, KeyModifiers::NONE),
                    i,
                )
            })
            .collect();
        let mut src = ScriptedSource::new(base, ev50);
        let mut batcher = PacketBatcher::new();
        let p = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("packet");
        assert_eq!(p.count, 50);
        assert_eq!(p.hit_revision, 7);
        assert!(
            batcher
                .next_packet(&mut src, &gate, Duration::ZERO, || false)
                .unwrap()
                .is_none()
        );

        // 65 identical notches -> 64 + 1
        let ev65: Vec<_> = (0..65)
            .map(|i| {
                (
                    mouse(MouseEventKind::ScrollDown, 10, 5, KeyModifiers::NONE),
                    i,
                )
            })
            .collect();
        let mut src = ScriptedSource::new(base, ev65);
        let p1 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("first 64");
        let p2 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("remaining 1");
        assert_eq!(p1.count, 64);
        assert_eq!(p2.count, 1);

        // Two different cells across a split stay separate; Up then Down are never netted
        let mixed = vec![
            (
                mouse(MouseEventKind::ScrollDown, 10, 5, KeyModifiers::NONE),
                1,
            ),
            (
                mouse(MouseEventKind::ScrollDown, 10, 5, KeyModifiers::NONE),
                2,
            ),
            (
                mouse(MouseEventKind::ScrollDown, 90, 5, KeyModifiers::NONE),
                3,
            ),
            (
                mouse(MouseEventKind::ScrollUp, 90, 5, KeyModifiers::NONE),
                4,
            ),
            (
                mouse(MouseEventKind::ScrollDown, 90, 5, KeyModifiers::NONE),
                5,
            ),
        ];
        let mut src = ScriptedSource::new(base, mixed);
        let mut out = Vec::new();
        while let Some(pkt) = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
        {
            out.push(pkt);
        }
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].count, 2);
        assert_eq!(
            out[1].event,
            mouse(MouseEventKind::ScrollDown, 90, 5, KeyModifiers::NONE)
        );
        assert_eq!(
            out[2].event,
            mouse(MouseEventKind::ScrollUp, 90, 5, KeyModifiers::NONE)
        );
        assert_eq!(
            out[3].event,
            mouse(MouseEventKind::ScrollDown, 90, 5, KeyModifiers::NONE)
        );
    }

    #[test]
    fn test_drag_out_and_back_preserves_bounds_and_release_key_ordering() {
        let base = Instant::now();
        let gate = InputGate::new(MouseCaptureMode::ButtonsAndDrag);
        gate.set_hit_revision(3);

        let seq = vec![
            (
                mouse(
                    MouseEventKind::Drag(MouseButton::Left),
                    49,
                    10,
                    KeyModifiers::NONE,
                ),
                10,
            ),
            (
                mouse(
                    MouseEventKind::Drag(MouseButton::Left),
                    55,
                    10,
                    KeyModifiers::NONE,
                ),
                12,
            ),
            (
                mouse(
                    MouseEventKind::Drag(MouseButton::Left),
                    49,
                    10,
                    KeyModifiers::NONE,
                ),
                14,
            ),
            (
                mouse(
                    MouseEventKind::Up(MouseButton::Left),
                    49,
                    10,
                    KeyModifiers::NONE,
                ),
                16,
            ),
            (
                Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
                18,
            ),
        ];
        let mut src = ScriptedSource::new(base, seq);
        let mut batcher = PacketBatcher::new();
        let mut out = Vec::new();
        while let Some(pkt) = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
        {
            out.push(pkt);
        }
        assert_eq!(out.len(), 3);
        let bounds = out[0].drag_bounds.expect("drag bounds");
        assert!(
            bounds.moved_x_from(49),
            "drag out-and-back must preserve movement"
        );
        assert_eq!(bounds.min_col, 49);
        assert_eq!(bounds.max_col, 55);
        assert_eq!(out[0].observed_at, base + Duration::from_millis(14));
        assert_eq!(
            out[1].event,
            mouse(
                MouseEventKind::Up(MouseButton::Left),
                49,
                10,
                KeyModifiers::NONE
            )
        );
        assert_eq!(out[1].observed_at, base + Duration::from_millis(16));
        assert_eq!(
            out[2].event,
            Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE))
        );
        assert_eq!(out[2].observed_at, base + Duration::from_millis(18));
    }

    #[test]
    fn test_pause_clears_lookahead_and_discretionary_hover_drops_under_backpressure() {
        let base = Instant::now();
        let gate = InputGate::new(MouseCaptureMode::WithHover);
        let seq = vec![
            (mouse(MouseEventKind::Moved, 5, 5, KeyModifiers::NONE), 1),
            (
                Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
                2,
            ),
        ];
        let mut src = ScriptedSource::new(base, seq);
        let mut batcher = PacketBatcher::new();
        let hover = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("hover packet");
        assert!(hover.is_discretionary_hover());
        assert!(batcher.lookahead.is_some());

        // Simulating pause clears reader-local lookahead so `q` is not replayed later.
        batcher.clear();
        assert!(batcher.lookahead.is_none());

        // Full channel drops discretionary hover immediately without blocking.
        let (tx, _rx) = bounded::<InputPacket>(1);
        let state = (Mutex::new(ReaderSyncState::default()), Condvar::new());
        assert!(send_interruptible(&tx, hover.clone(), &state, false));
        assert!(send_interruptible(&tx, hover, &state, true));
        assert_eq!(tx.len(), 1);
    }

    #[test]
    fn test_off_mode_drops_mouse_but_never_drops_keys() {
        let base = Instant::now();
        let gate = InputGate::new(MouseCaptureMode::Off);
        let seq = vec![
            (
                mouse(
                    MouseEventKind::Down(MouseButton::Left),
                    5,
                    5,
                    KeyModifiers::NONE,
                ),
                1,
            ),
            (
                Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE)),
                2,
            ),
        ];
        let mut src = ScriptedSource::new(base, seq);
        let mut batcher = PacketBatcher::new();
        assert!(
            batcher
                .next_packet(&mut src, &gate, Duration::ZERO, || false)
                .unwrap()
                .is_none()
        );
        let key = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("key preserved");
        assert_eq!(
            key.event,
            Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE))
        );
    }

    #[test]
    fn test_mouse_protocol_resume_off_from_unknown_emits_disable_sequence() {
        // When `requested == Off` and `applied == Unknown` (e.g. after suspend/handover where an
        // external child may have left mouse reporting enabled), `apply_after_resume` MUST write
        // the disable sequence rather than silently setting `Known(Off)`.
        let mut proto =
            MouseProtocolState::new(MouseCaptureMode::Off, AppliedMouseCapture::Unknown);
        proto.on_suspend_or_leave();
        assert_eq!(proto.applied, AppliedMouseCapture::Unknown);

        let mut buf = Vec::new();
        proto
            .apply_after_resume(&mut buf)
            .expect("resume off from unknown");
        assert!(
            !buf.is_empty(),
            "resuming with Off from Unknown must defensively emit mouse-disable escapes"
        );
        assert_eq!(
            proto.applied,
            AppliedMouseCapture::Known(MouseCaptureMode::Off)
        );

        // Once already `Known(Off)`, a redundant resume without intervening unknown state is a no-op.
        buf.clear();
        proto
            .apply_after_resume(&mut buf)
            .expect("resume off from known off");
        assert!(buf.is_empty());
        assert_eq!(
            proto.applied,
            AppliedMouseCapture::Known(MouseCaptureMode::Off)
        );
    }

    #[test]
    fn test_protocol_state_inactive_resume_errors_and_helpers() {
        assert_eq!(MouseCaptureMode::from_bits(0b11), MouseCaptureMode::Off);
        assert_eq!(
            MouseCaptureMode::from_bits(0b01),
            MouseCaptureMode::ButtonsAndDrag
        );
        assert_eq!(
            MouseCaptureMode::from_bits(0b10),
            MouseCaptureMode::WithHover
        );

        let mut buf = Vec::new();
        write_mouse_disable_all(&mut buf, false).unwrap();
        assert_eq!(buf, b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l");
        buf.clear();
        write_mouse_disable_all(&mut buf, true).unwrap();
        assert_eq!(
            buf,
            b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1015l\x1b[?1006l"
        );

        // Inactive transition updates requested, marks Unknown, writes nothing.
        let mut proto = MouseProtocolState::new(
            MouseCaptureMode::Off,
            AppliedMouseCapture::Known(MouseCaptureMode::Off),
        );
        assert!(!proto.needs_teardown_disable());
        assert!(!proto.is_enabled(false));
        buf.clear();
        assert!(
            !proto
                .transition_to(&mut buf, false, MouseCaptureMode::ButtonsAndDrag)
                .unwrap()
        );
        assert!(buf.is_empty());
        assert_eq!(proto.applied(), AppliedMouseCapture::Unknown);
        assert!(proto.is_enabled(false));
        assert!(!proto.is_enabled(true));
        assert!(proto.needs_teardown_disable());

        // Active transition then idempotent repeat.
        assert!(
            proto
                .transition_to(&mut buf, true, MouseCaptureMode::ButtonsAndDrag)
                .unwrap()
        );
        assert!(proto.is_enabled(true));
        buf.clear();
        assert!(
            !proto
                .transition_to(&mut buf, true, MouseCaptureMode::ButtonsAndDrag)
                .unwrap()
        );
        assert!(buf.is_empty());

        // apply_after_resume with Off from Unknown failing flush -> Unknown.
        let mut off_proto =
            MouseProtocolState::new(MouseCaptureMode::Off, AppliedMouseCapture::Unknown);
        let mut fail_flush = FailingWriter::new(None, true);
        assert!(off_proto.apply_after_resume(&mut fail_flush).is_err());
        assert_eq!(off_proto.applied(), AppliedMouseCapture::Unknown);

        // apply_after_resume with ButtonsAndDrag failing all writes -> Unknown.
        let mut on_proto =
            MouseProtocolState::new(MouseCaptureMode::WithHover, AppliedMouseCapture::Unknown);
        let mut fail_all = FailingWriter::new(Some(1), false);
        assert!(on_proto.apply_after_resume(&mut fail_all).is_err());
        assert_eq!(on_proto.requested(), MouseCaptureMode::ButtonsAndDrag);
        assert_eq!(on_proto.applied(), AppliedMouseCapture::Unknown);

        // apply_after_resume with ButtonsAndDrag failing only first write -> recovery yields Known(Off).
        let mut ff = FailOnlyFirstWrite {
            calls: 0,
            buf: Vec::new(),
        };
        assert!(on_proto.apply_after_resume(&mut ff).is_err());
        assert_eq!(
            on_proto.applied(),
            AppliedMouseCapture::Known(MouseCaptureMode::Off)
        );
        assert_eq!(ff.calls, 2);

        // DragRunBounds vertical/cell helpers.
        let mut bounds = DragRunBounds::point(5, 5);
        assert!(!bounds.moved_y_from(5));
        assert!(!bounds.left_cell(5, 5));
        bounds.extend(5, 8);
        assert!(bounds.moved_y_from(5));
        assert!(bounds.left_cell(5, 5));

        // Hangup errno classification (including macOS/XNU `ENODEV` on `/dev/null` and revoked cdevs).
        assert!(is_tty_hangup_errno(Errno::IO));
        assert!(is_tty_hangup_errno(Errno::NXIO));
        assert!(is_tty_hangup_errno(Errno::NOTTY));
        assert!(is_tty_hangup_errno(Errno::NODEV));
        assert!(!is_tty_hangup_errno(Errno::INTR));
        assert!(!is_tty_hangup_errno(Errno::AGAIN));

        // Non-TTY fds report hung up across Linux (`ENOTTY`) and macOS (`ENODEV` on `/dev/null`,
        // `ENOTTY` on regular files).
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(tty_fd_hung_up(&dev_null));
        let reg_file = tempfile::tempfile().expect("create tempfile");
        assert!(tty_fd_hung_up(&reg_file));
    }

    #[test]
    fn test_batcher_lookahead_stop_checkpoints_splits_noise_and_errors() {
        enum Step {
            Ev(Event, u64),
            PollErr,
            ReadErr,
            FlipGate(MouseCaptureMode),
            BumpRev(u64),
        }
        struct HookSource<'a> {
            base: Instant,
            steps: VecDeque<Step>,
            last_time: Instant,
            gate: &'a InputGate,
        }
        impl HookSource<'_> {
            fn drain_hooks(&mut self) {
                while let Some(front) = self.steps.front() {
                    match front {
                        Step::FlipGate(m) => {
                            let mode = *m;
                            self.steps.pop_front();
                            self.gate.set_mode(mode);
                        }
                        Step::BumpRev(r) => {
                            let rev = *r;
                            self.steps.pop_front();
                            self.gate.set_hit_revision(rev);
                        }
                        _ => break,
                    }
                }
            }
        }
        impl EventSource for HookSource<'_> {
            fn poll(&mut self, _timeout: Duration) -> io::Result<bool> {
                self.drain_hooks();
                match self.steps.front() {
                    None => Ok(false),
                    Some(Step::PollErr) => {
                        self.steps.pop_front();
                        Err(io::Error::other("poll err"))
                    }
                    Some(_) => Ok(true),
                }
            }
            fn read(&mut self) -> io::Result<Event> {
                self.drain_hooks();
                match self.steps.pop_front() {
                    Some(Step::Ev(ev, ms)) => {
                        self.last_time = self.base + Duration::from_millis(ms);
                        Ok(ev)
                    }
                    Some(Step::ReadErr) => Err(io::Error::other("read err")),
                    _ => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty")),
                }
            }
            fn now(&self) -> Instant {
                self.last_time
            }
        }

        let base = Instant::now();
        let gate = InputGate::new(MouseCaptureMode::WithHover);
        gate.set_hit_revision(1);
        let mut batcher = PacketBatcher::new();

        // 1. Hover coalesces to latest coordinate; lookahead is re-filtered when gate drops to ButtonsAndDrag.
        let mut src = HookSource {
            base,
            last_time: base,
            gate: &gate,
            steps: VecDeque::from(vec![
                Step::Ev(mouse(MouseEventKind::Moved, 1, 1, KeyModifiers::NONE), 1),
                Step::Ev(mouse(MouseEventKind::Moved, 3, 4, KeyModifiers::NONE), 5),
                Step::FlipGate(MouseCaptureMode::WithHover), // epoch bump splits burst into lookahead
                Step::Ev(mouse(MouseEventKind::Moved, 9, 9, KeyModifiers::NONE), 9),
            ]),
        };
        let p = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("coalesced hover");
        assert_eq!(
            p.event,
            mouse(MouseEventKind::Moved, 3, 4, KeyModifiers::NONE)
        );
        assert_eq!(p.observed_at, base + Duration::from_millis(5));
        assert!(batcher.lookahead.is_some());
        // Drop gate to ButtonsAndDrag: queued Moved lookahead is dropped on next call.
        gate.set_mode(MouseCaptureMode::ButtonsAndDrag);
        assert!(
            batcher
                .next_packet(&mut src, &gate, Duration::ZERO, || false)
                .unwrap()
                .is_none()
        );
        assert!(batcher.lookahead.is_none());

        // 2. Interleaved dropped Moved noise inside a Wheel burst counts toward MAX_BURST_RAW_EVENTS.
        let mut steps = VecDeque::new();
        steps.push_back(Step::Ev(
            mouse(MouseEventKind::ScrollDown, 2, 2, KeyModifiers::NONE),
            1,
        ));
        for i in 0..70u64 {
            steps.push_back(Step::Ev(
                mouse(MouseEventKind::Moved, 2, 2, KeyModifiers::NONE),
                i + 2,
            ));
        }
        steps.push_back(Step::Ev(
            mouse(MouseEventKind::ScrollDown, 2, 2, KeyModifiers::NONE),
            80,
        ));
        let mut src = HookSource {
            base,
            last_time: base,
            gate: &gate,
            steps,
        };
        let p1 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .expect("first wheel stops at raw budget");
        assert_eq!(p1.count, 1);

        // 3. hit_revision change mid-burst splits drag, and differing button splits drag;
        //    mid-burst PollErr and ReadErr preserve the already-accumulated packet.
        let mut src = HookSource {
            base,
            last_time: base,
            gate: &gate,
            steps: VecDeque::from(vec![
                Step::Ev(
                    mouse(
                        MouseEventKind::Drag(MouseButton::Left),
                        1,
                        1,
                        KeyModifiers::NONE,
                    ),
                    1,
                ),
                Step::BumpRev(2),
                Step::Ev(
                    mouse(
                        MouseEventKind::Drag(MouseButton::Left),
                        2,
                        1,
                        KeyModifiers::NONE,
                    ),
                    2,
                ),
                Step::Ev(
                    mouse(
                        MouseEventKind::Drag(MouseButton::Right),
                        2,
                        1,
                        KeyModifiers::NONE,
                    ),
                    3,
                ),
                Step::PollErr,
                Step::Ev(mouse(MouseEventKind::ScrollUp, 4, 4, KeyModifiers::NONE), 4),
                Step::ReadErr,
            ]),
        };
        let d1 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .unwrap();
        assert_eq!(d1.hit_revision, 1);
        let d2 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .unwrap();
        assert_eq!(d2.hit_revision, 2);
        let d3 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .unwrap();
        assert_eq!(
            d3.event,
            mouse(
                MouseEventKind::Drag(MouseButton::Right),
                2,
                1,
                KeyModifiers::NONE
            )
        );
        let w1 = batcher
            .next_packet(&mut src, &gate, Duration::ZERO, || false)
            .unwrap()
            .unwrap();
        assert_eq!(w1.count, 1);

        // 4. should_stop checkpoints 1..=4 return Ok(None) and clear lookahead.
        for stop_on in 1..=4usize {
            let mut src = ScriptedSource::new(
                base,
                vec![
                    (
                        mouse(MouseEventKind::ScrollDown, 1, 1, KeyModifiers::NONE),
                        1,
                    ),
                    (
                        mouse(MouseEventKind::ScrollDown, 1, 1, KeyModifiers::NONE),
                        2,
                    ),
                ],
            );
            let mut calls = 0usize;
            let res = batcher
                .next_packet(&mut src, &gate, Duration::ZERO, || {
                    calls += 1;
                    calls == stop_on
                })
                .unwrap();
            assert!(
                res.is_none(),
                "checkpoint {stop_on} must abort with Ok(None)"
            );
            assert!(batcher.lookahead.is_none());
        }

        // 5. send_interruptible: Disconnected returns false; paused returns true; shutdown returns false.
        let (tx, rx) = bounded::<u8>(1);
        let state = (Mutex::new(ReaderSyncState::default()), Condvar::new());
        drop(rx);
        assert!(!send_interruptible(&tx, 1, &state, false));

        let (tx2, _rx2) = bounded::<u8>(1);
        tx2.send(1).unwrap();
        let paused_state = (
            Mutex::new(ReaderSyncState {
                paused: true,
                is_parked: false,
                shutdown: false,
            }),
            Condvar::new(),
        );
        assert!(send_interruptible(&tx2, 2, &paused_state, false));
        let shutdown_state = (
            Mutex::new(ReaderSyncState {
                paused: false,
                is_parked: false,
                shutdown: true,
            }),
            Condvar::new(),
        );
        assert!(!send_interruptible(&tx2, 3, &shutdown_state, false));

        // 6. Dormant PacketInputReader pause/resume/drain/ReaderControl/Drop.
        let reader = PacketInputReader::new_dormant_for_test(MouseCaptureMode::ButtonsAndDrag);
        assert!(reader.receiver().is_empty());
        assert_eq!(
            reader.gate().snapshot_mode_epoch().0,
            MouseCaptureMode::ButtonsAndDrag
        );
        reader.pause_reader();
        reader.resume_reader();
        drop(reader);
    }
}
