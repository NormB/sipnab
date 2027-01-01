// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Auto-grow, capped packet channel for the capture → processing pipeline.
//!
//! Replaces a fixed `crossbeam_channel::bounded(N)` (which preallocates its ring
//! and so never shrinks when idle) with a **count-capped semaphore over an
//! unbounded channel**:
//!
//! - storage is [`crossbeam_channel::unbounded`] — its segment list grows under
//!   load and frees segments as they drain, so idle memory returns to ~0;
//! - a `bounded::<()>(capacity)` permit pool caps how many packets may be
//!   in flight at once, providing the same blocking backpressure as a bounded
//!   channel.
//!
//! Crossbeam owns all the blocking, so we inherit correct sender wakeups, prompt
//! disconnect detection (a dropped [`PacketRx`] makes parked [`PacketTx::send`]
//! return `Err`, mirroring the old `tx.send(..).is_err()` capture-loop break),
//! and reasonable fairness — without a hand-rolled `Condvar`. A *count* cap makes
//! every packet cost exactly one permit, so packet size never matters and there
//! is no oversized-packet deadlock.
//!
//! # Two shapes, one channel
//!
//! A LIVE source uses [`packet_channel`]: one slot per packet, every packet
//! visible the moment it is sent — the kill path reacts to single packets,
//! so nothing may sit between a live NIC and the consumer.
//!
//! A FILE source uses [`packet_channel_batched`]: its reader sends whole
//! batches ([`FILE_BATCH`] packets per channel item), because the per-packet
//! slot claim, storage send and receiver wake-up measured as ~35% of a
//! single-core reconstruction's wall time — against ~9% for the SIP/RTP
//! analysis itself. There a slot stands for one batch and the pool is divided
//! by [`FILE_BATCH`], so the in-flight PACKET bound the capacity names still
//! holds. The receiver is oblivious: batches are unpacked into a local buffer
//! and handed out one packet at a time through the same API.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TrySendError, bounded, unbounded};

use super::packet::Packet;

/// Minimum wait before a fall-back blocking send counts as a genuine
/// backpressure block in [`CaptureMeter::backpressure_blocks`].
///
/// A failed `try_send` often races a receiver that frees the slot within the
/// same instant; the follow-up blocking send then completes in microseconds
/// (an uncontended crossbeam handoff is sub-microsecond). Counting those
/// races would overstate blocking by orders of magnitude. 1 ms is ~1000× the
/// instant-recovery timescale yet far below the capture loop's own 100 ms
/// idle-poll granularity: a sender that waited this long was genuinely
/// parked behind a saturated pipeline.
const GENUINE_BLOCK_THRESHOLD: Duration = Duration::from_millis(1);

/// Was a fall-back send that waited `elapsed` a genuine block, or a cap hit
/// that recovered within the same instant?
///
/// Extracted from `send_item` so the counting rule can be driven directly.
/// The end-to-end version of this question races two threads and measures the
/// OS scheduler as much as the meter: it blocked the 0.5.122 release at 149
/// blocks and the 0.5.156 release at a 7.3x ratio, both times while the code
/// was correct. The rule itself is a comparison against
/// [`GENUINE_BLOCK_THRESHOLD`] and has no scheduler in it.
///
/// # Arguments
///
/// * `elapsed` — how long the fall-back blocking send actually waited.
///
/// # Returns
/// `true` when the wait reached the threshold, which is what increments
/// `backpressure_blocks`.
const fn is_genuine_block(elapsed: Duration) -> bool {
    // `>=`, not `>`: a wait of exactly the threshold has reached it. The
    // boundary is pinned by `the_threshold_itself_counts_as_a_block`.
    elapsed.as_nanos() >= GENUINE_BLOCK_THRESHOLD.as_nanos()
}

/// Lock-free, cheaply-clonable view of the channel's load, for metrics. Read it
/// off the hot path (e.g. from the metrics thread); never gated on a lock.
#[derive(Clone)]
pub struct CaptureMeter {
    /// Packets sent but not yet received (shared across all handles).
    in_flight: Arc<AtomicUsize>,
    /// Cumulative count of sends that genuinely blocked at the capacity cap
    /// (waited ≥ [`GENUINE_BLOCK_THRESHOLD`]).
    backpressure_blocks: Arc<AtomicU64>,
    /// Cumulative count of sends that found the channel at capacity
    /// (`try_send` failed), including instant recoveries.
    capacity_hits: Arc<AtomicU64>,
    /// What the HEP listener feeding this channel knows about its senders,
    /// once one has attached it.
    ///
    /// Carried here because the meter is already the per-capture handle every
    /// surface holds — the metrics server, `GET /v1/runtime`, `runtime_stats`
    /// and the TUI each receive it from the composition root — so the roster
    /// reaches all of them without a second path through each, and a test's
    /// channel carries its own roster rather than a process-wide one. Reading
    /// the handle is lock-free; reading the roster takes its own lock, briefly.
    hep_roster: Arc<std::sync::OnceLock<crate::capture::hep_roster::HepRoster>>,
    /// The `--hep-send` exporter's delivery counters, once the run attaches
    /// them — carried here for the reason [`Self::hep_roster`] is.
    hep_export: Arc<std::sync::OnceLock<crate::capture::hep_export::HepExportCounters>>,
    /// How the capture ends: what its receiver asked of its sources and what
    /// each source left behind.
    ending: Arc<Ending>,
}

/// The end of a capture, shared by its sources and its receiver.
#[derive(Default)]
struct Ending {
    /// The receiver wants no packet captured from now on, and will read on
    /// until the sources have sent what they captured before this.
    finish_requested: AtomicBool,
    /// A source on this channel honors `finish_requested`.
    finishes_on_request: AtomicBool,
    /// Packets a source sent after the receiver had gone.
    refused: AtomicU64,
    /// What each live source reported when its read loop ended.
    sources: parking_lot::Mutex<Vec<SourceEnd>>,
}

/// What one live source read, and what it left in the capture buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEnd {
    /// The device.
    pub device: String,
    /// Packets read from libpcap and sent on.
    pub read: u64,
    /// Packets captured before the stop and left unread in the capture buffer.
    pub unread: Unread,
}

/// How many packets a stop left unread in the capture buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// Exactly this many.
    Exactly(u64),
    /// This many were counted before the time to count them ran out.
    OrMore(u64),
}

impl CaptureMeter {
    /// Create a meter with both counters at zero. Returns the meter; the
    /// clones handed to `PacketTx`/`PacketRx` share the same atomics.
    fn new() -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            backpressure_blocks: Arc::new(AtomicU64::new(0)),
            capacity_hits: Arc::new(AtomicU64::new(0)),
            hep_roster: Arc::new(std::sync::OnceLock::new()),
            hep_export: Arc::new(std::sync::OnceLock::new()),
            ending: Arc::new(Ending::default()),
        }
    }

    /// Ask the sources to capture nothing more, send what they captured and
    /// end. Only a source that called [`finishes_on_request`] answers.
    ///
    /// [`finishes_on_request`]: Self::finishes_on_request
    pub fn request_finish(&self) {
        self.ending.finish_requested.store(true, Ordering::Release);
    }

    /// Whether the receiver asked the sources to finish.
    #[must_use]
    pub fn finish_requested(&self) -> bool {
        self.ending.finish_requested.load(Ordering::Acquire)
    }

    /// Say that this channel has a source that answers
    /// [`request_finish`](Self::request_finish).
    pub fn set_finishes_on_request(&self) {
        self.ending
            .finishes_on_request
            .store(true, Ordering::Release);
    }

    /// Whether a source on this channel answers
    /// [`request_finish`](Self::request_finish).
    #[must_use]
    pub fn finishes_on_request(&self) -> bool {
        self.ending.finishes_on_request.load(Ordering::Acquire)
    }

    /// Record how a live source ended.
    pub fn note_source_end(&self, end: SourceEnd) {
        self.ending.sources.lock().push(end);
    }

    /// How each live source ended, in the order they did.
    #[must_use]
    pub fn source_ends(&self) -> Vec<SourceEnd> {
        self.ending.sources.lock().clone()
    }

    /// Packets the sources sent and the receiver never took: still queued when
    /// it went away, or sent after that. Final once the sources have ended.
    #[must_use]
    pub fn never_received(&self) -> u64 {
        self.in_flight() as u64 + self.ending.refused.load(Ordering::Relaxed)
    }

    /// Attach the delivery counters of the run's `--hep-send` exporter.
    ///
    /// # Returns
    ///
    /// `false` when counters were already attached, which leaves the first:
    /// a run has at most one exporter.
    pub fn attach_hep_export(
        &self,
        counters: crate::capture::hep_export::HepExportCounters,
    ) -> bool {
        self.hep_export.set(counters).is_ok()
    }

    /// The run's `--hep-send` delivery counters, once attached.
    #[must_use]
    pub fn hep_export(&self) -> Option<&crate::capture::hep_export::HepExportCounters> {
        self.hep_export.get()
    }

    /// Attach the roster of the HEP listener feeding this channel.
    ///
    /// # Returns
    ///
    /// `false` when a roster was already attached, which leaves the first in
    /// place: one channel is fed by at most one HEP listener.
    pub fn attach_hep_roster(&self, roster: crate::capture::hep_roster::HepRoster) -> bool {
        self.hep_roster.set(roster).is_ok()
    }

    /// The roster of the HEP listener feeding this channel, once attached.
    #[must_use]
    pub fn hep_roster(&self) -> Option<&crate::capture::hep_roster::HepRoster> {
        self.hep_roster.get()
    }

    /// Packets currently buffered (sent but not yet received). A batch of the
    /// file reader counts until its last packet is received, or until the
    /// receiver goes away.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Total times a send genuinely blocked because the cap was reached —
    /// i.e. it waited at least the genuine-block threshold (1 ms;
    /// `GENUINE_BLOCK_THRESHOLD`) for a slot. A
    /// failed `try_send` whose fall-back send completed instantly (the
    /// receiver freed a slot within the same moment) is *not* counted here;
    /// see [`capacity_hits`](Self::capacity_hits) for that raw contention
    /// signal.
    pub fn backpressure_blocks(&self) -> u64 {
        self.backpressure_blocks.load(Ordering::Relaxed)
    }

    /// Total times a send found the channel at capacity (`try_send` failed),
    /// whether or not the fall-back blocking send then had to wait
    /// meaningfully. Always ≥ [`backpressure_blocks`](Self::backpressure_blocks).
    pub fn capacity_hits(&self) -> u64 {
        self.capacity_hits.load(Ordering::Relaxed)
    }
}

/// Error returned by [`PacketTx::send`] when the receiver is gone. Zero-sized
/// (we don't hand the packet back — the channel is dead, so it would be
/// dropped anyway), which keeps `send`'s `Result` small.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

/// Packets one file-reader batch carries, and the divisor
/// [`packet_channel_batched`] applies to its slot pool.
///
/// 128 divides the per-packet channel cost — the slot claim, the storage
/// send and the receiver wake-up — by 128, which took that machinery from
/// the single largest line in a single-core reconstruction profile (~35% of
/// wall time, against ~9% for the SIP/RTP analysis itself) to noise. Larger
/// buys nothing further; the residual cost is already below the profiler's
/// floor. Smaller starts giving the win back at 32.
pub const FILE_BATCH: usize = 128;

/// What actually travels through the storage channel.
///
/// Live captures send [`Item::One`] — no allocation, no latency: every packet
/// is visible to the receiver the moment it is sent, which the kill path
/// depends on. The offline file reader sends [`Item::Many`], because a file
/// has no latency requirement and 535k per-packet channel operations were
/// most of what a single-core reconstruction paid for.
enum Item {
    /// One packet, sent as itself.
    One(Packet),
    /// A batch from the file reader. Never empty: [`PacketTx::send_many`]
    /// refuses to enqueue an empty batch, so the receiver can treat every
    /// arriving batch as carrying at least one packet.
    Many(Vec<Packet>),
}

/// Sending half. `Clone` (each capture device/thread gets its own handle); all
/// clones share one permit pool and meter.
#[derive(Clone)]
pub struct PacketTx {
    /// Unbounded storage channel the packets actually travel through.
    data_tx: Sender<Item>,
    /// "In-flight slots": a `bounded(capacity)` channel used as a semaphore.
    /// `send` fills a slot (blocks when full = at cap); `recv` frees one.
    slot_tx: Sender<()>,
    /// Shared load counters updated on every send.
    meter: CaptureMeter,
}

/// Receiving half (single consumer in both TUI and batch modes).
///
/// **Single consumer is now load-bearing, not just descriptive**: the local
/// buffer below is a `RefCell`, so sharing a `&PacketRx` across threads no
/// longer compiles — which is the honest expression of what was always true.
pub struct PacketRx {
    /// Unbounded storage channel the packets actually travel through.
    data_rx: Receiver<Item>,
    /// Receiving side of the permit pool; one token is drained per ITEM
    /// dequeued, freeing a slot for a blocked sender.
    slot_rx: Receiver<()>,
    /// Shared load counters updated on every receive.
    meter: CaptureMeter,
    /// Packets from a partially-consumed batch, drained before the channel
    /// is touched again. [`Self::is_empty`] must account for this buffer or
    /// the batch loop would flush its sink in the middle of a burst.
    buffered: std::cell::RefCell<std::collections::VecDeque<Packet>>,
    /// Packets received of that batch and not yet taken off the meter's
    /// `in_flight`. The meter is shared with the reader's thread, so a count
    /// there for each packet moves its cache line between two cores.
    received: std::cell::Cell<usize>,
}

/// Create a capped, auto-shrinking packet channel holding at most `capacity`
/// in-flight packets. Construction is O(1) (no permit pre-fill).
///
/// # Arguments
///
/// * `capacity` — maximum packets in flight at once; `0` is clamped to `1`.
///
/// # Returns
///
/// The `(PacketTx, PacketRx)` pair sharing one permit pool and one meter.
pub fn packet_channel(capacity: usize) -> (PacketTx, PacketRx) {
    channel_with_slots(capacity.max(1))
}

/// Like [`packet_channel`], for a sender that batches via
/// [`PacketTx::send_many`] — the offline file reader.
///
/// One slot stands for one BATCH of up to [`FILE_BATCH`] packets, so the slot
/// pool is `capacity / FILE_BATCH` and the in-flight PACKET bound the caller
/// asked for still holds (to within one partial batch). Dividing rather than
/// keeping per-packet slots is the point: claiming 128 slots one `try_send`
/// at a time would hand back most of the per-packet cost batching removes.
///
/// A single-packet [`PacketTx::send`] on this channel still works — it just
/// spends a whole batch slot on one packet, tightening the cap rather than
/// loosening it, which is the safe direction for the FIFO-shaped inputs that
/// fall back to it.
pub fn packet_channel_batched(capacity: usize) -> (PacketTx, PacketRx) {
    channel_with_slots(capacity.max(1).div_ceil(FILE_BATCH))
}

/// The one constructor both public shapes share: `slots` is the semaphore
/// size, whatever a slot stands for.
fn channel_with_slots(slots: usize) -> (PacketTx, PacketRx) {
    let (data_tx, data_rx) = unbounded::<Item>();
    // Starts empty; becomes full when `slots` items are in flight.
    let (slot_tx, slot_rx) = bounded::<()>(slots.max(1));
    let meter = CaptureMeter::new();
    (
        PacketTx {
            data_tx,
            slot_tx,
            meter: meter.clone(),
        },
        PacketRx {
            data_rx,
            slot_rx,
            meter,
            buffered: std::cell::RefCell::new(std::collections::VecDeque::new()),
            received: std::cell::Cell::new(0),
        },
    )
}

impl PacketTx {
    /// Enqueue a packet, blocking while the cap is reached (backpressure).
    /// Returns `Err(Closed)` if the receiver has been dropped, so callers can
    /// break their capture loop exactly as with the old `crossbeam` sender
    /// (`tx.send(..).is_err()`).
    ///
    /// # Side effects
    ///
    /// May block the calling thread until a permit frees up. Increments the
    /// shared meter's `capacity_hits` counter whenever the cap is found full,
    /// its `backpressure_blocks` counter only when the fall-back send then
    /// waited ≥ the 1 ms `GENUINE_BLOCK_THRESHOLD` (a failed `try_send` instantly
    /// rescued by a concurrent receive is a hit, not a block), and its
    /// `in_flight` counter once a slot is claimed (decremented again if
    /// the receiver disappears before the packet is enqueued).
    pub fn send(&self, packet: Packet) -> Result<(), Closed> {
        self.send_item(Item::One(packet), 1)
    }

    /// Enqueue a whole batch as ONE channel item, blocking at the cap exactly
    /// as [`Self::send`] does. An empty batch is a no-op.
    ///
    /// For the offline file reader only: a batch is invisible to the receiver
    /// until the whole thing is sent, which a live capture must never accept —
    /// the kill path reacts to single packets. Batching divides the per-packet
    /// slot/send/wake cost by the batch length, which a single-core
    /// reconstruction profile put at ~35% of wall time before this existed.
    ///
    /// # Errors
    ///
    /// `Err(Closed)` when the receiver is gone; the batch is dropped with it,
    /// exactly as `send` drops its packet — the capture loop is breaking
    /// either way.
    pub fn send_many(&self, packets: Vec<Packet>) -> Result<(), Closed> {
        let n = packets.len();
        if n == 0 {
            return Ok(());
        }
        self.send_item(Item::Many(packets), n)
    }

    /// Claim one slot, count `n` packets in flight, enqueue the item.
    ///
    /// Fast path is a non-blocking try_send; only when the cap is reached do
    /// we count a capacity hit, wait, and time the wait to decide whether it
    /// was a genuine block. A dropped receiver drops `slot_rx`, so the
    /// wait/try ends in `Disconnected` and we surface `Err` (capture loop
    /// breaks).
    fn send_item(&self, item: Item, n: usize) -> Result<(), Closed> {
        match self.slot_tx.try_send(()) {
            Ok(()) => {}
            Err(TrySendError::Full(())) => {
                self.meter.capacity_hits.fetch_add(1, Ordering::Relaxed);
                let wait_start = std::time::Instant::now();
                if self.slot_tx.send(()).is_err() {
                    return self.refused(n);
                }
                if is_genuine_block(wait_start.elapsed()) {
                    self.meter
                        .backpressure_blocks
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(TrySendError::Disconnected(())) => return self.refused(n),
        }
        self.meter.in_flight.fetch_add(n, Ordering::Relaxed);
        match self.data_tx.send(item) {
            Ok(()) => Ok(()),
            Err(crossbeam_channel::SendError(_)) => {
                // Receiver gone between claiming the slot and enqueueing.
                self.meter.in_flight.fetch_sub(n, Ordering::Relaxed);
                self.refused(n)
            }
        }
    }

    /// Count `n` packets the receiver was no longer there to take.
    #[cold]
    fn refused(&self, n: usize) -> Result<(), Closed> {
        self.meter
            .ending
            .refused
            .fetch_add(n as u64, Ordering::Relaxed);
        Err(Closed)
    }

    /// A metrics handle for this channel (cheap clone of the shared meter).
    pub fn meter(&self) -> CaptureMeter {
        self.meter.clone()
    }

    /// Whether the receiver asked for the end of the capture.
    pub(crate) fn finish_requested(&self) -> bool {
        self.meter.finish_requested()
    }
}

impl Drop for PacketRx {
    /// What was received counts as received, also of a batch left half read.
    fn drop(&mut self) {
        self.settle();
    }
}

impl PacketRx {
    /// The next packet of a batch already taken from the channel.
    fn next_buffered(&self) -> Option<Packet> {
        let mut buffered = self.buffered.borrow_mut();
        let packet = buffered.pop_front()?;
        self.received.set(self.received.get() + 1);
        if buffered.is_empty() {
            self.settle();
        }
        Some(packet)
    }

    /// Take the packets received so far off the meter.
    fn settle(&self) {
        self.meter
            .in_flight
            .fetch_sub(self.received.take(), Ordering::Relaxed);
    }

    /// Receive a packet, returning its permit to the pool so a blocked sender
    /// can proceed.
    ///
    /// # Arguments
    ///
    /// * `timeout` — how long to block waiting for a packet.
    ///
    /// # Errors
    ///
    /// `RecvTimeoutError::Timeout` when no packet arrives within `timeout`;
    /// `RecvTimeoutError::Disconnected` when all senders are gone and the
    /// channel is drained.
    ///
    /// # Side effects
    ///
    /// Blocks up to `timeout`. On success, decrements the meter's `in_flight`
    /// counter and drains one permit token so a blocked sender can proceed.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Packet, RecvTimeoutError> {
        // A partially-consumed batch is drained before the channel is touched
        // again — including after every sender has disconnected, so a batch
        // that made it into this buffer cannot be lost to the shutdown race.
        if let Some(pkt) = self.next_buffered() {
            return Ok(pkt);
        }
        let item = self.data_rx.recv_timeout(timeout)?;
        // Free the slot this item occupied so a blocked sender can proceed.
        // There is exactly one slot token per in-flight item, so this never
        // blocks; ignore the error that arises only if all senders are gone.
        let _ = self.slot_rx.try_recv();
        match item {
            Item::One(pkt) => {
                self.meter.in_flight.fetch_sub(1, Ordering::Relaxed);
                Ok(pkt)
            }
            Item::Many(batch) => {
                self.buffered.borrow_mut().extend(batch);
                // Unreachable while send_many refuses empty batches, but
                // a recursive retry is the honest fallback: the item
                // carried nothing, so keep waiting as if it never arrived.
                self.next_buffered()
                    .map_or_else(|| self.recv_timeout(timeout), Ok)
            }
        }
    }

    /// Drain all immediately-available packets, returning each one's permit.
    ///
    /// # Returns
    ///
    /// A non-blocking iterator that ends as soon as the channel is empty.
    ///
    /// # Side effects
    ///
    /// Takes what it yields off the meter's `in_flight` counter and drains one
    /// permit token for each item (effects happen lazily as the iterator is
    /// advanced, not when `try_iter` is called).
    pub fn try_iter(&self) -> impl Iterator<Item = Packet> + '_ {
        std::iter::from_fn(move || {
            // Buffer first, for the same shutdown-race reason recv_timeout
            // drains it first.
            if let Some(pkt) = self.next_buffered() {
                return Some(pkt);
            }
            loop {
                let item = self.data_rx.try_recv().ok()?;
                let _ = self.slot_rx.try_recv();
                match item {
                    Item::One(pkt) => {
                        self.meter.in_flight.fetch_sub(1, Ordering::Relaxed);
                        return Some(pkt);
                    }
                    Item::Many(batch) => {
                        self.buffered.borrow_mut().extend(batch);
                        // Loop rather than return on the (unreachable) empty
                        // batch, so an empty item reads as "nothing arrived".
                        if let Some(pkt) = self.next_buffered() {
                            return Some(pkt);
                        }
                    }
                }
            }
        })
    }

    /// A metrics handle for this channel (cheap clone of the shared meter).
    pub fn meter(&self) -> CaptureMeter {
        self.meter.clone()
    }

    /// See [`CaptureMeter::request_finish`].
    pub(crate) fn request_finish(&self) {
        self.meter.request_finish();
    }

    /// See [`CaptureMeter::finish_requested`].
    pub(crate) fn finish_requested(&self) -> bool {
        self.meter.finish_requested()
    }

    /// See [`CaptureMeter::finishes_on_request`].
    pub(crate) fn finishes_on_request(&self) -> bool {
        self.meter.finishes_on_request()
    }

    /// `true` when no packet is immediately available. The batch loop uses
    /// this to flush its buffered output sink exactly when the pipeline goes
    /// idle (lock-free peek at the underlying channel).
    pub fn is_empty(&self) -> bool {
        self.buffered.borrow().is_empty() && self.data_rx.is_empty()
    }
}

/// Tests for the capped packet channel: backpressure blocking, permit
/// return, disconnect semantics, and meter accuracy.
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Build a test packet with a `size`-byte zeroed payload (epoch
    /// timestamp, Ethernet link type). Returns the `Packet`.
    fn pkt(size: usize) -> Result<Packet, TestError> {
        let ts = chrono::DateTime::from_timestamp(0, 0).ok_or("from_timestamp() returned None")?;
        Ok(Packet::new(ts, vec![0u8; size], size, size, None, 1))
    }

    /// A send beyond `capacity` blocks and only completes after a receive
    /// returns a permit; the backpressure counter records the completed
    /// block (a stall is counted once its duration is known — while the
    /// sender is still parked, `capacity_hits` is the live signal).
    #[test]
    fn capacity_blocks_until_a_credit_is_returned() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(2);
        tx.send(pkt(64)?).map_err(|e| format!("{e:?}"))?;
        tx.send(pkt(64)?).map_err(|e| format!("{e:?}"))?;
        assert_eq!(tx.meter().in_flight(), 2);

        // Third send must block (cap reached). The sender starts late on
        // purpose: this test used to sleep 100 ms from the SPAWN and assume
        // the send had been waiting all that time, but the wait is timed from
        // when the send actually blocks, so a thread the scheduler started
        // late blocked for under the 1 ms threshold and no backpressure was
        // recorded -- it failed that way under the parallel test runner. The
        // wait is now observed (the capacity hit is counted just before it
        // starts) and then held for a margin, whenever the thread gets there.
        let tx2 = tx.clone();
        let queued = pkt(64)?;
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            tx2.send(queued)
        });
        let by = std::time::Instant::now() + Duration::from_secs(10);
        while tx.meter().capacity_hits() == 0 {
            assert!(
                std::time::Instant::now() < by,
                "the third send never reached the cap"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(tx.meter().capacity_hits() >= 1, "cap hit is visible live");
        std::thread::sleep(Duration::from_millis(50));
        assert!(!h.is_finished(), "send should block at capacity");

        // Receiving one packet returns a credit and unblocks the sender.
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(
            h.join().map_err(|_| "thread panicked")?.is_ok(),
            "send should unblock after a recv"
        );
        assert_eq!(tx.meter().in_flight(), 2);
        // The stall (at least the 50 ms held above) is recorded once the send
        // completed.
        assert!(tx.meter().backpressure_blocks() >= 1);
        Ok(())
    }

    /// Receiving every queued packet restores the full permit pool so a
    /// fresh full batch of sends succeeds without blocking.
    #[test]
    fn drain_restores_the_full_pool() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(3);
        for _ in 0..3 {
            tx.send(pkt(16)?).map_err(|e| format!("{e:?}"))?;
        }
        for _ in 0..3 {
            rx.recv_timeout(Duration::from_secs(1))?;
        }
        assert_eq!(tx.meter().in_flight(), 0);
        // Pool fully restored: 3 more sends succeed without blocking.
        for _ in 0..3 {
            tx.send(pkt(16)?).map_err(|e| format!("{e:?}"))?;
        }
        assert_eq!(tx.meter().in_flight(), 3);
        Ok(())
    }

    /// A receiver that leaves in the middle of a batch leaves exactly the
    /// packets it never took on the meter: a stopped run reports that number.
    #[test]
    fn a_batch_left_half_read_counts_only_its_unread_packets() -> Result<(), TestError> {
        for taken in [0, 1, 4, 5] {
            let (tx, rx) = packet_channel_batched(FILE_BATCH);
            let batch = (0..5).map(|_| pkt(8)).collect::<Result<Vec<_>, _>>()?;
            tx.send_many(batch).map_err(|e| format!("{e:?}"))?;
            for _ in 0..taken {
                rx.recv_timeout(Duration::from_secs(1))?;
            }
            drop(rx);
            assert_eq!(tx.meter().never_received(), 5 - taken, "{taken} taken");
        }
        Ok(())
    }

    /// Dropping the receiver wakes a sender parked at the cap with `Err`,
    /// and subsequent sends also fail.
    #[test]
    fn dropping_receiver_makes_a_parked_send_return_err() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(1);
        tx.send(pkt(16)?).map_err(|e| format!("{e:?}"))?; // pool now empty
        let tx2 = tx.clone();
        let queued = pkt(16)?;
        let h = std::thread::spawn(move || tx2.send(queued));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!h.is_finished(), "second send blocks at cap=1");
        drop(rx); // receiver gone → parked sender must wake with Err
        assert!(
            h.join().map_err(|_| "thread panicked")?.is_err(),
            "parked send must return Err when the receiver drops"
        );
        // A fresh send also errors now.
        assert!(tx.send(pkt(16)?).is_err());
        Ok(())
    }

    /// With every sender dropped, `recv_timeout` reports `Disconnected`
    /// rather than timing out.
    #[test]
    fn dropping_all_senders_disconnects_receiver() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(4);
        drop(tx);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Disconnected)
        ));
        Ok(())
    }

    /// Cloned senders draw from one shared permit pool: total in-flight is
    /// capped across all clones, not per handle.
    #[test]
    fn cloned_senders_share_one_cap() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(3);
        let tx2 = tx.clone();
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        tx2.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?; // 3 in flight across both handles
        let tx3 = tx2.clone();
        let queued = pkt(8)?;
        let h = std::thread::spawn(move || tx3.send(queued));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!h.is_finished(), "total in-flight is capped across clones");
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(h.join().map_err(|_| "thread panicked")?.is_ok());
        Ok(())
    }

    /// `try_iter` yields every queued packet and returns each one's permit,
    /// leaving the pool full again.
    #[test]
    fn try_iter_drains_and_returns_credits() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(5);
        for _ in 0..5 {
            tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        }
        let drained: Vec<_> = rx.try_iter().collect();
        assert_eq!(drained.len(), 5);
        assert_eq!(tx.meter().in_flight(), 0);
        // Credits returned → can send a full batch again.
        for _ in 0..5 {
            tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    /// The cap counts packets, not bytes: a 64 KiB payload still costs
    /// exactly one permit.
    #[test]
    fn oversized_payload_costs_one_credit() -> Result<(), TestError> {
        // A large packet still takes exactly one permit (count cap, not bytes).
        let (tx, rx) = packet_channel(1);
        tx.send(pkt(65535)?).map_err(|e| format!("{e:?}"))?;
        let tx2 = tx.clone();
        let queued = pkt(65535)?;
        let h = std::thread::spawn(move || tx2.send(queued));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !h.is_finished(),
            "cap=1 blocks the second packet regardless of size"
        );
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(h.join().map_err(|_| "thread panicked")?.is_ok());
        Ok(())
    }

    /// `is_empty` reflects pending packets: true when fresh, false after a
    /// send, true again after draining or disconnect.
    #[test]
    fn is_empty_tracks_pending_packets() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(2);
        assert!(rx.is_empty(), "fresh channel starts empty");
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        assert!(!rx.is_empty(), "a sent packet must be visible");
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(rx.is_empty(), "drained channel is empty again");
        drop(tx);
        assert!(rx.is_empty(), "disconnected channel reads as empty");
        Ok(())
    }

    /// An instant recovery is not a block, at every boundary of the rule.
    ///
    /// This is the assertion the ping-pong test below used to make with a
    /// ratio, and could not make reliably: the ratio measured the OS
    /// scheduler. The defect it guards against — counting one block per cap
    /// hit — makes `is_genuine_block` return `true` for every wait, including
    /// a zero one, and that is checked here in microseconds with nothing
    /// racing.
    #[test]
    fn an_instant_recovery_is_not_a_genuine_block() -> Result<(), TestError> {
        for instant in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_micros(1),
            GENUINE_BLOCK_THRESHOLD - Duration::from_nanos(1),
        ] {
            assert!(
                !is_genuine_block(instant),
                "a {instant:?} wait recovered within the instant and must not \
                 count as a block"
            );
        }
        Ok(())
    }

    /// A wait at or past the threshold is a block.
    ///
    /// The other half: a rule that answered `false` for everything would pass
    /// the test above while reporting a saturated pipeline as healthy.
    #[test]
    fn a_wait_at_or_past_the_threshold_is_a_block() -> Result<(), TestError> {
        for waited in [
            GENUINE_BLOCK_THRESHOLD,
            GENUINE_BLOCK_THRESHOLD + Duration::from_nanos(1),
            Duration::from_secs(1),
        ] {
            assert!(
                is_genuine_block(waited),
                "a {waited:?} wait was genuinely parked behind a saturated \
                 pipeline"
            );
        }
        Ok(())
    }

    /// The threshold is far enough above an uncontended handoff to mean
    /// something.
    ///
    /// A threshold of zero would satisfy both tests above by making every wait
    /// a block, which is exactly the defect. One that is a full second would
    /// hide real backpressure. The bound is asserted so the constant cannot
    /// drift to either.
    #[test]
    fn the_threshold_sits_between_a_handoff_and_the_poll_granularity() -> Result<(), TestError> {
        assert!(
            GENUINE_BLOCK_THRESHOLD >= Duration::from_micros(100),
            "an uncontended crossbeam handoff is sub-microsecond; a threshold \
             of {GENUINE_BLOCK_THRESHOLD:?} would count those races as blocks"
        );
        assert!(
            GENUINE_BLOCK_THRESHOLD < Duration::from_millis(100),
            "the capture loop's idle poll is 100ms; a threshold at or above it \
             would never fire and backpressure would read as zero forever"
        );
        Ok(())
    }

    /// The end-to-end shape still runs, asserting what a scheduler cannot
    /// change.
    ///
    /// With cap=1 and an eagerly-draining receiver the sender trips the cap
    /// constantly. What that proves is that the cap-hit path is reached at
    /// all, and that a block is never counted without one — both structural.
    /// The ratio this used to assert is gone on purpose: `blocks * 10 < hits`
    /// passed on an idle machine and failed the macOS runner twice while the
    /// code was correct (149 blocks at 0.5.122, a 7.3x ratio at 0.5.156). It
    /// was measuring how often the consumer thread happened to be on a core.
    /// The rule it was reaching for is asserted directly above.
    #[test]
    fn the_cap_hit_path_is_reached_and_never_counts_a_block_without_a_hit() -> Result<(), TestError>
    {
        const N: u64 = 10_000;
        let (tx, rx) = packet_channel(1);
        let consumer = std::thread::spawn(move || -> Result<(), String> {
            for _ in 0..N {
                rx.recv_timeout(Duration::from_secs(10))
                    .map_err(|e| format!("{e:?}"))?;
            }
            Ok(())
        });
        for _ in 0..N {
            tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?;
        }
        consumer.join().map_err(|_| "thread panicked")??;
        let blocks = tx.meter().backpressure_blocks();
        let hits = tx.meter().capacity_hits();
        assert!(hits > 0, "a cap-1 ping-pong must hit the cap");
        // Structural, not statistical: `backpressure_blocks` is incremented
        // only inside the branch that already incremented `capacity_hits`, so
        // this holds on any scheduler, on any machine, under any load. A
        // refactor that moved the block count out of that branch — which is
        // how the meter would start counting waits that never hit the cap —
        // breaks it.
        assert!(
            blocks <= hits,
            "every block is a cap hit that waited, so blocks ({blocks}) can \
             never exceed hits ({hits})"
        );
        Ok(())
    }

    /// A send that stalls for tens of milliseconds behind a slow receiver is
    /// a genuine backpressure block and must be counted (as must the raw
    /// capacity hit).
    #[test]
    fn sustained_stall_is_counted_as_genuine_block() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(1);
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?; // cap reached, no cap hit yet
        let h = std::thread::spawn(move || -> Result<_, String> {
            std::thread::sleep(Duration::from_millis(50));
            rx.recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("{e:?}"))?;
            Ok(rx) // keep the receiver alive until the parked send completes
        });
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?; // waits ~50ms for the freed slot
        let _rx = h.join().map_err(|_| "thread panicked")??;
        assert_eq!(
            tx.meter().backpressure_blocks(),
            1,
            "a ~50ms stall is a genuine block"
        );
        assert_eq!(
            tx.meter().capacity_hits(),
            1,
            "the stall also counts as a capacity hit"
        );
        Ok(())
    }

    /// `packet_channel(0)` clamps the cap to 1 so one send still succeeds.
    #[test]
    fn zero_capacity_is_clamped_to_one() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(0);
        tx.send(pkt(8)?).map_err(|e| format!("{e:?}"))?; // cap clamped to >=1, so one send succeeds
        assert_eq!(tx.meter().in_flight(), 1);
        rx.recv_timeout(Duration::from_secs(1))?;
        Ok(())
    }

    /// A batch yields its packets one at a time, in order, FIFO with a single
    /// send that follows it — the receiver cannot tell how packets traveled.
    #[test]
    fn a_batched_send_preserves_order_and_count() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(16);
        tx.send_many(vec![pkt(1)?, pkt(2)?, pkt(3)?])
            .map_err(|e| format!("{e:?}"))?;
        tx.send(pkt(4)?).map_err(|e| format!("{e:?}"))?;
        let sizes: Vec<usize> = (0..4)
            .map(|_| rx.recv_timeout(Duration::from_secs(1)).map(|p| p.caplen))
            .collect::<Result<_, _>>()?;
        assert_eq!(sizes, vec![1, 2, 3, 4]);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Timeout)
        ));
        Ok(())
    }

    /// Packets already pulled into the receiver's local buffer must survive
    /// every sender disconnecting: disconnect is reported only after the last
    /// buffered packet is drained, exactly as the raw channel drains itself.
    #[test]
    fn buffered_packets_survive_sender_disconnect() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(16);
        tx.send_many(vec![pkt(1)?, pkt(2)?, pkt(3)?])
            .map_err(|e| format!("{e:?}"))?;
        // Pull one: the other two now sit in the local buffer.
        rx.recv_timeout(Duration::from_secs(1))?;
        drop(tx);
        assert_eq!(rx.recv_timeout(Duration::from_secs(1))?.caplen, 2);
        assert_eq!(rx.recv_timeout(Duration::from_secs(1))?.caplen, 3);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Disconnected)
        ));
        Ok(())
    }

    /// The idle check must see locally-buffered packets. The batch loop keys
    /// its flush-on-idle on `is_empty`, and a buffer invisible to it would
    /// flush the sink in the middle of a burst that is still being drained.
    #[test]
    fn is_empty_sees_locally_buffered_packets() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(16);
        tx.send_many(vec![pkt(1)?, pkt(2)?])
            .map_err(|e| format!("{e:?}"))?;
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(
            !rx.is_empty(),
            "one packet is still buffered locally; idle would flush mid-burst"
        );
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(rx.is_empty());
        drop(tx);
        Ok(())
    }

    /// The in-flight meter counts PACKETS, not channel items — the TUI load
    /// figure and the capacity math both read it in packets.
    #[test]
    fn in_flight_counts_packets_not_batches() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(16);
        tx.send_many(vec![pkt(1)?, pkt(2)?, pkt(3)?])
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(tx.meter().in_flight(), 3, "three packets, one item");
        for _ in 0..3 {
            rx.recv_timeout(Duration::from_secs(1))?;
        }
        assert_eq!(tx.meter().in_flight(), 0, "the whole batch is received");
        Ok(())
    }

    /// A batched channel still enforces its packet cap: the slot pool is
    /// divided by the batch size, so in-flight packets stay bounded by the
    /// capacity the caller asked for, and a sender past it parks until the
    /// receiver dequeues.
    #[test]
    fn a_batched_channel_still_applies_backpressure() -> Result<(), TestError> {
        // capacity 2*FILE_BATCH => exactly 2 slots.
        let (tx, rx) = packet_channel_batched(2 * FILE_BATCH);
        tx.send_many(vec![pkt(1)?; FILE_BATCH])
            .map_err(|e| format!("{e:?}"))?;
        tx.send_many(vec![pkt(2)?; FILE_BATCH])
            .map_err(|e| format!("{e:?}"))?;

        let tx2 = tx.clone();
        let queued = vec![pkt(3)?; FILE_BATCH];
        let h = std::thread::spawn(move || tx2.send_many(queued));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !h.is_finished(),
            "a third batch must park at the packet cap"
        );

        // Dequeuing the first batch frees its slot and unblocks the sender.
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(h.join().map_err(|_| "thread panicked")?.is_ok());
        drop(rx);
        Ok(())
    }

    /// `try_iter` drains the local buffer first, then the channel, and its
    /// per-packet meter effects still happen lazily as items are yielded.
    #[test]
    fn try_iter_drains_buffer_then_channel() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(16);
        tx.send_many(vec![pkt(1)?, pkt(2)?])
            .map_err(|e| format!("{e:?}"))?;
        rx.recv_timeout(Duration::from_secs(1))?; // pkt(2) now buffered
        tx.send(pkt(3)?).map_err(|e| format!("{e:?}"))?;
        let sizes: Vec<usize> = rx.try_iter().map(|p| p.caplen).collect();
        assert_eq!(sizes, vec![2, 3]);
        assert_eq!(tx.meter().in_flight(), 0);
        assert!(rx.is_empty());
        Ok(())
    }

    /// An empty batch is a no-op, not a slot leak: it claims nothing, sends
    /// nothing, and the receiver never sees an item for it.
    #[test]
    fn an_empty_batch_claims_no_slot() -> Result<(), TestError> {
        let (tx, rx) = packet_channel_batched(FILE_BATCH);
        tx.send_many(Vec::new()).map_err(|e| format!("{e:?}"))?;
        assert_eq!(tx.meter().in_flight(), 0);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Timeout)
        ));
        Ok(())
    }

    /// What a receiver that goes away leaves is counted: queued packets and
    /// the ones sent after it, whichever way the send found out.
    #[test]
    fn packets_no_receiver_took_are_counted() -> Result<(), TestError> {
        let (tx, rx) = packet_channel(4);
        let meter = tx.meter();
        for _ in 0..3 {
            assert!(tx.send(pkt(1)?).is_ok(), "below the cap");
        }
        assert!(
            rx.recv_timeout(Duration::from_secs(1)).is_ok(),
            "one queued"
        );
        assert_eq!(meter.never_received(), 2, "two still queued");
        drop(rx);
        assert!(tx.send(pkt(1)?).is_err(), "nobody takes it");
        assert!(tx.send_many(vec![pkt(1)?, pkt(1)?]).is_err(), "nor these");
        assert_eq!(meter.never_received(), 5, "two queued, three refused");
        Ok(())
    }
}
