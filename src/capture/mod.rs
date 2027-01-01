// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Network packet capture, pcap/pcapng file reading, TCP reassembly, HEP protocol,
//! and TLS decryption.
//!
//! This module coordinates live device capture, pcap file reading, and output
//! writing. It provides [`start_capture`] as the main entry point, which spawns
//! a capture thread and returns a [`CaptureHandle`] for lifecycle management.

#[cfg(feature = "native")]
pub mod archive;
#[cfg(feature = "native")]
pub mod atomic;
#[cfg(feature = "native")]
pub mod bpf_filter;
#[cfg(feature = "native")]
pub mod channel;
#[cfg(feature = "tls")]
pub mod decrypt;
#[cfg(feature = "tls")]
pub mod decrypted_export;
#[cfg(feature = "native")]
pub mod device;
#[cfg(feature = "tls")]
pub mod dtls;
pub mod evidence_ring;
#[cfg(feature = "native")]
pub mod fanout;
#[cfg(feature = "native")]
pub mod file;
#[cfg(feature = "native")]
pub mod fragment_filter;
#[cfg(feature = "native")]
mod frame_blocks;
#[cfg(feature = "native")]
pub(crate) mod frames;
#[cfg(feature = "hep")]
pub mod hep;
// RTCP encoded as the JSON body HOMER's collector stores for HEP type 5.
#[cfg(feature = "hep")]
pub mod hep_rtcp;
// The `--hep-send` delivery thread: the queue between the capture and the
// collector, the reconnect and the replay. Its own module so the transport
// side can change without touching what `hep` builds.
#[cfg(feature = "hep")]
pub(crate) mod hep_delivery;
// Not behind `hep`: the listener writes this state, but the TUI, REST and MCP
// read it from modules of their own, and a type they could only name under
// `hep` would put a feature gate on every field that holds it.
#[cfg(feature = "native")]
pub mod hep_roster;
// Beside the roster and for the same reason: `--hep-send` writes these
// counters, and the runtime collector and the metrics exposition read them
// from modules not behind `hep`.
#[cfg(feature = "native")]
pub mod hep_export;
pub mod input_limits;
#[cfg(feature = "native")]
pub mod input_set;

#[cfg(feature = "tls")]
pub mod keylog_source;
#[cfg(feature = "tls")]
pub(crate) mod keylog_store;

// Which libpcap this process runs and which alternate backends it names —
// the one answer `--version`, the TUI help, MCP and REST all report. Native
// because it asks libpcap, which the wasm build does not link.
#[cfg(feature = "native")]
pub mod libpcap;
#[cfg(feature = "native")]
pub mod live;
#[cfg(feature = "native")]
pub mod mapped;
#[cfg(feature = "native")]
pub mod merged;
// One `pcap_next_ex` read that checks a packet was delivered before copying
// it: libpcap's netmap module reports filter-rejected frames as reads (NM1).
#[cfg(feature = "native")]
pub(crate) mod next_ex;
// A thread that breaks a live read libpcap will not return from by itself:
// the netmap module's read on a silent link (NM2).
#[cfg(feature = "native")]
pub(crate) mod breaker;
#[cfg(feature = "native")]
pub mod output_guard;
pub mod packet;
pub mod parse;
pub mod pcap_reader;
#[cfg(feature = "native")]
pub mod pcapng_meta;
pub mod reassembly;
// Diffs two capture FILES by aggregate — shared by the MCP `compare_captures`
// tool and the REST capture-compare route. Native for the same reason as
// `replay`, which it reads through.
#[cfg(feature = "native")]
pub mod compare;
#[cfg(feature = "native")]
pub mod reconfigure;
// Sweeps capture FILES for the dialogs a filter selects -- shared by the MCP
// `find_in_captures` job and `--find-in-files`. Native for the same reason as
// `replay`, which it reads through.
#[cfg(feature = "native")]
pub mod sweep;
// Reads a capture FILE into a fresh pair of stores, off the live path — shared
// by MCP `open_capture`/`compare_captures` and the REST capture-compare route.
// Native because it opens a pcap; `api` and `mcp` both imply `native`.
#[cfg(feature = "native")]
pub mod replay;
pub mod session;
#[cfg(target_os = "linux")]
pub mod uprobe;
pub mod vcon_input;
// Following a frame pointer means re-reading a capture file, which is
// libpcap's job, so this shares `file`'s gate rather than inventing its own.
#[cfg(feature = "native")]
pub mod resolve;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "tls")]
mod tls_account;
pub mod tls_header;
// Decapsulators for the wrappings carrier and data-center traffic arrives in:
// MPLS, NSH, GTP-U, VXLAN and friends. `parse` drives them; they own no walk
// of their own.
pub(crate) mod tunnel;
#[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
pub mod unread;
pub mod websocket;
#[cfg(feature = "native")]
pub mod writer;

// Live-capture sources and thread orchestration (CaptureSource / CaptureConfig
// / CaptureHandle / start_capture / start_multi_capture) live here, gated once.
#[cfg(feature = "native")]
mod native;
#[cfg(feature = "native")]
pub use native::{
    CaptureConfig, CaptureHandle, CaptureSource, DEFAULT_BUFFER_MB, UprobeBackend, UprobeTarget,
    start_capture, start_multi_capture, stop_and_join,
};

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use smallvec::{SmallVec, smallvec};

use crate::error::CaptureError;

pub use packet::Packet;
pub use parse::ParsedPacket;

/// Raw packets handed to [`PacketProcessor::process`] since the process
/// started, exported as `sipnab_capture_packets_total`.
///
/// Process-global rather than per-processor because the parallel pipeline
/// gives every worker thread its own [`PacketProcessor`], and a scrape asks
/// about the capture, not about one worker. Relaxed ordering: this is a
/// counter read by a scrape, never a happens-before edge for other state.
static CAPTURED_PACKETS: AtomicU64 = AtomicU64::new(0);

/// Packets processed since start — the value behind
/// `sipnab_capture_packets_total`.
///
/// Counted at the head of [`PacketProcessor::process`], so it includes
/// packets that turn out to be unparseable: those were still captured, and a
/// counter that dropped them would read as a stalled capture on a link full
/// of non-IP traffic.
///
/// # Returns
///
/// Monotonic count of packets fed to the processing pipeline.
pub fn captured_packets() -> u64 {
    CAPTURED_PACKETS.load(Ordering::Relaxed)
}

thread_local! {
    /// Whether this thread is inside [`untallied`].
    static UNTALLIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The counter this thread is inside [`deferred`] for, by address, and
    /// what [`tally`] has collected for it so far.
    static DEFERRED: std::cell::Cell<Option<(usize, u64)>> = const { std::cell::Cell::new(None) };
}

/// Run `f` with what [`tally`] adds to `counter` collected on this thread and
/// added to it once, when `f` returns or unwinds.
///
/// A `--cores` worker counts every packet it processes into
/// [`captured_packets`]. Four workers adding to one atomic per packet keep
/// moving its cache line between cores; on the 535,000-packet benchmark
/// corpus that addition was 8% of the profile at `--cores 4`. Nothing reads
/// the counter while a `--cores` read runs (it serves no metrics, REST or
/// MCP), so the total arriving at the end of each worker changes no answer.
///
/// Thread-local, so another thread's counts land as usual. A scope already
/// open on this thread is left in charge, and `f` runs inside it.
#[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
pub(crate) fn deferred<R>(counter: &AtomicU64, f: impl FnOnce() -> R) -> R {
    /// Adds what was collected, and closes the scope, on every path out,
    /// including a panic.
    struct Land<'a>(&'a AtomicU64);
    impl Drop for Land<'_> {
        fn drop(&mut self) {
            if let Some((_, n)) = DEFERRED.with(std::cell::Cell::take) {
                self.0.fetch_add(n, Ordering::Relaxed);
            }
        }
    }
    if DEFERRED.with(std::cell::Cell::get).is_some() {
        return f();
    }
    DEFERRED.with(|d| d.set(Some((std::ptr::from_ref(counter) as usize, 0))));
    let _land = Land(counter);
    f()
}

/// Packets processed on this thread inside `f` reach [`captured_packets`] once,
/// when `f` ends: see [`deferred`].
#[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
pub(crate) fn captured_packets_deferred<R>(f: impl FnOnce() -> R) -> R {
    deferred(&CAPTURED_PACKETS, f)
}

/// Run `f` with this thread's process-wide capture counters held still.
///
/// A `--cores` worker reads a second copy of a packet another worker owns,
/// to learn the SDP in it in capture order (see `crate::parallel`). That
/// worker counts the packet: captured, undecodable, a reassembly timeout, an
/// oversize header. The copy counting it again would report one packet as
/// several. Every counter such a read can reach is incremented through
/// [`tally`], which does nothing inside this scope.
///
/// Thread-local, so another thread's reads are counted as usual. Nested
/// scopes restore the state they found. Only `crate::parallel` reads copies,
/// so this exists only in the builds that have it, and in every test build:
/// the tests of a count that a copy must not repeat run under `--features
/// tls` too, where `crate::parallel` is not built.
#[cfg(any(test, all(not(target_arch = "wasm32"), feature = "native")))]
pub(crate) fn untallied<R>(f: impl FnOnce() -> R) -> R {
    /// Restores the previous state on every path out, including a panic.
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            UNTALLIED.with(|u| u.set(self.0));
        }
    }
    let _restore = Restore(UNTALLIED.with(|u| u.replace(true)));
    f()
}

/// What one test's own work added to the process-wide capture counters.
///
/// The lib tests run as threads of one process (`cargo test --lib`), so a
/// test that reads a process-wide counter before and after its work also
/// reads what every other test added meanwhile. Inside [`counting`], every
/// addition [`tally`] or [`record_undecodable`] makes on this thread, and on
/// the `--cores` threads this thread starts ([`ledger_here`] / [`adopt`]),
/// is also kept in the scope's ledger, which the test reads instead. Test
/// builds only; the counters themselves are unchanged.
#[cfg(test)]
pub(crate) mod test_ledger {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU64;
    use std::sync::{Arc, Mutex};

    /// The additions of one [`counting`] scope, by counter address.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Ledger(Arc<Mutex<HashMap<usize, u64>>>);

    impl Ledger {
        /// What the scope added to `counter`.
        pub(crate) fn of(&self, counter: &AtomicU64) -> u64 {
            let at = std::ptr::from_ref(counter) as usize;
            self.0
                .lock()
                .map_or(0, |m| m.get(&at).copied().unwrap_or(0))
        }

        /// What the scope added to [`super::undecodable_frames`].
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        pub(crate) fn undecodable_frames(&self) -> u64 {
            self.of(&super::UNDECODABLE_FRAMES)
        }

        /// What the scope added to [`super::captured_packets`].
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        pub(crate) fn captured_packets(&self) -> u64 {
            self.of(&super::CAPTURED_PACKETS)
        }
    }

    thread_local! {
        /// The ledger this thread's additions go to; `None` outside a scope.
        static CURRENT: RefCell<Option<Ledger>> = const { RefCell::new(None) };
    }

    /// Keep an addition of `n` to `counter` in this thread's ledger, if any.
    pub(crate) fn record(counter: &AtomicU64, n: u64) {
        CURRENT.with(|current| {
            if let Some(ledger) = current.borrow().as_ref()
                && let Ok(mut m) = ledger.0.lock()
            {
                *m.entry(std::ptr::from_ref(counter) as usize).or_insert(0) += n;
            }
        });
    }

    /// Run `f` with this thread's additions kept in `ledger` (or in none),
    /// restoring the previous ledger after, on every path out.
    pub(crate) fn adopt<R>(ledger: Option<Ledger>, f: impl FnOnce() -> R) -> R {
        /// Puts the previous ledger back, including on a panic.
        struct Restore(Option<Ledger>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let previous = self.0.take();
                CURRENT.with(|current| *current.borrow_mut() = previous);
            }
        }
        let _restore = Restore(CURRENT.with(|current| current.replace(ledger)));
        f()
    }

    /// The ledger this thread's additions go to, to hand to a thread it
    /// starts (the `--cores` workers, native builds only).
    #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
    pub(crate) fn ledger_here() -> Option<Ledger> {
        CURRENT.with(|current| current.borrow().clone())
    }

    /// Run `f` in a new ledger and return its result with what it added.
    pub(crate) fn counting<R>(f: impl FnOnce() -> R) -> (R, Ledger) {
        let ledger = Ledger::default();
        let out = adopt(Some(ledger.clone()), f);
        (out, ledger)
    }
}

/// [`test_ledger::ledger_here`] and [`test_ledger::adopt`] outside test
/// builds: nothing to hand over, and the closure runs as it is.
#[cfg(all(not(test), not(target_arch = "wasm32"), feature = "native"))]
pub(crate) mod test_ledger {
    /// Nothing: there is no ledger outside test builds.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct NoLedger;

    /// Nothing to hand to a thread this one starts.
    #[inline]
    pub(crate) fn ledger_here() -> Option<NoLedger> {
        None
    }

    /// Run `f`.
    #[inline]
    pub(crate) fn adopt<R>(_ledger: Option<NoLedger>, f: impl FnOnce() -> R) -> R {
        f()
    }
}

/// Add `n` to a process-wide capture counter, unless this thread is inside
/// [`untallied`]. Inside [`deferred`] for this counter, the addition waits for
/// the scope to end.
#[inline]
pub(crate) fn tally(counter: &AtomicU64, n: u64) {
    if !tallying() {
        return;
    }
    #[cfg(test)]
    test_ledger::record(counter, n);
    let at = std::ptr::from_ref(counter) as usize;
    let held = DEFERRED.with(|d| match d.get() {
        Some((key, pending)) if key == at => {
            d.set(Some((key, pending + n)));
            true
        }
        _ => false,
    });
    if !held {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

/// Whether a loss that moved a lifetime count from `before` to `after` is
/// said at WARN: the first one, and each one that reaches a power of ten
/// (10, 100, ...). The one rule for every counter of discarded data that
/// warns as it goes (RTP streams at `--max-streams`, oversized WebSocket
/// frames, oversized SIP/TCP messages): a source at a limit usually passes
/// it on every message, so a line each time would bury the run's other
/// warnings, and a line only the first time would hide how much was lost.
pub(crate) fn count_warning_due(before: u64, after: u64) -> bool {
    if after <= before {
        return false;
    }
    if before == 0 {
        return true;
    }
    let mut power: u64 = 10;
    loop {
        if power > after {
            return false;
        }
        if power > before {
            return true;
        }
        match power.checked_mul(10) {
            Some(next) => power = next,
            None => return false,
        }
    }
}

/// Add `n` discarded items to `counter`. Nothing is counted inside
/// [`untallied`], where the same packet is read a second time.
///
/// # Returns
///
/// The new total when [`count_warning_due`] says the loss is to be said at
/// WARN; the caller logs it, beside its own message text.
pub(crate) fn tally_warning_due(counter: &AtomicU64, n: u64) -> Option<u64> {
    if !tallying() || n == 0 {
        return None;
    }
    let before = counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
            Some(c.saturating_add(n))
        })
        .unwrap_or_else(|c| c);
    #[cfg(test)]
    test_ledger::record(counter, n);
    let after = before.saturating_add(n);
    count_warning_due(before, after).then_some(after)
}

/// Whether this thread counts what it reads: `false` inside [`untallied`].
/// For a site that records into something other than one counter.
#[inline]
pub(crate) fn tallying() -> bool {
    !UNTALLIED.with(std::cell::Cell::get)
}

// ── Frames sipnab could not decode ───────────────────────────────────
//
// sipnab's failure mode for an encapsulation it cannot read was a CONFIDENT
// ZERO. A DLT_NULL capture full of SIP produced "49 packets captured, 0 SIP
// messages, 0 RTP packets across 0 streams" and then "No SIP traffic found.",
// exit 0 — output textually IDENTICAL to a capture that was read perfectly and
// genuinely contained no SIP. The single swallow site logged the error at
// `debug!`, which is off by default, and returned an empty vector. Nothing
// counted it, so no summary, report, metric or exit code could tell the two
// apart.
//
// The counters below make "I could not read this" a fact the run reports. Three
// rules shape them, and each exists because the obvious alternative is wrong:
//
//   * **The NUMBER is the whole point.** "Unsupported link type" is useless
//     without "0"; "unknown EtherType" is useless without "0x8847". An operator
//     converts a capture, widens a filter, or files a decoder request based on
//     that number, and a reason without one names no action.
//   * **This is the hot path.** It runs once per undecodable frame, and on a
//     capture sipnab cannot read at all that is once per frame. So: no
//     allocation, no lock, no map. Fixed-slot lock-free tables of atomics,
//     merged only when a report is asked for.
//   * **ICMP is not undecodable.** `parse_packet` records the ICMP quote as
//     dialog evidence and *then* returns `CaptureError::Icmp` — the frame was
//     understood, it just produces no `ParsedPacket`. Counting it here would
//     make every capture carrying an ICMP error look partly unread, and the
//     ICMP summary already reports it.

/// Frames that reached the parser and produced no [`ParsedPacket`] because
/// sipnab could not decode them. Exact even when the per-reason tables below
/// overflow, which is why it is kept apart from them.
static UNDECODABLE_FRAMES: AtomicU64 = AtomicU64::new(0);

/// Distinct numbers each per-reason table can name before it starts reporting
/// frames as "reason lost" instead.
///
/// A capture carries a handful of undecodable link types / EtherTypes / IP
/// protocols, not hundreds, so this is sized for the real distribution rather
/// than the worst case: the cost of a miss is a linear scan of this many
/// relaxed loads on a path that only runs for frames already being discarded.
pub const UNDECODABLE_REASON_SLOTS: usize = 16;

/// Sentinel for a slot no thread has claimed. Outside every real key
/// (a DLT is an `i32`, an EtherType a `u16`, an IP protocol a `u8`).
const TALLY_EMPTY: i64 = i64::MIN;

/// Sentinel key for "the number could not be read from the frame".
/// Negative, so it cannot collide with a real EtherType or protocol number.
const TALLY_NO_NUMBER: i64 = -1;

/// Fixed-capacity, lock-free tally of `number -> frames`.
///
/// Open-addressed by linear scan and claimed by compare-exchange. A slot is
/// claimed once and never released, so a reader never sees a key change under
/// it; two threads racing on the same new key may claim two slots for it,
/// which [`UndecodableReport`] merges. Frames arriving after every slot is
/// claimed are counted in `overflow` rather than dropped — the total must stay
/// exact even when the breakdown cannot.
struct NumTally {
    /// Claimed numbers, or [`TALLY_EMPTY`].
    keys: [std::sync::atomic::AtomicI64; UNDECODABLE_REASON_SLOTS],
    /// Frames counted against the key at the same index.
    counts: [AtomicU64; UNDECODABLE_REASON_SLOTS],
    /// Frames whose number found no free slot, so its identity was lost.
    overflow: AtomicU64,
}

impl NumTally {
    /// An empty tally.
    const fn new() -> Self {
        // `[EXPR; N]` needs a `const` item for a non-`Copy` element type;
        // each repeat evaluates the initializer afresh, which is exactly the
        // separate-atomic-per-slot this wants.
        #[expect(
            clippy::declare_interior_mutable_const,
            reason = "const-item repeat is the only const way to build an array of atomics; \
                      each repetition constructs a distinct atomic, never a shared one"
        )]
        const EMPTY: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(TALLY_EMPTY);
        #[expect(
            clippy::declare_interior_mutable_const,
            reason = "as above — one fresh zeroed counter per slot"
        )]
        const ZERO: AtomicU64 = AtomicU64::new(0);
        Self {
            keys: [EMPTY; UNDECODABLE_REASON_SLOTS],
            counts: [ZERO; UNDECODABLE_REASON_SLOTS],
            overflow: AtomicU64::new(0),
        }
    }

    /// Count one frame against `key`.
    ///
    /// # Arguments
    ///
    /// * `key` — the number identifying the reason (DLT, EtherType, IP
    ///   protocol), or [`TALLY_NO_NUMBER`] when the frame did not state one.
    ///
    /// # Side effects
    ///
    /// Claims a slot for a number not seen before, or bumps `overflow` when
    /// every slot is taken. Relaxed throughout: these counters are read by a
    /// report, never as a happens-before edge for other state.
    fn bump(&self, key: i64) {
        for i in 0..UNDECODABLE_REASON_SLOTS {
            let seen = self.keys[i].load(Ordering::Relaxed);
            if seen == key {
                self.counts[i].fetch_add(1, Ordering::Relaxed);
                return;
            }
            if seen == TALLY_EMPTY {
                // Losing the race means another thread claimed this slot: if it
                // claimed it for the same key, count here anyway; otherwise
                // walk on.
                match self.keys[i].compare_exchange(
                    TALLY_EMPTY,
                    key,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        self.counts[i].fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Err(won_by) if won_by == key => {
                        self.counts[i].fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Err(_) => {}
                }
            }
        }
        self.overflow.fetch_add(1, Ordering::Relaxed);
    }

    /// Append this tally's non-empty slots to `out`, merging any key that a
    /// race split across two slots, and return the overflow count.
    fn collect(
        &self,
        reason_of: impl Fn(i64) -> UndecodableReason,
        out: &mut Vec<UndecodableTally>,
    ) -> u64 {
        for i in 0..UNDECODABLE_REASON_SLOTS {
            let key = self.keys[i].load(Ordering::Relaxed);
            if key == TALLY_EMPTY {
                continue;
            }
            let frames = self.counts[i].load(Ordering::Relaxed);
            if frames == 0 {
                continue; // claimed but not yet counted
            }
            let reason = reason_of(key);
            match out.iter_mut().find(|t| t.reason == reason) {
                Some(t) => t.frames += frames,
                None => out.push(UndecodableTally { reason, frames }),
            }
        }
        self.overflow.load(Ordering::Relaxed)
    }

    /// Clear every slot and the overflow count.
    fn reset(&self) {
        for i in 0..UNDECODABLE_REASON_SLOTS {
            self.keys[i].store(TALLY_EMPTY, Ordering::Relaxed);
            self.counts[i].store(0, Ordering::Relaxed);
        }
        self.overflow.store(0, Ordering::Relaxed);
    }
}

/// Frames whose pcap link type sipnab has no decoder for, by DLT number.
static UNSUPPORTED_LINK_TYPE: NumTally = NumTally::new();
/// Frames that decoded but carry no IP layer, by EtherType.
static NOT_IP: NumTally = NumTally::new();
/// Frames whose IP payload is no transport sipnab handles, by IP protocol.
static NO_TRANSPORT: NumTally = NumTally::new();
/// Frames shorter than the header they claim.
static TRUNCATED_FRAMES: AtomicU64 = AtomicU64::new(0);

/// Captured packets that did not reach the output: left unread in the capture
/// buffer or in sipnab's queue by a stop that could not wait for them, or not
/// written to `-O`. Counted once, as the capture ends.
pub(crate) static UNWRITTEN_PACKETS: AtomicU64 = AtomicU64::new(0);

/// How many captured packets did not reach the output, known once the capture
/// has ended.
#[must_use]
pub fn unwritten_packets() -> u64 {
    UNWRITTEN_PACKETS.load(Ordering::Relaxed)
}

/// Frames the CAPTURE truncated: `caplen < origlen`, meaning a snaplen cut the
/// frame short before sipnab ever saw it.
///
/// Deliberately NOT part of the undecodable tally, and deliberately not
/// [`TRUNCATED_FRAMES`], which counts a frame shorter than the header it
/// claims — a malformed frame. A snapped frame is not malformed and not an
/// error: it usually decodes perfectly, because a small snaplen keeps every
/// header and drops the payload, which is exactly what a signaling capture
/// wants. It is a FACT ABOUT THE CAPTURE, and the operator needs it because
/// the existing `--snaplen` warnings fire once per run and so cannot say how
/// MUCH of a capture arrived cut short. A run that decoded every packet and
/// truncated 94% of them is not a clean capture, and without this counter it
/// reported as one.
static SNAPPED_FRAMES: AtomicU64 = AtomicU64::new(0);
/// Of the undecodable frames, the ones the capture had cut short.
///
/// A frame counted here is in BOTH [`UNDECODABLE_FRAMES`] and
/// [`SNAPPED_FRAMES`], and this is what lets a summary tell the two apart: the
/// undecodable total alone cannot say which of its frames arrived whole, and
/// describing a frame the snaplen cut as one that "reached sipnab intact" is a
/// false statement about the capture.
static SNAPPED_UNDECODABLE_FRAMES: AtomicU64 = AtomicU64::new(0);
/// Frames a decoder rejected outright.
static DECODE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Why one frame produced no [`ParsedPacket`], with the number that names it.
///
/// The number is not decoration. "Unsupported link type" tells an operator
/// nothing; "unsupported link type 0" tells them the file is `DLT_NULL` and
/// `editcap -T ether` will convert it. "Not IP" tells them nothing; "EtherType
/// 0x8847" tells them the span port is mirroring MPLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UndecodableReason {
    /// The pcap link type has no decoder in sipnab. Carries the DLT number.
    UnsupportedLinkType(i32),
    /// The link layer decoded and named a payload that is not IP. Carries the
    /// EtherType when the link layer states one (`None` for link types that
    /// do not, such as `DLT_RAW`, or a frame too short to reach it).
    NotIp(Option<u16>),
    /// An IP header decoded but its payload is no transport sipnab handles.
    ///
    /// Carries the protocol number from the frame's **outermost** IP header,
    /// which is the number a filter or a decoder request is written against.
    /// For a tunnel whose inner packet is the one lacking a transport that is
    /// the tunnel's own protocol (4, 41, 47) rather than the inner one —
    /// still true, and still the layer to look at first. `None` when the
    /// frame's link type puts the IP header at no fixed offset.
    NoTransport(Option<u8>),
    /// The frame is shorter than a header it claims. A snaplen or a cut
    /// capture, not a parser gap.
    Truncated,
    /// A decoder rejected the bytes.
    DecodeError,
}

impl UndecodableReason {
    /// Stable identifier for this reason, for use as a metric label value.
    ///
    /// Carries the same number the [`Display`](std::fmt::Display) form does:
    /// a label that collapsed every DLT into `unsupported_link_type` would
    /// make the series unactionable in exactly the way the sentence would.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::UnsupportedLinkType(dlt) => format!("unsupported_link_type_{dlt}"),
            Self::NotIp(Some(et)) => format!("not_ip_ethertype_0x{et:04x}"),
            Self::NotIp(None) => "not_ip_ethertype_unrecorded".to_string(),
            Self::NoTransport(Some(p)) => format!("no_transport_ip_protocol_{p}"),
            Self::NoTransport(None) => "no_transport_ip_protocol_unrecorded".to_string(),
            Self::Truncated => "truncated_frame".to_string(),
            Self::DecodeError => "decode_error".to_string(),
        }
    }
}

impl std::fmt::Display for UndecodableReason {
    /// The operator-facing sentence, always carrying the number.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedLinkType(dlt) => write!(f, "unsupported link type {dlt}"),
            Self::NotIp(Some(et)) => write!(f, "not IP (EtherType 0x{et:04X})"),
            Self::NotIp(None) => write!(f, "not IP (EtherType not recorded)"),
            // ESP reaches this reason only after its payload failed every
            // NULL-encryption check, so the sentence says that rather than
            // leaving an operator to look up protocol 50.
            Self::NoTransport(Some(p)) if *p == IP_PROTO_ESP => {
                write!(f, "ESP not NULL-encrypted (IP protocol {p})")
            }
            Self::NoTransport(Some(p)) => write!(f, "no transport (IP protocol {p})"),
            Self::NoTransport(None) => write!(f, "no transport (IP protocol not recorded)"),
            Self::Truncated => write!(f, "truncated frame"),
            Self::DecodeError => write!(f, "decode error"),
        }
    }
}

/// Frames counted against one [`UndecodableReason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndecodableTally {
    /// Why those frames produced nothing.
    pub reason: UndecodableReason,
    /// How many frames.
    pub frames: u64,
}

/// How far forward sipnab searches for the TLS record sequence number of a
/// stream it has not yet decrypted.
///
/// A capture started against a connection that was already running joins the
/// record stream part-way through, and no TLS version puts the record number
/// on the wire. The AEAD tag makes searching for it safe, and this bounds the
/// search — so it is also the answer to "how far into an established
/// connection may a capture start and still be readable".
///
/// Lives here, beside [`TlsDecryptReport`], because the decryptor that spends
/// it and the message that quotes it to the operator must not drift apart.
pub const TLS_SEQ_LOCKON_WINDOW: u64 = 1 << 20;

// Sized from what it costs and what it buys, not from a round number that
// looked safe. Each trial is one AEAD tag verification -- roughly a
// microsecond -- and the search runs ONCE per direction per session, not per
// record, so the whole window is a one-off of about a second. It was 4096,
// which sounds generous and is about seven minutes of a trunk ticking over at
// ten records a second. A carrier that holds its TLS connection open for hours
// is far past that, and "restart the connection" is not a step an operator can
// take on live traffic: a persistent trunk stayed unreadable until the daemon
// was restarted, while a fresh-per-call carrier on the same host decrypted
// immediately. A million records is roughly a day at that rate.

/// What a run's TLS decryption actually achieved, as counts.
///
/// The sibling of [`UndecodableReport`], for the layer above the link: an
/// operator who supplies `--keylog` is told the keys loaded and then, if
/// nothing decrypts, told only that no SIP was found. Those two statements
/// are consistent with a capture that holds nothing and with a capture full
/// of SIP sipnab could not read, and the run renders them identically. These
/// counts are what let it tell the two apart.
///
/// Defined here rather than beside the decryptor so the reporting path
/// compiles in feature combinations built without `tls`, where every count is
/// simply zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsDecryptReport {
    /// Keylog entries loaded, whatever became of them.
    ///
    /// Separate from `sessions_with_keys` because the gap between the two is a
    /// failure of its own: a TLS 1.2 `CLIENT_RANDOM` line carries the master
    /// secret, and the server random and cipher suite that turn it into record
    /// keys are in the ServerHello. Keys can therefore arrive in full and still
    /// build no session, which has nothing to do with where they came from.
    pub keylog_entries: usize,
    /// Sessions built from the supplied key material, i.e. secrets sipnab
    /// holds and could derive record keys from.
    pub sessions_with_keys: usize,
    /// ApplicationData records offered to the decryptor.
    pub app_data_records: u64,
    /// ApplicationData records that were opened.
    pub decrypted_records: u64,
    /// Records recovered by a late replay: held because no key existed when
    /// they arrived, then opened once one did.
    pub late_recovered: u64,
    /// Records dropped from the hold before a key ever arrived, because the
    /// byte budget filled. Kept beside `late_recovered` because without it
    /// "we never had the keys" and "we had them and had already discarded the
    /// ciphertext" are the same silence.
    ///
    /// Reaches the operator through `late_hold_guidance`, which runs on
    /// successful runs as well as failed ones -- an eviction only happens on a
    /// capture that was otherwise working, so reporting it only when nothing
    /// decrypted would be reporting it never.
    pub late_evicted: u64,
    /// Records still held at the end of the run, i.e. keys that never came.
    pub late_still_held: u64,
    /// ClientHello messages the decryptor parsed out of the capture.
    ///
    /// With `server_hellos_seen` this is what separates "no handshake is in
    /// the capture" from "a handshake is in the capture and no key belongs to
    /// it". The two need different remedies, and `sessions_with_keys == 0`
    /// alone is the same in both.
    pub client_hellos_seen: u64,
    /// ServerHello messages the decryptor parsed out of the capture.
    pub server_hellos_seen: u64,
    /// Keylog entries whose client random is that of no ClientHello seen.
    ///
    /// `None` when the count is not known: the decryptor remembers the client
    /// random of at most [`MAX_REMEMBERED_CLIENT_HELLOS`] ClientHellos, and
    /// once it has dropped one it can no longer say that an entry matches
    /// none. A reader must not treat `None` as zero.
    pub keylog_unmatched_entries: Option<usize>,
    /// Key log entries dropped to stay within [`MAX_KEYLOG_ENTRIES`] before
    /// any session was derived from them.
    ///
    /// Entries whose session already existed are dropped first and are not
    /// counted: the session holds their keys.
    pub keylog_entries_dropped: u64,
    /// Most key log entries the decryptor held: [`MAX_KEYLOG_ENTRIES`], or
    /// the entry count of a larger key log read at startup, which is held
    /// whole. Zero when no decryptor made the report.
    pub keylog_entry_bound: usize,
    /// ServerHello messages dropped to stay within
    /// [`MAX_OBSERVED_HANDSHAKES`] before a key arrived for them.
    pub handshakes_dropped: u64,
    /// Sessions dropped to stay within [`MAX_TLS_SESSIONS`]. Records of those
    /// connections can no longer be opened.
    pub sessions_evicted: u64,
    /// ApplicationData record headers a run with no TLS key saw.
    ///
    /// A run with no `--keylog`, `--keylog-fd` or `--tls-key` installs no
    /// decryptor, so `app_data_records` stays zero whatever the capture
    /// holds. This count is what lets such a run say that it saw TLS records
    /// and read none, where it used to print the sentence of a capture with
    /// no SIP in it. A lower bound: only a header that begins a TCP segment,
    /// or follows a record that ends inside the same segment, is counted
    /// (see `capture::tls::application_data_headers`). Zero whenever a
    /// decryptor is installed.
    pub unkeyed_app_data_records: u64,
    /// Records of `app_data_records` that did not hold application data: the
    /// encrypted part of a TLS 1.3 handshake, session tickets and KeyUpdates.
    /// What is left after these and `decrypted_records` is unread.
    pub handshake_records: u64,
    /// The cipher suite sipnab does not decrypt that left the most records
    /// unread, by its code point. `None` when no unread record is under one.
    pub undecryptable_suite: Option<u16>,
    /// Connections that chose such a suite and left records unread.
    pub undecryptable_suite_connections: u64,
    /// The records those connections left unread.
    pub undecryptable_suite_records: u64,
}

/// ClientHello client randoms the TLS decryptor remembers for
/// [`TlsDecryptReport::keylog_unmatched_entries`].
///
/// A bound, because a ClientHello costs a peer one packet and an unbounded
/// set would let a peer grow the process. 65,536 randoms are 2 MiB of key
/// material plus the set's own overhead. Defined here, beside the report that
/// documents it, so the reporting path compiles without the `tls` feature.
pub const MAX_REMEMBERED_CLIENT_HELLOS: usize = 65_536;

/// Key log entries the TLS decryptor holds that arrived during the run.
///
/// A `--keylog-watch` producer and Decryption Secrets Blocks add keys for as
/// long as a run lasts. An entry is about 200 bytes, so this is about 13 MiB.
/// A key log file read at startup is held whole even when it is larger; the
/// bound then is that file's entry count. Entries whose session already exists
/// are dropped first and lose nothing, because the session holds the keys.
pub const MAX_KEYLOG_ENTRIES: usize = 65_536;

/// ServerHello messages the TLS decryptor keeps for TLS 1.2 key derivation.
///
/// One arrives per TLS connection. A ServerHello whose session exists is not
/// needed any more and is dropped at once; this bounds the rest, which are
/// handshakes no key has arrived for yet.
pub const MAX_OBSERVED_HANDSHAKES: usize = 4096;

/// TLS sessions the decryptor keeps at once.
///
/// Each record is tried against the sessions in turn, so the cost of every
/// record grows with this as well as the memory. When it is reached, the
/// sessions that opened a record longest ago are dropped.
pub const MAX_TLS_SESSIONS: usize = 16_384;

/// Total ciphertext the late-keylog hold may keep across every session at once.
///
/// Defined here rather than in [`decrypt`] because the operator-facing message
/// that quotes it lives outside the `tls` feature while the enforcement lives
/// inside it. One definition, both readers -- a message naming a bound the code
/// does not enforce is worse than no message.
pub const REWIND_BUDGET_BYTES: usize = 4 * 1024 * 1024;

/// Held records per TCP direction, so one noisy direction cannot starve the
/// others out of the shared byte budget.
pub const MAX_REWIND_PER_DIRECTION: usize = 16;

/// How far behind the newest packet a held record may be before it is retired.
pub const REWIND_MAX_AGE_SECS: i64 = 5;

impl TlsDecryptReport {
    /// ApplicationData records seen and not opened.
    ///
    /// Not a loss figure. A healthy TLS 1.3 capture always leaves several of
    /// these behind: EncryptedExtensions, Certificate, CertificateVerify and
    /// both Finished messages travel in ApplicationData framing but are sealed
    /// under the HANDSHAKE traffic secrets, which sipnab does not load because
    /// they carry no application data. Treating the difference as dropped SIP
    /// would report five phantom losses on every capture that includes a
    /// handshake. Use [`Self::read_nothing`] to judge a run.
    #[must_use]
    pub fn undecrypted_records(&self) -> u64 {
        self.app_data_records.saturating_sub(self.decrypted_records)
    }

    /// ApplicationData records that hold application data nobody read, with a
    /// key or without one.
    ///
    /// [`Self::undecrypted_records`] less the records that were handshake
    /// messages, so it is zero for a capture read in full.
    #[must_use]
    pub fn unread_records(&self) -> u64 {
        self.undecrypted_records()
            .saturating_sub(self.handshake_records)
            .saturating_add(self.unkeyed_app_data_records)
    }

    /// Whether this run saw TLS application data and opened none of it.
    ///
    /// The one unambiguous failure: any successful decrypt proves the keys,
    /// the sequence numbers and the session matching all work, whereas none at
    /// all means the run is holding ciphertext it can say nothing about.
    #[must_use]
    pub fn read_nothing(&self) -> bool {
        self.app_data_records > self.handshake_records && self.decrypted_records == 0
    }
}

/// The TLS decryption tallies, published where a SERVER can read them.
///
/// [`TlsDecryptReport`] is built from a [`decrypt::TlsDecryptor`] that the
/// batch run owns locally, which is why it reached the CLI's end-of-run summary
/// and nothing else. A live capture serving REST or MCP has that decryptor deep
/// inside the packet loop and no handle to it, so the one number that separates
/// "this network was quiet" from "sipnab is holding ciphertext it cannot open"
/// was unavailable to both servers for the entire run.
///
/// Published as process-global atomics rather than by threading a handle, which
/// is the pattern [`undecodable_frames`] and [`snapped_frames`] already
/// establish: a monotonic count anything can read with one relaxed load and no
/// lock. The decryptor bumps these alongside its own fields.
///
/// **Monotonic and process-wide.** A test that installs several decryptors sums
/// them; assert on a DELTA rather than a figure, the same way the media-creating
/// tally is tested.
mod tls_tally {
    use std::sync::atomic::AtomicU64;

    /// Keylog entries loaded, whatever became of them.
    pub(super) static KEYLOG_ENTRIES: AtomicU64 = AtomicU64::new(0);
    /// Sessions built from that key material.
    pub(super) static SESSIONS_WITH_KEYS: AtomicU64 = AtomicU64::new(0);
    /// ApplicationData records offered to a decryptor.
    pub(super) static APP_DATA_RECORDS: AtomicU64 = AtomicU64::new(0);
    /// ApplicationData records actually opened.
    pub(super) static DECRYPTED_RECORDS: AtomicU64 = AtomicU64::new(0);
    /// Records held for a missing key and opened once one arrived.
    pub(super) static LATE_RECOVERED: AtomicU64 = AtomicU64::new(0);
    /// Records dropped from the hold before any key arrived.
    pub(super) static LATE_EVICTED: AtomicU64 = AtomicU64::new(0);
    /// ApplicationData records offered to a decryptor that hold application
    /// data nobody read. Falls when a late key opens one.
    pub(super) static UNREAD_RECORDS: AtomicU64 = AtomicU64::new(0);
    /// ApplicationData record headers seen by a reader that holds no key.
    pub(super) static UNKEYED_RECORDS: AtomicU64 = AtomicU64::new(0);
    /// Whether a decryptor was ever installed in this process.
    ///
    /// The distinction that keeps every zero above honest. "No keys were
    /// supplied" and "keys were supplied and opened nothing" are opposite
    /// findings with opposite remedies, and both render as
    /// `decrypted_records: 0`.
    pub(super) static DECRYPTOR_INSTALLED: AtomicU64 = AtomicU64::new(0);
}

/// Record that a decryptor exists in this process.
///
/// Called when one is INSTALLED rather than when one is constructed: a
/// decryptor built to probe an embedded DSB block and then dropped because it
/// found no secrets never decrypted anything, and reporting it as installed
/// would turn "no keys were supplied" into "keys were supplied and failed".
pub fn note_tls_decryptor_installed(keylog_entries: usize, sessions_with_keys: usize) {
    tls_tally::DECRYPTOR_INSTALLED.store(1, Ordering::Relaxed);
    tls_tally::KEYLOG_ENTRIES.store(keylog_entries as u64, Ordering::Relaxed);
    tls_tally::SESSIONS_WITH_KEYS.store(sessions_with_keys as u64, Ordering::Relaxed);
}

/// Record that one ApplicationData record was offered to a decryptor.
///
/// Published as it happens rather than summed at the end, and that is the whole
/// point of the change: the end-of-run report reaches the CLI's summary, while
/// a live capture serving REST or MCP never gets there. A server asked "is
/// decryption working?" mid-run needs the answer now.
pub fn note_tls_record_offered() {
    tls_tally::APP_DATA_RECORDS.fetch_add(1, Ordering::Relaxed);
}

/// Record that the unread records of one TLS connection went from `before` to
/// `after`.
#[cfg(feature = "tls")]
fn note_tls_records_unread(before: u64, after: u64) {
    if after >= before {
        tls_tally::UNREAD_RECORDS.fetch_add(after - before, Ordering::Relaxed);
    } else {
        tls_tally::UNREAD_RECORDS.fetch_sub(before - after, Ordering::Relaxed);
    }
}

/// Record that `records` records opened too late for any report of this run.
#[cfg(all(feature = "tls", feature = "native"))]
pub(crate) fn note_tls_records_opened_too_late(records: u64) {
    tls_tally::UNREAD_RECORDS.fetch_add(records, Ordering::Relaxed);
}

/// Whether a packet can carry TLS records sipnab has not seen in the clear.
///
/// TLS runs over TCP. A HEP message is plaintext a proxy already decrypted,
/// whatever transport its sender named, and a message rebuilt from a stored
/// vCon is plaintext for the same reason: the container stored the decoded
/// message. One rule, for the decryptor and for the count below.
pub(crate) fn may_carry_tls(pp: &ParsedPacket) -> bool {
    pp.transport == parse::TransportProto::Tcp
        && !matches!(
            pp.input_origin,
            parse::InputOrigin::Hep | parse::InputOrigin::Vcon
        )
}

/// The TLS ApplicationData record headers in one packet, a lower bound: see
/// [`tls_header::application_data_headers`].
pub(crate) fn unkeyed_records_in(pp: &ParsedPacket) -> u64 {
    if may_carry_tls(pp) {
        tls_header::application_data_headers(&pp.payload)
    } else {
        0
    }
}

/// Count the TLS records in a packet that no decryptor will be offered.
///
/// Every reader that holds no key calls it with each packet it is about to
/// analyze, so a run in any mode can say that it saw encrypted records and
/// read none of them. A run with a decryptor counts there instead.
pub fn note_unkeyed_tls(pp: &ParsedPacket) {
    let records = unkeyed_records_in(pp);
    if records > 0 {
        tally(&tls_tally::UNKEYED_RECORDS, records);
    }
}

/// ApplicationData record headers this process saw with no TLS key.
#[must_use]
pub fn unkeyed_tls_records() -> u64 {
    tls_tally::UNKEYED_RECORDS.load(Ordering::Relaxed)
}

/// ApplicationData records this process saw that hold application data nobody
/// read, whether it had a TLS key or not.
#[must_use]
pub fn unread_tls_records() -> u64 {
    tls_tally::UNREAD_RECORDS
        .load(Ordering::Relaxed)
        .saturating_add(unkeyed_tls_records())
}

/// Record that one ApplicationData record was opened.
pub fn note_tls_record_decrypted() {
    tls_tally::DECRYPTED_RECORDS.fetch_add(1, Ordering::Relaxed);
}

/// Record that one held record was opened once its key arrived.
pub fn note_tls_record_late_recovered() {
    tls_tally::LATE_RECOVERED.fetch_add(1, Ordering::Relaxed);
}

/// Record that one held record was dropped before any key arrived.
///
/// Kept apart from [`note_tls_record_late_recovered`] because without it "we
/// never had the keys" and "we had them and had already discarded the
/// ciphertext" are the same silence.
pub fn note_tls_record_late_evicted() {
    tls_tally::LATE_EVICTED.fetch_add(1, Ordering::Relaxed);
}

/// The published TLS decryption state, readable from anywhere.
///
/// `None` when no decryptor was ever installed, which is a different answer
/// from a report of zeroes and must not be flattened into one: nothing was
/// supplied to decrypt WITH, so nothing failed.
#[must_use]
pub fn published_tls_decrypt() -> Option<TlsDecryptReport> {
    if tls_tally::DECRYPTOR_INSTALLED.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let app_data_records = tls_tally::APP_DATA_RECORDS.load(Ordering::Relaxed);
    let decrypted_records = tls_tally::DECRYPTED_RECORDS.load(Ordering::Relaxed);
    let unread_records = tls_tally::UNREAD_RECORDS.load(Ordering::Relaxed);
    Some(TlsDecryptReport {
        keylog_entries: tls_tally::KEYLOG_ENTRIES.load(Ordering::Relaxed) as usize,
        sessions_with_keys: tls_tally::SESSIONS_WITH_KEYS.load(Ordering::Relaxed) as usize,
        app_data_records,
        decrypted_records,
        handshake_records: app_data_records
            .saturating_sub(decrypted_records)
            .saturating_sub(unread_records),
        // End-of-run guidance only, like the handshake counts below.
        undecryptable_suite: None,
        undecryptable_suite_connections: 0,
        undecryptable_suite_records: 0,
        late_recovered: tls_tally::LATE_RECOVERED.load(Ordering::Relaxed),
        late_evicted: tls_tally::LATE_EVICTED.load(Ordering::Relaxed),
        // Never published: `late_still_held` is a point-in-time queue depth
        // rather than a monotonic count, and there is no note_* for it because
        // a running total of a queue describes no moment that ever existed.
        // Zero is the honest value for a reader outside the run.
        late_still_held: 0,
        // Never published either. The handshake counts and the match count
        // describe one decryptor's view at the end of a run, they feed the
        // end-of-run guidance only, and no JSON block carries them. `None`
        // says the match count is not known, which is true for a reader
        // outside the run.
        client_hellos_seen: 0,
        server_hellos_seen: 0,
        keylog_unmatched_entries: None,
        // The bound counts feed the end-of-run guidance only, like the
        // handshake counts above; a live run says each one in a warning the
        // first time it happens.
        keylog_entries_dropped: 0,
        keylog_entry_bound: 0,
        handshakes_dropped: 0,
        sessions_evicted: 0,
        // A decryptor is installed, so the run has a key source.
        unkeyed_app_data_records: 0,
    })
}

/// What this run could not decode at all.
///
/// The counts sipnab prints describe what it understood. This describes what
/// reached it and produced nothing — the difference between "there is no SIP
/// here" and "I could not read one single frame of this", which the output
/// otherwise renders identically. Report it beside any packet count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndecodableReport {
    /// Total frames that produced no parsed packet. Exact: counted apart from
    /// the per-reason tables so a table that overflowed cannot understate it.
    pub frames: u64,
    /// Per-reason breakdown, most frames first, ties by label so the report
    /// is deterministic.
    pub reasons: Vec<UndecodableTally>,
    /// Frames counted in `frames` whose specific number is NOT in `reasons`,
    /// because the capture carried more distinct numbers than
    /// [`UNDECODABLE_REASON_SLOTS`]. Reported rather than hidden: a breakdown
    /// that quietly failed to add up to the total would be the same class of
    /// confident-wrong-answer this whole tally exists to remove.
    pub reasons_dropped: u64,
}

impl UndecodableReport {
    /// The per-reason breakdown as one comma-separated line, most frames
    /// first: `"linktype 143 (49), ethertype 0x88a8 (3)"`.
    ///
    /// A method rather than a helper beside each caller, because three
    /// surfaces render this list — the batch NOT DECODED notice, the no-SIP
    /// guidance, and the `--analyze` finding — and three copies of the same
    /// `join` is three chances for them to describe one capture differently.
    #[must_use]
    pub fn reason_list(&self) -> String {
        self.reasons
            .iter()
            .map(|t| format!("{} ({})", t.reason, t.frames))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Frames this run could not decode, as one number.
///
/// The cheap read for a `/metrics` scrape: a single relaxed load, where
/// [`undecodable_report`] walks the reason tables.
///
/// # Returns
///
/// Monotonic count of frames that reached the parser and produced no parsed
/// packet, since the process started or the last [`reset_undecodable_frames`].
#[must_use]
pub fn undecodable_frames() -> u64 {
    UNDECODABLE_FRAMES.load(Ordering::Relaxed)
}

/// Frames a snaplen cut short before sipnab saw them (`caplen < origlen`).
///
/// # Returns
///
/// Monotonic count since the process started or the last
/// [`reset_undecodable_frames`].
#[must_use]
pub fn snapped_frames() -> u64 {
    SNAPPED_FRAMES.load(Ordering::Relaxed)
}

/// Frames that were cut short by the capture's snaplen AND produced no parsed
/// packet: the share of [`undecodable_frames`] that did not arrive intact.
///
/// # Returns
///
/// Monotonic count since the process started or the last
/// [`reset_undecodable_frames`]. Never more than either [`snapped_frames`] or
/// [`undecodable_frames`].
#[must_use]
pub fn snapped_undecodable_frames() -> u64 {
    SNAPPED_UNDECODABLE_FRAMES.load(Ordering::Relaxed)
}

/// Record that one frame arrived cut short by the capture's snaplen.
///
/// Private, and called from [`decode_captured_frame`] alone, so there is one
/// place a snapped frame is counted rather than one per reader — the shape
/// that left every reader but `--cores` counting nothing. The compare is on
/// the caller's hot path, so it is written as a branch the common case does
/// not pay for: an unsnapped capture performs one integer comparison per frame
/// and never touches the atomic. Only a capture that IS being truncated pays
/// the increment, and on that capture the information is worth more than the
/// relaxed add costs.
fn note_snapped_frame() {
    tally(&SNAPPED_FRAMES, 1);
}

/// The full undecodable breakdown for this run.
///
/// # Returns
///
/// An [`UndecodableReport`]; all zeroes and an empty breakdown when every
/// frame decoded.
#[must_use]
pub fn undecodable_report() -> UndecodableReport {
    let mut reasons = Vec::new();
    let mut dropped = 0u64;
    dropped += UNSUPPORTED_LINK_TYPE.collect(
        |k| UndecodableReason::UnsupportedLinkType(k as i32),
        &mut reasons,
    );
    dropped += NOT_IP.collect(
        |k| {
            UndecodableReason::NotIp(if k == TALLY_NO_NUMBER {
                None
            } else {
                Some(k as u16)
            })
        },
        &mut reasons,
    );
    dropped += NO_TRANSPORT.collect(
        |k| {
            UndecodableReason::NoTransport(if k == TALLY_NO_NUMBER {
                None
            } else {
                Some(k as u8)
            })
        },
        &mut reasons,
    );
    for (count, reason) in [
        (&TRUNCATED_FRAMES, UndecodableReason::Truncated),
        (&DECODE_ERRORS, UndecodableReason::DecodeError),
    ] {
        let frames = count.load(Ordering::Relaxed);
        if frames > 0 {
            reasons.push(UndecodableTally { reason, frames });
        }
    }
    // Busiest first; ties by label so two runs over the same capture print the
    // same order.
    reasons.sort_unstable_by(|a, b| {
        b.frames
            .cmp(&a.frames)
            .then_with(|| a.reason.label().cmp(&b.reason.label()))
    });
    UndecodableReport {
        frames: UNDECODABLE_FRAMES.load(Ordering::Relaxed),
        reasons,
        reasons_dropped: dropped,
    }
}

/// Clear the undecodable tally.
///
/// The counters are process-global, so a process that analyzes several
/// captures in sequence (and a test that asserts on exact counts) needs a way
/// back to zero — the same reason [`crate::pipeline::reset_portrange_skips`]
/// exists.
///
/// # Side effects
///
/// Zeroes the total, both scalar reasons, the two snapped counts, the
/// incomplete IP datagram count, the TLS records seen without a key, and every
/// slot of the three keyed tables.
pub fn reset_undecodable_frames() {
    UNDECODABLE_FRAMES.store(0, Ordering::Relaxed);
    SNAPPED_FRAMES.store(0, Ordering::Relaxed);
    SNAPPED_UNDECODABLE_FRAMES.store(0, Ordering::Relaxed);
    TRUNCATED_FRAMES.store(0, Ordering::Relaxed);
    DECODE_ERRORS.store(0, Ordering::Relaxed);
    reassembly::reset_incomplete_ip_datagrams();
    tls_tally::UNKEYED_RECORDS.store(0, Ordering::Relaxed);
    UNSUPPORTED_LINK_TYPE.reset();
    NOT_IP.reset();
    NO_TRANSPORT.reset();
}

/// The numbers the decoder had in hand when it gave up on a frame.
///
/// **Never re-derived from the frame's bytes.** `parse.rs` owns the one copy
/// of the link-layer walk on purpose — its own comment says "two would be two
/// places for an encapsulated packet's start offset to drift" — and a second
/// walk here would drift from it exactly on the encapsulations this feature
/// exists to explain, reporting a wrong EtherType with full confidence. So the
/// number travels OUT of the failure with the error rather than being
/// recovered from the bytes afterwards.
///
/// A field left `None` means "the decoder did not hand this number out", and
/// the reason then renders as *not recorded*. That is a true statement an
/// operator can act on ("sipnab could not read this frame, and cannot yet tell
/// you which EtherType"); a number produced by a stale second walk would not
/// be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameFacts {
    /// EtherType the link layer named for the payload, when the decoder
    /// reached it.
    pub ethertype: Option<u16>,
    /// Protocol number of the innermost IP header the decoder reached.
    pub ip_protocol: Option<u8>,
    /// Whether the capture cut the frame short ([`Packet::is_snapped`]).
    ///
    /// Not a number the decoder found, and not re-derived from the bytes: it
    /// comes from the capture record's own two lengths, which is the one
    /// source that knows it. It decides whether a frame that failed to decode
    /// failed because of what the capture kept.
    pub snapped: bool,
}

impl FrameFacts {
    /// Nothing was handed out: every reason that needs a number renders as
    /// *not recorded*, and the frame is taken to be whole.
    pub const UNRECORDED: Self = Self {
        ethertype: None,
        ip_protocol: None,
        snapped: false,
    };
}

/// Why this error means the frame produced nothing, or `None` when the frame
/// was in fact understood.
///
/// The only `None` is [`CaptureError::Icmp`]: `parse_packet` has already
/// recorded that frame's quote as dialog evidence by the time it returns the
/// error, so the frame was read — it simply is not a `ParsedPacket`.
///
/// Matched exhaustively on purpose. A variant added later must be classified
/// deliberately, not swept into "decode error" by a wildcard.
///
/// # Arguments
///
/// * `err` — what the decoder said.
/// * `facts` — the numbers the decoder had in hand. Pure input: this function
///   never looks at frame bytes.
fn classify_undecodable(err: &CaptureError, facts: FrameFacts) -> Option<UndecodableReason> {
    Some(match err {
        CaptureError::UnsupportedLinkType(dlt) => UndecodableReason::UnsupportedLinkType(*dlt),
        // `NoIpPayload` joins `NotIp` rather than `Truncated`: genuine
        // truncation states its `need`/`got` and arrives as `TooShort`, and
        // filing this with it would send an operator to raise a snaplen that
        // was never the problem.
        CaptureError::NotIp { ethertype, .. } => {
            UndecodableReason::NotIp(ethertype.or(facts.ethertype))
        }
        CaptureError::NoIpPayload { .. } => UndecodableReason::NotIp(facts.ethertype),
        // A GRE inner protocol IS an EtherType, and the error carries it, so
        // this reason is fully named without any help from `facts`.
        CaptureError::UnsupportedGreProtocol(p) => UndecodableReason::NotIp(Some(*p)),
        CaptureError::NoTransport => UndecodableReason::NoTransport(facts.ip_protocol),
        // The pre-parsed (HEP) path states the protocol in the error itself.
        CaptureError::UnsupportedIpProtocol(p) => UndecodableReason::NoTransport(Some(*p)),
        CaptureError::TooShort { .. } => UndecodableReason::Truncated,
        // A frame the capture cut short fails the slicer's length check: its
        // IP header promises bytes that were never kept. That is truncation,
        // and "decode error" would send the operator hunting for a frame
        // format sipnab cannot read when the remedy is `--snaplen`. Only this
        // arm consults the snap. Every other reason names something no amount
        // of kept bytes changes (a link type, an EtherType, a protocol, an
        // encapsulation too deep), and blaming the snaplen for it would hide
        // the number that names the real cause.
        CaptureError::PacketDecode { .. } if facts.snapped => UndecodableReason::Truncated,
        CaptureError::PacketDecode { .. } | CaptureError::EncapTooDeep { .. } => {
            UndecodableReason::DecodeError
        }
        CaptureError::Icmp => return None,
        // File-format errors are raised by the reader before any frame exists,
        // so they do not reach this site today. Classified rather than ignored
        // so that if one ever does it is counted instead of vanishing.
        CaptureError::NetMonFormat
        | CaptureError::UnknownFormat { .. }
        | CaptureError::GzipData
        | CaptureError::GzipDecode { .. }
        | CaptureError::GzipTooLarge { .. } => UndecodableReason::DecodeError,
    })
}

/// Count one frame the parser could not turn into a [`ParsedPacket`].
///
/// # Arguments
///
/// * `err` — what the parser said.
/// * `facts` — the numbers the parser had in hand; [`FrameFacts::UNRECORDED`]
///   when it handed none out.
///
/// # Side effects
///
/// Bumps the process-global total, the tally for the classified reason, and —
/// for a frame the capture cut short — the snapped share of the total. No
/// allocation and no lock: this runs once per undecodable frame, which on a
/// capture sipnab cannot read is once per frame.
pub fn record_undecodable(err: &CaptureError, facts: FrameFacts) {
    if !tallying() {
        return;
    }
    let Some(reason) = classify_undecodable(err, facts) else {
        return;
    };
    UNDECODABLE_FRAMES.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    test_ledger::record(&UNDECODABLE_FRAMES, 1);
    if facts.snapped {
        SNAPPED_UNDECODABLE_FRAMES.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        test_ledger::record(&SNAPPED_UNDECODABLE_FRAMES, 1);
    }
    match reason {
        UndecodableReason::UnsupportedLinkType(dlt) => {
            UNSUPPORTED_LINK_TYPE.bump(i64::from(dlt));
        }
        UndecodableReason::NotIp(et) => {
            NOT_IP.bump(et.map_or(TALLY_NO_NUMBER, i64::from));
        }
        UndecodableReason::NoTransport(p) => {
            NO_TRANSPORT.bump(p.map_or(TALLY_NO_NUMBER, i64::from));
        }
        UndecodableReason::Truncated => {
            TRUNCATED_FRAMES.fetch_add(1, Ordering::Relaxed);
        }
        UndecodableReason::DecodeError => {
            DECODE_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Decode one frame READ FROM A CAPTURE, and account for it in the run's
/// capture tallies.
///
/// The one place a captured frame is counted. Every reader reaches it — the
/// default and `--cores` file readers, the merged-pcapng reader, live capture
/// and HEP (all through [`PacketProcessor::process`]), the replay reader behind
/// `open_capture` and the compare routes, the TUI's file open, the uprobe
/// ingest and the browser analyzer — so a reader added later cannot forget to
/// report a snapped or undecodable frame, and no reader can count one twice.
/// Counting at packet construction was tried and failed on both counts: only
/// the `--cores` reader built its packets through the counting constructor,
/// and that reader builds on one thread and decodes on another.
///
/// Not for re-decoding a frame something already holds (the MCP provenance
/// and relay resolvers): that frame was counted when it was read, and
/// [`parse::parse_packet`] is the uncounted decode for it.
///
/// # Arguments
///
/// * `packet` — one frame as a capture recorded it, `caplen`/`origlen` intact.
///
/// # Returns
///
/// The parsed packet, or the decoder's error when the frame produced none.
///
/// # Errors
///
/// Whatever [`parse::parse_packet`] returns; the failure is already counted by
/// [`record_undecodable`] when this returns.
///
/// # Side effects
///
/// Bumps the snapped counter when the frame was cut short, whether or not it
/// decodes, and the undecodable tally when it does not decode.
pub fn decode_captured_frame(packet: &Packet) -> Result<ParsedPacket, CaptureError> {
    decode_frame_with(packet, parse_packet)
}

/// [`decode_captured_frame`] with the parser passed in, so a test can hand it
/// one that panics: no real frame is known to make the decoder panic.
fn decode_frame_with(
    packet: &Packet,
    parse: impl FnOnce(&Packet) -> Result<ParsedPacket, CaptureError>,
) -> Result<ParsedPacket, CaptureError> {
    let snapped = packet.is_snapped();
    if snapped {
        note_snapped_frame();
    }
    contained_parse("captured frame", || parse(packet)).inspect_err(|e| {
        record_undecodable(
            e,
            FrameFacts {
                snapped,
                ..FrameFacts::UNRECORDED
            },
        );
    })
}

/// Run a parser of untrusted bytes so a panic inside it, from sipnab or a
/// dependency, becomes a decode error for that one unit instead of ending
/// the process. The panic is counted by
/// [`crate::crash::contained_panics`]. Builds without the crash module (the
/// WASM build) cannot catch a panic and call the parser directly.
fn contained_parse<T>(
    what: &'static str,
    parse: impl FnOnce() -> Result<T, CaptureError>,
) -> Result<T, CaptureError> {
    contained(what, parse).unwrap_or_else(|message| {
        Err(CaptureError::PacketDecode {
            what,
            source: format!("the decoder panicked: {message}").into(),
        })
    })
}

/// Run `parse` over untrusted bytes, and the panic's message when it panicked
///: the one place the capture readers call
/// [`crate::crash::contain`], so each wraps its unit the same way and
/// `tests/contained_entry_points_test.rs` can name them. Builds without the
/// crash module (the WASM build) cannot catch a panic and call `parse`
/// directly.
pub(crate) fn contained<T>(what: &'static str, parse: impl FnOnce() -> T) -> Result<T, String> {
    #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
    {
        crate::crash::contain(what, parse).map_err(|c| c.message)
    }
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "native")))]
    {
        let _ = what;
        Ok(parse())
    }
}

/// IP protocol number of ESP ([RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html)).
const IP_PROTO_ESP: u8 = 50;

/// Output of [`PacketProcessor::process`]: the parsed packets ready from one
/// input packet. Inline-sized for one element — the dominant case (UDP, a
/// single-frame TCP message, one reassembled fragment) allocates nothing;
/// only a multi-message TCP segment spills to the heap.
pub type ParsedPackets = SmallVec<[ParsedPacket; 1]>;
#[cfg(feature = "native")]
pub use writer::{PcapExportMode, PcapWriter, PcapWriterOptions};

use parse::parse_packet;
use reassembly::{FragmentReassembler, TcpReassembler};

/// Stateful packet processing pipeline.
///
/// Combines header parsing, IP fragment reassembly, and TCP segment
/// reassembly into a single processing step. Feed raw [`Packet`]s in and
/// get back zero or more [`ParsedPacket`]s ready for upper-layer parsing.
pub struct PacketProcessor {
    /// IPv4/IPv6 fragment reassembler (bounded, oldest-out eviction).
    fragment_reassembler: FragmentReassembler,
    /// TCP stream reassembler that reorders segments before SIP framing.
    tcp_reassembler: TcpReassembler,
    /// Per-direction leftover bytes of an incomplete trailing SIP message held
    /// across TCP flushes (SNB-0008). Keyed by (src, dst); bounded by
    /// `max_sessions`. Map order is update recency (every touch `shift_remove`s
    /// and re-inserts), so index 0 is always the least-recently-updated entry.
    tcp_sip_leftover: indexmap::IndexMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        Vec<u8>,
        ahash::RandomState,
    >,
    /// Per-direction rest of a SIP message dropped for passing the
    /// reassembly ceiling, still to be skipped. Keyed and bounded as
    /// `tcp_sip_leftover` is.
    tcp_sip_discard: indexmap::IndexMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        Discard,
        ahash::RandomState,
    >,
    /// Cap on tracked `tcp_sip_leftover` sessions; when full, the
    /// least-recently-updated entry is evicted to keep memory bounded.
    max_sessions: usize,
    /// Cross-packet SCTP DATA fragment reassembler ([RFC 4960 section 3.3.1](https://www.rfc-editor.org/rfc/rfc4960.html#section-3.3.1)): buffers a
    /// SIP message split across B/middle/E DATA chunks until the E fragment
    /// arrives. Bounded, least-recently-updated eviction.
    sctp_reassembler: parse::SctpReassembler,
    /// When `false` (`--no-reassembly`), IP fragments and TCP segments pass
    /// through as individual packets instead of being reassembled/reframed.
    reassembly: bool,
    /// When `Some(n)` (`-S`/`--limitlen`), each emitted packet's payload is
    /// truncated to `n` bytes before upper-layer parsing — the snap-length
    /// "look at only the first N bytes" cap, independent of the capture snaplen.
    parse_limit: Option<usize>,
    /// TCP stream directions that resumed behind a hole the capture never
    /// held, since [`PacketProcessor::take_resynced_streams`] last asked.
    /// A layer above that holds a partial unit for such a direction (the tail
    /// of a TLS record) reads this to drop it. Bounded by
    /// [`MAX_RESYNCED_STREAMS`].
    resynced_streams: Vec<(std::net::SocketAddr, std::net::SocketAddr)>,
}

/// Whether a TCP payload opens a unit that a stream blocked by a hole may
/// resume at (see [`TcpReassembler::with_resync`]): a SIP message, or, in a
/// build with the `tls` feature, a TLS record.
///
/// A stream used to resume at a SIP message only. A TLS stream with a hole
/// then held every record behind it to the end of the run: none reached the
/// decryptor, none was counted, and the run ended with "No SIP traffic
/// found." over a capture whose records its key log could open.
fn opens_stream_unit(data: &[u8]) -> bool {
    if crate::sip::parser::starts_sip_message(data) {
        return true;
    }
    #[cfg(feature = "tls")]
    {
        tls::opens_record(data)
    }
    #[cfg(not(feature = "tls"))]
    {
        false
    }
}

/// How many resumed directions [`PacketProcessor`] remembers between two
/// calls of [`PacketProcessor::take_resynced_streams`]. A caller that never
/// asks (a library user with no TLS layer) pays this much and no more; the
/// oldest entry is dropped first.
const MAX_RESYNCED_STREAMS: usize = 1024;

/// Default reassembly session cap (matches the reassemblers' default).
const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// Upper bound on a single held partial SIP message (bytes). A larger remainder
/// is flushed rather than buffered, so a peer can't pin memory with an
/// unterminated message.
///
/// DERIVED from the reassembly ceiling rather than stated beside it. The two
/// used to be separate spellings of 65 536 that happened to agree, and they
/// bound the same message from opposite ends: a peer that sends its large
/// message with `PSH` on every segment never fills the reassembler's buffer at
/// all — each push flushes — so the partial is held HERE while the rest
/// arrives. Raising only the reassembly ceiling would leave that message
/// chopped at 64 KiB anyway, which from the outside looks exactly like a
/// setting that does nothing.
fn max_tcp_leftover() -> usize {
    reassembly::max_tcp_buffer()
}

/// Whether `parsed` is an IPv4 or IPv6 fragment: More Fragments set, or a
/// non-zero offset.
fn is_fragment(parsed: &ParsedPacket) -> bool {
    parsed.fragment_offset.is_some_and(|off| off > 0) || parsed.more_fragments
}

/// Whether reassembly hands `parsed` on exactly as it arrived, holding and
/// changing nothing. The one rule [`PacketProcessor::process`] and
/// [`PacketProcessor::process_whole`] both apply.
///
/// * Reassembly disabled (`--no-reassembly`): every packet stands alone. IP
///   fragments and TCP segments are neither reassembled nor reframed.
/// * A uprobe read is a complete application write, not a segment of a byte
///   stream. It is reported as TCP because that is what the TLS session runs
///   over, but it never traversed a sequence space: it was taken where the
///   application handed the bytes to its TLS library, in one call, with the
///   message boundary the application chose. Feeding it to the TCP
///   reassembler is what silence looked like before this: the reassembler
///   orders segments by sequence number, a uprobe packet carries
///   `tcp_seq: None`, and every message was held for neighbors that would
///   never arrive. Both uprobe backends captured packets and produced zero SIP
///   messages.
/// * A HEP message is the same shape for the same reason (issue #301). The
///   sender's tracer hands its HEP module one whole SIP message it has already
///   parsed out of its connection, and HEP carries no sequence number or
///   flags. The reassembler returns nothing without both, so every message a
///   HEP sender marked TCP (IP protocol 6) vanished without even counting as
///   undecodable.
/// * A message rebuilt from a stored vCon is whole by construction: the
///   container stored it as one message.
/// * A UDP datagram that is not a fragment is ready as it is.
fn passes_through(parsed: &ParsedPacket, reassembly: bool) -> bool {
    !reassembly
        || matches!(
            parsed.input_origin,
            parse::InputOrigin::Uprobe | parse::InputOrigin::Hep | parse::InputOrigin::Vcon
        )
        || (parsed.transport == parse::TransportProto::Udp && !is_fragment(parsed))
}

impl PacketProcessor {
    /// Create a new packet processor with default reassembly limits.
    pub fn new() -> Self {
        Self {
            fragment_reassembler: FragmentReassembler::new(),
            tcp_reassembler: TcpReassembler::new().with_resync(opens_stream_unit),
            tcp_sip_leftover: indexmap::IndexMap::default(),
            tcp_sip_discard: indexmap::IndexMap::default(),
            max_sessions: DEFAULT_MAX_SESSIONS,
            sctp_reassembler: parse::SctpReassembler::new(),
            reassembly: true,
            parse_limit: None,
            resynced_streams: Vec::new(),
        }
    }

    /// The TCP stream directions, as `(source, destination)`, that resumed
    /// behind a hole since the last call, oldest first. The list is emptied.
    ///
    /// Call it after [`Self::process`] and after [`Self::finish`], before
    /// reading the packets either returned: a partial unit held above this
    /// layer for such a direction lost its continuation in the hole.
    pub fn take_resynced_streams(&mut self) -> Vec<(std::net::SocketAddr, std::net::SocketAddr)> {
        std::mem::take(&mut self.resynced_streams)
    }

    /// Builder: enable or disable IP-fragment / TCP-segment reassembly
    /// (`--no-reassembly` sets this `false`). Default `true`.
    #[must_use]
    pub fn with_reassembly(mut self, on: bool) -> Self {
        self.reassembly = on;
        self
    }

    /// Builder: cap the bytes of each emitted packet handed to the parser
    /// (`-S`/`--limitlen`). Default `None` (no cap).
    #[must_use]
    pub fn with_parse_limit(mut self, limit: Option<usize>) -> Self {
        self.parse_limit = limit;
        self
    }

    /// Create a new packet processor with a custom maximum reassembly session count.
    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            fragment_reassembler: FragmentReassembler::with_limits(
                max_sessions,
                reassembly::reassembly_ttl(),
            ),
            tcp_reassembler: TcpReassembler::with_limits(
                max_sessions,
                reassembly::reassembly_ttl(),
            )
            .with_resync(opens_stream_unit),
            tcp_sip_leftover: indexmap::IndexMap::default(),
            tcp_sip_discard: indexmap::IndexMap::default(),
            max_sessions,
            sctp_reassembler: parse::SctpReassembler::with_max_streams(max_sessions),
            reassembly: true,
            parse_limit: None,
            resynced_streams: Vec::new(),
        }
    }

    /// Process a raw captured packet through the parsing and reassembly pipeline.
    ///
    /// Returns zero or more [`ParsedPacket`]s:
    /// - **Zero:** packet is non-IP, a buffered fragment, or a buffered TCP segment.
    /// - **One:** typical UDP packet or a completed fragment/TCP flush.
    /// - **Multiple:** TCP reassembly may flush several accumulated segments.
    ///
    /// Applies the `-S`/`--limitlen` parse cap to every emitted packet.
    ///
    /// # Arguments
    ///
    /// * `packet` - the raw captured packet (link-layer frame plus metadata).
    ///
    /// # Side effects
    ///
    /// Mutates the fragment/TCP reassembler state and the held-partial map
    /// via `process_inner`, and bumps the process-wide captured-packet
    /// counter read by [`captured_packets`] (and so by every `/metrics`
    /// scrape). Counted before parsing: an unparseable frame was still
    /// captured.
    pub fn process(&mut self, packet: &Packet) -> ParsedPackets {
        tally(&CAPTURED_PACKETS, 1);
        let mut out = self.process_inner(packet);
        self.limit(&mut out);
        out
    }

    /// [`Self::process`] for a packet that reassembly passes through
    /// unchanged, without touching this processor: `None` for one that
    /// reassembly would hold or rebuild.
    ///
    /// For the `--cores` dispatcher's copies (see `crate::parallel`): every
    /// worker that reads a copy of such a packet reads the same thing, so one
    /// read serves them all. The frame is decoded here and, when the answer
    /// is `None`, decoded again by the `process` call that must follow; that
    /// is paid only by a packet the transport peek took for a whole datagram
    /// and the decoder did not. Counts nothing [`Self::process`] does not:
    /// an undecodable frame is recorded, and the captured-packet counter is
    /// not moved, because the caller reads copies inside [`untallied`].
    ///
    /// Compiled where `crate::parallel` is, its one caller.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
    pub(crate) fn process_whole(&self, packet: &Packet) -> Option<ParsedPackets> {
        let parsed = match decode_captured_frame(packet) {
            Ok(parsed) => parsed,
            // `process` returns nothing for it and keeps no state.
            Err(_) => return Some(SmallVec::new()),
        };
        if !passes_through(&parsed, self.reassembly) {
            return None;
        }
        let mut out: ParsedPackets = smallvec![parsed];
        self.limit(&mut out);
        Some(out)
    }

    /// Apply the `-S`/`--limitlen` parse cap to every packet in `out`.
    fn limit(&self, out: &mut ParsedPackets) {
        if let Some(limit) = self.parse_limit {
            for p in out.iter_mut() {
                if p.payload.len() > limit {
                    p.payload = p.payload.slice(..limit);
                }
            }
        }
    }

    /// Core dispatch behind `process`: parse the packet, then route it through
    /// IP-fragment reassembly, TCP reassembly plus SIP framing, or (for UDP and
    /// other transports) pass it through directly.
    ///
    /// # Arguments
    ///
    /// * `packet` - the raw captured packet to parse and reassemble.
    ///
    /// # Returns
    ///
    /// Zero or more parsed packets, before the `-S`/`--limitlen` cap is
    /// applied (that happens in `process`). Empty when the packet is
    /// unparseable, a buffered IP fragment, or a buffered TCP segment.
    ///
    /// # Side effects
    ///
    /// Mutates both reassemblers and the `tcp_sip_leftover` map (inserting,
    /// removing, and — at the `max_sessions` cap — evicting the
    /// least-recently-updated held partial); counts every snapped frame and
    /// every unparseable one through [`decode_captured_frame`], and logs an
    /// unparseable one at debug level.
    fn process_inner(&mut self, packet: &Packet) -> ParsedPackets {
        let parsed = match decode_captured_frame(packet) {
            Ok(p) => p,
            Err(e) => {
                // The one place a frame can vanish. Counted (inside
                // `decode_captured_frame`) before the log, because `debug!` is
                // off by default and used to be the only trace a frame left —
                // which is how a capture sipnab decoded 0% of reported the same
                // totals as a clean read.
                //
                // The EtherType or IP protocol travels in the error. Re-walking
                // `packet` here to recover them is the one thing this must not
                // do — see [`FrameFacts`].
                tracing::debug!("Skipping unparseable packet: {e}");
                return SmallVec::new();
            }
        };

        // Whole as it is: see `passes_through`.
        if passes_through(&parsed, self.reassembly) {
            return smallvec![parsed];
        }

        // Check if this is an IP fragment that needs reassembly
        if is_fragment(&parsed) {
            return match self.fragment_reassembler.insert(&parsed) {
                Some(mut reassembled) => {
                    // The reassembled buffer is the full IP payload (transport
                    // header + data). Re-parse the transport header so the ports
                    // and offset are recovered — the fragments themselves carried
                    // no usable transport header, so without this the payload
                    // still begins with the UDP/TCP header and SIP parsing fails.
                    let mut completed = parsed;
                    // A fragmented ESP datagram: read the segment inside it by
                    // the same test the whole-frame parse applies, or count it
                    // as unreadable ESP. Reassembly is the only place a
                    // fragmented one can be judged -- no single fragment holds
                    // both the header and the trailer.
                    if completed.ip_protocol == IP_PROTO_ESP {
                        match parse::esp_null_payload(
                            completed.src_addr,
                            completed.dst_addr,
                            &reassembled,
                        ) {
                            Some((next, segment)) => {
                                reassembled = segment.to_vec();
                                completed.ip_protocol = next;
                            }
                            None => {
                                record_undecodable(
                                    &CaptureError::UnsupportedIpProtocol(IP_PROTO_ESP),
                                    FrameFacts::UNRECORDED,
                                );
                                return SmallVec::new();
                            }
                        }
                    }
                    if let Some((sp, dp, tp, data)) =
                        parse::reparse_transport(completed.ip_protocol, &reassembled)
                    {
                        completed.src_port = sp;
                        completed.dst_port = dp;
                        completed.transport = tp;
                        if tp == parse::TransportProto::Sctp {
                            // The same SCTP path as a packet that arrived
                            // whole: a complete DATA chunk is the message; a
                            // DATA fragment goes to the SCTP reassembler.
                            let sctp = bytes::Bytes::from(reassembled);
                            completed.payload = sctp.slice(data);
                            completed.fragment_offset = Some(0);
                            completed.more_fragments = false;
                            if completed.payload.is_empty()
                                && let Some(frag) = parse::sctp_fragment_in(&sctp)
                            {
                                return self.sctp_fragment(completed, &frag);
                            }
                            return smallvec![completed];
                        }
                        completed.payload = bytes::Bytes::copy_from_slice(&reassembled[data]);
                        if tp == parse::TransportProto::Tcp {
                            // The reassembled datagram is one TCP segment of an
                            // ongoing stream, not a complete unit: recover its
                            // seq/flags (reparse validated >= 20 header bytes)
                            // and feed it through the TCP reassembler + SIP
                            // framer so a message spanning this segment and
                            // its neighbors still completes.
                            completed.tcp_seq = Some(u32::from_be_bytes([
                                reassembled[4],
                                reassembled[5],
                                reassembled[6],
                                reassembled[7],
                            ]));
                            let f = reassembled[13];
                            completed.tcp_flags = Some(parse::TcpFlags {
                                syn: f & 0x02 != 0,
                                ack: f & 0x10 != 0,
                                fin: f & 0x01 != 0,
                                rst: f & 0x04 != 0,
                                psh: f & 0x08 != 0,
                            });
                            completed.fragment_offset = Some(0);
                            completed.more_fragments = false;
                            return self.process_tcp(&completed);
                        }
                    } else {
                        completed.payload = reassembled.into();
                    }
                    completed.fragment_offset = Some(0);
                    completed.more_fragments = false;
                    smallvec![completed]
                }
                None => SmallVec::new(),
            };
        }

        // TCP: feed into reassembler, then frame the reassembled byte stream
        // into individual SIP messages (SNB-0008 — one segment can carry many).
        if parsed.transport == parse::TransportProto::Tcp {
            return self.process_tcp(&parsed);
        }

        // SCTP: `parse_packet` already emits the SIP payload of a single-packet
        // complete (B+E) DATA chunk. An empty SCTP payload may instead be a DATA
        // fragment of a message split across packets (RFC 4960 §3.3.1) — recover
        // the fragment and feed it to the reassembler; the whole message emerges
        // on the E fragment. Non-DATA / malformed SCTP falls through unchanged.
        if parsed.transport == parse::TransportProto::Sctp
            && parsed.payload.is_empty()
            && let Some(frag) = parse::parse_sctp_fragment(packet)
        {
            return self.sctp_fragment(parsed, &frag);
        }

        // UDP (and other non-TCP, non-fragment): ready immediately
        smallvec![parsed]
    }

    /// Record that the `(src, dst)` direction resumed behind a hole, for
    /// [`Self::take_resynced_streams`]. At [`MAX_RESYNCED_STREAMS`] entries
    /// the oldest is dropped.
    fn remember_resynced(&mut self, src: std::net::SocketAddr, dst: std::net::SocketAddr) {
        if self.resynced_streams.len() >= MAX_RESYNCED_STREAMS {
            self.resynced_streams.remove(0);
        }
        self.resynced_streams.push((src, dst));
    }

    /// SCTP arm of `process_inner`: feed one DATA fragment of `parsed` (a
    /// packet that arrived whole, or an IP-reassembled datagram) to the SCTP
    /// reassembler, and emit the message on the fragment that completes it.
    fn sctp_fragment(&mut self, parsed: ParsedPacket, frag: &parse::SctpFragment) -> ParsedPackets {
        let src = std::net::SocketAddr::new(parsed.src_addr, frag.src_port);
        let dst = std::net::SocketAddr::new(parsed.dst_addr, frag.dst_port);
        match self.sctp_reassembler.insert(src, dst, frag) {
            Some(payload) => {
                let mut completed = parsed;
                completed.src_port = frag.src_port;
                completed.dst_port = frag.dst_port;
                completed.payload = payload;
                smallvec![completed]
            }
            // A buffered fragment (or a fail-closed drop) emits nothing yet.
            None => SmallVec::new(),
        }
    }

    /// TCP arm of `process_inner`: feed the segment (fresh from capture or an
    /// IP-reassembled datagram with recovered seq/flags) into the TCP
    /// reassembler, then frame the flushed byte stream into individual SIP
    /// messages, holding/prepending per-direction partials (SNB-0008).
    fn process_tcp(&mut self, parsed: &ParsedPacket) -> ParsedPackets {
        let flushed = self.tcp_reassembler.insert(parsed);
        let src = std::net::SocketAddr::new(parsed.src_addr, parsed.src_port);
        let dst = std::net::SocketAddr::new(parsed.dst_addr, parsed.dst_port);
        let key = (src, dst);
        // `false` here means the connection ended on this packet (FIN/RST):
        // a held partial will never complete, so flush it as a truncated tail.
        let stream_open = self.tcp_reassembler.contains(src, dst);

        if flushed.is_empty() {
            // Connection ended (FIN/RST) with a partial message still held:
            // surface it as a truncated tail so it is flagged malformed
            // downstream rather than silently dropped.
            if !stream_open
                && let Some(rem) = self.tcp_sip_leftover.shift_remove(&key)
                && !rem.is_empty()
            {
                let mut p = parsed.clone();
                p.payload = bytes::Bytes::from(rem);
                return smallvec![p];
            }
            if !stream_open {
                self.tcp_sip_discard.shift_remove(&key);
            }
            return SmallVec::new();
        }

        // A hole the capture never held was skipped: the partial message held
        // for this direction lost its continuation and can never complete, so
        // it must not be glued onto the message the stream resumed at. The
        // stream resumed at a message, so a pending discard ends too.
        if self.tcp_reassembler.take_resync(src, dst) {
            self.tcp_sip_leftover.shift_remove(&key);
            self.tcp_sip_discard.shift_remove(&key);
            self.remember_resynced(src, dst);
        }

        // Prepend any partial message held from a previous flush.
        let mut buf = self.tcp_sip_leftover.shift_remove(&key).unwrap_or_default();
        for chunk in &flushed {
            buf.extend_from_slice(chunk);
        }

        // The rest of a message dropped for passing the ceiling is skipped,
        // so its body is not read as the next message.
        if let Some(state) = self.tcp_sip_discard.shift_remove(&key) {
            let (skip, pending) = apply_discard(state, &buf);
            if let Some(d) = pending.filter(|_| stream_open) {
                self.remember_discard(key, d);
            }
            buf.drain(..skip);
            if buf.is_empty() {
                return SmallVec::new();
            }
        }

        // Only SIP-over-TCP is Content-Length framed. TLS, WebSocket, and any
        // other binary TCP payload must pass through whole (downstream
        // try_tls_decrypt / websocket unwrap handle them) — framing them as
        // SIP would swallow them.
        if !crate::sip::is_sip_message(&buf) {
            let mut p = parsed.clone();
            p.payload = bytes::Bytes::from(buf);
            return smallvec![p];
        }

        let (ranges, consumed) = frame_tcp_sip(&buf);

        // A held partial must be an owned, growable Vec (the next flush is
        // appended to it), so copy just the tail out — before `buf` is frozen
        // into `Bytes` below. This is the same single tail copy as before.
        let partial_over = consumed < buf.len() && sip_message_over_ceiling(buf.len() - consumed);
        let held_tail = (consumed < buf.len() && stream_open && !partial_over)
            .then(|| buf[consumed..].to_vec());
        if partial_over {
            // D17: a message past the ceiling is dropped, not cut. The part
            // held goes now, and the rest of it is skipped as it arrives.
            note_sip_oversize(src, dst);
            if stream_open {
                let d = discard_after_oversize(&buf[consumed..]);
                self.remember_discard(key, d);
            }
        }

        // Freeze the stream buffer once: every framed message (and an
        // end-of-stream tail) becomes a zero-copy view into this single
        // allocation, instead of one fresh copy per message. The payloads
        // share the allocation, which stays alive until the last downstream
        // consumer drops its packet — the framed ranges cover (nearly) all
        // of it, so nothing meaningful is pinned beyond its use.
        let total = buf.len();
        let frozen = bytes::Bytes::from(buf);

        let mut out: ParsedPackets = ranges
            .into_iter()
            .filter(|r| keep_framed(r.len(), src, dst))
            .map(|r| {
                let mut p = parsed.clone();
                p.payload = frozen.slice(r);
                p
            })
            .collect();

        if partial_over {
            // Dropped and counted above; nothing of it is surfaced.
        } else if let Some(tail) = held_tail {
            // More bytes may arrive — hold the partial for the next flush.
            if !self.tcp_sip_leftover.contains_key(&key)
                && self.tcp_sip_leftover.len() >= self.max_sessions
            {
                // Index 0 is the least-recently-updated held partial
                // (map order is update recency), so the stalest entry
                // goes — never an active session's partial data.
                self.tcp_sip_leftover.shift_remove_index(0);
            }
            self.tcp_sip_leftover.insert(key, tail);
        } else if consumed < total {
            // Connection ended: surface the truncated tail so a downstream
            // parser can flag it malformed rather than silently dropping it.
            let mut p = parsed.clone();
            p.payload = frozen.slice(consumed..);
            out.push(p);
        }
        out
    }

    /// Release what only the end of the input can: a message held behind a
    /// hole in a TCP stream that its direction never followed with another
    /// packet. Call once, after the last packet.
    ///
    /// # Returns
    ///
    /// The SIP messages framed out of what was released, or the raw data for
    /// a stream that does not carry SIP -- the same two shapes a flush during
    /// the capture produces.
    pub fn finish(&mut self) -> ParsedPackets {
        // No later fragment can arrive now: count each datagram whose first
        // fragment is held as incomplete (issue #926).
        self.fragment_reassembler.finish();
        let mut out = ParsedPackets::new();
        for (template, data) in self.tcp_reassembler.finish() {
            let src = std::net::SocketAddr::new(template.src_addr, template.src_port);
            let dst = std::net::SocketAddr::new(template.dst_addr, template.dst_port);
            // The partial held for this direction lost its continuation.
            self.tcp_sip_leftover.shift_remove(&(src, dst));
            self.remember_resynced(src, dst);
            if !crate::sip::is_sip_message(&data) {
                let mut p = template;
                p.payload = bytes::Bytes::from(data);
                out.push(p);
                continue;
            }
            // Complete messages only: an incomplete tail at the very end of a
            // capture is dropped here as it is everywhere else at the end.
            let (ranges, _) = frame_tcp_sip(&data);
            let frozen = bytes::Bytes::from(data);
            for r in ranges
                .into_iter()
                .filter(|r| keep_framed(r.len(), src, dst))
            {
                let mut p = template.clone();
                p.payload = frozen.slice(r);
                out.push(p);
            }
        }
        out
    }

    /// The fragment reassembler, for tests that drive it through a processor.
    #[cfg(test)]
    pub(crate) fn fragment_reassembler_for_test(&mut self) -> &mut FragmentReassembler {
        &mut self.fragment_reassembler
    }

    /// Sweep stale entries from both reassemblers.
    ///
    /// Should be called periodically (e.g., every 5 seconds) to evict
    /// incomplete fragments and idle TCP streams.
    ///
    /// # Side effects
    ///
    /// Removes timed-out entries from both reassemblers and drops any held
    /// SIP partial whose TCP stream is no longer tracked.
    pub fn sweep(&mut self) {
        self.fragment_reassembler.sweep();
        self.tcp_reassembler.sweep();
        // Drop held SIP partials whose TCP stream was swept (timed out without a
        // FIN), so an idle half-message can't leak.
        self.tcp_sip_leftover
            .retain(|(src, dst), _| self.tcp_reassembler.contains(*src, *dst));
        self.tcp_sip_discard
            .retain(|(src, dst), _| self.tcp_reassembler.contains(*src, *dst));
    }

    /// Remember that `key` skips the rest of a dropped message, bounded as
    /// the held partials are.
    fn remember_discard(&mut self, key: (std::net::SocketAddr, std::net::SocketAddr), d: Discard) {
        if !self.tcp_sip_discard.contains_key(&key)
            && self.tcp_sip_discard.len() >= self.max_sessions
        {
            self.tcp_sip_discard.shift_remove_index(0);
        }
        self.tcp_sip_discard.insert(key, d);
    }
}

impl Default for PacketProcessor {
    /// Equivalent to `PacketProcessor::new()` (default limits, reassembly on).
    fn default() -> Self {
        Self::new()
    }
}

/// Frame a reassembled TCP byte stream into individual SIP messages.
///
/// Over TCP, SIP message boundaries are delimited by `Content-Length`, not by
/// packet boundaries — a single TCP segment can carry several complete messages
/// (and a flush can end mid-message). This walks `data` message by message:
/// for each, it finds the end of headers (`\r\n\r\n`, or `\n\n`), reads
/// `Content-Length` (absent ⇒ 0; compact form `l` honored), and the message
/// spans up to `header_end + content_length`. The body is taken verbatim by
/// length, so a blank line *inside* a body never splits a message.
///
/// Returns the byte ranges of the complete messages plus `consumed` — the index
/// where the first incomplete (held-back) message begins. `data[consumed..]`
/// should be retained and prepended to the next flush of the same stream.
pub(crate) fn frame_tcp_sip(data: &[u8]) -> (Vec<std::ops::Range<usize>>, usize) {
    let mut ranges = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let rest = &data[pos..];
        let Some(body_start) = find_header_end(rest) else {
            break; // headers not yet complete — hold the remainder
        };
        let content_length = parse_content_length(&rest[..body_start]);
        let msg_end = match body_start.checked_add(content_length) {
            Some(e) => e,
            None => break, // absurd Content-Length overflow — hold
        };
        if rest.len() < msg_end {
            break; // body not fully arrived — hold the remainder
        }
        ranges.push(pos..pos + msg_end);
        pos += msg_end;
    }
    (ranges, pos)
}

/// What a TCP direction still skips of a SIP message dropped for passing the
/// reassembly ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Discard {
    /// The rest of the message, by its `Content-Length`: this many bytes.
    Bytes(usize),
    /// The headers did not end inside the ceiling, so nothing says where
    /// the message ends: skip until a chunk starts a SIP message.
    UntilMessage,
}

/// The part of an oversized message still to come, from the `partial` of it
/// already held.
fn discard_after_oversize(partial: &[u8]) -> Discard {
    let Some(body_start) = find_header_end(partial) else {
        return Discard::UntilMessage;
    };
    // A missing or unreadable Content-Length reads as 0, so its end falls
    // inside the partial and the message's end is unknown.
    match body_start.checked_add(parse_content_length(&partial[..body_start])) {
        Some(end) if end > partial.len() => Discard::Bytes(end - partial.len()),
        _ => Discard::UntilMessage,
    }
}

/// Apply a direction's discard to the next chunk `buf` of its stream.
///
/// # Returns
///
/// How many bytes at the front of `buf` to skip, and the discard still
/// pending after them. A chunk that starts a SIP message ends any discard:
/// a sender whose `Content-Length` overstated its body must not cost the
/// messages after it.
fn apply_discard(state: Discard, buf: &[u8]) -> (usize, Option<Discard>) {
    if crate::sip::parser::starts_sip_message(buf) {
        return (0, None);
    }
    match state {
        Discard::Bytes(n) if n < buf.len() => (n, None),
        Discard::Bytes(n) => (
            buf.len(),
            (n > buf.len()).then(|| Discard::Bytes(n - buf.len())),
        ),
        Discard::UntilMessage => (buf.len(), Some(Discard::UntilMessage)),
    }
}

/// SIP/TCP messages dropped for passing the reassembly ceiling, since start.
static SIP_OVERSIZE_DROPPED: AtomicU64 = AtomicU64::new(0);

/// SIP/TCP messages this run dropped for passing the reassembly ceiling
/// (`--max-tcp-buffer`, D17's 64 KiB by default). Reported at the end of a
/// batch run: none of them reached a dialog or an output.
#[must_use]
pub fn sip_oversize_dropped() -> u64 {
    SIP_OVERSIZE_DROPPED.load(Ordering::Relaxed)
}

/// Whether a SIP message of `len` bytes passes the ceiling and is dropped.
/// The one rule for a framed message, a held partial and decrypted SIP.
pub(crate) fn sip_message_over_ceiling(len: usize) -> bool {
    len > max_tcp_leftover()
}

/// Whether a framed SIP message of `len` bytes on `src` -> `dst` is kept;
/// one past the ceiling is counted, said and dropped. A message can arrive
/// whole in one flush and still pass the ceiling.
pub(crate) fn keep_framed(
    len: usize,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
) -> bool {
    if sip_message_over_ceiling(len) {
        note_sip_oversize(src, dst);
        return false;
    }
    true
}

/// Count and say one SIP/TCP message dropped on `src` -> `dst`.
pub(crate) fn note_sip_oversize(src: std::net::SocketAddr, dst: std::net::SocketAddr) {
    if let Some(total) = tally_warning_due(&SIP_OVERSIZE_DROPPED, 1) {
        tracing::warn!(
            "{}",
            oversize_sip_warning(
                reassembly::max_tcp_buffer(),
                &src.to_string(),
                &dst.to_string(),
                total,
            )
        );
    }
}

/// The WARN line for a dropped oversized SIP/TCP message.
fn oversize_sip_warning(ceiling: usize, src: &str, dst: &str, total: u64) -> String {
    format!(
        "a SIP/TCP message from {src} to {dst} exceeds the {ceiling}-byte reassembly \
         ceiling and was dropped ({total} message(s) dropped so far): it is in no dialog \
         and no output. TCP sets no such limit; this is sipnab's ceiling. Large multipart \
         bodies (ISUP, long Record-Route sets) reach it legitimately. Raise it with \
         --max-tcp-buffer or [limits] max_tcp_buffer."
    )
}

/// Find the end of the SIP header section, returning the index just past the
/// blank-line separator (i.e. where the body starts). Accepts CRLFCRLF and the
/// lenient LFLF form. `None` if no complete header terminator is present yet.
fn find_header_end(data: &[u8]) -> Option<usize> {
    // One pass over the line feeds, which both forms hold, so the first that
    // ends a header section is the earliest of either form. A flush can hold
    // many messages and this runs once for each, so it reads no further than
    // the end of the header section it looks for.
    memchr::memchr_iter(b'\n', data).find_map(|at| match &data[at + 1..] {
        [b'\n', ..] => Some(at + 2),
        [b'\r', b'\n', ..] if data[..at].ends_with(b"\r") => Some(at + 3),
        _ => None,
    })
}

/// Parse `Content-Length` (or its compact form `l`) from a SIP header block.
/// Returns 0 when absent or unparseable (the framer then treats the message as
/// bodyless; a downstream parser still flags any real mismatch).
fn parse_content_length(headers: &[u8]) -> usize {
    let mut rest = headers;
    while !rest.is_empty() {
        let line;
        (line, rest) = match memchr::memchr(b'\n', rest) {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &[][..]),
        };
        let Some(colon) = memchr::memchr(b':', line) else {
            continue;
        };
        if is_content_length(&line[..colon]) {
            let val = std::str::from_utf8(&line[colon + 1..]).unwrap_or("").trim();
            return val.parse::<usize>().unwrap_or(0);
        }
    }
    0
}

/// Whether a header field name, with any whitespace around it, is
/// `Content-Length` or its compact form `l`.
fn is_content_length(name: &[u8]) -> bool {
    let is_name = |name: &[u8]| {
        name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"l")
    };
    let printable = |b: Option<&u8>| b.is_some_and(u8::is_ascii_graphic);
    // With nothing to trim the bytes answer, and that is the case of every
    // header line of an ordinary message.
    if printable(name.first()) && printable(name.last()) {
        return is_name(name);
    }
    std::str::from_utf8(name).is_ok_and(|name| is_name(name.trim().as_bytes()))
}

/// Parse a duration string like "30s", "5m", "1h" into a [`Duration`].
///
/// Supported suffixes: `s` (seconds), `m` (minutes), `h` (hours).
/// A bare number is treated as seconds. The rule is
/// [`crate::duration::parse`]'s, shared with the `--alert-rule` fields.
///
/// # Errors
///
/// As [`crate::duration::parse`].
pub fn parse_duration(s: &str) -> Result<Duration> {
    crate::duration::parse(s, crate::duration::BareNumber::Seconds)
}

/// Unit tests for duration parsing, TCP SIP framing, and the
/// `PacketProcessor` pipeline (fragment/TCP reassembly dispatch).
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// "30s" and a bare "30" both parse as 30 seconds.
    #[test]
    fn parse_duration_seconds() -> Result<(), TestError> {
        assert_eq!(parse_duration("30s")?, Duration::from_secs(30));
        assert_eq!(parse_duration("30")?, Duration::from_secs(30));
        Ok(())
    }

    /// A refusal quotes the value exactly as the operator gave it, never the
    /// text left once a unit suffix was taken off.
    #[test]
    fn a_refused_duration_is_quoted_as_typed() -> Result<(), TestError> {
        let refusal = |s: &str| parse_duration(s).err().map(|e| e.to_string());
        assert_eq!(
            refusal("five-minutes").as_deref(),
            Some("Invalid duration value: 'five-minutes'"),
            "the value is quoted as typed"
        );
        // A unit with no number before it.
        assert_eq!(
            refusal("m").as_deref(),
            Some("Invalid duration value: 'm'"),
            "a unit with no number is refused, quoted as typed"
        );
        assert_eq!(
            refusal("18446744073709551615m").as_deref(),
            Some("Duration too large: '18446744073709551615m'"),
            "an overflow is refused, quoted as typed"
        );
        // The negative control: a valid value still parses.
        assert_eq!(
            parse_duration("5m")?,
            Duration::from_secs(300),
            "a valid value still parses"
        );
        Ok(())
    }

    // ── TCP SIP framing (SNB-0008) ──────────────────────────────────
    // Over TCP one segment may carry several SIP messages; the framer must
    // split them all (not just the first), hold an incomplete tail, and never
    // split on a blank line inside a body.

    /// Build a complete bodyless OPTIONS message whose Via branch and Call-ID
    /// are `cid`, as raw bytes.
    fn opts(cid: &str) -> Vec<u8> {
        format!(
            "OPTIONS sip:h SIP/2.0\r\nVia: SIP/2.0/TCP h;branch={cid}\r\n\
             Call-ID: {cid}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// Run `frame_tcp_sip` over `data` and return the framed messages as
    /// lossy strings plus the consumed byte count.
    fn frame_strs(data: &[u8]) -> (Vec<String>, usize) {
        let (ranges, consumed) = frame_tcp_sip(data);
        (
            ranges
                .iter()
                .map(|r| String::from_utf8_lossy(&data[r.clone()]).into_owned())
                .collect(),
            consumed,
        )
    }

    /// Three complete messages in one buffer are all framed, in order, with
    /// the whole buffer consumed.
    #[test]
    fn frame_three_complete_messages_in_one_buffer() -> Result<(), TestError> {
        let mut buf = opts("a");
        buf.extend(opts("b"));
        buf.extend(opts("c"));
        let total = buf.len();
        let (msgs, consumed) = frame_strs(&buf);
        assert_eq!(msgs.len(), 3, "all three messages must be framed");
        assert!(msgs[0].contains("Call-ID: a"));
        assert!(msgs[1].contains("Call-ID: b"));
        assert!(msgs[2].contains("Call-ID: c"));
        assert_eq!(consumed, total, "fully consumed, nothing held");
        Ok(())
    }

    /// A trailing message whose headers lack the blank-line terminator is
    /// held (not framed); `consumed` stops at its start.
    #[test]
    fn frame_holds_incomplete_trailing_headers() -> Result<(), TestError> {
        let mut buf = opts("a");
        buf.extend(opts("b"));
        let consumed_expected = buf.len();
        buf.extend_from_slice(b"OPTIONS sip:h SIP/2.0\r\nCall-ID: partial\r\n"); // no \r\n\r\n
        let (msgs, consumed) = frame_strs(&buf);
        assert_eq!(msgs.len(), 2, "two complete; the partial third is held");
        assert_eq!(consumed, consumed_expected, "held bytes start after msg 2");
        Ok(())
    }

    /// A message with complete headers but fewer body bytes than
    /// Content-Length declares is held until the body arrives.
    #[test]
    fn frame_holds_message_with_unfinished_body() -> Result<(), TestError> {
        // Headers complete, Content-Length declares 10 but no body bytes yet.
        let mut buf = opts("a");
        let after_a = buf.len();
        buf.extend_from_slice(b"INVITE sip:h SIP/2.0\r\nCall-ID: b\r\nContent-Length: 10\r\n\r\n");
        let (msgs, consumed) = frame_strs(&buf);
        assert_eq!(msgs.len(), 1, "only the bodyless OPTIONS is complete");
        assert_eq!(
            consumed, after_a,
            "the CL:10 message is held until its body"
        );
        Ok(())
    }

    /// A body containing its own blank line is taken whole by Content-Length,
    /// never split at the embedded separator.
    #[test]
    fn frame_body_with_embedded_blank_line_not_split() -> Result<(), TestError> {
        // A body that itself contains \r\n\r\n must be taken by Content-Length,
        // not split at the blank line.
        let body = "v=0\r\n\r\no=x"; // 10 bytes, contains a blank line
        let msg = format!(
            "INVITE sip:h SIP/2.0\r\nCall-ID: b\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let mut buf = msg.clone();
        buf.extend(opts("tail"));
        let (msgs, consumed) = frame_strs(&buf);
        assert_eq!(
            msgs.len(),
            2,
            "the INVITE (with blank-line body) + the OPTIONS"
        );
        assert!(
            msgs[0].ends_with("o=x"),
            "body taken whole by Content-Length"
        );
        assert_eq!(consumed, buf.len());
        Ok(())
    }

    /// The compact `l:` form of Content-Length is honored when framing.
    #[test]
    fn frame_compact_content_length_header() -> Result<(), TestError> {
        let body = "abcd";
        let msg = format!("MESSAGE sip:h SIP/2.0\r\nCall-ID: m\r\nl: 4\r\n\r\n{body}").into_bytes();
        let (msgs, consumed) = frame_strs(&msg);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].ends_with("abcd"), "compact 'l' header honored");
        assert_eq!(consumed, msg.len());
        Ok(())
    }

    /// A message using bare-LF line endings (LFLF header terminator) frames.
    #[test]
    fn frame_lenient_lf_only_separator() -> Result<(), TestError> {
        let msg = b"OPTIONS sip:h SIP/2.0\nCall-ID: x\nContent-Length: 0\n\n";
        let (msgs, consumed) = frame_strs(msg);
        assert_eq!(msgs.len(), 1, "LFLF terminator accepted");
        assert_eq!(consumed, msg.len());
        Ok(())
    }

    /// `find_header_end` said plainly: the nearer end of the two forms.
    fn header_end_by_two_searches(data: &[u8]) -> Option<usize> {
        let end = |form: &[u8]| {
            data.windows(form.len())
                .position(|w| w == form)
                .map(|at| at + form.len())
        };
        [end(b"\r\n\r\n"), end(b"\n\n")].into_iter().flatten().min()
    }

    /// `parse_content_length` said plainly: each line split at its first
    /// colon, both halves decoded and trimmed.
    fn content_length_by_splitting(headers: &[u8]) -> usize {
        for line in headers.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let name = std::str::from_utf8(&line[..colon]).unwrap_or("").trim();
            if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("l") {
                let val = std::str::from_utf8(&line[colon + 1..]).unwrap_or("").trim();
                return val.parse::<usize>().unwrap_or(0);
            }
        }
        0
    }

    proptest::proptest! {
        /// The framer reads any bytes as the plain versions do: line ends of
        /// either form, names with ASCII or Unicode whitespace around them,
        /// bytes that are no UTF-8, values that are no number.
        #[test]
        fn framing_reads_any_header_block_as_the_plain_versions_do(
            pieces in proptest::collection::vec(
                proptest::sample::select(vec![
                    &b"\r"[..], b"\n", b"\r\n", b"\r\n\r\n", b"\n\n", b":", b": ", b" ", b"\t",
                    b"Content-Length", b"content-length", b"Content-Length: 12\r\n", b"l", b"L",
                    b"Via", b"12", b"+7", b"99999999999999999999", b"\xc2\xa0", b"\xe2\x80\xa8",
                    b"\xff", b"\0", b"x",
                ]),
                0..24,
            ),
        ) {
            let data = pieces.concat();
            proptest::prop_assert_eq!(find_header_end(&data), header_end_by_two_searches(&data));
            proptest::prop_assert_eq!(
                parse_content_length(&data),
                content_length_by_splitting(&data)
            );
        }
    }

    /// The earliest of CRLFCRLF/LFLF wins and the index lands just past it.
    #[test]
    fn find_header_end_takes_earliest_terminator() -> Result<(), TestError> {
        // Pins the CRLFCRLF-vs-LFLF precedence: the earliest blank-line
        // separator of either form wins, and the index is just past it.
        assert_eq!(find_header_end(b"A: b\r\n\r\nBODY"), Some(8));
        assert_eq!(find_header_end(b"A: b\n\nBODY"), Some(6));
        // A lenient LFLF before a later CRLFCRLF wins (earliest).
        assert_eq!(find_header_end(b"A\n\nx\r\n\r\ny"), Some(3));
        // A CRLFCRLF before a later LFLF wins.
        assert_eq!(find_header_end(b"A\r\n\r\nx\n\ny"), Some(5));
        // Incomplete: no terminator yet.
        assert_eq!(find_header_end(b"A: b\r\nCall-ID: x\r\n"), None);
        Ok(())
    }

    /// Bodies with NULs, backslashes, and CRLFs are framed strictly by length.
    #[test]
    fn frame_adversarial_bodies() -> Result<(), TestError> {
        // Body with backslashes, embedded NUL, and special chars — taken whole.
        let body = b"a\\b\x00c\r\nd";
        let mut msg = format!(
            "MESSAGE sip:h SIP/2.0\r\nCall-ID: z\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(body);
        let after = msg.len();
        msg.extend(opts("next"));
        let (ranges, consumed) = frame_tcp_sip(&msg);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0], 0..after, "NUL/backslash body framed by length");
        assert_eq!(consumed, msg.len());
        Ok(())
    }

    /// Empty input frames nothing; terminator-less garbage is held entirely.
    #[test]
    fn frame_empty_and_garbage() -> Result<(), TestError> {
        // Empty input: nothing framed, nothing consumed.
        assert_eq!(frame_tcp_sip(b""), (vec![], 0));
        // Garbage without a header terminator: held entirely (consumed 0).
        let (ranges, consumed) = frame_tcp_sip(b"not a sip message at all");
        assert!(ranges.is_empty());
        assert_eq!(consumed, 0);
        Ok(())
    }

    /// Build an EN10MB frame (Ethernet+IPv4+TCP) carrying `payload`, so a raw
    /// `Packet` can be pushed through `PacketProcessor::process` end to end.
    fn tcp_frame(payload: &[u8], seq: u32, psh: bool, fin: bool) -> Packet {
        tcp_frame_from(5230, payload, seq, psh, fin)
    }

    /// `tcp_frame` with a chosen source port, so tests can drive several
    /// distinct TCP connections through one processor.
    fn tcp_frame_from(src_port: u16, payload: &[u8], seq: u32, psh: bool, fin: bool) -> Packet {
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&[0x13, 0xc4]); // dst port 5060
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]); // ack
        let flags = 0x10 | if psh { 0x08 } else { 0 } | if fin { 0x01 } else { 0 };
        tcp.extend_from_slice(&[0x50, flags]); // data offset 5 words + flags
        tcp.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]); // window, csum(0), urg
        tcp.extend_from_slice(payload);

        let total_len = (20 + tcp.len()) as u16;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]); // id, flags, ttl, proto=6, csum0
        ip.extend_from_slice(&[127, 0, 0, 1]); // src
        ip.extend_from_slice(&[127, 0, 0, 2]); // dst
        ip.extend_from_slice(&tcp);

        let mut eth = vec![0u8; 12];
        eth.extend_from_slice(&[0x08, 0x00]); // IPv4
        eth.extend_from_slice(&ip);

        let len = eth.len();
        Packet::new(
            chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
            eth,
            len,
            len,
            None,
            1, // DLT_EN10MB
        )
    }

    /// SNB-0008 regression: three SIP messages packed into one TCP segment
    /// all emerge from `process`, not just the first.
    #[test]
    fn process_splits_multiple_sip_messages_in_one_tcp_segment() -> Result<(), TestError> {
        // SNB-0008 regression: three SIP messages packed into one TCP segment
        // must all emerge from process(), not just the first.
        let mut payload = opts("a");
        payload.extend(opts("b"));
        payload.extend(opts("c"));
        let pkt = tcp_frame(&payload, 1000, true, false);

        let mut proc = PacketProcessor::new();
        let out = proc.process(&pkt);
        assert_eq!(out.len(), 3, "every message in the segment is emitted");
        let ids: Vec<String> = out
            .iter()
            .map(|p| String::from_utf8_lossy(&p.payload).into_owned())
            .collect();
        assert!(ids[0].contains("Call-ID: a"));
        assert!(ids[1].contains("Call-ID: b"));
        assert!(ids[2].contains("Call-ID: c"));
        assert!(
            out.iter()
                .all(|p| p.transport == parse::TransportProto::Tcp)
        );
        Ok(())
    }

    /// TCP framing must be zero-copy: every message emitted from one segment
    /// is a view into one shared buffer, so consecutive payloads are exactly
    /// contiguous in memory. Per-message `copy_from_slice` would put each
    /// payload in its own heap allocation (never contiguous — allocator
    /// chunk headers/alignment sit between them).
    #[test]
    fn tcp_framing_emits_zero_copy_slices_of_one_buffer() -> Result<(), TestError> {
        let mut payload = opts("a");
        payload.extend(opts("b"));
        payload.extend(opts("c"));
        let mut proc = PacketProcessor::new();
        let out = proc.process(&tcp_frame(&payload, 1000, true, false));
        assert_eq!(out.len(), 3);
        let p0 = out[0].payload.as_ptr() as usize;
        let p1 = out[1].payload.as_ptr() as usize;
        let p2 = out[2].payload.as_ptr() as usize;
        assert_eq!(
            p1,
            p0 + out[0].payload.len(),
            "second message must be a view directly after the first"
        );
        assert_eq!(
            p2,
            p1 + out[1].payload.len(),
            "third message must be a view directly after the second"
        );
        Ok(())
    }

    /// A partial message held while the stream is open is emitted truncated
    /// on FIN so a downstream parser can flag it, never silently dropped.
    #[test]
    fn process_surfaces_truncated_tail_on_fin() -> Result<(), TestError> {
        // A message whose body never completes before the connection closes is
        // held while the stream is open, then emitted (truncated) on FIN so a
        // downstream parser can flag it malformed — never silently dropped.
        let mut proc = PacketProcessor::new();
        let head = b"INVITE sip:h SIP/2.0\r\nCall-ID: trunc\r\nContent-Length: 60\r\n\r\n";
        let out1 = proc.process(&tcp_frame(head, 1, true, false));
        assert_eq!(
            out1.len(),
            0,
            "incomplete body held while the stream is open"
        );
        // FIN with no new data: the held partial must be surfaced.
        let out2 = proc.process(&tcp_frame(b"", 1 + head.len() as u32, false, true));
        assert_eq!(out2.len(), 1, "truncated tail emitted on FIN, not dropped");
        assert!(String::from_utf8_lossy(&out2[0].payload).contains("Call-ID: trunc"));
        Ok(())
    }

    /// With `--no-reassembly` a multi-message TCP segment passes through as
    /// one raw packet, byte-for-byte, instead of being reframed.
    #[test]
    fn no_reassembly_passes_tcp_segment_through_unframed() -> Result<(), TestError> {
        // Two SIP messages packed in one TCP segment: with reassembly OFF
        // the raw segment emerges as a single packet,
        // not reframed into individual messages.
        let mut payload = opts("a");
        payload.extend(opts("b"));
        let pkt = tcp_frame(&payload, 1000, true, false);

        let mut proc = PacketProcessor::new().with_reassembly(false);
        let out = proc.process(&pkt);
        assert_eq!(
            out.len(),
            1,
            "no reassembly emits the raw segment as one packet"
        );
        assert_eq!(
            &out[0].payload[..],
            &payload[..],
            "bytes pass through intact"
        );
        Ok(())
    }

    /// The default processor (reassembly on) reframes the same two-message
    /// segment into two separate parsed packets.
    #[test]
    fn reassembly_on_by_default_reframes_tcp() -> Result<(), TestError> {
        // Contrast: the default processor DOES reframe the same segment.
        let mut payload = opts("a");
        payload.extend(opts("b"));
        let mut proc = PacketProcessor::new();
        let out = proc.process(&tcp_frame(&payload, 1000, true, false));
        assert_eq!(
            out.len(),
            2,
            "default reassembly reframes into two messages"
        );
        Ok(())
    }

    /// Binary TCP payloads (e.g. TLS records) are never SIP-framed, even when
    /// they contain a CRLFCRLF — they pass through whole for TLS decryption.
    #[test]
    fn process_passes_non_sip_tcp_through_unframed() -> Result<(), TestError> {
        // TLS-over-TCP (and other binary payloads) must NOT be SIP-framed — they
        // pass through whole so downstream TLS decryption still sees them.
        let mut proc = PacketProcessor::new();
        // A TLS ClientHello-ish record: type 0x16, version 0x0301, then bytes
        // that happen to include a CRLFCRLF, to prove framing is not applied.
        let tls = b"\x16\x03\x01\x00\x20payload\r\n\r\nmore-tls-bytes-here";
        let out = proc.process(&tcp_frame(tls, 1, true, false));
        assert_eq!(
            out.len(),
            1,
            "non-SIP TCP payload emerges as a single packet"
        );
        assert_eq!(&out[0].payload[..], &tls[..], "bytes pass through intact");
        Ok(())
    }

    /// A body split across two TCP segments is held silently, then emitted
    /// complete once the rest of the body arrives.
    #[test]
    fn process_holds_partial_across_segments_then_completes() -> Result<(), TestError> {
        // A message body split across two TCP segments must be held, not
        // emitted as a (false) malformed message, then completed on arrival.
        let mut proc = PacketProcessor::new();
        let head = b"MESSAGE sip:h SIP/2.0\r\nCall-ID: split\r\nContent-Length: 5\r\n\r\nab";
        let out1 = proc.process(&tcp_frame(head, 1, true, false));
        assert_eq!(
            out1.len(),
            0,
            "incomplete body is held, nothing emitted yet"
        );
        let out2 = proc.process(&tcp_frame(b"cde", 1 + head.len() as u32, true, false));
        assert_eq!(
            out2.len(),
            1,
            "the completed message is emitted once the body arrives"
        );
        assert!(String::from_utf8_lossy(&out2[0].payload).ends_with("abcde"));
        Ok(())
    }

    /// Split the same TCP segment `tcp_frame` would build into two IPv4
    /// fragments of one datagram (`ip_id`), cut `split` bytes into the IP
    /// payload (`split` must be a multiple of 8, past the 20-byte TCP
    /// header). Returns (first fragment MF=1, last fragment MF=0).
    fn tcp_fragment_frames(
        payload: &[u8],
        seq: u32,
        psh: bool,
        ip_id: u16,
        split: usize,
    ) -> (Packet, Packet) {
        assert_eq!(split % 8, 0, "IPv4 fragment offsets are 8-byte units");
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&[0x14, 0x6e]); // src port 5230
        tcp.extend_from_slice(&[0x13, 0xc4]); // dst port 5060
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]); // ack
        let flags = 0x10 | if psh { 0x08 } else { 0 };
        tcp.extend_from_slice(&[0x50, flags]);
        tcp.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]); // window, csum(0), urg
        tcp.extend_from_slice(payload);

        let frag = |chunk: &[u8], off_units: u16, mf: bool| -> Packet {
            let total_len = (20 + chunk.len()) as u16;
            let frag_field = off_units | if mf { 0x2000 } else { 0 };
            let mut ip = vec![0x45, 0x00];
            ip.extend_from_slice(&total_len.to_be_bytes());
            ip.extend_from_slice(&ip_id.to_be_bytes());
            ip.extend_from_slice(&frag_field.to_be_bytes());
            ip.extend_from_slice(&[64, 6, 0, 0]); // ttl, proto=6, csum0
            ip.extend_from_slice(&[127, 0, 0, 1]); // src
            ip.extend_from_slice(&[127, 0, 0, 2]); // dst
            ip.extend_from_slice(chunk);
            let mut eth = vec![0u8; 12];
            eth.extend_from_slice(&[0x08, 0x00]); // IPv4
            eth.extend_from_slice(&ip);
            let len = eth.len();
            Packet::new(
                chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
                eth,
                len,
                len,
                None,
                1, // DLT_EN10MB
            )
        };
        (
            frag(&tcp[..split], 0, true),
            frag(&tcp[split..], (split / 8) as u16, false),
        )
    }

    /// A SIP message spanning a normal TCP segment and an IP-fragmented TCP
    /// segment must complete: the reassembled datagram has to re-enter the
    /// TCP reassembler / SIP framer, not bypass them as a standalone unit.
    #[test]
    fn fragmented_tcp_segment_joins_stream_and_completes_spanning_message() -> Result<(), TestError>
    {
        let mut proc = PacketProcessor::new();
        // Headers complete, body 5 of 10 bytes: held while the stream is open.
        let head = b"MESSAGE sip:h SIP/2.0\r\nCall-ID: span\r\nContent-Length: 10\r\n\r\nabcde";
        let out1 = proc.process(&tcp_frame(head, 1, true, false));
        assert!(out1.is_empty(), "incomplete body held, nothing emitted yet");

        // The rest of the body arrives as the next in-sequence TCP segment,
        // itself split into two IP fragments (split 24 = TCP header + 4).
        let (f1, f2) = tcp_fragment_frames(b"fghij", 1 + head.len() as u32, true, 7, 24);
        assert!(proc.process(&f1).is_empty(), "first fragment is buffered");
        let out2 = proc.process(&f2);
        assert_eq!(out2.len(), 1, "one completed SIP message expected");
        let msg = String::from_utf8_lossy(&out2[0].payload);
        assert!(
            msg.contains("Call-ID: span"),
            "held head must be joined, got: {msg}"
        );
        assert!(
            msg.ends_with("abcdefghij"),
            "full body must span the fragmented segment, got: {msg}"
        );
        Ok(())
    }

    /// A SIP/TCP message over the reassembly ceiling is dropped, counted and
    /// said, and the stream resumes at the next message (backlog IMPORT-V6
    /// D17 "Max SIP message size: 64KB. Drop and WARN if exceeded."). Before,
    /// its first 64 KiB came out as a message that parsed as malformed and
    /// the rest of its body was read as the next message.
    mod oversize_sip {
        use super::*;

        /// A SIP MESSAGE request with a body of `body` bytes, named `call`.
        fn message(call: &str, body: usize) -> Vec<u8> {
            let mut m = format!(
                "MESSAGE sip:b@example.com SIP/2.0\r\nCall-ID: {call}\r\n\
                 Content-Length: {body}\r\n\r\n"
            )
            .into_bytes();
            m.extend(std::iter::repeat_n(b'z', body));
            m
        }

        /// Send `stream` from port `port` in PSH segments of `chunk` bytes;
        /// every payload that came out, in order.
        fn send(
            proc: &mut PacketProcessor,
            port: u16,
            stream: &[u8],
            chunk: usize,
        ) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut seq = 1u32;
            for part in stream.chunks(chunk) {
                for p in proc.process(&tcp_frame_from(port, part, seq, true, false)) {
                    out.push(p.payload.to_vec());
                }
                seq = seq.wrapping_add(part.len() as u32);
            }
            out
        }

        /// Call-IDs of the messages that came out.
        fn calls(out: &[Vec<u8>]) -> Vec<String> {
            out.iter()
                .map(|p| {
                    let text = String::from_utf8_lossy(p);
                    text.lines()
                        .find_map(|l| l.strip_prefix("Call-ID: ").map(str::to_owned))
                        .unwrap_or_else(|| format!("<{} bytes, no Call-ID>", p.len()))
                })
                .collect()
        }

        fn run(stream: &[u8], chunk: usize, port: u16) -> Vec<String> {
            let mut proc = PacketProcessor::new();
            calls(&send(&mut proc, port, stream, chunk))
        }

        macro_rules! stream_case {
            ($name:ident, [$(($call:expr, $body:expr)),*], chunk = $chunk:expr, want = [$($want:expr),*]) => {
                #[test]
                fn $name() -> Result<(), TestError> {
                    let mut stream = Vec::new();
                    $( stream.extend(message($call, $body)); )*
                    let port = 40_000 + (line!() % 20_000) as u16;
                    let got = untallied(|| run(&stream, $chunk, port));
                    let want: Vec<String> = vec![$($want.to_string()),*];
                    assert_eq!(got, want, "messages out of the stream");
                    Ok(())
                }
            };
        }

        // Success: the oversized message is dropped whole and the stream
        // resumes at the message after it.
        stream_case!(
            an_oversized_message_is_dropped_and_the_next_kept,
            [("big", 70_000), ("after", 0)],
            chunk = 16_000,
            want = ["after"]
        );
        stream_case!(
            a_message_before_it_is_kept,
            [("before", 10), ("big", 70_000), ("after", 0)],
            chunk = 16_000,
            want = ["before", "after"]
        );
        stream_case!(
            a_far_oversized_message_is_dropped,
            [("huge", 300_000), ("after", 5)],
            chunk = 30_000,
            want = ["after"]
        );
        stream_case!(
            two_oversized_messages_in_a_row,
            [("big1", 80_000), ("big2", 90_000), ("after", 0)],
            chunk = 20_000,
            want = ["after"]
        );
        stream_case!(
            oversized_between_normal_messages,
            [("a", 100), ("big", 70_000), ("b", 100), ("c", 0)],
            chunk = 9_000,
            want = ["a", "b", "c"]
        );
        stream_case!(
            the_next_message_shares_a_segment_with_the_tail,
            [("big", 66_000), ("after", 20)],
            chunk = 7_001,
            want = ["after"]
        );
        stream_case!(
            small_segments_still_drop_exactly,
            [("big", 66_000), ("after", 0)],
            chunk = 1_400,
            want = ["after"]
        );
        stream_case!(
            a_message_after_two_normal_ones_and_a_big_one,
            [("a", 0), ("b", 0), ("big", 100_000), ("c", 3)],
            chunk = 12_000,
            want = ["a", "b", "c"]
        );
        stream_case!(
            the_whole_stream_in_large_segments,
            [("big", 70_000), ("after", 0)],
            chunk = 60_000,
            want = ["after"]
        );
        stream_case!(
            an_oversized_message_alone_gives_nothing,
            [("big", 70_000)],
            chunk = 16_000,
            want = []
        );
        stream_case!(
            three_after_one_oversized,
            [("big", 70_000), ("x", 0), ("y", 1), ("z", 2)],
            chunk = 16_000,
            want = ["x", "y", "z"]
        );
        stream_case!(
            a_body_just_past_the_ceiling,
            [("edge", 65_500), ("after", 0)],
            chunk = 16_000,
            want = ["after"]
        );

        // Failure: what fits under the ceiling is not touched.
        stream_case!(
            a_message_under_the_ceiling_is_kept,
            [("fits", 60_000), ("after", 0)],
            chunk = 16_000,
            want = ["fits", "after"]
        );
        stream_case!(
            ordinary_messages_are_kept,
            [("a", 0), ("b", 200), ("c", 0)],
            chunk = 1_400,
            want = ["a", "b", "c"]
        );
        stream_case!(
            one_byte_under_the_ceiling_is_kept,
            [("edge", 65_400), ("after", 0)],
            chunk = 16_000,
            want = ["edge", "after"]
        );

        /// The drop is counted; nothing under the ceiling is.
        #[test]
        fn the_drop_is_counted() -> Result<(), TestError> {
            let mut stream = message("big", 70_000);
            stream.extend(message("after", 0));
            let before = sip_oversize_dropped();
            let mut proc = PacketProcessor::new();
            send(&mut proc, 39_001, &stream, 16_000);
            assert!(
                sip_oversize_dropped() > before,
                "the dropped message is counted ({before} before)"
            );
            Ok(())
        }

        /// The drop is said at WARN with the ceiling and its remedy.
        #[cfg(feature = "native")]
        #[test]
        fn the_drop_is_warned() -> Result<(), TestError> {
            let text = oversize_sip_warning(65_536, "192.0.2.1:5060", "192.0.2.2:5060", 3);
            for needle in [
                "65536",
                "dropped",
                "--max-tcp-buffer",
                "3 message(s) dropped so far",
            ] {
                assert!(text.contains(needle), "missing {needle:?}: {text}");
            }
            assert!(
                !text.contains("malformed"),
                "it is no longer parsed: {text}"
            );
            Ok(())
        }

        macro_rules! discard_case {
            ($name:ident, $partial:expr, $want:expr) => {
                #[test]
                fn $name() -> Result<(), TestError> {
                    let partial: Vec<u8> = $partial;
                    assert_eq!(
                        discard_after_oversize(&partial),
                        $want,
                        "partial of {} bytes",
                        partial.len()
                    );
                    Ok(())
                }
            };
        }

        /// The first `n` bytes of a message with a body of `body`.
        fn prefix(body: usize, n: usize) -> Vec<u8> {
            message("p", body)[..n].to_vec()
        }

        // Success: with the headers in hand, the rest of the message is known.
        discard_case!(
            rest_of_the_body_is_known,
            prefix(70_000, 66_000),
            Discard::Bytes(message("p", 70_000).len() - 66_000)
        );
        discard_case!(
            one_byte_left,
            prefix(70_000, message("p", 70_000).len() - 1),
            Discard::Bytes(1)
        );
        discard_case!(
            lf_only_headers_are_read,
            {
                let mut m = b"MESSAGE sip:b SIP/2.0\nContent-Length: 100\n\n".to_vec();
                m.extend([b'z'; 10]);
                m
            },
            Discard::Bytes(90)
        );
        discard_case!(
            compact_content_length_is_read,
            {
                let mut m = b"MESSAGE sip:b SIP/2.0\r\nl: 100\r\n\r\n".to_vec();
                m.extend([b'z'; 40]);
                m
            },
            Discard::Bytes(60)
        );

        // Failure: without the end of the headers nothing says where it ends.
        discard_case!(
            headers_not_finished,
            b"MESSAGE sip:b SIP/2.0\r\nVia: x".to_vec(),
            Discard::UntilMessage
        );
        discard_case!(empty_partial, Vec::new(), Discard::UntilMessage);
        discard_case!(
            no_content_length_and_a_body,
            {
                let mut m = b"MESSAGE sip:b SIP/2.0\r\n\r\n".to_vec();
                m.extend([b'z'; 40]);
                m
            },
            Discard::UntilMessage
        );
        discard_case!(
            headers_with_nothing_after_them,
            b"MESSAGE sip:b SIP/2.0\r\nVia: x\r\n\r\n".to_vec(),
            Discard::UntilMessage
        );
        discard_case!(
            content_length_that_overflows,
            b"MESSAGE sip:b SIP/2.0\r\nContent-Length: 18446744073709551615\r\n\r\nzz".to_vec(),
            Discard::UntilMessage
        );

        macro_rules! apply_case {
            ($name:ident, $state:expr, $buf:expr, $want:expr) => {
                #[test]
                fn $name() -> Result<(), TestError> {
                    let buf: &[u8] = $buf;
                    assert_eq!(
                        apply_discard($state, buf),
                        $want,
                        "{:?} over {} bytes",
                        $state,
                        buf.len()
                    );
                    Ok(())
                }
            };
        }

        // Success: the remainder is skipped exactly.
        apply_case!(
            skip_part_of_a_chunk,
            Discard::Bytes(3),
            b"zzzINVITE",
            (3, None)
        );
        apply_case!(
            skip_a_whole_chunk_and_wait,
            Discard::Bytes(10),
            b"zzzz",
            (4, Some(Discard::Bytes(6)))
        );
        apply_case!(skip_exactly_a_chunk, Discard::Bytes(4), b"zzzz", (4, None));
        apply_case!(
            resume_at_a_message_start,
            Discard::UntilMessage,
            b"BYE sip:b SIP/2.0\r\n",
            (0, None)
        );
        apply_case!(
            resume_at_a_response,
            Discard::UntilMessage,
            b"SIP/2.0 200 OK\r\n",
            (0, None)
        );

        // Failure: what is not a message start is skipped.
        apply_case!(
            skip_a_chunk_that_is_no_message,
            Discard::UntilMessage,
            b"zzzzzz",
            (6, Some(Discard::UntilMessage))
        );
        apply_case!(
            skip_an_empty_chunk,
            Discard::UntilMessage,
            b"",
            (0, Some(Discard::UntilMessage))
        );

        // Edge: a declared length the sender did not keep.
        apply_case!(
            a_message_start_ends_a_byte_skip,
            Discard::Bytes(1_000),
            b"OPTIONS sip:b SIP/2.0\r\n",
            (0, None)
        );
        apply_case!(nothing_left_to_skip, Discard::Bytes(0), b"zz", (0, None));
    }

    /// A segment the capture never held splits a SIP-over-TCP stream. The
    /// messages after the hole come out on their own, and the half message
    /// before it is not glued onto them. This is the shape of a capture that
    /// joined a long-lived proxy-to-proxy connection, or of a tap that
    /// dropped a packet; every message on that direction used to be lost.
    #[test]
    fn messages_after_a_hole_in_the_capture_are_recovered() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let head = b"INVITE sip:b@x SIP/2.0\r\nCall-ID: lost\r\nContent-Length: 0\r\n";
        assert!(
            proc.process(&tcp_frame(head, 1, true, false)).is_empty(),
            "held partial"
        );
        let hole = 300u32;
        let ok = b"SIP/2.0 100 Trying\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let at_ok = 1 + head.len() as u32 + hole;
        let first = proc.process(&tcp_frame(ok, at_ok, true, false));
        let bye = b"BYE sip:b@x SIP/2.0\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let second = proc.process(&tcp_frame(bye, at_ok + ok.len() as u32, true, false));
        let messages: Vec<String> = first
            .iter()
            .chain(second.iter())
            .map(|p| String::from_utf8_lossy(&p.payload).into_owned())
            .collect();
        assert_eq!(
            messages,
            vec![
                String::from_utf8_lossy(ok).into_owned(),
                String::from_utf8_lossy(bye).into_owned()
            ],
            "both messages after the hole, and nothing of the lost INVITE"
        );
        Ok(())
    }

    /// One TLS record of the given content type and payload.
    #[cfg(feature = "tls")]
    fn tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type, 0x03, 0x03];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    /// The direction every `tcp_frame` travels.
    #[cfg(feature = "tls")]
    fn frame_direction() -> Result<(std::net::SocketAddr, std::net::SocketAddr), TestError> {
        Ok(("127.0.0.1:5230".parse()?, "127.0.0.2:5060".parse()?))
    }

    /// A segment the capture never held splits a TLS stream. The records
    /// behind the hole come out, and the direction is reported as resumed so
    /// the TLS layer drops the tail it holds. Before this, a stream resumed
    /// only at a SIP message, so every TLS record behind a hole stayed held
    /// and the run read none of them.
    #[cfg(feature = "tls")]
    #[test]
    fn tls_records_after_a_hole_in_the_capture_are_delivered() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let before = tls_record(23, &[0x11; 40]);
        let delivered = proc.process(&tcp_frame(&before, 1, true, false));
        assert_eq!(
            delivered.len(),
            1,
            "the record before the hole is delivered"
        );
        assert!(
            proc.take_resynced_streams().is_empty(),
            "no hole so far, so no direction resumed"
        );
        let first = tls_record(23, &[0x22; 40]);
        let second = tls_record(23, &[0x33; 40]);
        let at = 1 + before.len() as u32 + 500;
        assert!(
            proc.process(&tcp_frame(&first, at, true, false)).is_empty(),
            "held: one packet behind a hole could still be a reordering"
        );
        let out = proc.process(&tcp_frame(&second, at + first.len() as u32, true, false));
        let bytes: Vec<u8> = out.iter().flat_map(|p| p.payload.to_vec()).collect();
        let mut expected = first.clone();
        expected.extend_from_slice(&second);
        assert_eq!(bytes, expected, "both records behind the hole, in order");
        assert_eq!(
            proc.take_resynced_streams(),
            vec![frame_direction()?],
            "the direction that resumed is reported once"
        );
        assert!(
            proc.take_resynced_streams().is_empty(),
            "and the report is emptied by reading it"
        );
        Ok(())
    }

    /// When the record behind a hole is the last thing its direction sends,
    /// the end of the capture releases it, and reports the direction.
    #[cfg(feature = "tls")]
    #[test]
    fn the_end_of_the_capture_releases_a_tls_record_held_behind_a_hole() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let before = tls_record(22, &[0x11; 40]);
        assert_eq!(
            proc.process(&tcp_frame(&before, 1, true, false)).len(),
            1,
            "the record before the hole is delivered"
        );
        let last = tls_record(23, &[0x44; 64]);
        let at = 1 + before.len() as u32 + 700;
        assert!(
            proc.process(&tcp_frame(&last, at, true, false)).is_empty(),
            "held until the end of the capture"
        );
        let released = proc.finish();
        assert_eq!(released.len(), 1, "the record behind the hole");
        assert_eq!(&released[0].payload[..], &last[..], "its bytes, whole");
        assert_eq!(
            proc.take_resynced_streams(),
            vec![frame_direction()?],
            "the end of the capture reports the direction too"
        );
        assert!(proc.finish().is_empty(), "released once");
        Ok(())
    }

    /// Bytes behind a hole that open neither a SIP message nor a TLS record
    /// are the middle of something: they stay held, during the capture and
    /// at its end, and no direction is reported.
    #[cfg(feature = "tls")]
    #[test]
    fn bytes_behind_a_hole_that_open_nothing_stay_held() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let before = tls_record(23, &[0x11; 40]);
        assert_eq!(
            proc.process(&tcp_frame(&before, 1, true, false)).len(),
            1,
            "the record before the hole is delivered"
        );
        let middle = [0xEEu8; 80];
        let at = 1 + before.len() as u32 + 500;
        assert!(
            proc.process(&tcp_frame(&middle, at, true, false))
                .is_empty(),
            "the middle of a record is held"
        );
        assert!(
            proc.process(&tcp_frame(&middle, at + 80, true, false))
                .is_empty(),
            "and stays held when more of it arrives"
        );
        assert!(proc.finish().is_empty(), "the end releases nothing");
        assert!(
            proc.take_resynced_streams().is_empty(),
            "no direction resumed"
        );
        Ok(())
    }

    /// A SIP stream that resumes behind a hole is reported as well: the
    /// report is about the TCP stream, whatever it carries.
    #[test]
    fn a_sip_stream_that_resumes_behind_a_hole_is_reported() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let head = b"INVITE sip:b@x SIP/2.0\r\nCall-ID: lost\r\nContent-Length: 0\r\n";
        assert!(
            proc.process(&tcp_frame(head, 1, true, false)).is_empty(),
            "held partial"
        );
        let ok = b"SIP/2.0 100 Trying\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let at = 1 + head.len() as u32 + 300;
        let _ = proc.process(&tcp_frame(ok, at, true, false));
        let bye = b"BYE sip:b@x SIP/2.0\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let _ = proc.process(&tcp_frame(bye, at + ok.len() as u32, true, false));
        assert_eq!(
            proc.take_resynced_streams().len(),
            1,
            "one direction resumed behind one hole"
        );
        Ok(())
    }

    /// A caller that never reads the report does not grow it without bound.
    #[test]
    fn the_report_of_resumed_directions_is_bounded() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        let ok = b"SIP/2.0 100 Trying\r\nCall-ID: kept\r\nContent-Length: 0\r\n\r\n";
        let mut seq = 1u32;
        for _ in 0..(MAX_RESYNCED_STREAMS + 8) {
            // Each round: a message, a hole, a message, and one more packet
            // to show the hole is not a reordering.
            let _ = proc.process(&tcp_frame(ok, seq, true, false));
            seq += ok.len() as u32 + 100;
            let _ = proc.process(&tcp_frame(ok, seq, true, false));
            seq += ok.len() as u32;
            let _ = proc.process(&tcp_frame(ok, seq, true, false));
            seq += ok.len() as u32;
        }
        let reported = proc.take_resynced_streams().len();
        assert!(
            reported > 0,
            "holes were skipped, so directions were reported"
        );
        assert!(
            reported <= MAX_RESYNCED_STREAMS,
            "at most {MAX_RESYNCED_STREAMS} entries are kept, found {reported}"
        );
        Ok(())
    }

    /// When the message behind a hole is the LAST thing its direction ever
    /// sends, no later packet can show the hole is not a reordering -- the
    /// end of the capture does. `finish` releases it; before `finish`, it is
    /// held. A processor with nothing blocked finishes with nothing.
    #[test]
    fn the_end_of_the_capture_releases_a_message_held_behind_a_hole() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new();
        assert!(
            proc.finish().is_empty(),
            "nothing blocked, nothing released"
        );
        let head = b"NOTIFY sip:b@x SIP/2.0\r\nCall-ID: lost\r\n";
        assert!(proc.process(&tcp_frame(head, 1, true, false)).is_empty());
        let last = b"NOTIFY sip:b@x SIP/2.0\r\nCall-ID: tail\r\nContent-Length: 0\r\n\r\n";
        let at = 1 + head.len() as u32 + 400;
        assert!(
            proc.process(&tcp_frame(last, at, true, false)).is_empty(),
            "held: one packet behind a hole could still be a reordering"
        );
        let released = proc.finish();
        assert_eq!(released.len(), 1, "the message behind the hole");
        assert_eq!(&released[0].payload[..], &last[..]);
        assert_eq!(released[0].src_port, 5230);
        assert!(proc.finish().is_empty(), "released once");
        Ok(())
    }

    /// A NULL-encrypted ESP packet too big for one frame arrives as IP
    /// fragments. The reassembled datagram is ESP, and has to be read as the
    /// UDP datagram inside it -- the reassembly path used to know only UDP and
    /// TCP, so the SIP inside came out as raw ESP bytes and parsed as nothing.
    #[test]
    fn a_fragmented_esp_null_datagram_yields_the_sip_inside() -> Result<(), TestError> {
        let src = [10, 20, 0, 1];
        let dst = [10, 20, 0, 2];
        let sip = format!(
            "MESSAGE sip:b@x SIP/2.0\r\nCall-ID: esp-frag\r\nContent-Length: 0\r\n\r\n{}",
            "Z".repeat(60)
        );
        // UDP with a real checksum over the pseudo-header.
        let udp_len = 8 + sip.len();
        let mut udp = vec![0x13, 0xc4, 0x13, 0xc4];
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(sip.as_bytes());
        let mut sum: u32 = 0;
        let mut words = src.to_vec();
        words.extend_from_slice(&dst);
        words.extend_from_slice(&[0, 17]);
        words.extend_from_slice(&(udp_len as u16).to_be_bytes());
        words.extend_from_slice(&udp);
        if words.len() % 2 == 1 {
            words.push(0);
        }
        for w in words.as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*w));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        udp[6..8].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        // ESP-NULL around it: SPI, sequence, padding 1..n, Pad Length, Next
        // Header 17, a 12-octet ICV.
        let mut esp = 0x0000_1005u32.to_be_bytes().to_vec();
        esp.extend_from_slice(&3u32.to_be_bytes());
        esp.extend_from_slice(&udp);
        let pad = (4 - (udp.len() + 2) % 4) % 4;
        esp.extend((1..=pad).map(|i| i as u8));
        esp.push(pad as u8);
        esp.push(17);
        esp.extend(std::iter::repeat_n(0x77, 12));

        let frag = |chunk: &[u8], off_units: u16, mf: bool| -> Packet {
            let total_len = (20 + chunk.len()) as u16;
            let mut ip = vec![0x45, 0x00];
            ip.extend_from_slice(&total_len.to_be_bytes());
            ip.extend_from_slice(&0x4242u16.to_be_bytes());
            ip.extend_from_slice(&(off_units | if mf { 0x2000 } else { 0 }).to_be_bytes());
            ip.extend_from_slice(&[64, 50, 0, 0]); // proto 50 = ESP
            ip.extend_from_slice(&src);
            ip.extend_from_slice(&dst);
            ip.extend_from_slice(chunk);
            let mut eth = vec![0u8; 12];
            eth.extend_from_slice(&[0x08, 0x00]);
            eth.extend_from_slice(&ip);
            let len = eth.len();
            Packet::new(
                chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
                eth,
                len,
                len,
                None,
                1,
            )
        };
        let mut proc = PacketProcessor::new();
        assert!(proc.process(&frag(&esp[..48], 0, true)).is_empty());
        let out = proc.process(&frag(&esp[48..], 6, false));
        assert_eq!(out.len(), 1, "one datagram out of the two fragments");
        assert_eq!(out[0].transport, parse::TransportProto::Udp);
        assert_eq!((out[0].src_port, out[0].dst_port), (5060, 5060));
        assert_eq!(&out[0].payload[..], sip.as_bytes());
        assert_eq!(out[0].ip_protocol, 17);
        Ok(())
    }

    /// At the `max_sessions` cap the held-partial map must evict the
    /// least-recently-updated connection, not an arbitrary one — an active
    /// session's partial data must survive while the stalest entry goes.
    #[test]
    fn leftover_eviction_removes_least_recently_updated() -> Result<(), TestError> {
        // Body incomplete (2 of 5 bytes) so the whole message is held.
        fn head(cid: &str) -> Vec<u8> {
            format!("MESSAGE sip:h SIP/2.0\r\nCall-ID: {cid}\r\nContent-Length: 5\r\n\r\nab")
                .into_bytes()
        }
        let mut proc = PacketProcessor::with_max_sessions(6);
        let h = head("a");
        for (i, port) in (6001..=6006).enumerate() {
            let cid = ["a", "b", "c", "d", "e", "f"][i];
            let out = proc.process(&tcp_frame_from(port, &head(cid), 1, true, false));
            assert!(out.is_empty(), "partial on {port} is held, not emitted");
        }
        // Refresh the first connection: one more (still incomplete) body byte,
        // making 6002 the least-recently-updated entry.
        let out = proc.process(&tcp_frame_from(6001, b"c", 1 + h.len() as u32, true, false));
        assert!(out.is_empty(), "refreshed partial still held");
        // A seventh connection overflows the cap of 6.
        let out = proc.process(&tcp_frame_from(6007, &head("g"), 1, true, false));
        assert!(out.is_empty());

        let ports: Vec<u16> = proc
            .tcp_sip_leftover
            .keys()
            .map(|(s, _)| s.port())
            .collect();
        assert_eq!(ports.len(), 6, "cap respected after eviction");
        assert!(
            ports.contains(&6001),
            "recently-updated entry must survive eviction: {ports:?}"
        );
        assert!(
            !ports.contains(&6002),
            "least-recently-updated entry is the eviction victim: {ports:?}"
        );
        Ok(())
    }

    /// Leading zeros and surrounding whitespace in a Content-Length value
    /// still parse to the correct body length.
    #[test]
    fn frame_content_length_whitespace_and_zeros() -> Result<(), TestError> {
        // Leading zeros and surrounding spaces in the CL value parse fine.
        let msg = b"OPTIONS sip:h SIP/2.0\r\nCall-ID: w\r\nContent-Length:  007\r\n\r\n\
                    1234567";
        let (ranges, consumed) = frame_tcp_sip(msg);
        assert_eq!(ranges.len(), 1);
        assert_eq!(consumed, msg.len(), "CL ' 007' == 7 body bytes consumed");
        Ok(())
    }

    // ── SCTP cross-packet DATA reassembly through the pipeline ──────────
    // End-to-end proof that `PacketProcessor::process` reassembles a SIP message
    // split across SCTP DATA fragments (B/middle/E) and still passes a
    // single-packet complete (B+E) chunk straight through.

    /// Build an Ethernet/IPv4/SCTP frame (10.0.0.1 → 10.0.0.2, ports 5060/5062)
    /// carrying one DATA chunk with the given fragment `flags`, TSN, and stream
    /// seq (stream id 0).
    fn sctp_frag_frame(flags: u8, tsn: u32, ssn: u16, payload: &[u8]) -> Packet {
        // DATA chunk: type(0) flags len(2) TSN(4) SID(2) SSN(2) PPID(4) value.
        let chunk_len = 4 + 12 + payload.len();
        let mut chunk = vec![0u8, flags];
        chunk.extend_from_slice(&(chunk_len as u16).to_be_bytes());
        chunk.extend_from_slice(&tsn.to_be_bytes());
        chunk.extend_from_slice(&0u16.to_be_bytes()); // stream id
        chunk.extend_from_slice(&ssn.to_be_bytes()); // stream seq
        chunk.extend_from_slice(&0u32.to_be_bytes()); // PPID
        chunk.extend_from_slice(payload);
        while chunk.len() % 4 != 0 {
            chunk.push(0);
        }

        let mut sctp = Vec::new();
        sctp.extend_from_slice(&5060u16.to_be_bytes()); // src port
        sctp.extend_from_slice(&5062u16.to_be_bytes()); // dst port
        sctp.extend_from_slice(&0x1234_5678u32.to_be_bytes()); // verification tag
        sctp.extend_from_slice(&0u32.to_be_bytes()); // checksum
        sctp.extend_from_slice(&chunk);

        let ip_total = (20 + sctp.len()) as u16;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&ip_total.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 132, 0, 0]); // id, DF, ttl, proto=SCTP
        ip.extend_from_slice(&[10, 0, 0, 1]);
        ip.extend_from_slice(&[10, 0, 0, 2]);
        ip.extend_from_slice(&sctp);

        let mut eth = vec![0u8; 12];
        eth.extend_from_slice(&[0x08, 0x00]); // IPv4
        eth.extend_from_slice(&ip);
        let len = eth.len();
        Packet::new(
            chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
            eth,
            len,
            len,
            None,
            1, // DLT_EN10MB
        )
    }

    /// A SIP message split across three SCTP DATA chunks (B / middle / E) in
    /// three packets is reassembled by `process`: nothing emerges until the E
    /// fragment, which yields the complete message with its ports recovered.
    #[test]
    fn process_reassembles_sctp_data_fragments() -> Result<(), TestError> {
        let sip: &[u8] =
            b"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/SCTP\r\nContent-Length: 4\r\n\r\nbody";
        let (p1, p2, p3) = (&sip[..24], &sip[24..56], &sip[56..]);
        let mut proc = PacketProcessor::new();

        assert!(
            proc.process(&sctp_frag_frame(0x02, 1, 0, p1)).is_empty(),
            "B fragment buffered, nothing emitted yet"
        );
        assert!(
            proc.process(&sctp_frag_frame(0x00, 2, 0, p2)).is_empty(),
            "middle fragment buffered, nothing emitted yet"
        );
        let out = proc.process(&sctp_frag_frame(0x01, 3, 0, p3));
        assert_eq!(out.len(), 1, "E fragment completes the reassembled message");
        assert_eq!(out[0].transport, parse::TransportProto::Sctp);
        assert_eq!((out[0].src_port, out[0].dst_port), (5060, 5062));
        assert_eq!(&out[0].payload[..], sip, "full SIP message reassembled");
        Ok(())
    }

    /// A single-packet complete (B+E) SCTP DATA chunk still passes straight
    /// through `process` unchanged — the reassembler must not disturb it.
    #[test]
    fn process_passes_single_packet_sctp_through() -> Result<(), TestError> {
        let sip: &[u8] = b"OPTIONS sip:h SIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let mut proc = PacketProcessor::new();
        let out = proc.process(&sctp_frag_frame(0x03, 1, 0, sip)); // B|E
        assert_eq!(out.len(), 1, "complete chunk emitted immediately");
        assert_eq!(out[0].transport, parse::TransportProto::Sctp);
        assert_eq!((out[0].src_port, out[0].dst_port), (5060, 5062));
        assert_eq!(&out[0].payload[..], sip);
        Ok(())
    }

    /// With `--no-reassembly` SCTP DATA fragments are not reassembled: each
    /// fragment passes through as its own (empty-payload) packet.
    #[test]
    fn no_reassembly_does_not_reassemble_sctp() -> Result<(), TestError> {
        let mut proc = PacketProcessor::new().with_reassembly(false);
        let out = proc.process(&sctp_frag_frame(0x02, 1, 0, b"INVITE sip:h SIP/2.0"));
        assert_eq!(out.len(), 1, "fragment passes through, not buffered");
        assert!(
            out[0].payload.is_empty(),
            "no reassembly leaves the fragment payload unrecovered"
        );
        Ok(())
    }

    // ── PacketProcessor::process dispatch (device-free) ─────────────────
    /// Tests of `PacketProcessor::process` dispatch that need no capture
    /// device: UDP pass-through, parse limits, and non-IP/garbage inputs.
    #[cfg(feature = "native")]
    mod processor {
        use super::*;
        use crate::capture::packet::Packet;
        use chrono::Utc;

        /// Any error a test can return; `?` converts into it.
        type TestError = Box<dyn std::error::Error>;

        /// Minimal Ethernet + IPv4 + UDP frame carrying `payload`.
        fn eth_ipv4_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
            let udp_len = 8 + payload.len() as u16;
            let ip_total = 20 + udp_len;
            let mut p = Vec::new();
            p.extend_from_slice(&[0xAA; 6]); // dst MAC
            p.extend_from_slice(&[0xBB; 6]); // src MAC
            p.extend_from_slice(&[0x08, 0x00]); // IPv4
            p.push(0x45); // ver/ihl
            p.push(0x00);
            p.extend_from_slice(&ip_total.to_be_bytes());
            p.extend_from_slice(&[0x00, 0x01]); // id
            p.extend_from_slice(&[0x40, 0x00]); // DF, offset 0
            p.push(64); // ttl
            p.push(17); // UDP
            p.extend_from_slice(&[0x00, 0x00]); // checksum
            p.extend_from_slice(&[10, 0, 0, 1]); // src ip
            p.extend_from_slice(&[10, 0, 0, 2]); // dst ip
            p.extend_from_slice(&src_port.to_be_bytes());
            p.extend_from_slice(&dst_port.to_be_bytes());
            p.extend_from_slice(&udp_len.to_be_bytes());
            p.extend_from_slice(&[0x00, 0x00]); // checksum
            p.extend_from_slice(payload);
            p
        }

        /// Wrap raw frame bytes `data` in a `Packet` stamped "now" with
        /// Ethernet link type.
        fn packet(data: Vec<u8>) -> Packet {
            let n = data.len();
            Packet::new(Utc::now(), data, n, n, None, 1) // linktype 1 = Ethernet
        }

        /// `frame`, an Ethernet/IPv4/UDP frame from [`eth_ipv4_udp`], as the
        /// same addresses, ports and payload carried in one TCP segment.
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        fn as_tcp_segment(frame: &[u8], seq: u32) -> Vec<u8> {
            let (headers, payload) = frame.split_at(42);
            let mut p = headers[..34].to_vec();
            p[23] = 6; // TCP
            let total = (20 + 20 + payload.len()) as u16;
            p[16..18].copy_from_slice(&total.to_be_bytes());
            p.extend_from_slice(&headers[34..38]); // the same two ports
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, 0]); // ack
            p.extend_from_slice(&[0x50, 0x18]); // 20-byte header, PSH+ACK
            p.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]); // window, checksum, urgent
            p.extend_from_slice(payload);
            p
        }

        /// `process_whole` is `process` for a packet reassembly passes
        /// through unchanged: a whole UDP datagram, a pre-parsed packet, and
        /// under `--no-reassembly` every packet. For a packet reassembly
        /// would hold or rebuild, a fragment or a TCP segment, it is `None`.
        /// A `--cores` worker shares one read of such a packet between
        /// workers only because the two agree.
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        #[test]
        fn process_whole_is_process_for_a_packet_reassembly_passes_through() -> Result<(), TestError>
        {
            let sip = b"INVITE sip:x SIP/2.0\r\nCall-ID: whole\r\n\r\n";
            let datagram = packet(eth_ipv4_udp(5060, 5060, sip));
            let mut fragment = eth_ipv4_udp(5060, 5060, sip);
            fragment[20..22].copy_from_slice(&[0x20, 0x00]); // More Fragments
            let fragment = packet(fragment);
            let segment = packet(as_tcp_segment(&eth_ipv4_udp(5060, 5060, sip), 7));
            let pre_parsed = |ip_protocol| {
                Packet::with_pre_parsed(
                    Utc::now(),
                    sip.to_vec(),
                    None,
                    crate::capture::packet::PreParsed {
                        src_addr: [10, 0, 0, 1].into(),
                        dst_addr: [10, 0, 0, 2].into(),
                        src_port: 5060,
                        dst_port: 5060,
                        ip_protocol,
                        hep: None,
                        vcon: None,
                    },
                )
            };
            let same =
                |whole: &PacketProcessor, p: &Packet, mut own: PacketProcessor, case: &str| {
                    let shared = whole.process_whole(p);
                    assert!(shared.is_some(), "{case}: passes through");
                    assert_eq!(
                        format!("{shared:?}"),
                        format!("{:?}", Some(own.process(p))),
                        "{case}: the same as process"
                    );
                };
            for limit in [None, Some(10)] {
                let fresh = || PacketProcessor::new().with_parse_limit(limit);
                same(&fresh(), &datagram, fresh(), "a UDP datagram");
                same(
                    &fresh(),
                    &pre_parsed(17),
                    fresh(),
                    "a pre-parsed UDP packet",
                );
            }
            let on = PacketProcessor::new();
            assert!(on.process_whole(&fragment).is_none(), "a fragment is held");
            assert!(
                on.process_whole(&segment).is_none(),
                "a segment is reassembled"
            );
            // A pre-parsed packet is a whole message whatever its transport:
            // HEP, uprobe and vCon sources hand over messages, not segments.
            same(
                &on,
                &pre_parsed(6),
                PacketProcessor::new(),
                "a pre-parsed TCP message",
            );
            let off = || PacketProcessor::new().with_reassembly(false);
            same(&off(), &fragment, off(), "a fragment under --no-reassembly");
            same(&off(), &segment, off(), "a segment under --no-reassembly");
            Ok(())
        }

        /// A plain UDP SIP packet yields exactly one parsed packet with the
        /// right transport and ports.
        #[test]
        fn udp_packet_yields_one_parsed() -> Result<(), TestError> {
            let mut proc = PacketProcessor::new();
            let frame = eth_ipv4_udp(5060, 5060, b"REGISTER sip:x SIP/2.0\r\n\r\n");
            let out = proc.process(&packet(frame));
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].transport, parse::TransportProto::Udp);
            assert_eq!(out[0].dst_port, 5060);
            Ok(())
        }

        /// A parse limit (`-S`/`--limitlen`) caps the emitted payload at N
        /// bytes.
        #[test]
        fn parse_limit_truncates_payload() -> Result<(), TestError> {
            // `-S`/`--limitlen`: only the first N bytes of each message are
            // handed downstream, independent of capture snaplen.
            let mut proc = PacketProcessor::new().with_parse_limit(Some(10));
            let sip = b"REGISTER sip:x SIP/2.0\r\nCall-ID: hidden-after-limit\r\n\r\n";
            let out = proc.process(&packet(eth_ipv4_udp(5060, 5060, sip)));
            assert_eq!(out.len(), 1);
            assert_eq!(
                out[0].payload.len(),
                10,
                "payload capped to the parse limit"
            );
            assert_eq!(&out[0].payload[..], &sip[..10]);
            Ok(())
        }

        /// Without a parse limit the full payload is preserved.
        #[test]
        fn parse_limit_none_keeps_full_payload() -> Result<(), TestError> {
            let mut proc = PacketProcessor::new();
            let sip = b"REGISTER sip:x SIP/2.0\r\n\r\n";
            let out = proc.process(&packet(eth_ipv4_udp(5060, 5060, sip)));
            assert_eq!(out[0].payload.len(), sip.len(), "no limit → full payload");
            Ok(())
        }

        /// A parse limit larger than the payload leaves it untouched.
        #[test]
        fn parse_limit_larger_than_payload_is_noop() -> Result<(), TestError> {
            let mut proc = PacketProcessor::new().with_parse_limit(Some(100_000));
            let sip = b"REGISTER sip:x SIP/2.0\r\n\r\n";
            let out = proc.process(&packet(eth_ipv4_udp(5060, 5060, sip)));
            assert_eq!(
                out[0].payload.len(),
                sip.len(),
                "limit beyond payload is a no-op"
            );
            Ok(())
        }

        /// A non-IP frame (ARP EtherType) yields no parsed packets.
        ///
        /// Keyed even though it asserts nothing about the tally: the frame it
        /// feeds is undecodable, so it BUMPS the process-global counter, and a
        /// test that asserts an exact tally must not have this running beside
        /// it.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn non_ip_frame_yields_nothing() -> Result<(), TestError> {
            let mut proc = PacketProcessor::with_max_sessions(16);
            // EtherType 0x0806 (ARP) — not IP, so parse yields no ParsedPacket.
            let mut frame = vec![0xAAu8; 6];
            frame.extend_from_slice(&[0xBB; 6]);
            frame.extend_from_slice(&[0x08, 0x06]); // ARP
            frame.extend_from_slice(&[0u8; 28]);
            assert!(proc.process(&packet(frame)).is_empty());
            Ok(())
        }

        /// Bytes too short to be a valid frame hit the parse-error path and
        /// yield nothing.
        ///
        /// Keyed for the reason above: the parse error is counted.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn truncated_garbage_yields_nothing() -> Result<(), TestError> {
            let mut proc = PacketProcessor::new();
            // Too short to be a valid Ethernet/IP frame -> parse error path.
            assert!(proc.process(&packet(vec![0x01, 0x02, 0x03])).is_empty());
            Ok(())
        }

        /// Inside [`untallied`], a counter routed through [`tally`] does not
        /// move; outside it, it does. Every process-wide capture counter a
        /// `--cores` copy could reach is incremented through `tally`.
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn a_counter_does_not_move_inside_untallied() -> Result<(), TestError> {
            let counter = AtomicU64::new(0);
            untallied(|| tally(&counter, 3));
            assert_eq!(counter.load(Ordering::Relaxed), 0, "suppressed");
            tally(&counter, 3);
            assert_eq!(counter.load(Ordering::Relaxed), 3, "counted again after");
            // Nested scopes restore the outer state, not "on".
            untallied(|| {
                untallied(|| tally(&counter, 1));
                tally(&counter, 1);
            });
            assert_eq!(counter.load(Ordering::Relaxed), 3, "still suppressed");
            Ok(())
        }

        /// Inside [`deferred`], what [`tally`] adds to that counter collects on
        /// this thread and lands once, when the scope ends. Another counter
        /// moves as usual, and [`untallied`] still suppresses.
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn a_deferred_counter_moves_once_when_the_scope_ends() -> Result<(), TestError> {
            let counter = AtomicU64::new(0);
            let other = AtomicU64::new(0);
            let inside = deferred(&counter, || {
                tally(&counter, 2);
                tally(&counter, 3);
                tally(&other, 1);
                untallied(|| tally(&counter, 4));
                (
                    counter.load(Ordering::Relaxed),
                    other.load(Ordering::Relaxed),
                )
            });
            assert_eq!(inside, (0, 1), "held back inside; another counter moves");
            assert_eq!(
                counter.load(Ordering::Relaxed),
                5,
                "landed once, untallied excluded"
            );
            tally(&counter, 1);
            assert_eq!(counter.load(Ordering::Relaxed), 6, "counted directly after");
            Ok(())
        }

        /// A scope opened inside another leaves the outer one in charge: the
        /// inner counter is counted directly and the outer count still lands.
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn a_nested_scope_does_not_lose_the_outer_count() -> Result<(), TestError> {
            let outer = AtomicU64::new(0);
            let inner = AtomicU64::new(0);
            deferred(&outer, || {
                tally(&outer, 1);
                deferred(&inner, || tally(&inner, 2));
                tally(&outer, 1);
            });
            assert_eq!(inner.load(Ordering::Relaxed), 2);
            assert_eq!(outer.load(Ordering::Relaxed), 2);
            Ok(())
        }

        /// A scope ended by a panic still lands what it collected, so a worker
        /// that dies mid-read does not lose the packets it counted.
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn a_deferred_count_lands_when_the_scope_panics() -> Result<(), TestError> {
            let counter = AtomicU64::new(0);
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                deferred(&counter, || {
                    tally(&counter, 7);
                    std::panic::resume_unwind(Box::new("worker died"))
                })
            }));
            assert!(unwound.is_err());
            assert_eq!(counter.load(Ordering::Relaxed), 7);
            tally(&counter, 1);
            assert_eq!(counter.load(Ordering::Relaxed), 8, "the scope was closed");
            Ok(())
        }

        /// A frame a `--cores` worker reads only as a copy is not counted as
        /// undecodable a second time: the worker that owns it counts it.
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn an_untallied_frame_is_not_counted_as_undecodable() -> Result<(), TestError> {
            // Read from each read's own ledger: the process-wide total also
            // moves with every other lib test that decodes a bad frame.
            let mut proc = PacketProcessor::new();
            let (copy, ledger) = crate::capture::test_ledger::counting(|| {
                untallied(|| proc.process(&packet(vec![0x01, 0x02, 0x03])))
            });
            assert!(copy.is_empty(), "the copy parses to nothing");
            assert_eq!(ledger.undecodable_frames(), 0, "the copy is not counted");
            let (owned, ledger) = crate::capture::test_ledger::counting(|| {
                proc.process(&packet(vec![0x01, 0x02, 0x03]))
            });
            assert!(owned.is_empty(), "the owner's read parses to nothing");
            assert_eq!(ledger.undecodable_frames(), 1, "the owner's read is");
            Ok(())
        }

        /// `sweep` on a processor with no tracked state is a safe no-op.
        #[test]
        fn sweep_is_safe_on_empty_state() -> Result<(), TestError> {
            let mut proc = PacketProcessor::default();
            proc.sweep(); // exercises both reassembler sweeps with no entries
            Ok(())
        }
    }

    /// The undecodable-frame tally: a frame the parser cannot turn into a
    /// [`ParsedPacket`] must be counted, by reason, with the number that
    /// identifies the reason.
    ///
    /// Every test here drives the tally through
    /// [`PacketProcessor::process`] — the real swallow site — rather than
    /// calling the recorder directly, so a wiring regression that leaves the
    /// counter correct but unreached still fails.
    ///
    /// The tally is process-global (every worker thread of the parallel
    /// pipeline has its own `PacketProcessor` and a scrape asks about the
    /// capture, not about one worker), so these tests reset it on entry and
    /// hold the `undecodable_tally` serial key.
    ///
    /// The key is shared with every other test in this binary that moves the
    /// tally or asserts on it — `capture::tests::processor`,
    /// `output::prometheus`, `output::prometheus_server`, `app::batch` and
    /// `tui::controllers::file_open`. An unkeyed `#[serial]` here would take a
    /// DIFFERENT lock from those, which is exactly the arrangement that let
    /// `for_scrape_loads_capture_quality` fail on one run in three.
    mod undecodable {
        use super::*;
        use chrono::Utc;

        /// Any error a test can return; `?` converts into it.
        type TestError = Box<dyn std::error::Error>;

        /// Wrap raw frame bytes in a `Packet` with an explicit link type.
        fn packet_dlt(data: Vec<u8>, link_type: i32) -> Packet {
            let n = data.len();
            Packet::new(Utc::now(), data, n, n, None, link_type)
        }

        /// Ethernet frame whose EtherType is `et`, carrying `payload`.
        fn eth(et: u16, payload: &[u8]) -> Vec<u8> {
            let mut f = vec![0xAAu8; 6];
            f.extend_from_slice(&[0xBB; 6]);
            f.extend_from_slice(&et.to_be_bytes());
            f.extend_from_slice(payload);
            f
        }

        /// Ethernet + IPv4 frame declaring IP protocol `proto` with a 20-byte
        /// body the transport slicer will not recognize as UDP/TCP/SCTP.
        fn eth_ipv4_proto(proto: u8) -> Vec<u8> {
            let mut ip = vec![0x45u8, 0x00];
            ip.extend_from_slice(&40u16.to_be_bytes()); // total length
            ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, proto, 0x00, 0x00]);
            ip.extend_from_slice(&[10, 0, 0, 1]);
            ip.extend_from_slice(&[10, 0, 0, 2]);
            ip.extend_from_slice(&[0u8; 20]); // opaque protocol body
            eth(0x0800, &ip)
        }

        /// A well-formed Ethernet + ARP frame (`who-has target`): decodes
        /// cleanly and carries no IP layer, which is the `NotIp` path.
        fn eth_arp(target: [u8; 4]) -> Vec<u8> {
            let mut arp = vec![0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01];
            arp.extend_from_slice(&[0xBB; 6]); // sender MAC
            arp.extend_from_slice(&[10, 0, 0, 1]); // sender IP
            arp.extend_from_slice(&[0x00; 6]); // target MAC (unknown)
            arp.extend_from_slice(&target);
            eth(0x0806, &arp)
        }

        /// Ethernet + IPv4 + UDP frame carrying `payload` between two ports —
        /// the control case that must leave the tally untouched.
        fn eth_ipv4_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
            let udp_len = 8 + payload.len() as u16;
            let mut ip = vec![0x45u8, 0x00];
            ip.extend_from_slice(&(20 + udp_len).to_be_bytes());
            ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0x00, 0x00]);
            ip.extend_from_slice(&[10, 0, 0, 1]);
            ip.extend_from_slice(&[10, 0, 0, 2]);
            ip.extend_from_slice(&src_port.to_be_bytes());
            ip.extend_from_slice(&dst_port.to_be_bytes());
            ip.extend_from_slice(&udp_len.to_be_bytes());
            ip.extend_from_slice(&[0x00, 0x00]); // checksum: not computed
            ip.extend_from_slice(payload);
            eth(0x0800, &ip)
        }

        /// Feed `frames` (bytes, link type) through a fresh processor after
        /// clearing the tally, and return the report.
        fn tally(frames: &[(Vec<u8>, i32)]) -> UndecodableReport {
            reset_undecodable_frames();
            let mut proc = PacketProcessor::new();
            for (data, dlt) in frames {
                proc.process(&packet_dlt(data.clone(), *dlt));
            }
            undecodable_report()
        }

        /// A link type sipnab has no decoder for is counted, and the DLT
        /// NUMBER is carried: "unsupported link type" without the number
        /// names no capture format an operator can act on.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn unsupported_link_type_carries_the_dlt_number() -> Result<(), TestError> {
            let r = tally(&[
                (vec![0u8; 64], 147),
                (vec![0u8; 64], 147),
                (vec![0u8; 64], 143),
            ]);
            assert_eq!(r.frames, 3, "every frame failed to decode");
            assert_eq!(r.reasons_dropped, 0, "three reasons fit the slot table");
            assert_eq!(
                r.reasons,
                vec![
                    UndecodableTally {
                        reason: UndecodableReason::UnsupportedLinkType(147),
                        frames: 2,
                    },
                    UndecodableTally {
                        reason: UndecodableReason::UnsupportedLinkType(143),
                        frames: 1,
                    },
                ],
                "busiest reason first, each carrying its own DLT number"
            );
            Ok(())
        }

        /// A frame that decoded but carries no IP layer takes its EtherType
        /// from what the decoder handed out — 0x8847 (MPLS) here — never from
        /// a second walk of the bytes.
        #[test]
        fn not_ip_takes_the_ethertype_it_is_given() -> Result<(), TestError> {
            let reason = classify_undecodable(
                &CaptureError::NotIp {
                    what: "packet",
                    ethertype: None,
                },
                FrameFacts {
                    ethertype: Some(0x8847),
                    ..FrameFacts::UNRECORDED
                },
            );
            assert_eq!(reason, Some(UndecodableReason::NotIp(Some(0x8847))));
            Ok(())
        }

        /// With no EtherType handed out the reason says *not recorded* rather
        /// than inventing one. A wrong number stated confidently is worse than
        /// no number: it is the same defect this tally exists to remove.
        #[test]
        fn not_ip_without_a_recorded_ethertype_says_so() -> Result<(), TestError> {
            let reason = classify_undecodable(
                &CaptureError::NotIp {
                    what: "ARP packet",
                    ethertype: None,
                },
                FrameFacts::UNRECORDED,
            );
            assert_eq!(reason, Some(UndecodableReason::NotIp(None)));
            Ok(())
        }

        /// "IP layer with no payload" is the not-IP family, not truncation.
        /// This is the error a well-formed ARP frame produces, and filing ARP
        /// under "truncated" would send an operator to raise a snaplen that
        /// was never the problem.
        #[test]
        fn no_ip_payload_is_not_ip_rather_than_truncation() -> Result<(), TestError> {
            assert_eq!(
                classify_undecodable(
                    &CaptureError::NoIpPayload { what: "packet" },
                    FrameFacts {
                        ethertype: Some(0x0806),
                        ..FrameFacts::UNRECORDED
                    },
                ),
                Some(UndecodableReason::NotIp(Some(0x0806))),
            );
            assert_eq!(
                classify_undecodable(
                    &CaptureError::TooShort {
                        what: "Linux SLL2 packet",
                        need: 20,
                        got: 10,
                    },
                    FrameFacts::UNRECORDED,
                ),
                Some(UndecodableReason::Truncated),
                "a stated need/got IS truncation",
            );
            Ok(())
        }

        /// IP that carries no transport sipnab handles takes the IP PROTOCOL
        /// number it is given — 50 (ESP) here.
        #[test]
        fn no_transport_takes_the_ip_protocol_it_is_given() -> Result<(), TestError> {
            let reason = classify_undecodable(
                &CaptureError::NoTransport,
                FrameFacts {
                    ip_protocol: Some(50),
                    ..FrameFacts::UNRECORDED
                },
            );
            assert_eq!(reason, Some(UndecodableReason::NoTransport(Some(50))));
            Ok(())
        }

        /// With no protocol handed out the reason says *not recorded*.
        #[test]
        fn no_transport_without_a_recorded_protocol_says_so() -> Result<(), TestError> {
            let reason = classify_undecodable(&CaptureError::NoTransport, FrameFacts::UNRECORDED);
            assert_eq!(reason, Some(UndecodableReason::NoTransport(None)));
            Ok(())
        }

        /// Two errors already carry their own number, so they are fully named
        /// with no help from `FrameFacts`: a GRE inner protocol IS an
        /// EtherType, and the pre-parsed (HEP) path states its IP protocol.
        #[test]
        fn errors_that_carry_their_own_number_need_no_facts() -> Result<(), TestError> {
            assert_eq!(
                classify_undecodable(
                    &CaptureError::UnsupportedGreProtocol(0x880B),
                    FrameFacts::UNRECORDED
                ),
                Some(UndecodableReason::NotIp(Some(0x880B))),
            );
            assert_eq!(
                classify_undecodable(
                    &CaptureError::UnsupportedIpProtocol(50),
                    FrameFacts::UNRECORDED
                ),
                Some(UndecodableReason::NoTransport(Some(50))),
            );
            Ok(())
        }

        /// A Linux cooked v2 frame carrying LLDP.
        fn sll2_lldp() -> Vec<u8> {
            let mut frame = vec![0x88, 0xCC, 0, 0, 0, 0, 0, 2, 0, 1, 0, 6];
            frame.extend_from_slice(&[0u8; 8 + 46]);
            frame
        }

        /// End to end through the real swallow site: a frame with no IP layer
        /// and a frame with no usable transport are both counted. The IP
        /// protocol and the EtherType travel out with the error, so the ESP frame
        /// is named 50, ARP 0x0806 and LLDP 0x88CC, on Ethernet and on the
        /// cooked header of `-d any`. A length is not an EtherType.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn frames_with_no_ip_or_no_transport_are_counted_by_their_number() -> Result<(), TestError>
        {
            let r = tally(&[
                (eth_arp([10, 0, 0, 2]), 1),  // ARP: decodes, carries no IP
                (eth_arp([10, 0, 0, 3]), 1),  // a second ARP frame
                (eth_ipv4_proto(50), 1),      // ESP: IP, no transport sipnab handles
                (eth(0x88CC, &[0u8; 46]), 1), // LLDP
                (sll2_lldp(), 276),
                (eth(38, &[0x42; 46]), 1), // spanning tree: 802.3 with a length
            ]);
            assert_eq!(r.frames, 6, "none produced a parsed packet");
            assert_eq!(r.reasons_dropped, 0);
            assert_eq!(
                r.reasons,
                vec![
                    UndecodableTally {
                        reason: UndecodableReason::NotIp(Some(0x0806)),
                        frames: 2,
                    },
                    UndecodableTally {
                        reason: UndecodableReason::NotIp(Some(0x88CC)),
                        frames: 2,
                    },
                    UndecodableTally {
                        reason: UndecodableReason::NoTransport(Some(50)),
                        frames: 1,
                    },
                    UndecodableTally {
                        reason: UndecodableReason::NotIp(None),
                        frames: 1,
                    },
                ],
                "counted and classified, each by its number"
            );
            Ok(())
        }

        /// A fragmented ESP datagram that is NOT NULL-encrypted can only be
        /// judged once reassembled, and is then counted under ESP's number --
        /// never emitted as a datagram of ciphertext.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_fragmented_encrypted_esp_datagram_is_counted_as_esp() -> Result<(), TestError> {
            let mut esp = 0x0000_2002u32.to_be_bytes().to_vec();
            esp.extend_from_slice(&1u32.to_be_bytes());
            let mut x: u32 = 0x1234_5678;
            for _ in 0..120 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                esp.push(x as u8);
            }
            let frag = |chunk: &[u8], off_units: u16, mf: bool| -> Vec<u8> {
                let mut ip = vec![0x45, 0x00];
                ip.extend_from_slice(&((20 + chunk.len()) as u16).to_be_bytes());
                ip.extend_from_slice(&0x0e5bu16.to_be_bytes());
                ip.extend_from_slice(&(off_units | if mf { 0x2000 } else { 0 }).to_be_bytes());
                ip.extend_from_slice(&[64, 50, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
                ip.extend_from_slice(chunk);
                let mut eth = vec![0u8; 12];
                eth.extend_from_slice(&[0x08, 0x00]);
                eth.extend_from_slice(&ip);
                eth
            };
            reset_undecodable_frames();
            let mut proc = PacketProcessor::new();
            let a = proc.process(&packet_dlt(frag(&esp[..64], 0, true), 1));
            let b = proc.process(&packet_dlt(frag(&esp[64..], 8, false), 1));
            assert!(a.is_empty() && b.is_empty(), "no datagram of ciphertext");
            let r = undecodable_report();
            assert_eq!(
                r.reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::NoTransport(Some(50)),
                    frames: 1,
                }]
            );
            Ok(())
        }

        /// A frame shorter than the link header it claims is counted as
        /// truncated, not as a decode error: the remedy is a bigger snaplen,
        /// not a parser fix.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn short_frame_counts_as_truncated() -> Result<(), TestError> {
            // DLT_LINUX_SLL2 needs 20 header bytes; 10 is a truncated frame.
            let r = tally(&[(vec![0u8; 10], 276)]);
            assert_eq!(r.frames, 1);
            assert_eq!(
                r.reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::Truncated,
                    frames: 1,
                }]
            );
            Ok(())
        }

        /// Bytes the decoder rejects outright are counted as a decode error.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn rejected_bytes_count_as_a_decode_error() -> Result<(), TestError> {
            // Three bytes on Ethernet: too short for etherparse to slice at all.
            let r = tally(&[(vec![0x01, 0x02, 0x03], 1)]);
            assert_eq!(r.frames, 1);
            assert_eq!(
                r.reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::DecodeError,
                    frames: 1,
                }]
            );
            Ok(())
        }

        /// A frame whose parser panics is counted
        /// as a decode error, the caller gets an error for that frame, and the
        /// run goes on. The panic comes from the parser handed in, because no
        /// real frame is known to make the decoder panic.
        #[cfg(feature = "native")]
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_frame_whose_parser_panics_is_a_decode_error() -> Result<(), TestError> {
            reset_undecodable_frames();
            let before = crate::crash::contained_panics();
            let packet = packet_dlt(vec![0u8; 64], 1);
            let got = decode_frame_with(&packet, |_| -> Result<ParsedPacket, CaptureError> {
                panic!("hostile frame probe")
            });
            assert!(
                matches!(got, Err(CaptureError::PacketDecode { .. })),
                "a panicking parser is a decode error for that frame"
            );
            assert_eq!(
                undecodable_report().reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::DecodeError,
                    frames: 1,
                }]
            );
            assert!(
                crate::crash::contained_panics() > before,
                "the panic is counted"
            );
            Ok(())
        }

        /// A packet sipnab decodes fully leaves the tally at zero. Without
        /// this the counter could read "everything failed" on a clean capture
        /// and the whole signal would be worthless.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_decoded_packet_is_never_counted() -> Result<(), TestError> {
            let r = tally(&[(
                eth_ipv4_udp(5060, 5060, b"REGISTER sip:x SIP/2.0\r\n\r\n"),
                1,
            )]);
            assert_eq!(r.frames, 0, "a decoded frame is not undecodable");
            assert!(r.reasons.is_empty());
            Ok(())
        }

        /// ICMP is UNDERSTOOD — `parse_packet` records the quote as dialog
        /// evidence and then declines to emit a `ParsedPacket`. Counting it
        /// as undecodable would make every capture carrying an ICMP error
        /// look partly unread.
        ///
        /// Holds `icmp_evidence` as well, and the second key is not about this
        /// assertion at all. The quote below carries no payload past the UDP
        /// header, so it is not a SIP request, so `record_icmp_error` files it
        /// in the process-global MEDIA store -- and one filed quote is all it
        /// takes to raise the capture-wide ICMP section on every surface. This
        /// was the only lib test writing that store, measured by instrumenting
        /// `record_media_icmp_error` on 2026-08-26, and it held a different key
        /// from the tests that read it, so it could and did poison one of them
        /// mid-assertion. Two keys over one global is no mutual exclusion.
        #[test]
        #[serial_test::serial(undecodable_tally, icmp_evidence)]
        fn icmp_is_understood_and_not_counted() -> Result<(), TestError> {
            // Ethernet + IPv4 + ICMP port-unreachable quoting a UDP datagram.
            let quoted = {
                let mut ip = vec![0x45u8, 0x00];
                ip.extend_from_slice(&28u16.to_be_bytes());
                ip.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00]);
                ip.extend_from_slice(&[10, 0, 0, 1]);
                ip.extend_from_slice(&[10, 0, 0, 2]);
                ip.extend_from_slice(&5060u16.to_be_bytes());
                ip.extend_from_slice(&5060u16.to_be_bytes());
                ip.extend_from_slice(&8u16.to_be_bytes());
                ip.extend_from_slice(&[0x00, 0x00]);
                ip
            };
            let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0]; // dest unreachable / port
            icmp.extend_from_slice(&quoted);
            let mut ip = vec![0x45u8, 0x00];
            ip.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
            ip.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 1, 0x00, 0x00]);
            ip.extend_from_slice(&[10, 0, 0, 9]);
            ip.extend_from_slice(&[10, 0, 0, 1]);
            ip.extend_from_slice(&icmp);

            let r = tally(&[(eth(0x0800, &ip), 1)]);
            assert_eq!(r.frames, 0, "ICMP is decoded, not undecodable");

            // Leave the global as it was found. The quote above is now sitting
            // in the media evidence store, and one quote is enough to raise the
            // capture-wide ICMP section on every surface that renders it. The
            // key overlapping above keeps the readers out while this runs; this
            // keeps them from finding it afterwards.
            crate::pipeline::reset_icmp_evidence();
            Ok(())
        }

        /// More distinct numbers than the slot table holds: the TOTAL stays
        /// exact and the frames whose number was lost are reported as lost,
        /// rather than silently vanishing from the total.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn slot_overflow_keeps_the_total_exact_and_says_what_it_lost() -> Result<(), TestError> {
            let frames: Vec<(Vec<u8>, i32)> = (0..UNDECODABLE_REASON_SLOTS + 4)
                .map(|i| (vec![0u8; 64], 200 + i as i32))
                .collect();
            let want = frames.len() as u64;
            let r = tally(&frames);
            assert_eq!(r.frames, want, "the total counts every frame");
            assert_eq!(
                r.reasons.len(),
                UNDECODABLE_REASON_SLOTS,
                "the table holds exactly its capacity"
            );
            assert_eq!(r.reasons_dropped, 4, "the four beyond capacity are named");
            assert_eq!(
                r.reasons.iter().map(|t| t.frames).sum::<u64>() + r.reasons_dropped,
                r.frames,
                "the breakdown plus what it dropped must equal the total"
            );
            Ok(())
        }

        /// The counter is monotonic across packets until reset, and reset
        /// returns it to zero.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn reset_clears_the_tally() -> Result<(), TestError> {
            let r = tally(&[(vec![0u8; 64], 147)]);
            assert_eq!(r.frames, 1);
            reset_undecodable_frames();
            let after = undecodable_report();
            assert_eq!(after.frames, 0);
            assert!(after.reasons.is_empty());
            assert_eq!(after.reasons_dropped, 0);
            Ok(())
        }

        /// Every reason renders both a human sentence carrying its number and
        /// a stable metric label. A label without the number is the defect
        /// this whole tally exists to fix.
        #[test]
        fn reasons_render_their_number_in_both_forms() -> Result<(), TestError> {
            let cases = [
                (
                    UndecodableReason::UnsupportedLinkType(0),
                    "unsupported link type 0",
                    "unsupported_link_type_0",
                ),
                (
                    UndecodableReason::NotIp(Some(0x8847)),
                    "not IP (EtherType 0x8847)",
                    "not_ip_ethertype_0x8847",
                ),
                (
                    UndecodableReason::NotIp(None),
                    "not IP (EtherType not recorded)",
                    "not_ip_ethertype_unrecorded",
                ),
                // ESP is named for what it is: the one IP protocol whose
                // payload sipnab reads only when it proves NULL encryption.
                (
                    UndecodableReason::NoTransport(Some(50)),
                    "ESP not NULL-encrypted (IP protocol 50)",
                    "no_transport_ip_protocol_50",
                ),
                (
                    UndecodableReason::NoTransport(Some(89)),
                    "no transport (IP protocol 89)",
                    "no_transport_ip_protocol_89",
                ),
                (
                    UndecodableReason::NoTransport(None),
                    "no transport (IP protocol not recorded)",
                    "no_transport_ip_protocol_unrecorded",
                ),
                (
                    UndecodableReason::Truncated,
                    "truncated frame",
                    "truncated_frame",
                ),
                (
                    UndecodableReason::DecodeError,
                    "decode error",
                    "decode_error",
                ),
            ];
            for (reason, sentence, label) in cases {
                assert_eq!(reason.to_string(), sentence);
                assert_eq!(reason.label(), label);
            }
            Ok(())
        }

        /// `frame` recorded with its last `cut` bytes missing, on `link_type`:
        /// what a snaplen does, stated in the record's own lengths.
        fn cut_short(frame: Vec<u8>, cut: usize, link_type: i32) -> Packet {
            let origlen = frame.len();
            let kept = frame[..origlen - cut].to_vec();
            let caplen = kept.len();
            Packet::new(Utc::now(), kept, caplen, origlen, None, link_type)
        }

        /// The rule itself: a frame is snapped when it captured fewer bytes
        /// than crossed the wire, and not when it captured all of them.
        #[test]
        fn a_frame_is_snapped_exactly_when_it_captured_less_than_the_wire_carried()
        -> Result<(), TestError> {
            let at = |caplen: usize, origlen: usize| {
                Packet::new(Utc::now(), vec![0u8; caplen], caplen, origlen, None, 1)
            };
            assert!(at(96, 1500).is_snapped(), "headers only is snapped");
            assert!(at(1499, 1500).is_snapped(), "one byte short is snapped");
            assert!(!at(1500, 1500).is_snapped(), "a whole frame is not snapped");
            Ok(())
        }

        /// A frame the capture cut short is counted as snapped exactly once,
        /// whether or not it still decodes, and an intact frame is not counted.
        ///
        /// Driven through the processor every reader feeds. The counter used to
        /// live in the one packet constructor that only the `--cores` reader
        /// called, so the default reader, the merged-pcapng reader, live
        /// capture and every replay counted nothing.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_snapped_frame_is_counted_once_whether_or_not_it_decodes() -> Result<(), TestError> {
            reset_undecodable_frames();
            let mut proc = PacketProcessor::new();

            proc.process(&packet_dlt(eth_ipv4_udp(5060, 5060, b"whole"), 1));
            assert_eq!(snapped_frames(), 0, "an intact frame is not snapped");

            // Cut inside the IP packet: the bytes its header promises are gone.
            let lost = proc.process(&cut_short(eth_ipv4_udp(5060, 5060, b"cut short"), 5, 1));
            assert!(
                lost.is_empty(),
                "a frame cut inside its datagram produces nothing"
            );
            assert_eq!(snapped_frames(), 1, "the undecodable snapped frame counts");

            // Cut only past the IP packet, as a capture that drops the Ethernet
            // trailer does: the datagram is whole, so it decodes.
            let mut trailed = eth_ipv4_udp(5060, 5060, b"whole datagram");
            trailed.extend_from_slice(&[0u8; 4]);
            let kept = proc.process(&cut_short(trailed, 4, 1));
            assert_eq!(kept.len(), 1, "a frame cut past its datagram still decodes");
            assert_eq!(
                snapped_frames(),
                2,
                "the decodable snapped frame counts too"
            );
            reset_undecodable_frames();
            Ok(())
        }

        /// A snapped frame that produced nothing is filed as TRUNCATED, never as
        /// a decode error.
        ///
        /// The decoder rejects it because its IP header promises bytes the
        /// capture never kept. "Decode error" sends an operator hunting for a
        /// frame format sipnab cannot read, when the remedy is `--snaplen`.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_snapped_frame_that_cannot_decode_is_filed_as_truncated() -> Result<(), TestError> {
            reset_undecodable_frames();
            let mut proc = PacketProcessor::new();
            proc.process(&cut_short(eth_ipv4_udp(5060, 5060, b"cut short"), 5, 1));
            let r = undecodable_report();
            assert_eq!(r.frames, 1);
            assert_eq!(
                r.reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::Truncated,
                    frames: 1
                }]
            );
            reset_undecodable_frames();
            Ok(())
        }

        /// The snap is blamed only for what a snap can cause.
        ///
        /// A frame on a link type sipnab has no decoder for would produce
        /// nothing however much of it was kept, so filing it as truncated would
        /// send the operator to raise a snaplen that was never the problem, and
        /// would hide the DLT number that names the real one.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn a_snapped_frame_keeps_a_reason_its_length_did_not_cause() -> Result<(), TestError> {
            reset_undecodable_frames();
            let mut proc = PacketProcessor::new();
            proc.process(&cut_short(vec![0u8; 64], 8, 147));
            let r = undecodable_report();
            assert_eq!(
                r.reasons,
                vec![UndecodableTally {
                    reason: UndecodableReason::UnsupportedLinkType(147),
                    frames: 1
                }]
            );
            assert_eq!(snapped_frames(), 1, "it is still a snapped frame");
            reset_undecodable_frames();
            Ok(())
        }
    }
}

/// The shared count-and-warn step of every counter of discarded data
/// (oversized WebSocket frames and SIP/TCP messages), driven on counters of
/// the test's own so no other test's tally can reach them.
#[cfg(all(test, feature = "native"))]
mod tally_and_warn_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// What every site does with [`tally_warning_due`]: log its own line
    /// with the total when one is due.
    fn tally_and_warn(counter: &AtomicU64, n: u64, warning: impl FnOnce(u64) -> String) -> bool {
        match tally_warning_due(counter, n) {
            Some(total) => {
                tracing::warn!("{}", warning(total));
                true
            }
            None => false,
        }
    }

    /// Lines of `f`'s WARN output that carry `tag`.
    fn warned(tag: &str, f: impl FnOnce()) -> Vec<String> {
        crate::test_utils::capture_logs(tracing::Level::WARN, f)
            .lines()
            .filter(|l| l.contains(tag))
            .map(str::to_owned)
            .collect()
    }

    /// Record `times` losses of `n` on a fresh counter; the counter after.
    fn run(times: u64, n: u64, tag: &'static str) -> (u64, Vec<String>) {
        let counter = AtomicU64::new(0);
        let lines = warned(tag, || {
            for _ in 0..times {
                tally_and_warn(&counter, n, |total| format!("{tag} total {total}"));
            }
        });
        (counter.load(Ordering::Relaxed), lines)
    }

    #[test]
    fn the_first_loss_counts_and_warns() -> Result<(), TestError> {
        let (count, lines) = run(1, 1, "tw-first");
        assert_eq!(count, 1, "counted");
        assert_eq!(lines.len(), 1, "warned once: {lines:?}");
        assert!(
            lines[0].contains("tw-first total 1"),
            "with the total: {lines:?}"
        );
        Ok(())
    }

    #[test]
    fn nine_losses_warn_once() -> Result<(), TestError> {
        let (count, lines) = run(9, 1, "tw-nine");
        assert_eq!(count, 9, "counted");
        assert_eq!(lines.len(), 1, "only the first: {lines:?}");
        Ok(())
    }

    #[test]
    fn ten_losses_warn_twice() -> Result<(), TestError> {
        let (count, lines) = run(10, 1, "tw-ten");
        assert_eq!(count, 10, "counted");
        assert_eq!(lines.len(), 2, "at 1 and 10: {lines:?}");
        assert!(lines[1].contains("tw-ten total 10"), "{lines:?}");
        Ok(())
    }

    #[test]
    fn a_thousand_losses_warn_four_times() -> Result<(), TestError> {
        let (count, lines) = run(1000, 1, "tw-thousand");
        assert_eq!(count, 1000, "counted");
        assert_eq!(lines.len(), 4, "at 1, 10, 100, 1000: {lines:?}");
        Ok(())
    }

    #[test]
    fn a_batch_adds_its_size() -> Result<(), TestError> {
        let (count, lines) = run(3, 7, "tw-batch");
        assert_eq!(count, 21, "3 x 7");
        assert_eq!(lines.len(), 2, "at 7 and at 14 (passing 10): {lines:?}");
        Ok(())
    }

    #[test]
    fn a_zero_loss_counts_and_says_nothing() -> Result<(), TestError> {
        let (count, lines) = run(5, 0, "tw-zero");
        assert_eq!(count, 0, "nothing lost");
        assert!(lines.is_empty(), "nothing said: {lines:?}");
        Ok(())
    }

    #[test]
    fn untallied_work_counts_and_says_nothing() -> Result<(), TestError> {
        let counter = AtomicU64::new(0);
        let lines = warned("tw-untallied", || {
            untallied(|| {
                tally_and_warn(&counter, 1, |t| format!("tw-untallied {t}"));
            });
        });
        assert_eq!(counter.load(Ordering::Relaxed), 0, "a copy is not counted");
        assert!(lines.is_empty(), "and not said: {lines:?}");
        Ok(())
    }

    #[test]
    fn the_return_says_whether_it_warned() -> Result<(), TestError> {
        let counter = AtomicU64::new(0);
        let said: Vec<bool> = (0..11)
            .map(|_| tally_and_warn(&counter, 1, |t| format!("tw-ret {t}")))
            .collect();
        let at: Vec<usize> = said
            .iter()
            .enumerate()
            .filter(|(_, s)| **s)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at, vec![0, 9], "warned at the 1st and 10th: {said:?}");
        Ok(())
    }

    #[test]
    fn a_counter_near_the_top_saturates() -> Result<(), TestError> {
        let counter = AtomicU64::new(u64::MAX - 1);
        tally_and_warn(&counter, 5, |t| format!("tw-top {t}"));
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX, "held at the top");
        Ok(())
    }
}
