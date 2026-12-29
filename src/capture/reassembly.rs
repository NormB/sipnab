// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! IP fragment and TCP segment reassembly.
//!
//! Provides [`FragmentReassembler`] for reassembling IP-fragmented packets and
//! [`TcpReassembler`] for reordering and flushing TCP byte streams. Both
//! enforce size limits, entry caps, and TTL-based eviction.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::input_limits::InputLimit;
use super::parse::ParsedPacket;

// ── Timeout counter ───────────────────────────────────────────────────

/// Reassembly entries dropped because they aged past their TTL, exported as
/// `sipnab_reassembly_timeouts_total`.
///
/// Process-global: both reassemblers feed it, every capture thread has its
/// own pair, and a scrape asks about the capture rather than about one
/// [`FragmentReassembler`]. Capacity evictions are deliberately NOT counted
/// here — those say the cap is too small, not that a peer stopped sending,
/// and they already warn.
static REASSEMBLY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Reassembly entries timed out since start — the value behind
/// `sipnab_reassembly_timeouts_total`.
///
/// Counts IP fragments whose datagram never completed and TCP streams that
/// went idle, both dropped by a `sweep` once older than the TTL.
///
/// # Returns
///
/// Monotonic count of entries evicted by TTL across both reassemblers.
pub fn reassembly_timeouts() -> u64 {
    REASSEMBLY_TIMEOUTS.load(Ordering::Relaxed)
}

/// IP datagrams whose first fragment was held and which were discarded
/// before they completed, exported as `sipnab_incomplete_ip_datagrams_total`
/// and as `incomplete_ip_datagrams` in the capture-quality block.
///
/// The loss a port-based capture filter causes (issue #926): it passes the
/// first fragment of a large SIP message, which carries the ports, and
/// drops the rest in the kernel, so the message never completes. The kernel
/// dropped nothing and every frame decoded, so every other counter stayed
/// at zero while requests went missing.
///
/// Counted where an entry is discarded (TTL sweep, capacity eviction,
/// overlap, oversize, and the end of the input), never per packet. Only
/// entries that hold the first fragment count: later fragments without it
/// say nothing about which message was lost.
static INCOMPLETE_IP_DATAGRAMS: AtomicU64 = AtomicU64::new(0);

/// IP datagrams whose first fragment was held and which never completed,
/// since start or the last [`reset_incomplete_ip_datagrams`].
#[must_use]
pub fn incomplete_ip_datagrams() -> u64 {
    INCOMPLETE_IP_DATAGRAMS.load(Ordering::Relaxed)
}

/// Clear [`incomplete_ip_datagrams`], with the rest of the capture-quality
/// tally (see `crate::capture::reset_undecodable_frames`).
pub fn reset_incomplete_ip_datagrams() {
    INCOMPLETE_IP_DATAGRAMS.store(0, Ordering::Relaxed);
}

// ── Constants ─────────────────────────────────────────────────────────

/// Maximum reassembled datagram size (64 KB, per IP spec).
const MAX_REASSEMBLED_SIZE: usize = 65535;

/// Most fragments one IP datagram may come in.
///
/// Each new fragment is compared with every one held, so an entry without a
/// limit costs more with each packet of a sender that never completes it. A
/// link with the smallest MTU IPv4 allows (68 bytes, RFC 791) carries 48 bytes
/// of data in a fragment, which cuts the largest datagram into 1366. No
/// ordinary datagram comes in more, and one that does is dropped.
pub(crate) const MAX_FRAGMENTS_PER_DATAGRAM: usize = MAX_REASSEMBLED_SIZE.div_ceil(48);

/// Most segments one TCP direction may hold.
///
/// The ceiling in bytes ([`max_tcp_buffer`]) lets a sender of one-byte
/// segments hold 65,536 of them, and every packet behind a hole looks through
/// what is held for a place to resume. 1024 segments of an ordinary size
/// (536 bytes and up) are more than half a megabyte, so the ceiling in bytes
/// acts first on real traffic. Reaching this one does what reaching the
/// ceiling does: data in order is handed on, and a hole is given up.
const MAX_HELD_SEGMENTS: usize = 1024;

/// The data of `parsed`, to be held after its packet is gone.
///
/// A copy. A payload is a slice of its frame, and a frame read from a file is
/// a slice of a 64 KiB block, so holding the slice would keep all of that: one
/// byte in a padded frame would keep 1,500 that no ceiling counts.
fn to_hold(parsed: &ParsedPacket) -> bytes::Bytes {
    bytes::Bytes::copy_from_slice(&parsed.payload)
}

/// Default maximum number of tracked entries (fragments or TCP streams).
const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// The keys of the `batch` oldest of `entries`, in no particular order.
///
/// A selection rather than a sort: a batch is a hundredth of the map, and
/// the order of the rest is no use to the caller.
fn oldest<'a, K: Clone + 'a>(
    entries: impl Iterator<Item = (Instant, &'a K)>,
    batch: usize,
) -> Vec<K> {
    let mut by_age: Vec<(Instant, &K)> = entries.collect();
    if batch < by_age.len() {
        by_age.select_nth_unstable_by_key(batch, |&(at, _)| at);
        by_age.truncate(batch);
    }
    by_age.into_iter().map(|(_, key)| key.clone()).collect()
}

/// Default time-to-live for incomplete entries before eviction.
///
/// `pub` because the only production constructor for a reassembler,
/// `PacketProcessor::with_max_sessions`, sits in `capture::mod` and used to
/// pass its own inline `Duration::from_secs(30)`. Two spellings of one policy
/// that happened to agree — changing this constant would have moved the
/// default everywhere EXCEPT the path every live capture actually takes.
///
/// Thirty seconds describes an IP datagram whose fragments are in flight, and
/// the TCP reassembler inherited it. Those are not the same wait. A persistent
/// SIP/TLS trunk to a carrier is idle for far longer than thirty seconds on any
/// quiet night, and sweeping its half-read stream means the next segment
/// re-initializes MID-MESSAGE: the message it lands in the middle of parses as
/// malformed, and the peer that sent a perfectly good one is the peer reported
/// broken. `--max-reassembly` bounds how MANY entries are held and says nothing
/// about how long; `--reassembly-ttl` or `[limits] reassembly_ttl_secs` is the
/// other half.
///
/// Raising it holds partial state for longer, which is memory the entry cap
/// already bounds — so the cost of a wider window is bounded and the cost of a
/// narrow one is data.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30);

/// The TTL this process declared, in seconds.
///
/// Process-global and written once at startup, the same shape as
/// [`MAX_TCP_BUFFER`] below and for the same reason: a reassembler is created
/// by the batch runner, the TUI and every `--cores` shard, so a value threaded
/// to some of them is a setting honored on some surfaces and ignored on
/// others.
static REASSEMBLY_TTL_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_TTL.as_secs());

/// How long an incomplete entry is held before a sweep may evict it.
#[must_use]
pub fn reassembly_ttl() -> Duration {
    Duration::from_secs(REASSEMBLY_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed))
}

/// Declare the reassembly TTL for this process. Call once, at startup.
///
/// # Arguments
///
/// * `secs` — seconds an incomplete entry survives. `0` is treated as the
///   shipped default; the operator-facing refusal happens earlier, in
///   `crate::config::LimitsConfig::validate` and in clap, so it can name the
///   key. A zero TTL would evict every partial on the first sweep after it
///   arrived, which is not "no waiting" but reassembly switched off while still
///   reporting the halves as malformed messages.
///
/// # Side effects
///
/// Stores `secs` into a process-wide atomic (relaxed ordering), affecting every
/// reassembler CONSTRUCTED after this call.
pub fn set_reassembly_ttl_secs(secs: u64) {
    REASSEMBLY_TTL_SECS.store(
        if secs == 0 {
            DEFAULT_TTL.as_secs()
        } else {
            secs
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Shipped maximum TCP stream buffer size before forced flush (64 KB).
///
/// This is policy wearing a protocol's clothes. TCP imposes no such ceiling and
/// neither does RFC 3261: a SIP/TCP message carrying a large multipart body —
/// ISUP encapsulation, a long `Record-Route` set, a fat SDP offer — legitimately
/// exceeds it. When it does, the buffer is flushed MID-MESSAGE and the fragment
/// parses as garbage, so the failure surfaces as a malformed message rather than
/// as a limit that was reached.
///
/// Raise it with `--max-tcp-buffer` or `[limits] max_tcp_buffer`; see
/// [`crate::cli::Cli::tcp_buffer_cap`].
pub const DEFAULT_MAX_TCP_BUFFER: usize = 65536;

/// Smallest ceiling that can hold one SIP header line, and therefore the
/// smallest one any message can survive.
///
/// Grounded on [`crate::sip::parser::DEFAULT_MAX_HEADER_LINE_LEN`] rather than
/// chosen: below one header line the reassembler flushes mid-message on every
/// SIP/TCP message in the capture, so a "smaller buffer" is not a tighter
/// setting but a switch that reports every peer as broken. Refused by
/// `crate::config::LimitsConfig::validate` and by clap, from the same number.
pub const MIN_TCP_BUFFER: usize = crate::sip::parser::DEFAULT_MAX_HEADER_LINE_LEN;

/// The ceiling this process declared, in bytes per TCP direction.
///
/// Process-global and written once at startup, the same shape as
/// [`crate::rtp::stream::set_lost_seq_log_cap`] and for the same reason: a
/// reassembler is created by the batch runner, the TUI and every `--cores`
/// shard, so a value threaded to some of them is a setting honored on some
/// surfaces and ignored on others.
static MAX_TCP_BUFFER: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_MAX_TCP_BUFFER);

/// Bytes one TCP direction may buffer before the reassembler forces a flush.
#[must_use]
pub fn max_tcp_buffer() -> usize {
    MAX_TCP_BUFFER.load(std::sync::atomic::Ordering::Relaxed)
}

/// Declare the SIP/TCP reassembly ceiling for this process. Call once, at
/// startup.
///
/// # Arguments
///
/// * `bytes` — bytes one direction may buffer. A value below
///   [`MIN_TCP_BUFFER`] is treated as the shipped default; the operator-facing
///   refusal happens earlier, in `crate::config::LimitsConfig::validate` and in
///   clap, so it can name the key.
///
/// # Side effects
///
/// Stores `bytes` into a process-wide atomic (relaxed ordering), affecting
/// every flush decision made after this call.
pub fn set_max_tcp_buffer(bytes: usize) {
    MAX_TCP_BUFFER.store(
        if bytes < MIN_TCP_BUFFER {
            DEFAULT_MAX_TCP_BUFFER
        } else {
            bytes
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

// ═══════════════════════════════════════════════════════════════════════
// IP Fragment Reassembly
// ═══════════════════════════════════════════════════════════════════════

/// Key identifying a unique IP datagram for fragment reassembly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FragmentKey {
    /// Source IP address.
    src: IpAddr,
    /// Destination IP address.
    dst: IpAddr,
    /// IP identification field shared by all fragments of the datagram.
    ip_id: u32,
    /// IP protocol number (e.g. 6 = TCP, 17 = UDP).
    protocol: u8,
}

/// State for an in-progress fragment reassembly.
struct FragmentEntry {
    /// Collected fragments: (byte offset, data, whether it ends the
    /// datagram).
    fragments: Vec<(usize, bytes::Bytes, bool)>,
    /// Bytes the held fragments carry. They do not overlap, so the datagram
    /// can only be whole once this reaches `total_len`.
    held_bytes: usize,
    /// Total datagram length, known once the final fragment arrives.
    total_len: Option<usize>,
    /// When this entry was created (for TTL eviction).
    created: Instant,
}

/// How a new fragment relates to the fragments an entry already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FragmentOverlap {
    /// It covers bytes no held fragment covers.
    None,
    /// It is an exact copy of a held fragment.
    Duplicate,
    /// It covers bytes a held fragment covers, and is not a copy of it.
    Conflict,
}

impl FragmentEntry {
    /// Whether the first fragment (offset 0) is held: the one with the
    /// transport header, so the one that names the message that was lost.
    fn holds_first(&self) -> bool {
        self.fragments.iter().any(|(off, _, _)| *off == 0)
    }

    /// Check a new fragment at `byte_offset` against the held fragments.
    fn overlap(&self, byte_offset: usize, payload: &bytes::Bytes, ends: bool) -> FragmentOverlap {
        let new_end = byte_offset + payload.len();
        for (existing_offset, existing_data, existing_ends) in &self.fragments {
            let existing_end = *existing_offset + existing_data.len();

            // Overlap detection: ranges [existing_offset..existing_end) and [byte_offset..new_end)
            if byte_offset < existing_end && new_end > *existing_offset {
                // An exact copy of a fragment already held: a capture on
                // `any` records a forwarded datagram once per interface, and
                // a network may duplicate a fragment. RFC 8200 section 4.5
                // lets a reassembler drop such a copy and keep the datagram.
                // Anything else over the same range is an overlap.
                if *existing_offset == byte_offset
                    && *existing_ends == ends
                    && existing_data == payload
                {
                    return FragmentOverlap::Duplicate;
                }
                return FragmentOverlap::Conflict;
            }
        }
        FragmentOverlap::None
    }

    /// The datagram, once the held fragments cover `0..total_len` without a
    /// gap; `None` while one is still missing.
    fn assemble(&self, total_len: usize) -> Option<Vec<u8>> {
        if self.held_bytes < total_len {
            return None;
        }
        // Sort fragments by offset and check contiguity
        let mut sorted: Vec<&(usize, bytes::Bytes, bool)> = self.fragments.iter().collect();
        sorted.sort_by_key(|(off, _, _)| *off);

        let mut cursor = 0;
        for (off, data, _) in &sorted {
            if *off != cursor {
                // Gap: not all fragments received yet
                return None;
            }
            cursor += data.len();
        }

        if cursor != total_len {
            return None;
        }

        // All fragments present — reassemble
        let mut reassembled = vec![0u8; total_len];
        for (off, data, _) in &sorted {
            reassembled[*off..*off + data.len()].copy_from_slice(data);
        }
        Some(reassembled)
    }
}

/// Reassembles IP-fragmented packets into complete datagrams.
///
/// Fragments are tracked by (src, dst, ip_id, protocol). The reassembler
/// enforces a maximum entry count, a per-entry TTL, a maximum reassembled
/// size of 64 KB, and detects overlapping fragments as an evasion indicator.
pub struct FragmentReassembler {
    /// In-progress reassemblies keyed by (src, dst, ip_id, protocol).
    entries: HashMap<FragmentKey, FragmentEntry>,
    /// Entry cap; reaching it triggers batched oldest-first eviction.
    max_entries: usize,
    /// Age at which an incomplete entry is swept.
    ttl: Duration,
    /// Datagrams this reassembler discarded while holding their first
    /// fragment; the process-wide [`INCOMPLETE_IP_DATAGRAMS`] is the sum.
    incomplete: u64,
}

impl FragmentReassembler {
    /// Create a new fragment reassembler with default limits.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: DEFAULT_MAX_ENTRIES,
            ttl: DEFAULT_TTL,
            incomplete: 0,
        }
    }

    /// Create a new fragment reassembler with custom limits.
    pub fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            ttl,
            incomplete: 0,
        }
    }

    /// Insert a fragment from a parsed packet.
    ///
    /// Returns `Some(reassembled_payload)` when all fragments for the
    /// datagram have been received and reassembled. Returns `None` if
    /// more fragments are still expected.
    ///
    /// # Behavior
    ///
    /// - Overlapping fragments cause the entire entry to be dropped (evasion
    ///   detection). An exact copy of a fragment already held is ignored
    ///   instead: same offset, same bytes, same end-of-datagram flag.
    /// - Reassembled size exceeding 64 KB causes the entry to be dropped.
    /// - So does a fragment past `MAX_FRAGMENTS_PER_DATAGRAM`.
    /// - A fragment without data is never held. The last one still says how
    ///   long the datagram is.
    /// - When the entry cap is reached, the oldest entry is evicted.
    ///
    /// # Arguments
    ///
    /// * `parsed` - the fragment; its `fragment_offset` (8-byte units),
    ///   `more_fragments`, `ip_id`, addresses, and payload are consumed.
    ///   Packets without an `ip_id` return `None` immediately.
    ///
    /// # Side effects
    ///
    /// Mutates the entry map (insert/remove/evict) and logs overlaps,
    /// oversize drops, and completions via tracing.
    pub fn insert(&mut self, parsed: &ParsedPacket) -> Option<Vec<u8>> {
        let ip_id = parsed.ip_id?;
        let frag_offset = parsed.fragment_offset.unwrap_or(0);
        // Fragment offset field is in units of 8 bytes
        let byte_offset = frag_offset as usize * 8;

        let key = FragmentKey {
            src: parsed.src_addr,
            dst: parsed.dst_addr,
            ip_id,
            protocol: parsed.ip_protocol,
        };

        // It overlaps nothing and copies nothing, so nothing below would stop
        // a sender of these from filling an entry with them.
        if parsed.payload.is_empty() {
            InputLimit::EmptyIpFragments.note(1);
            if parsed.more_fragments {
                return None;
            }
            self.entries.get_mut(&key)?.total_len = Some(byte_offset);
            return self.complete_datagram(&key, byte_offset, parsed);
        }

        // Enforce max entries: evict oldest if full
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.evict_oldest();
        }

        let total_len = self.store_fragment(&key, byte_offset, parsed)?;
        self.complete_datagram(&key, total_len, parsed)
    }

    /// Hold one fragment under `key`, and return the datagram's total length
    /// once the final fragment has been seen.
    ///
    /// `None` when the length is not known yet, and when the fragment was a
    /// duplicate (ignored) or overlapped a held one (the whole entry dropped).
    fn store_fragment(
        &mut self,
        key: &FragmentKey,
        byte_offset: usize,
        parsed: &ParsedPacket,
    ) -> Option<usize> {
        let ip_id = key.ip_id;
        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| FragmentEntry {
                fragments: Vec::new(),
                held_bytes: 0,
                total_len: None,
                created: Instant::now(),
            });

        match entry.overlap(byte_offset, &parsed.payload, !parsed.more_fragments) {
            FragmentOverlap::None => {}
            FragmentOverlap::Duplicate => {
                tracing::debug!(
                    "Duplicate IP fragment ignored (id={ip_id}, {} -> {}, offset={byte_offset})",
                    parsed.src_addr,
                    parsed.dst_addr,
                );
                return None;
            }
            FragmentOverlap::Conflict => {
                tracing::warn!(
                    "Overlapping IP fragment detected (id={ip_id}, {} -> {}); \
                     dropping all fragments for this datagram (possible evasion)",
                    parsed.src_addr,
                    parsed.dst_addr,
                );
                self.discard(key);
                return None;
            }
        }

        if entry.fragments.len() >= MAX_FRAGMENTS_PER_DATAGRAM {
            tracing::debug!(
                "IP datagram in more than {MAX_FRAGMENTS_PER_DATAGRAM} fragments (id={ip_id}, \
                 {} -> {}); dropping it",
                parsed.src_addr,
                parsed.dst_addr,
            );
            // Not `discard`: this datagram is counted as one past the limit,
            // and not as one whose later fragments never came.
            self.entries.remove(key);
            InputLimit::IpFragments.note(1);
            return None;
        }

        // Store this fragment
        entry.held_bytes += parsed.payload.len();
        entry
            .fragments
            .push((byte_offset, to_hold(parsed), !parsed.more_fragments));

        // If MF=0 (no more fragments), we can compute the total length
        if !parsed.more_fragments {
            entry.total_len = Some(byte_offset + parsed.payload.len());
        }

        // Check if reassembly is complete
        entry.total_len
    }

    /// Reassemble the datagram under `key` of `total_len` bytes once every
    /// fragment is held, dropping it if it is oversized.
    fn complete_datagram(
        &mut self,
        key: &FragmentKey,
        total_len: usize,
        parsed: &ParsedPacket,
    ) -> Option<Vec<u8>> {
        let ip_id = key.ip_id;
        // Safety check: refuse to reassemble datagrams > 64KB
        if total_len > MAX_REASSEMBLED_SIZE {
            tracing::warn!(
                "Oversized reassembled datagram ({total_len} bytes > {MAX_REASSEMBLED_SIZE}); \
                 dropping (id={ip_id}, {} -> {})",
                parsed.src_addr,
                parsed.dst_addr,
            );
            self.discard(key);
            return None;
        }

        let reassembled = self.entries.get(key)?.assemble(total_len)?;

        tracing::debug!(
            "Reassembled IP datagram: id={ip_id}, {} -> {}, {total_len} bytes",
            parsed.src_addr,
            parsed.dst_addr,
        );

        self.entries.remove(key);
        Some(reassembled)
    }

    /// Evict entries older than the configured TTL.
    ///
    /// Should be called periodically (e.g., every 5 seconds) from the main loop.
    ///
    /// # Side effects
    ///
    /// Drops the timed-out entries and adds them to the process-wide
    /// reassembly-timeout counter read by [`reassembly_timeouts`].
    pub fn sweep(&mut self) {
        let now = Instant::now();
        let before = self.entries.len();
        let ttl = self.ttl;
        let mut lost = 0u64;
        self.entries.retain(|_key, entry| {
            let keep = now.duration_since(entry.created) < ttl;
            if !keep && entry.holds_first() {
                lost += 1;
            }
            keep
        });
        self.note_incomplete(lost);
        let evicted = before - self.entries.len();
        if evicted > 0 {
            super::tally(&REASSEMBLY_TIMEOUTS, evicted as u64);
            tracing::debug!("Fragment reassembler: swept {evicted} stale entries");
        }
    }

    /// Release every held entry at the end of the input.
    ///
    /// No later fragment can arrive once the input has ended, so each held
    /// datagram is lost. Those that hold their first fragment are counted
    /// as incomplete: a capture shorter than the TTL (`--duration 14s`
    /// against the 30-second default) never sweeps them, and before this
    /// the issue #926 run ended with every counter at zero.
    ///
    /// # Side effects
    ///
    /// Empties the entry map and adds to [`incomplete_ip_datagrams`].
    pub fn finish(&mut self) {
        let lost = self.entries.values().filter(|e| e.holds_first()).count() as u64;
        self.entries.clear();
        self.note_incomplete(lost);
    }

    /// Incomplete datagrams this reassembler discarded, its share of
    /// [`incomplete_ip_datagrams`]. Tests read it: the process-wide count is
    /// shared by every reassembler a test run creates.
    #[cfg(test)]
    pub(crate) fn incomplete_datagrams(&self) -> u64 {
        self.incomplete
    }

    /// Drop the entry under `key` before it completed, counting it when it
    /// holds the first fragment.
    fn discard(&mut self, key: &FragmentKey) {
        if self.entries.remove(key).is_some_and(|e| e.holds_first()) {
            self.note_incomplete(1);
        }
    }

    /// Add `n` lost datagrams to this reassembler's count and the
    /// process-wide one. The process-wide add goes through
    /// `crate::capture::tally`, so a `--cores` worker reading another
    /// worker's copy does not count it twice.
    fn note_incomplete(&mut self, n: u64) {
        if n > 0 {
            self.incomplete += n;
            super::tally(&INCOMPLETE_IP_DATAGRAMS, n);
        }
    }

    /// Number of tracked fragment entries (for diagnostics).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the reassembler has no tracked entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evict the oldest entries (a batch of cap/100) when the cap is
    /// reached. One pass per batch is amortized across the next cap/100
    /// inserts, and one summary line stands for the whole batch, so the
    /// work and the log lines per fragment stay small at capacity. An
    /// eviction for each fragment would need a scan and a line for
    /// each one.
    fn evict_oldest(&mut self) {
        let batch = (self.max_entries / 100).max(1).min(self.entries.len());
        for key in oldest(self.entries.iter().map(|(k, e)| (e.created, k)), batch) {
            self.discard(&key);
        }
        tracing::warn!(
            "Fragment reassembler at capacity ({}); evicted {batch} oldest \
             entries (possible fragment flood)",
            self.max_entries,
        );
    }
}

impl Default for FragmentReassembler {
    /// Equivalent to `FragmentReassembler::new()` (default cap and TTL).
    fn default() -> Self {
        Self::new()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// TCP Segment Reassembly
// ═══════════════════════════════════════════════════════════════════════

/// Key identifying a TCP stream direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TcpStreamKey {
    /// Sender socket address of this direction.
    src: SocketAddr,
    /// Receiver socket address of this direction.
    dst: SocketAddr,
}

/// State for a tracked TCP stream.
struct TcpStream {
    /// Next expected sequence number.
    expected_seq: u32,
    /// Out-of-order segment buffer, keyed by sequence number.
    buffer: BTreeMap<u32, bytes::Bytes>,
    /// When the last segment was received.
    last_seen: Instant,
    /// The latest capture timestamp on any segment: how long the direction
    /// has been silent in the capture's own time, which for a file is not
    /// wall time.
    last_packet_at: chrono::DateTime<chrono::Utc>,
    /// Total buffered bytes (for overflow detection).
    buffered_bytes: usize,
    /// Whether the initial sequence number has been set.
    initialized: bool,
    /// Whether a SYN was seen (meaning expected_seq is authoritative).
    syn_seen: bool,
    /// Whether any data has been delivered. Without a SYN, the first
    /// segment's sequence number is only a guess at the stream's start, and
    /// an earlier segment may correct it -- but only until data is
    /// delivered. After that, an earlier segment is a retransmission.
    delivered: bool,
    /// A PSH was seen but its data could not yet be drained (a missing earlier
    /// segment left a gap). Stays set until the gap fills and the data flushes,
    /// so an out-of-order push completes instead of being buffered forever.
    pending_flush: bool,
    /// The stream skipped a hole, or started afresh after a silence longer
    /// than the TTL, since [`TcpReassembler::take_resync`] last asked, so
    /// whatever partial message a layer above holds for it will never
    /// complete.
    resynced: bool,
    /// The latest packet whose data waited behind a hole, payload removed:
    /// what [`TcpReassembler::finish`] stamps on data it releases at the end
    /// of the input. Kept only while a hole blocks the stream, so an ordinary
    /// stream pays nothing for it.
    blocked_template: Option<ParsedPacket>,
}

impl TcpStream {
    /// Record one segment on this stream: its time, a SYN's new start, the
    /// start a stream without a SYN is anchored at, its payload, and a push.
    ///
    /// Returns `false` for a SYN without payload, which has nothing further
    /// to deliver.
    #[inline]
    fn take_segment(
        &mut self,
        flags: &super::parse::TcpFlags,
        seq: u32,
        parsed: &ParsedPacket,
    ) -> bool {
        self.last_seen = Instant::now();
        // The latest time seen, so one stray early timestamp does not make the
        // next ordinary packet look like the end of a long silence.
        self.last_packet_at = self.last_packet_at.max(parsed.timestamp);

        // SYN: (re)initialize expected sequence
        if flags.syn {
            self.restart_at_syn(seq);
            // SYN packets typically have no payload
            if parsed.payload.is_empty() {
                return false;
            }
        }

        self.anchor(seq, !parsed.payload.is_empty());

        // Buffer the segment (skip empty payloads from pure ACKs)
        if !parsed.payload.is_empty() {
            self.buffered_bytes += parsed.payload.len();
            // A segment that is next and pushed is delivered before the caller
            // returns, as most SIP is, so it needs no copy of its own.
            let data = if seq == self.expected_seq && (flags.psh || flags.fin) {
                parsed.payload.clone()
            } else {
                to_hold(parsed)
            };
            if let Some(replaced) = self.buffer.insert(seq, data) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(replaced.len());
            }
        }
        // A PSH requests delivery of the data up to here; record it while we hold
        // the borrow. It may not be drainable yet (a gap before it) — the flush
        // retries it once a later out-of-order segment fills the gap.
        if flags.psh {
            self.pending_flush = true;
        }
        true
    }

    /// Restart the stream at a SYN with sequence number `seq`.
    fn restart_at_syn(&mut self, seq: u32) {
        // SYN consumes one sequence number; data starts at seq+1
        self.expected_seq = seq.wrapping_add(1);
        self.initialized = true;
        self.syn_seen = true;
        self.buffer.clear();
        self.buffered_bytes = 0;
    }

    /// The held segments in stream order, from the first at or after
    /// `expected_seq`. The map's own order is numeric, and a stream may cross
    /// the 2^32 wrap, so it is walked as a circle that starts there. Segments
    /// before `expected_seq` come last on that circle and are left out.
    fn ahead(&self) -> impl Iterator<Item = (u32, &bytes::Bytes)> {
        let from = self.expected_seq;
        self.buffer
            .range(from..)
            .chain(self.buffer.range(..from))
            .map(|(&s, data)| (s, data))
            .take_while(move |&(s, _)| !seq_lt(s, from))
    }

    /// Drop every held segment that begins before `from`.
    fn discard_before(&mut self, from: u32) {
        // The last segment on the circle that starts at `from` is the one
        // furthest behind it, if any is.
        while let Some((&s, _)) = self
            .buffer
            .range(..from)
            .next_back()
            .or_else(|| self.buffer.range(from..).next_back())
            && seq_lt(s, from)
        {
            if let Some(data) = self.buffer.remove(&s) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(data.len());
            }
        }
    }

    /// Whether the stream holds more than `ceiling` bytes, or more segments
    /// than [`MAX_HELD_SEGMENTS`].
    fn over(&self, ceiling: usize) -> bool {
        self.buffered_bytes > ceiling || self.buffer.len() > MAX_HELD_SEGMENTS
    }

    /// Remove the consecutive segments from `expected_seq` on, advance it past
    /// them and return their data. Segments the stream has already passed are
    /// dropped. Empty at a hole.
    fn drain(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            while let Some(segment) = self.buffer.remove(&self.expected_seq) {
                self.expected_seq = self.expected_seq.wrapping_add(segment.len() as u32);
                self.buffered_bytes = self.buffered_bytes.saturating_sub(segment.len());
                self.delivered = true;
                data.extend_from_slice(&segment);
            }
            let held = self.buffer.len();
            self.discard_before(self.expected_seq);
            if self.buffer.len() == held {
                return data;
            }
        }
    }

    /// Settle where a stream with no SYN starts, given a segment at `seq`.
    fn anchor(&mut self, seq: u32, has_payload: bool) {
        // If stream not initialized (missed the SYN), use first segment's seq
        if !self.initialized {
            self.expected_seq = seq;
            self.initialized = true;
        }

        // If we see a segment earlier than expected_seq and we never saw a SYN,
        // the stream's initial expected_seq was a guess from the first segment
        // we received (which may not have been the lowest). Adjust downward so
        // we can assemble from the true beginning -- unless data has already
        // been delivered from the guess: then the earlier segment is a
        // retransmission (or a second interface's copy), and delivering from
        // it again would report its message twice.
        if has_payload && seq_lt(seq, self.expected_seq) && !self.syn_seen && !self.delivered {
            self.expected_seq = seq;
        }
    }
}

/// Whether a stream last heard from at `last` has been silent for `ttl` or
/// longer by `now`, both the capture's own timestamps -- the bound
/// [`TcpReassembler::sweep`] holds a live stream to. A clock that runs
/// backward (a merged capture, a stepped clock) is not silence.
fn silent_past(
    last: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    ttl: Duration,
) -> bool {
    now.signed_duration_since(last)
        .to_std()
        .is_ok_and(|silence| silence >= ttl)
}

/// Serial (modular) "less than" over the 2^32 TCP sequence space, per the
/// RFC 793 SEQ comparison convention (RFC 1982 serial arithmetic): `a`
/// precedes `b` iff the wrapping distance `a - b`, reinterpreted as a
/// signed 32-bit value, is negative. This yields a total order within any
/// window narrower than 2^31; two values exactly 2^31 apart are mutually
/// "less than" and cannot be ordered. Raw `<` on the u32 values breaks for
/// streams whose sequence numbers cross the 2^32 wrap.
#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Reassembles TCP segments into ordered byte streams.
///
/// Tracks individual TCP stream directions (src -> dst) and buffers
/// out-of-order segments. Flushes reassembled data on PSH flag,
/// connection close (FIN/RST), or buffer overflow.
pub struct TcpReassembler {
    /// Tracked stream directions keyed by (src, dst).
    streams: HashMap<TcpStreamKey, TcpStream>,
    /// Stream cap; reaching it triggers batched oldest-first eviction.
    max_entries: usize,
    /// Idle age (since `last_seen`) at which a stream is swept.
    ttl: Duration,
    /// Whether a payload opens a message, which is where a stream blocked by
    /// a hole may resume. `None`: holes block, as they always did.
    resync: Option<fn(&[u8]) -> bool>,
    /// Holes skipped by this reassembler.
    gaps_skipped: u64,
    /// Sequence space those holes spanned, in bytes.
    gap_bytes: u64,
}

/// Holes the capture never held, skipped by any TCP reassembler since start.
static TCP_GAPS_SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Sequence space those holes spanned, in bytes.
static TCP_GAP_BYTES: AtomicU64 = AtomicU64::new(0);

/// Holes in TCP streams that no captured packet filled, which reassembly
/// skipped to resume at the next message; and the bytes they spanned.
///
/// Process-global for the reason [`reassembly_timeouts`] is: a run asks about
/// the capture, not about one reassembler. Reported at the end of a batch run,
/// because each is SIP the capture did not hold.
#[must_use]
pub fn tcp_gaps_skipped() -> (u64, u64) {
    (
        TCP_GAPS_SKIPPED.load(Ordering::Relaxed),
        TCP_GAP_BYTES.load(Ordering::Relaxed),
    )
}

impl TcpReassembler {
    /// Create a new TCP reassembler with default limits.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_TTL)
    }

    /// Create a new TCP reassembler with custom limits.
    pub fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self {
            streams: HashMap::new(),
            max_entries,
            ttl,
            resync: None,
            gaps_skipped: 0,
            gap_bytes: 0,
        }
    }

    /// Insert a TCP segment and return any flushed payloads.
    ///
    /// Returns a `Vec` of reassembled byte chunks. This may be:
    /// - Empty (segment buffered, waiting for more)
    /// - One entry (normal flush on PSH/FIN)
    /// - Multiple entries (if buffer overflow triggers partial flushes)
    ///
    /// # Behavior
    ///
    /// - **PSH flag:** flushes all buffered in-order data.
    /// - **FIN flag:** flushes remaining data and removes the stream.
    /// - **RST flag:** discards the stream entirely (returns empty).
    /// - **Buffer overflow (past [`max_tcp_buffer`], or past
    ///   `MAX_HELD_SEGMENTS` segments):** forces a flush, past a hole when
    ///   one blocks the stream.
    /// - **SYN flag:** initializes or resets the stream's expected sequence.
    ///
    /// # Arguments
    ///
    /// * `parsed` - the segment; its `tcp_flags`, `tcp_seq`, addresses,
    ///   ports, and payload are consumed. Packets without flags or a
    ///   sequence number return empty immediately.
    ///
    /// # Side effects
    ///
    /// Mutates the stream map (creating, updating, evicting, or removing
    /// streams), updates per-stream buffers/counters/`last_seen`, and logs
    /// RST discards and overflow flushes at debug level.
    pub fn insert(&mut self, parsed: &ParsedPacket) -> Vec<Vec<u8>> {
        let (Some(flags), Some(seq)) = (&parsed.tcp_flags, parsed.tcp_seq) else {
            return Vec::new();
        };

        let key = TcpStreamKey {
            src: SocketAddr::new(parsed.src_addr, parsed.src_port),
            dst: SocketAddr::new(parsed.dst_addr, parsed.dst_port),
        };

        // RST: discard the stream entirely
        if flags.rst {
            if self.streams.remove(&key).is_some() {
                tracing::debug!("TCP RST: discarded stream {} -> {}", key.src, key.dst,);
            }
            return Vec::new();
        }

        let restarted = self.restart_if_silent(&key, parsed.timestamp);

        // Enforce max entries
        if !self.streams.contains_key(&key) && self.streams.len() >= self.max_entries {
            self.evict_oldest();
        }

        let stream = self
            .streams
            .entry(key.clone())
            .or_insert_with(|| TcpStream {
                expected_seq: seq,
                buffer: BTreeMap::new(),
                last_seen: Instant::now(),
                last_packet_at: parsed.timestamp,
                buffered_bytes: 0,
                initialized: false,
                syn_seen: false,
                delivered: false,
                pending_flush: false,
                resynced: restarted,
                blocked_template: None,
            });

        if !stream.take_segment(flags, seq, parsed) {
            return Vec::new();
        }

        // A hole that no captured packet will fill: resume at a message
        // boundary behind it rather than hold the stream forever.
        if let Some(starts_message) = self.resync {
            let just_arrived = (!parsed.payload.is_empty()).then_some(seq);
            self.resync_past_hole(&key, starts_message, just_arrived);
        }

        // FIN: flush everything and remove stream
        if flags.fin {
            let results = self.drain_as_results(&key);
            self.streams.remove(&key);
            return results;
        }

        // Buffer overflow: force flush
        let ceiling = max_tcp_buffer();
        if self.streams.get(&key).is_some_and(|s| s.over(ceiling)) {
            return self.flush_overflow(&key, ceiling);
        }

        let results = self.flush_pending_push(&key);
        self.remember_blocked(&key, parsed);
        results
    }

    /// Whether the stream `key` names was silent past the TTL, in which case
    /// it is dropped so this segment starts it afresh.
    ///
    /// A direction silent for longer than the TTL, in the capture's own
    /// time, is over, as a sweep would have found it on a live capture: a
    /// file reads in less wall time than it spans, so the sweep never
    /// does. Without this, a later connection on the same address and port
    /// pair continues the old stream, and without a SYN to anchor it its
    /// segments are taken for retransmissions.
    fn restart_if_silent(
        &mut self,
        key: &TcpStreamKey,
        timestamp: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        let restarted = self
            .streams
            .get(key)
            .is_some_and(|s| silent_past(s.last_packet_at, timestamp, self.ttl));
        if restarted {
            self.streams.remove(key);
            super::tally(&REASSEMBLY_TIMEOUTS, 1);
            tracing::debug!(
                "TCP {} -> {}: silent past the reassembly TTL; starting afresh",
                key.src,
                key.dst
            );
        }
        restarted
    }

    /// The in-order data of `key`, drained, as a result list: empty when
    /// nothing was drainable.
    fn drain_as_results(&mut self, key: &TcpStreamKey) -> Vec<Vec<u8>> {
        let mut results = Vec::new();
        let flushed = self.drain_in_order(key);
        if !flushed.is_empty() {
            results.push(flushed);
        }
        results
    }

    /// Flush a stream whose buffer passed `ceiling`, cutting the message it
    /// holds. When a hole is all that is in front, give the hole up.
    fn flush_overflow(&mut self, key: &TcpStreamKey, ceiling: usize) -> Vec<Vec<u8>> {
        let mut results = Vec::new();
        let mut flushed = self.drain_in_order(key);
        if flushed.is_empty() {
            flushed = self.release_past_hole(key, ceiling);
        }
        if !flushed.is_empty() {
            // Not warned here: the SIP framer above this decides what the
            // flush cost. A SIP message past the ceiling is dropped, counted
            // and said there (`crate::capture::note_sip_oversize`); data
            // that is not SIP passes through whole, as before.
            tracing::debug!(
                "TCP buffer overflow flush: {} -> {} ({} bytes, ceiling {ceiling})",
                key.src,
                key.dst,
                flushed.len(),
            );
            results.push(flushed);
        }
        results
    }

    /// Give up the hole at the front of a stream that holds more than it may,
    /// and return the data behind it.
    ///
    /// This is what makes the ceiling hold: data behind a hole is not in
    /// order, so a flush alone releases none of it. The stream goes on with
    /// the data behind the hole.
    ///
    /// Data that lies before a further hole goes the way of the hole when what
    /// stays behind that one is still more than the stream may hold. Handing on
    /// both would join bytes the sender did not send together.
    ///
    /// # Side effects
    ///
    /// Counts the hole and the sequence space given up with it, and marks the
    /// stream resynchronized.
    fn release_past_hole(&mut self, key: &TcpStreamKey, ceiling: usize) -> Vec<u8> {
        let Some(stream) = self.streams.get_mut(key) else {
            return Vec::new();
        };
        let expected = stream.expected_seq;
        let mut resumed = expected;
        let mut data = Vec::new();
        while stream.over(ceiling) {
            let Some(next) = stream.ahead().next().map(|(seq, _)| seq) else {
                break;
            };
            stream.expected_seq = next;
            resumed = next;
            data = stream.drain();
        }
        if data.is_empty() {
            return data;
        }
        stream.resynced = true;
        InputLimit::HeldTcpData.note(1);
        self.note_gap(key, u64::from(resumed.wrapping_sub(expected)));
        data
    }

    /// Count one skipped hole that spanned `spanned` bytes of sequence space.
    fn note_gap(&mut self, key: &TcpStreamKey, spanned: u64) {
        self.gaps_skipped += 1;
        self.gap_bytes += spanned;
        super::tally(&TCP_GAPS_SKIPPED, 1);
        super::tally(&TCP_GAP_BYTES, spanned);
        tracing::debug!(
            "TCP {} -> {}: resumed past {spanned} byte(s) the capture never held",
            key.src,
            key.dst
        );
    }

    /// Flush if a push is pending — now, or one that earlier stalled on a
    /// missing segment that this (out-of-order) segment has just filled.
    fn flush_pending_push(&mut self, key: &TcpStreamKey) -> Vec<Vec<u8>> {
        if !self.streams.get(key).is_some_and(|s| s.pending_flush) {
            return Vec::new();
        }
        let results = self.drain_as_results(key);
        // Once the contiguous data is delivered, the push is satisfied.
        if let Some(s) = self.streams.get_mut(key)
            && s.buffer.is_empty()
        {
            s.pending_flush = false;
        }
        results
    }

    /// Data still waiting behind a hole: remember the packet it came in, so
    /// the end of the input can release it with the right addressing.
    fn remember_blocked(&mut self, key: &TcpStreamKey, parsed: &ParsedPacket) {
        let Some(stream) = self.streams.get_mut(key) else {
            return;
        };
        let blocked =
            !stream.buffer.is_empty() && !stream.buffer.contains_key(&stream.expected_seq);
        if !blocked {
            stream.blocked_template = None;
        } else if !parsed.payload.is_empty() {
            let mut template = parsed.clone();
            template.payload = bytes::Bytes::new();
            stream.blocked_template = Some(template);
        }
    }

    /// At the end of the input, release every stream held behind a hole that
    /// a message start waits beyond -- no later packet will ever show the hole
    /// was a reordering, because there are no later packets.
    ///
    /// # Returns
    ///
    /// For each stream released: the last packet that waited behind its hole
    /// (payload removed), and the data now delivered. The streams are marked
    /// resynchronized, like any other skipped hole.
    pub fn finish(&mut self) -> Vec<(ParsedPacket, Vec<u8>)> {
        let Some(starts_message) = self.resync else {
            return Vec::new();
        };
        let keys: Vec<TcpStreamKey> = self
            .streams
            .iter()
            .filter(|(_, s)| s.blocked_template.is_some())
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for key in keys {
            self.resync_past_hole(&key, starts_message, None);
            let data = self.drain_in_order(&key);
            let template = self
                .streams
                .get_mut(&key)
                .and_then(|s| s.blocked_template.take());
            if let Some(template) = template
                && !data.is_empty()
            {
                out.push((template, data));
            }
        }
        out
    }

    /// Resume a stream blocked by a hole at the next point where
    /// `starts_message` says a message begins.
    ///
    /// A hole is sequence space no captured segment covers: the tap dropped a
    /// packet, or the capture joined the connection part way. Nothing will
    /// fill it, and without this everything behind it waits for the buffer
    /// ceiling, a FIN or eviction -- losing every message on that direction
    /// in the meantime.
    ///
    /// The stream resumes at the first buffered segment behind the hole that
    /// opens a message, provided a packet has arrived on this direction SINCE
    /// that segment did. That one packet of patience is what keeps a
    /// reordering (the next segment arriving before its predecessor) from
    /// being mistaken for a loss: the predecessor fills the hole first. Data
    /// behind the hole that opens no message is the middle of one, and is
    /// never resumed at.
    #[must_use]
    pub fn with_resync(mut self, starts_message: fn(&[u8]) -> bool) -> Self {
        self.resync = Some(starts_message);
        self
    }

    /// Whether the stream `src` -> `dst` skipped a hole since the last call,
    /// clearing the mark. A layer holding a partial message for that stream
    /// must drop it: its continuation fell into the hole.
    pub fn take_resync(&mut self, src: SocketAddr, dst: SocketAddr) -> bool {
        self.streams
            .get_mut(&TcpStreamKey { src, dst })
            .is_some_and(|s| std::mem::take(&mut s.resynced))
    }

    /// Holes this reassembler skipped.
    #[must_use]
    pub fn gaps_skipped(&self) -> u64 {
        self.gaps_skipped
    }

    /// Sequence space those holes spanned, in bytes: what the capture did
    /// not hold, plus any captured middle-of-message data behind the hole
    /// that no message start preceded.
    #[must_use]
    pub fn gap_bytes(&self) -> u64 {
        self.gap_bytes
    }

    /// Skip the hole at the front of `key`'s buffer when a message start
    /// waits behind it. See [`Self::with_resync`].
    fn resync_past_hole(
        &mut self,
        key: &TcpStreamKey,
        starts_message: fn(&[u8]) -> bool,
        just_arrived: Option<u32>,
    ) {
        let Some(stream) = self.streams.get_mut(key) else {
            return;
        };
        let expected = stream.expected_seq;
        if stream.buffer.contains_key(&expected) {
            return; // no hole at the front
        }
        let target = stream
            .ahead()
            .find(|&(s, data)| Some(s) != just_arrived && starts_message(data));
        let Some((target, _)) = target else {
            return;
        };
        stream.discard_before(target);
        stream.expected_seq = target;
        stream.pending_flush = true;
        stream.resynced = true;
        self.note_gap(key, u64::from(target.wrapping_sub(expected)));
    }

    /// Drain consecutive in-order segments from a stream's buffer.
    ///
    /// Returns the concatenated payload of all segments starting from
    /// `expected_seq`, advancing it past each drained segment. Duplicate /
    /// retransmitted segments (sequence serial-below `expected_seq`) are
    /// discarded; draining stops at the first gap. Empty when `key` is
    /// untracked or nothing is in order yet.
    ///
    /// # Side effects
    ///
    /// Removes consumed segments from the stream's buffer and updates its
    /// `expected_seq` and `buffered_bytes`.
    fn drain_in_order(&mut self, key: &TcpStreamKey) -> Vec<u8> {
        self.streams
            .get_mut(key)
            .map(TcpStream::drain)
            .unwrap_or_default()
    }

    /// Evict TCP stream entries older than the configured TTL.
    ///
    /// Should be called periodically (e.g., every 5 seconds) from the main loop.
    ///
    /// # Side effects
    ///
    /// Drops the idle streams and adds them to the process-wide
    /// reassembly-timeout counter read by [`reassembly_timeouts`].
    pub fn sweep(&mut self) {
        let now = Instant::now();
        let before = self.streams.len();
        self.streams
            .retain(|_key, stream| now.duration_since(stream.last_seen) < self.ttl);
        let evicted = before - self.streams.len();
        if evicted > 0 {
            super::tally(&REASSEMBLY_TIMEOUTS, evicted as u64);
            tracing::debug!("TCP reassembler: swept {evicted} stale streams");
        }
    }

    /// Whether a stream for this (src, dst) direction is still tracked. A stream
    /// is dropped on FIN/RST/timeout, so a `false` after an `insert` means the
    /// connection ended on that packet — the SIP framer uses this to decide
    /// whether to hold a partial message or flush it as a truncated tail.
    pub fn contains(&self, src: SocketAddr, dst: SocketAddr) -> bool {
        self.streams.contains_key(&TcpStreamKey { src, dst })
    }

    /// Number of tracked TCP streams (for diagnostics).
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// Whether the reassembler has no tracked streams.
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Evict the oldest streams (a batch of cap/100) when the cap is
    /// reached — same amortization and log-flood rationale as
    /// [`FragmentReassembler::evict_oldest`].
    fn evict_oldest(&mut self) {
        let batch = (self.max_entries / 100).max(1).min(self.streams.len());
        for key in oldest(self.streams.iter().map(|(k, s)| (s.last_seen, k)), batch) {
            self.streams.remove(&key);
        }
        tracing::warn!(
            "TCP reassembler at capacity ({}); evicted {batch} oldest \
             streams (possible connection flood)",
            self.max_entries,
        );
    }
}

impl Default for TcpReassembler {
    /// Equivalent to `TcpReassembler::new()` (default cap and TTL).
    fn default() -> Self {
        Self::new()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

/// Tests for IP-fragment and TCP-segment reassembly: ordering, overlap and
/// oversize defenses, TTL sweeps, and capacity eviction.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::{TcpFlags, TransportProto};
    use chrono::Utc;
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    proptest::proptest! {
        /// A batch holds the ages a full sort puts first.
        #[test]
        fn the_oldest_batch_is_the_front_of_a_sort(
            ages in proptest::collection::vec(0_u64..50, 0..60),
            batch in 0_usize..70,
        ) {
            let start = Instant::now();
            let keys: Vec<usize> = (0..ages.len()).collect();
            let entries = keys.iter().map(|k| (start + Duration::from_secs(ages[*k]), k));
            let mut got: Vec<u64> = oldest(entries, batch).into_iter().map(|k| ages[k]).collect();
            got.sort_unstable();
            let mut expected = ages;
            expected.sort_unstable();
            expected.truncate(batch);
            proptest::prop_assert_eq!(got, expected);
        }
    }

    /// Helper to build a fragment ParsedPacket.
    fn make_fragment(
        src: IpAddr,
        dst: IpAddr,
        ip_id: u32,
        offset: u16, // in 8-byte units
        more_fragments: bool,
        payload: &[u8],
    ) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: Utc::now(),
            src_addr: src,
            dst_addr: dst,
            src_port: 0,
            dst_port: 0,
            transport: TransportProto::Udp,
            payload: bytes::Bytes::copy_from_slice(payload),
            ip_id: Some(ip_id),
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: Some(offset),
            more_fragments,
            ip_protocol: 17, // UDP
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }
    }

    /// Helper to build a TCP segment ParsedPacket.
    fn make_tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: TcpFlags,
        payload: &[u8],
    ) -> ParsedPacket {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: Utc::now(),
            src_addr: src,
            dst_addr: dst,
            src_port,
            dst_port,
            transport: TransportProto::Tcp,
            payload: bytes::Bytes::copy_from_slice(payload),
            ip_id: None,
            tcp_seq: Some(seq),
            tcp_flags: Some(flags),
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 6, // TCP
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }
    }

    /// ACK-only flags (no SYN/FIN/RST/PSH) for plain data segments.
    fn default_tcp_flags() -> TcpFlags {
        TcpFlags {
            syn: false,
            ack: true,
            fin: false,
            rst: false,
            psh: false,
        }
    }

    // ── Gaps the capture never held ─────────────────────────────────────
    //
    // A segment the tap dropped, or a connection the capture joined part way,
    // leaves a hole no later packet fills. Everything behind it used to wait
    // for the buffer ceiling, a FIN or eviction, and the SIP in it was lost.

    fn psh() -> TcpFlags {
        TcpFlags {
            psh: true,
            ..default_tcp_flags()
        }
    }

    /// What the one stream of `r` holds: bytes, and segments.
    fn held(r: &TcpReassembler) -> (usize, usize) {
        let stream = |f: fn(&TcpStream) -> usize| r.streams.values().map(f).sum();
        (stream(|s| s.buffered_bytes), stream(|s| s.buffer.len()))
    }

    /// Data behind a hole that never fills stays within the ceiling, whether
    /// it is one run or a hole lies between every two segments, across the
    /// wrap of the sequence space, and with or without a rule for where to
    /// resume. The data behind the hole is handed on.
    #[test]
    fn overflow_behind_a_hole_stays_bounded() {
        const SEGMENT: usize = 1000;
        for resync in [false, true] {
            for hole in [0, 1] {
                let mut r = TcpReassembler::new();
                if resync {
                    r = r.with_resync(crate::sip::parser::starts_sip_message);
                }
                let start = u32::MAX - 100_000;
                syn_at(&mut r, start);
                // The byte after the SYN never comes.
                let mut seq = start.wrapping_add(2);
                let mut handed_on = 0;
                let given_up = InputLimit::HeldTcpData.counted_during(|| {
                    for _ in 0..3000 {
                        let segment = make_tcp_segment(
                            5060,
                            5061,
                            seq,
                            default_tcp_flags(),
                            &[b'x'; SEGMENT],
                        );
                        for data in r.insert(&segment) {
                            if hole > 0 {
                                assert_eq!(data.len(), SEGMENT, "two runs were joined");
                            }
                            handed_on += data.len();
                        }
                        let (bytes, _) = held(&r);
                        assert!(
                            bytes <= max_tcp_buffer(),
                            "{bytes} bytes held, resync {resync}, hole {hole}"
                        );
                        seq = seq.wrapping_add(SEGMENT as u32 + hole);
                    }
                });
                assert!(
                    handed_on + max_tcp_buffer() + SEGMENT >= 3000 * SEGMENT,
                    "only {handed_on} bytes were handed on, resync {resync}, hole {hole}"
                );
                assert!(given_up > 0, "3 MB cannot wait behind a 64 KB ceiling");
                assert_eq!(r.gaps_skipped(), given_up, "each is counted as a hole");
            }
        }
    }

    /// Put `parsed`'s payload into a frame of `frame` bytes, as a captured
    /// packet has it, and return a handle on that frame.
    fn in_a_frame(parsed: &mut ParsedPacket, frame: usize) -> bytes::Bytes {
        let mut bytes = parsed.payload.to_vec();
        let data = bytes.len();
        bytes.resize(frame, 0);
        let whole = bytes::Bytes::from(bytes);
        parsed.payload = whole.slice(..data);
        parsed.frame_bytes = Some(whole.clone());
        whole
    }

    /// SECURITY. A byte in a padded frame is held as a byte: neither a TCP
    /// segment behind a hole nor an IP fragment keeps the frame it came in,
    /// which no ceiling counts. Nor does a segment that fills its frame.
    #[test]
    fn held_data_does_not_keep_its_frames() -> Result<(), TestError> {
        const FRAME: usize = 1500;
        let (src, dst): (IpAddr, IpAddr) = ("10.0.0.1".parse()?, "10.0.0.2".parse()?);
        let mut tcp = TcpReassembler::new();
        syn_at(&mut tcp, 1000);
        let mut ip = FragmentReassembler::new();
        let mut frames = Vec::new();
        for n in 0..100u16 {
            let seq = 1002 + 2 * u32::from(n);
            let mut segment = make_tcp_segment(5060, 5061, seq, default_tcp_flags(), b"x");
            frames.push(in_a_frame(&mut segment, FRAME));
            tcp.insert(&segment);
            let mut fragment = make_fragment(src, dst, 96, 2 * n + 1, true, &[1; 8]);
            frames.push(in_a_frame(&mut fragment, FRAME));
            assert!(ip.insert(&fragment).is_none(), "nothing is complete");
        }
        let mut full = make_tcp_segment(5060, 5061, 5000, default_tcp_flags(), &[b'x'; 1446]);
        frames.push(in_a_frame(&mut full, FRAME));
        tcp.insert(&full);
        drop(full);
        assert_eq!(held(&tcp), (1546, 101), "every segment waits");
        let kept = frames.iter().filter(|f| !f.is_unique()).count();
        // The stream remembers the packet that waited last, for the end of the
        // input.
        assert!(kept <= 1, "{kept} frames of {FRAME} bytes are still held");
        Ok(())
    }

    /// A stream of one-byte segments behind a hole is held to a number of
    /// them, not only to a number of bytes.
    #[test]
    fn held_segments_are_bounded() {
        let mut r = TcpReassembler::new().with_resync(crate::sip::parser::starts_sip_message);
        syn_at(&mut r, 1000);
        for n in 0..5000 {
            r.insert(&make_tcp_segment(
                5060,
                5061,
                1002 + 2 * n,
                default_tcp_flags(),
                b"x",
            ));
            let (_, segments) = held(&r);
            assert!(segments <= MAX_HELD_SEGMENTS, "{segments} segments held");
        }
    }

    /// The same segment again replaces the held one and is counted once.
    #[test]
    fn a_repeated_segment_behind_a_hole_is_counted_once() {
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 1000);
        for _ in 0..100 {
            r.insert(&make_tcp_segment(
                5060,
                5061,
                2000,
                default_tcp_flags(),
                &[b'x'; 1000],
            ));
        }
        assert_eq!(held(&r), (1000, 1), "bytes and segments of one segment");
    }

    fn syn_at(r: &mut TcpReassembler, seq: u32) {
        let mut syn = default_tcp_flags();
        syn.syn = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, seq, syn, b""))
                .is_empty()
        );
    }

    const HUNDRED: &[u8] = b"SIP/2.0 100 Trying\r\nCall-ID: g@x\r\nContent-Length: 0\r\n\r\n";
    const BYE: &[u8] = b"BYE sip:b@x SIP/2.0\r\nCall-ID: g@x\r\nContent-Length: 0\r\n\r\n";

    /// A capture that joins a connection part way never sees its SYN. The
    /// first segment's sequence number is then a guess at where the stream
    /// starts, and an earlier segment arriving before anything was delivered
    /// corrects it. Once data has been delivered, an earlier segment is a
    /// retransmission, or the same segment seen again on a second interface:
    /// delivering it again would report the message twice.
    #[test]
    fn a_retransmission_on_a_stream_joined_part_way_is_not_delivered_again() -> Result<(), TestError>
    {
        let mut r = TcpReassembler::new();
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 7_000, psh(), HUNDRED)),
            vec![HUNDRED.to_vec()]
        );
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 7_000, psh(), HUNDRED))
                .is_empty(),
            "the same segment again is not a second message"
        );
        let next = 7_000 + HUNDRED.len() as u32;
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, next, psh(), BYE)),
            vec![BYE.to_vec()],
            "the stream carries on from where it was"
        );
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 7_000, psh(), HUNDRED))
                .is_empty(),
            "nor is a late copy, after later data"
        );
        Ok(())
    }

    /// Two connections can share one address and port pair: a proxy that
    /// binds its listening port for outbound connections reuses it, minutes
    /// apart. A capture that sees neither SYN sees one stream whose sequence
    /// numbers jump to a new random start. A direction silent for longer
    /// than the reassembly TTL, in the capture's own time, is over: the next
    /// segment starts a stream afresh, wherever its sequence number lands.
    #[test]
    fn a_direction_silent_past_the_ttl_starts_afresh() -> Result<(), TestError> {
        let at = |seq: u32, secs: i64, payload: &[u8]| -> Result<_, TestError> {
            let mut p = make_tcp_segment(5060, 5061, seq, psh(), payload);
            p.timestamp =
                chrono::DateTime::from_timestamp(1_700_000_000 + secs, 0).ok_or("time")?;
            Ok(p)
        };
        let mut r = TcpReassembler::with_limits(DEFAULT_MAX_ENTRIES, Duration::from_secs(30));
        assert_eq!(
            r.insert(&at(3_000_000_000, 0, HUNDRED)?),
            vec![HUNDRED.to_vec()]
        );
        // Serial-below the stream so far, and within the TTL: a retransmission.
        assert!(r.insert(&at(1_000, 29, BYE)?).is_empty());
        // The same bytes after a silence as long as the TTL: a new connection.
        assert_eq!(r.insert(&at(1_000, 59, BYE)?), vec![BYE.to_vec()]);
        // A clock that runs backward is not a silence: this is a copy.
        assert!(r.insert(&at(1_000, 0, BYE)?).is_empty());
        // Nor does the stray early time start the silence over.
        assert!(r.insert(&at(1_000, 40, BYE)?).is_empty());
        assert!(
            r.take_resync(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5060),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 5061),
            ),
            "the layer above must drop any half message the old connection left"
        );
        Ok(())
    }

    /// Behind a hole, a segment that opens a SIP message is where the stream
    /// resumes -- once one more packet shows the hole is not a reordering.
    /// The partial data before the hole is not glued onto what follows, and
    /// the stream says it resynchronized, so the framer above can drop the
    /// half message it holds.
    #[test]
    fn a_hole_before_a_sip_start_line_is_skipped() -> Result<(), TestError> {
        let mut r = TcpReassembler::new().with_resync(crate::sip::parser::starts_sip_message);
        syn_at(&mut r, 99);
        let head = b"INVITE sip:b@x SIP/2.0\r\nCall-ID: lost@x\r\n"; // no end
        let out = r.insert(&make_tcp_segment(5060, 5061, 100, psh(), head));
        assert_eq!(
            out,
            vec![head.to_vec()],
            "the head before the hole is delivered"
        );
        // 100 bytes after the head were never captured.
        let after = 100 + head.len() as u32 + 100;
        let out = r.insert(&make_tcp_segment(5060, 5061, after, psh(), HUNDRED));
        assert!(
            out.is_empty(),
            "one packet behind a hole could be a reordering"
        );
        let next = after + HUNDRED.len() as u32;
        let out = r.insert(&make_tcp_segment(5060, 5061, next, psh(), BYE));
        assert_eq!(
            out,
            vec![[HUNDRED, BYE].concat()],
            "resumed at the start line"
        );
        let probe = make_tcp_segment(5060, 5061, 0, psh(), b"");
        let (src, dst) = (
            SocketAddr::new(probe.src_addr, 5060),
            SocketAddr::new(probe.dst_addr, 5061),
        );
        assert!(
            r.take_resync(src, dst),
            "the framer must learn its held partial will never complete"
        );
        assert!(!r.take_resync(src, dst), "the mark clears once read");
        assert_eq!(r.gaps_skipped(), 1);
        assert_eq!(r.gap_bytes(), 100);
        Ok(())
    }

    /// A segment that arrived early fills its own hole when its predecessor
    /// turns up next: one packet of reordering never loses data.
    #[test]
    fn a_reordered_segment_still_fills_its_hole() -> Result<(), TestError> {
        let mut r = TcpReassembler::new().with_resync(crate::sip::parser::starts_sip_message);
        syn_at(&mut r, 99);
        let first = BYE;
        let second = HUNDRED;
        let at2 = 100 + first.len() as u32;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, at2, psh(), second))
                .is_empty()
        );
        let out = r.insert(&make_tcp_segment(5060, 5061, 100, psh(), first));
        assert_eq!(out, vec![[first, second].concat()]);
        assert_eq!(r.gaps_skipped(), 0);
        Ok(())
    }

    /// Behind a hole, data that does not open a SIP message is the middle of
    /// one: there is nowhere to resume, so nothing is invented from it.
    #[test]
    fn a_hole_before_mid_message_data_is_not_skipped() -> Result<(), TestError> {
        let mut r = TcpReassembler::new().with_resync(crate::sip::parser::starts_sip_message);
        syn_at(&mut r, 99);
        for (i, chunk) in [b"Via: SIP/2.0/TCP h\r\n" as &[u8], b"Max-Forwards: 70\r\n"]
            .iter()
            .enumerate()
        {
            let out = r.insert(&make_tcp_segment(
                5060,
                5061,
                500 + i as u32 * 100,
                psh(),
                chunk,
            ));
            assert!(out.is_empty(), "continuation behind a hole stays held");
        }
        assert_eq!(r.gaps_skipped(), 0);
        Ok(())
    }

    /// Without a resync rule -- a reassembler nobody told what a message
    /// start looks like -- holes behave exactly as before.
    #[test]
    fn without_a_resync_rule_a_hole_still_blocks() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 99);
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 243, psh(), HUNDRED))
                .is_empty()
        );
        let next = 243 + HUNDRED.len() as u32;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, next, psh(), BYE))
                .is_empty()
        );
        assert_eq!(r.gaps_skipped(), 0);
        Ok(())
    }

    /// A PSH that stalls on a sequence gap must flush when a later
    /// out-of-order segment fills the gap, not stay buffered forever.
    #[test]
    fn tcp_psh_on_final_segment_arriving_first_flushes_when_gap_fills() -> Result<(), TestError> {
        // Real-world out-of-order: the FINAL segment (carrying PSH) arrives
        // first; the earlier segment (no PSH) arrives last and fills the gap.
        // The push stalled on the gap, so when the gap fills the now-contiguous
        // data MUST be flushed — previously it was buffered forever (decoded 0).
        let mut r = TcpReassembler::new();
        // SYN establishes the sequence base (data starts at seq 100), so a later
        // seg at 105 has a real gap rather than redefining the stream start.
        let mut syn = default_tcp_flags();
        syn.syn = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 99, syn, b""))
                .is_empty()
        );
        let mut psh = default_tcp_flags();
        psh.psh = true;
        // seg2 = bytes [105..110) with PSH, arrives first
        let seg2 = make_tcp_segment(5060, 5061, 105, psh, b"world");
        assert!(r.insert(&seg2).is_empty(), "gap before it → nothing yet");
        // seg1 = bytes [100..105), NO PSH, arrives last and fills the gap
        let seg1 = make_tcp_segment(5060, 5061, 100, default_tcp_flags(), b"hello");
        let result = r.insert(&seg1);
        assert_eq!(
            result,
            vec![b"helloworld".to_vec()],
            "filling the gap must complete the stalled push"
        );
        Ok(())
    }

    /// At large caps, eviction is batched (cap/100 at a time), so the scan
    /// for the oldest entries and the warn! line are paid once per batch and
    /// not once per incoming fragment. The work per fragment stays small at
    /// capacity, whatever arrives.
    #[test]
    fn fragment_eviction_batches_at_large_cap() -> Result<(), TestError> {
        let mut r = FragmentReassembler::with_limits(1000, DEFAULT_TTL);
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        for i in 0..1001u32 {
            // Unique ip_id per fragment → unique reassembly key.
            let f = make_fragment(src, dst, i, 0, true, &[0xAA; 8]);
            r.insert(&f);
            assert!(r.len() <= 1000, "cap is a hard upper bound");
        }
        assert_eq!(
            r.len(),
            991,
            "1001st insert evicts a batch of cap/100 = 10, then inserts"
        );
        Ok(())
    }

    /// TCP stream eviction at capacity is batched (cap/100), mirroring the
    /// fragment reassembler's anti-flood behavior.
    #[test]
    fn tcp_eviction_batches_at_large_cap() -> Result<(), TestError> {
        let mut r = TcpReassembler::with_limits(1000, DEFAULT_TTL);
        for i in 0..1001u16 {
            // Unique src_port per segment → unique stream key.
            let seg = make_tcp_segment(10000 + i, 5060, 1, default_tcp_flags(), b"x");
            r.insert(&seg);
            assert!(r.len() <= 1000, "cap is a hard upper bound");
        }
        assert_eq!(
            r.len(),
            991,
            "1001st insert evicts a batch of cap/100 = 10, then inserts"
        );
        Ok(())
    }

    // ── Fragment reassembly tests ─────────────────────────────────────

    /// Two in-order fragments reassemble into the concatenated datagram and
    /// the entry is removed.
    #[test]
    fn fragment_two_pieces_reassembled() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // First fragment: offset=0, MF=1, 16 bytes
        let frag1 = make_fragment(src, dst, 42, 0, true, &[0xAA; 16]);
        assert!(r.insert(&frag1).is_none());

        // Second fragment: offset=2 (2*8=16 bytes), MF=0, 8 bytes
        let frag2 = make_fragment(src, dst, 42, 2, false, &[0xBB; 8]);
        let result = r.insert(&frag2).ok_or("should reassemble")?;

        assert_eq!(result.len(), 24);
        assert_eq!(&result[..16], &[0xAA; 16]);
        assert_eq!(&result[16..], &[0xBB; 8]);
        assert!(r.is_empty());
        Ok(())
    }

    /// Fragments arriving last-first still reassemble in offset order.
    #[test]
    fn fragment_out_of_order() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Send last fragment first
        let frag2 = make_fragment(src, dst, 99, 2, false, &[0xBB; 8]);
        assert!(r.insert(&frag2).is_none());

        // Then the first fragment
        let frag1 = make_fragment(src, dst, 99, 0, true, &[0xAA; 16]);
        let result = r.insert(&frag1).ok_or("should reassemble out-of-order")?;

        assert_eq!(result.len(), 24);
        assert_eq!(&result[..16], &[0xAA; 16]);
        assert_eq!(&result[16..], &[0xBB; 8]);
        Ok(())
    }

    /// Overlapping fragments (an evasion indicator) drop the whole entry.
    #[test]
    fn fragment_overlapping_dropped() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // First fragment: offset=0, 16 bytes (covers bytes 0-15)
        let frag1 = make_fragment(src, dst, 55, 0, true, &[0xAA; 16]);
        assert!(r.insert(&frag1).is_none());

        // Overlapping fragment: offset=1 (byte 8), overlaps bytes 8-15
        let frag2 = make_fragment(src, dst, 55, 1, false, &[0xBB; 16]);
        assert!(r.insert(&frag2).is_none());

        // Entry should be gone
        assert!(r.is_empty());
        Ok(())
    }

    /// A capture on `any` sees a forwarded datagram twice, and a network may
    /// duplicate a fragment. An exact copy of a fragment already held adds
    /// nothing and takes nothing away: the datagram still reassembles, in
    /// either arrival order.
    #[test]
    fn an_exact_duplicate_fragment_does_not_drop_the_datagram() -> Result<(), TestError> {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let first = make_fragment(src, dst, 56, 0, true, &[0xAA; 16]);
        let last = make_fragment(src, dst, 56, 2, false, &[0xBB; 8]);
        let mut want = vec![0xAA; 16];
        want.extend_from_slice(&[0xBB; 8]);

        let mut r = FragmentReassembler::new();
        assert!(r.insert(&first).is_none());
        assert!(r.insert(&first).is_none(), "a copy completes nothing");
        assert_eq!(r.insert(&last).as_deref(), Some(&want[..]));
        assert!(r.is_empty());

        let mut r = FragmentReassembler::new();
        assert!(r.insert(&last).is_none());
        assert!(r.insert(&last).is_none(), "a copy completes nothing");
        assert_eq!(r.insert(&first).as_deref(), Some(&want[..]));
        assert!(r.is_empty());
        Ok(())
    }

    /// Only an exact copy is forgiven. The same range with different bytes,
    /// or the same bytes claiming a different end of datagram, is still the
    /// overlap an evasion attempt makes, and still drops the datagram.
    #[test]
    fn a_fragment_that_differs_from_the_one_held_still_drops_the_datagram() -> Result<(), TestError>
    {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let first = make_fragment(src, dst, 57, 0, true, &[0xAA; 16]);
        let altered = make_fragment(src, dst, 57, 0, true, &[0xAB; 16]);
        let mut r = FragmentReassembler::new();
        assert!(r.insert(&first).is_none());
        assert!(r.insert(&altered).is_none());
        assert!(r.is_empty(), "different bytes over the same range drop it");

        let claims_end = make_fragment(src, dst, 57, 0, false, &[0xAA; 16]);
        let mut r = FragmentReassembler::new();
        assert!(r.insert(&first).is_none());
        assert!(r.insert(&claims_end).is_none());
        assert!(
            r.is_empty(),
            "a copy that moves the datagram's end drops it"
        );

        let shifted = make_fragment(src, dst, 57, 1, true, &[0xAA; 16]);
        let mut r = FragmentReassembler::new();
        assert!(r.insert(&first).is_none());
        assert!(r.insert(&shifted).is_none());
        assert!(r.is_empty(), "the same bytes at another offset drop it");
        Ok(())
    }

    /// An incomplete entry older than the TTL is removed by `sweep`.
    #[test]
    fn fragment_timeout_evicted() -> Result<(), TestError> {
        let mut r = FragmentReassembler::with_limits(100, Duration::from_millis(50));
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let frag1 = make_fragment(src, dst, 77, 0, true, &[0xAA; 8]);
        assert!(r.insert(&frag1).is_none());
        assert_eq!(r.len(), 1);

        // Wait for TTL to expire
        std::thread::sleep(Duration::from_millis(60));
        r.sweep();

        assert!(r.is_empty(), "stale entry should have been swept");
        Ok(())
    }

    /// A datagram whose declared total exceeds 64 KB is dropped entirely.
    #[test]
    fn fragment_oversized_dropped() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // First fragment at offset 0
        let frag1 = make_fragment(src, dst, 88, 0, true, &[0xAA; 8]);
        assert!(r.insert(&frag1).is_none());

        // "Last" fragment claiming the datagram is > 64KB
        // offset = 8192 (8192*8 = 65536), 8 bytes payload => total = 65544
        let frag2 = make_fragment(src, dst, 88, 8192, false, &[0xBB; 8]);
        assert!(r.insert(&frag2).is_none());

        // Entry should be dropped
        assert!(r.is_empty());
        Ok(())
    }

    /// Fragments that carry nothing are counted and never held, and a datagram
    /// whose last fragment is one of them still completes.
    #[test]
    fn empty_fragments_are_not_stored() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let empty = InputLimit::EmptyIpFragments.counted_during(|| {
            for n in 0..20_000_u32 {
                let offset = u16::try_from(n % 8000).unwrap_or(0);
                assert!(
                    r.insert(&make_fragment(src, dst, 93, offset, true, &[]))
                        .is_none(),
                    "an empty fragment completes nothing"
                );
            }
        });
        assert_eq!(empty, 20_000, "each empty fragment is counted");
        assert!(r.is_empty(), "nothing to hold");

        assert!(
            r.insert(&make_fragment(src, dst, 94, 0, true, &[0xAA; 16]))
                .is_none(),
            "the end is still to come"
        );
        let whole = r
            .insert(&make_fragment(src, dst, 94, 2, false, &[]))
            .ok_or("the last fragment says the datagram ends at 16")?;
        assert_eq!(whole, vec![0xAA; 16], "the data of the first fragment");
        Ok(())
    }

    /// A datagram that comes in more pieces than any link cuts it into is
    /// dropped, and counted as that.
    #[test]
    fn fragments_of_one_datagram_are_bounded() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut most = 0;
        let dropped = InputLimit::IpFragments.counted_during(|| {
            // One byte each, so none overlaps the next and none completes it.
            for offset in 0..8000 {
                let _ = r.insert(&make_fragment(src, dst, 95, offset, true, &[1]));
                most = most.max(r.entries.values().map(|e| e.fragments.len()).sum());
            }
        });
        assert_eq!(most, MAX_FRAGMENTS_PER_DATAGRAM, "full, and no further");
        assert_eq!(
            dropped,
            8000 / (MAX_FRAGMENTS_PER_DATAGRAM as u64 + 1),
            "each datagram past the limit is counted once"
        );
        Ok(())
    }

    /// A fragment lying past the one that ends the datagram means the pieces
    /// do not describe one datagram of the declared length: it is never
    /// completed from them.
    #[test]
    fn a_fragment_past_the_final_one_never_completes_the_datagram() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert!(
            r.insert(&make_fragment(src, dst, 91, 1, true, &[0xBB; 8]))
                .is_none()
        );
        assert!(
            r.insert(&make_fragment(src, dst, 91, 0, false, &[0xAA; 8]))
                .is_none(),
            "the final fragment ends at byte 8, and another runs to 16"
        );
        assert_eq!(r.len(), 1, "held until the TTL, never reassembled");
        Ok(())
    }

    /// A datagram of exactly the 64 KB ceiling is reassembled; only one past
    /// it is refused.
    #[test]
    fn a_datagram_at_the_size_ceiling_is_reassembled() -> Result<(), TestError> {
        let mut r = FragmentReassembler::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let head = vec![0xAA; 65528];
        let tail_len = MAX_REASSEMBLED_SIZE - head.len();
        assert!(
            r.insert(&make_fragment(src, dst, 92, 0, true, &head))
                .is_none()
        );
        let whole = r
            .insert(&make_fragment(
                src,
                dst,
                92,
                65528 / 8,
                false,
                &vec![0xBB; tail_len],
            ))
            .ok_or("a datagram of exactly the ceiling completes")?;
        assert_eq!(whole.len(), MAX_REASSEMBLED_SIZE);
        assert!(r.is_empty());
        Ok(())
    }

    /// A SYN starts the stream afresh: data buffered before it is not
    /// delivered as if it followed the new start.
    #[test]
    fn a_syn_discards_what_the_stream_buffered_before_it() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                1000,
                default_tcp_flags(),
                b"OLD!"
            ))
            .is_empty()
        );
        syn_at(&mut r, 995);
        let out = r.insert(&make_tcp_segment(5060, 5061, 996, psh(), b"NEW!"));
        assert_eq!(out, vec![b"NEW!".to_vec()]);
        Ok(())
    }

    /// A SYN without payload only sets the stream's start: a FIN beside it
    /// is not acted on, and the stream stays.
    #[test]
    fn a_syn_without_payload_only_sets_the_start() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        let flags = TcpFlags {
            syn: true,
            fin: true,
            ..default_tcp_flags()
        };
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 99, flags, b""))
                .is_empty()
        );
        assert_eq!(r.len(), 1, "the stream is kept");
        Ok(())
    }

    /// Once a push is delivered, a later segment without PSH waits to be
    /// pushed instead of being flushed on the strength of the old push.
    #[test]
    fn a_satisfied_push_does_not_flush_the_next_segment() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 99);
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 100, psh(), b"AB")),
            vec![b"AB".to_vec()]
        );
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                102,
                default_tcp_flags(),
                b"CD"
            ))
            .is_empty(),
            "no PSH since the last delivery"
        );
        Ok(())
    }

    /// A stream that was blocked by a hole and then unblocked is not released
    /// at the end of the input: what it still buffers was never behind a hole.
    #[test]
    fn a_stream_no_longer_blocked_is_not_released_at_the_end() -> Result<(), TestError> {
        let mut r = TcpReassembler::new().with_resync(crate::sip::parser::starts_sip_message);
        syn_at(&mut r, 99);
        let at2 = 100 + BYE.len() as u32;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, at2, psh(), HUNDRED))
                .is_empty()
        );
        let out = r.insert(&make_tcp_segment(5060, 5061, 100, psh(), BYE));
        assert_eq!(out, vec![[BYE, HUNDRED].concat()]);
        let at3 = at2 + HUNDRED.len() as u32;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, at3, default_tcp_flags(), BYE))
                .is_empty()
        );
        assert!(r.finish().is_empty(), "nothing waits behind a hole");
        Ok(())
    }

    /// A direction holding exactly the buffer ceiling is not flushed; one
    /// byte past it is.
    #[test]
    fn the_buffer_ceiling_flushes_only_once_passed() -> Result<(), TestError> {
        let ceiling = max_tcp_buffer();
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 99);
        let full = vec![b'x'; ceiling];
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                100,
                default_tcp_flags(),
                &full
            ))
            .is_empty(),
            "at the ceiling, still buffered"
        );
        let next = 100 + ceiling as u32;
        let out = r.insert(&make_tcp_segment(
            5060,
            5061,
            next,
            default_tcp_flags(),
            b"y",
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), ceiling + 1);
        Ok(())
    }

    /// A SYN restarts the byte count the buffer ceiling is measured against:
    /// what the stream buffered before it does not count toward the ceiling
    /// of the stream it starts.
    #[test]
    fn a_syn_restarts_the_buffered_byte_count() -> Result<(), TestError> {
        let ceiling = max_tcp_buffer();
        let mut r = TcpReassembler::new();
        let full = vec![b'x'; ceiling];
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                1000,
                default_tcp_flags(),
                &full
            ))
            .is_empty()
        );
        syn_at(&mut r, 99);
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                100,
                default_tcp_flags(),
                b"y"
            ))
            .is_empty(),
            "one byte buffered since the SYN is far below the ceiling"
        );
        Ok(())
    }

    /// A segment that lies before the start a SYN set is never delivered: the
    /// start is known, so it is not moved back the way a guessed start is.
    #[test]
    fn a_segment_before_the_syn_start_is_not_delivered() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 99);
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 96, psh(), b"OLD!"))
                .is_empty(),
            "before the SYN's start"
        );
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 100, psh(), b"NEW!")),
            vec![b"NEW!".to_vec()]
        );
        Ok(())
    }

    /// On a stream joined part way, a segment without payload that lies
    /// before the guessed start does not move the start back: it carries
    /// nothing to assemble from there.
    #[test]
    fn an_empty_segment_does_not_move_a_guessed_start_back() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                1000,
                default_tcp_flags(),
                b"AB"
            ))
            .is_empty()
        );
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 900, default_tcp_flags(), b""))
                .is_empty()
        );
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 1002, psh(), b"CD")),
            vec![b"ABCD".to_vec()]
        );
        Ok(())
    }

    /// A direction silent past the TTL counts as one reassembly timeout when
    /// its next segment starts it afresh.
    #[test]
    fn a_restart_after_silence_counts_a_timeout() -> Result<(), TestError> {
        let at = |seq: u32, secs: i64| -> Result<_, TestError> {
            let mut p = make_tcp_segment(5060, 5061, seq, psh(), HUNDRED);
            p.timestamp = chrono::DateTime::from_timestamp(1_700_000_000 + secs, 0)
                .ok_or("a valid timestamp")?;
            Ok(p)
        };
        let mut r = TcpReassembler::with_limits(DEFAULT_MAX_ENTRIES, Duration::from_secs(30));
        assert_eq!(r.insert(&at(1_000, 0)?), vec![HUNDRED.to_vec()]);
        let before = reassembly_timeouts();
        assert_eq!(r.insert(&at(1_000, 60)?), vec![HUNDRED.to_vec()]);
        // The counter is process-wide, so other tests may add to it too; this
        // restart must add at least one.
        assert!(reassembly_timeouts() > before);
        Ok(())
    }

    /// The reassembler passes an overflowing direction up whole and says
    /// nothing itself: the SIP framer above it decides what the flush cost
    /// and says that (IMPORT-V6 D17), so a non-SIP stream is not reported as
    /// a SIP message cut in half.
    #[cfg(feature = "native")]
    #[test]
    fn the_reassembler_flushes_past_the_ceiling_without_a_warning() -> Result<(), TestError> {
        let ceiling = max_tcp_buffer();
        let full = vec![b'x'; ceiling + 1];
        let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            let mut r = TcpReassembler::new();
            let mut syn = default_tcp_flags();
            syn.syn = true;
            r.insert(&make_tcp_segment(5070, 5061, 99, syn, b""));
            let out = r.insert(&make_tcp_segment(
                5070,
                5061,
                100,
                default_tcp_flags(),
                &full,
            ));
            assert_eq!(out.len(), 1, "flushed past the ceiling");
        });
        assert!(!logs.contains("5070"), "the reassembler warned: {logs}");
        Ok(())
    }

    /// A segment without payload is not buffered: an ACK whose sequence
    /// number lies ahead leaves nothing behind that keeps a satisfied push
    /// pending, so the next segment without PSH still waits to be pushed.
    #[test]
    fn an_empty_segment_ahead_is_not_buffered() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        syn_at(&mut r, 99);
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 100, psh(), b"AB")),
            vec![b"AB".to_vec()]
        );
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 300, default_tcp_flags(), b""))
                .is_empty()
        );
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 102, psh(), b"CD")),
            vec![b"CD".to_vec()]
        );
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                104,
                default_tcp_flags(),
                b"EF"
            ))
            .is_empty(),
            "no PSH since the last delivery"
        );
        Ok(())
    }

    /// At the entry cap, inserting a new key evicts the oldest so the count
    /// never exceeds the cap.
    #[test]
    fn fragment_max_entries_evicts_oldest() -> Result<(), TestError> {
        let mut r = FragmentReassembler::with_limits(2, DEFAULT_TTL);
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Fill to capacity
        let f1 = make_fragment(src, dst, 1, 0, true, &[0xAA; 8]);
        r.insert(&f1);
        let f2 = make_fragment(src, dst, 2, 0, true, &[0xBB; 8]);
        r.insert(&f2);
        assert_eq!(r.len(), 2);

        // Adding a third should evict the oldest
        let f3 = make_fragment(src, dst, 3, 0, true, &[0xCC; 8]);
        r.insert(&f3);
        assert_eq!(r.len(), 2, "should stay at capacity after eviction");
        Ok(())
    }

    // ── TCP reassembly tests ─────────────────────────────────────────

    /// Two in-order segments flush as one concatenated chunk on PSH.
    #[test]
    fn tcp_in_order_with_psh() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();

        // First segment: data
        let seg1 = make_tcp_segment(5060, 5061, 100, default_tcp_flags(), b"INVITE ");
        assert!(r.insert(&seg1).is_empty());

        // Second segment with PSH: triggers flush
        let mut flags = default_tcp_flags();
        flags.psh = true;
        let seg2 = make_tcp_segment(5060, 5061, 107, flags, b"sip:bob@ex");
        let result = r.insert(&seg2);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0], b"INVITE sip:bob@ex");
        Ok(())
    }

    /// A segment arriving before its predecessor is reordered before the
    /// PSH flush.
    #[test]
    fn tcp_out_of_order_reordered() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();

        // Send second segment first (out of order)
        let seg2 = make_tcp_segment(5060, 5061, 105, default_tcp_flags(), b"world");
        assert!(r.insert(&seg2).is_empty());

        // Send first segment with PSH to trigger flush
        let mut flags = default_tcp_flags();
        flags.psh = true;
        let seg1 = make_tcp_segment(5060, 5061, 100, flags, b"hello");
        let result = r.insert(&seg1);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0], b"helloworld");
        Ok(())
    }

    /// FIN flushes all buffered data and removes the stream.
    #[test]
    fn tcp_fin_flushes_remaining() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();

        let seg1 = make_tcp_segment(5060, 5061, 100, default_tcp_flags(), b"data");
        assert!(r.insert(&seg1).is_empty());

        // FIN triggers flush and removes stream
        let mut flags = default_tcp_flags();
        flags.fin = true;
        let seg2 = make_tcp_segment(5060, 5061, 104, flags, b"end");
        let result = r.insert(&seg2);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0], b"dataend");
        assert!(r.is_empty(), "stream should be removed after FIN");
        Ok(())
    }

    /// RST discards the stream and returns nothing.
    #[test]
    fn tcp_rst_discards_stream() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();

        let seg1 = make_tcp_segment(5060, 5061, 100, default_tcp_flags(), b"data");
        r.insert(&seg1);
        assert_eq!(r.len(), 1);

        // RST: discard everything, return nothing
        let mut flags = default_tcp_flags();
        flags.rst = true;
        let seg2 = make_tcp_segment(5060, 5061, 104, flags, b"");
        let result = r.insert(&seg2);

        assert!(result.is_empty());
        assert!(r.is_empty(), "stream should be discarded on RST");
        Ok(())
    }

    /// An idle stream older than the TTL is removed by `sweep`.
    #[test]
    fn tcp_timeout_evicted() -> Result<(), TestError> {
        let mut r = TcpReassembler::with_limits(100, Duration::from_millis(50));

        let seg = make_tcp_segment(5060, 5061, 100, default_tcp_flags(), b"hello");
        r.insert(&seg);
        assert_eq!(r.len(), 1);

        std::thread::sleep(Duration::from_millis(60));
        r.sweep();
        assert!(r.is_empty(), "stale stream should be swept");
        Ok(())
    }

    /// At the stream cap, a new stream evicts the oldest so the count never
    /// exceeds the cap.
    #[test]
    fn tcp_max_entries_evicts_oldest() -> Result<(), TestError> {
        let mut r = TcpReassembler::with_limits(2, DEFAULT_TTL);

        // Stream 1
        let s1 = make_tcp_segment(1000, 2000, 100, default_tcp_flags(), b"a");
        r.insert(&s1);
        // Stream 2 (different ports)
        let s2 = make_tcp_segment(3000, 4000, 200, default_tcp_flags(), b"b");
        r.insert(&s2);
        assert_eq!(r.len(), 2);

        // Stream 3 should evict the oldest
        let s3 = make_tcp_segment(5000, 6000, 300, default_tcp_flags(), b"c");
        r.insert(&s3);
        assert_eq!(r.len(), 2);
        Ok(())
    }

    // ── TCP sequence-wrap (serial arithmetic) tests ──────────────────

    /// Serial comparison sanity at the boundaries: total order at the wrap
    /// and within a 2^31 window; exactly 2^31 apart is mutually "less".
    #[test]
    fn tcp_serial_seq_lt_boundaries() -> Result<(), TestError> {
        assert!(
            seq_lt(0xFFFF_FFFF, 0),
            "0xFFFFFFFF precedes 0 across the wrap"
        );
        assert!(!seq_lt(0, 0xFFFF_FFFF));
        assert!(seq_lt(0, 1));
        assert!(!seq_lt(1, 0));
        assert!(!seq_lt(42, 42), "irreflexive");
        // Largest ordered distance: 2^31 - 1.
        assert!(seq_lt(0, 0x7FFF_FFFF));
        assert!(!seq_lt(0x7FFF_FFFF, 0));
        assert!(seq_lt(0x8000_0001, 0)); // distance 2^31 - 1 the other way
        // Exactly 2^31 apart is unordered (both directions "less").
        assert!(seq_lt(0, 0x8000_0000));
        assert!(seq_lt(0x8000_0000, 0));
        Ok(())
    }

    /// An in-order stream whose sequence numbers cross the 2^32 wrap must
    /// reassemble contiguously: the post-wrap segment is in-order data,
    /// not a retransmit.
    #[test]
    fn tcp_in_order_stream_across_seq_wrap() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        let mut syn = default_tcp_flags();
        syn.syn = true;
        // SYN at 0xFFFF_FEFF: data starts at 0xFFFF_FF00.
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 0xFFFF_FEFF, syn, b""))
                .is_empty()
        );
        // Pre-wrap segment: 0x200 bytes from 0xFFFF_FF00, crossing to 0x100.
        let pre = vec![0xAB; 0x200];
        assert!(
            r.insert(&make_tcp_segment(
                5060,
                5061,
                0xFFFF_FF00,
                default_tcp_flags(),
                &pre
            ))
            .is_empty()
        );
        // Post-wrap segment at 0x100 with PSH flushes both, in order.
        let mut psh = default_tcp_flags();
        psh.psh = true;
        let result = r.insert(&make_tcp_segment(5060, 5061, 0x100, psh, b"tail"));
        let mut expected = pre.clone();
        expected.extend_from_slice(b"tail");
        assert_eq!(
            result,
            vec![expected],
            "post-wrap segment is in-order data, not a retransmit"
        );
        Ok(())
    }

    /// Out-of-order delivery across the wrap: the post-wrap segment (the
    /// numerically SMALLEST buffer key) arrives first and must be held,
    /// then drained in serial order once the pre-wrap segment fills the gap.
    #[test]
    fn tcp_out_of_order_across_seq_wrap_drains_serially() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        let mut syn = default_tcp_flags();
        syn.syn = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 0xFFFF_FEFF, syn, b""))
                .is_empty()
        );
        // Post-wrap segment arrives FIRST.
        let mut psh = default_tcp_flags();
        psh.psh = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 0x100, psh, b"world"))
                .is_empty(),
            "gap before the wrap point - nothing drains yet"
        );
        // Pre-wrap segment fills the gap; drain runs serially across the wrap.
        let pre = vec![0xCD; 0x200];
        let result = r.insert(&make_tcp_segment(
            5060,
            5061,
            0xFFFF_FF00,
            default_tcp_flags(),
            &pre,
        ));
        let mut expected = pre.clone();
        expected.extend_from_slice(b"world");
        assert_eq!(
            result,
            vec![expected],
            "buffer must drain in serial order across the wrap"
        );
        Ok(())
    }

    /// A genuine retransmit just after the wrap (serial-below the advanced
    /// `expected_seq`) is still classified as a retransmit and discarded.
    #[test]
    fn tcp_genuine_retransmit_after_wrap_discarded() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        let mut syn = default_tcp_flags();
        syn.syn = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 0xFFFF_FEFF, syn, b""))
                .is_empty()
        );
        let mut psh = default_tcp_flags();
        psh.psh = true;
        // Pre-wrap segment flushes; expected advances across the wrap to 0x100.
        let pre = vec![0xEF; 0x200];
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 0xFFFF_FF00, psh, &pre)),
            vec![pre.clone()]
        );
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 0x100, psh, b"abcde")),
            vec![b"abcde".to_vec()]
        );
        // Retransmit of the post-wrap segment (serial-below expected 0x105).
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 0x100, psh, b"abcde"))
                .is_empty(),
            "retransmit just after the wrap must still be discarded"
        );
        // Stream continues normally.
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 0x105, psh, b"xyz")),
            vec![b"xyz".to_vec()]
        );
        Ok(())
    }

    /// Regression guard: a normal mid-range stream (no wrap) behaves exactly
    /// as before - in-order flush, retransmit discard, out-of-order reorder.
    #[test]
    fn tcp_mid_range_stream_unchanged() -> Result<(), TestError> {
        let mut r = TcpReassembler::new();
        let mut syn = default_tcp_flags();
        syn.syn = true;
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 99, syn, b""))
                .is_empty()
        );
        let mut psh = default_tcp_flags();
        psh.psh = true;
        assert_eq!(
            r.insert(&make_tcp_segment(5060, 5061, 100, psh, b"hello")),
            vec![b"hello".to_vec()]
        );
        // Genuine retransmit is discarded.
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 100, psh, b"hello"))
                .is_empty()
        );
        // Out-of-order pair still reorders before the flush.
        assert!(
            r.insert(&make_tcp_segment(5060, 5061, 110, psh, b"world"))
                .is_empty()
        );
        let result = r.insert(&make_tcp_segment(
            5060,
            5061,
            105,
            default_tcp_flags(),
            b" big ",
        ));
        assert_eq!(result, vec![b" big world".to_vec()]);
        Ok(())
    }

    /// The incomplete-datagram count (issue #926): a datagram whose first
    /// fragment was held and which was discarded before it completed. That
    /// is what a port-based capture filter leaves behind, a first fragment
    /// with ports and no later fragments, and before this count nothing at
    /// all moved.
    mod incomplete {
        use super::*;

        /// The two hosts every fragment here travels between.
        fn hosts() -> (IpAddr, IpAddr) {
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            )
        }

        /// The first fragment of datagram `id`: offset 0, More Fragments.
        fn first(id: u32) -> ParsedPacket {
            let (s, d) = hosts();
            make_fragment(s, d, id, 0, true, &[b'A'; 1480])
        }

        /// A later fragment of datagram `id` at offset 185 units.
        fn later(id: u32, more: bool) -> ParsedPacket {
            let (s, d) = hosts();
            make_fragment(s, d, id, 185, more, &[b'B'; 64])
        }

        /// A reassembler whose sweep drops every held entry.
        fn expiring() -> FragmentReassembler {
            FragmentReassembler::with_limits(DEFAULT_MAX_ENTRIES, Duration::ZERO)
        }

        // ── success: the loss is counted ───────────────────────────────

        #[test]
        fn a_first_fragment_that_times_out_is_counted() -> Result<(), TestError> {
            let mut r = expiring();
            assert!(
                r.insert(&first(1)).is_none(),
                "one fragment does not complete"
            );
            r.sweep();
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "the swept first fragment is a lost datagram"
            );
            assert!(r.is_empty(), "the sweep dropped it");
            Ok(())
        }

        #[test]
        fn a_first_fragment_held_at_the_end_of_the_input_is_counted() -> Result<(), TestError> {
            let mut r = FragmentReassembler::new();
            assert!(
                r.insert(&first(2)).is_none(),
                "one fragment does not complete"
            );
            r.finish();
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "a 14-second capture ends before the 30-second TTL: the issue's run"
            );
            assert!(r.is_empty(), "finish releases what it held");
            Ok(())
        }

        #[test]
        fn a_first_fragment_evicted_at_capacity_is_counted() -> Result<(), TestError> {
            let mut r = FragmentReassembler::with_limits(1, DEFAULT_TTL);
            assert!(r.insert(&first(3)).is_none(), "held");
            assert!(
                r.insert(&first(4)).is_none(),
                "held, evicting the first entry"
            );
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "the evicted first fragment is counted"
            );
            Ok(())
        }

        #[test]
        fn a_datagram_dropped_for_an_overlap_is_counted() -> Result<(), TestError> {
            let (s, d) = hosts();
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(5)).is_none(), "held");
            let overlap = make_fragment(s, d, 5, 1, true, &[b'C'; 64]);
            assert!(r.insert(&overlap).is_none(), "the overlap drops the entry");
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "the dropped datagram never completed"
            );
            Ok(())
        }

        #[test]
        fn an_oversized_datagram_is_counted() -> Result<(), TestError> {
            let (s, d) = hosts();
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(6)).is_none(), "held");
            let past_64k = make_fragment(s, d, 6, 8191, false, &[b'D'; 64]);
            assert!(
                r.insert(&past_64k).is_none(),
                "an oversized datagram is refused"
            );
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "the refused datagram never completed"
            );
            Ok(())
        }

        #[test]
        fn several_lost_datagrams_are_counted_once_each() -> Result<(), TestError> {
            let mut r = expiring();
            for id in 10..17 {
                assert!(r.insert(&first(id)).is_none(), "held");
                assert!(r.insert(&later(id, true)).is_none(), "still a hole between");
            }
            r.sweep();
            r.sweep();
            r.finish();
            assert_eq!(
                r.incomplete_datagrams(),
                7,
                "seven datagrams, each counted once"
            );
            Ok(())
        }

        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn the_process_wide_count_moves_with_the_reassembler() -> Result<(), TestError> {
            let before = incomplete_ip_datagrams();
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(20)).is_none(), "held");
            r.finish();
            assert!(
                incomplete_ip_datagrams() > before,
                "capture_status, metrics and the summary read the process-wide count"
            );
            Ok(())
        }

        // ── failure: what is not a lost first fragment ─────────────────

        #[test]
        fn a_completed_datagram_is_not_counted() -> Result<(), TestError> {
            let (s, d) = hosts();
            let mut r = expiring();
            assert!(r.insert(&first(30)).is_none(), "held");
            let last = make_fragment(s, d, 30, 185, false, &[b'B'; 64]);
            assert!(r.insert(&last).is_some(), "the datagram completes");
            r.sweep();
            r.finish();
            assert_eq!(r.incomplete_datagrams(), 0, "nothing was lost");
            Ok(())
        }

        #[test]
        fn later_fragments_without_their_first_are_not_counted() -> Result<(), TestError> {
            let mut r = expiring();
            assert!(r.insert(&later(31, true)).is_none(), "held");
            assert!(r.insert(&later(32, false)).is_none(), "held");
            r.sweep();
            r.finish();
            assert_eq!(
                r.incomplete_datagrams(),
                0,
                "no first fragment was captured, so no SIP message is known to be lost"
            );
            Ok(())
        }

        #[test]
        fn an_entry_still_inside_its_ttl_is_not_counted_by_a_sweep() -> Result<(), TestError> {
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(33)).is_none(), "held");
            r.sweep();
            assert_eq!(
                r.incomplete_datagrams(),
                0,
                "its later fragments may still arrive"
            );
            assert_eq!(r.len(), 1, "still held");
            Ok(())
        }

        #[test]
        fn a_duplicate_first_fragment_is_not_a_second_datagram() -> Result<(), TestError> {
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(34)).is_none(), "held");
            assert!(r.insert(&first(34)).is_none(), "an exact copy is ignored");
            r.finish();
            assert_eq!(r.incomplete_datagrams(), 1, "one datagram, counted once");
            Ok(())
        }

        /// What an untallied `finish` of a held first fragment adds to the
        /// count of incomplete datagrams, with `between` run after the
        /// fragment is held and before the `finish`. Read from this work's
        /// own ledger, not the process-wide total other tests also move.
        fn untallied_finish_adds(between: impl FnOnce()) -> Result<u64, TestError> {
            let mut r = FragmentReassembler::new();
            if r.insert(&first(35)).is_some() {
                return Err("a lone first fragment should be held".into());
            }
            between();
            let ((), ledger) = crate::capture::test_ledger::counting(|| {
                crate::capture::untallied(|| r.finish());
            });
            Ok(ledger.of(&INCOMPLETE_IP_DATAGRAMS))
        }

        /// The same `finish` outside `untallied` is counted once in the
        /// ledger: the check above reads a ledger that does count.
        #[test]
        fn a_tallied_finish_is_counted_once_in_its_ledger() -> Result<(), TestError> {
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(37)).is_none(), "held");
            let ((), ledger) = crate::capture::test_ledger::counting(|| r.finish());
            assert_eq!(
                ledger.of(&INCOMPLETE_IP_DATAGRAMS),
                1,
                "one lost datagram, counted once"
            );
            Ok(())
        }

        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn an_untallied_copy_does_not_move_the_process_wide_count() -> Result<(), TestError> {
            assert_eq!(
                untallied_finish_adds(|| ())?,
                0,
                "a --cores worker's copy of another worker's fragment is not counted twice"
            );
            Ok(())
        }

        /// The check above holds while another thread counts a lost datagram
        /// of its own between the check's two readings: the lib tests share
        /// one process (`cargo test --lib`), and every test that finishes a
        /// reassembler counts into the same process-wide total. The barrier
        /// puts the other thread's count inside the window every time.
        #[test]
        #[serial_test::serial(undecodable_tally)]
        fn the_untallied_check_holds_while_another_thread_counts() -> Result<(), TestError> {
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let theirs = std::sync::Arc::clone(&barrier);
            let other = std::thread::spawn(move || {
                theirs.wait();
                let mut r = FragmentReassembler::new();
                let held = r.insert(&first(36)).is_none();
                r.finish();
                theirs.wait();
                held
            });
            let added = untallied_finish_adds(|| {
                barrier.wait();
                barrier.wait();
            })?;
            let held = other.join().map_err(|_| "the other thread panicked")?;
            assert!(held, "the other thread's first fragment was held");
            assert_eq!(
                added, 0,
                "another thread's lost datagram is not this check's count"
            );
            Ok(())
        }

        // ── edge ───────────────────────────────────────────────────────

        #[test]
        fn finish_twice_counts_once() -> Result<(), TestError> {
            let mut r = FragmentReassembler::new();
            assert!(r.insert(&first(40)).is_none(), "held");
            r.finish();
            r.finish();
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "the second finish holds nothing"
            );
            Ok(())
        }

        #[test]
        fn a_first_fragment_that_arrives_last_and_is_lost_is_counted() -> Result<(), TestError> {
            let (s, d) = hosts();
            let mut r = expiring();
            let past_a_hole = make_fragment(s, d, 41, 200, false, &[b'B'; 64]);
            assert!(r.insert(&past_a_hole).is_none(), "held without its first");
            assert!(r.insert(&first(41)).is_none(), "a hole remains between");
            r.sweep();
            assert_eq!(
                r.incomplete_datagrams(),
                1,
                "order does not matter, the first is held"
            );
            Ok(())
        }

        #[test]
        fn the_processor_finish_counts_the_fragment_reassembler() -> Result<(), TestError> {
            let mut p = crate::capture::PacketProcessor::new();
            p.fragment_reassembler_for_test().insert(&first(42));
            let _ = p.finish();
            assert_eq!(
                p.fragment_reassembler_for_test().incomplete_datagrams(),
                1,
                "PacketProcessor::finish releases the held fragments too"
            );
            Ok(())
        }
    }
}
