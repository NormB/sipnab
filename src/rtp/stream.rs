// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! RTP stream state tracking.
//!
//! An `RtpStream` represents a single media flow identified by its
//! `StreamKey` (SSRC + source/destination socket addresses). It tracks
//! packet counts, jitter (RFC 3550 algorithm), sequence-gap loss detection,
//! and periodic quality intervals for trend analysis.

use std::net::SocketAddr;

use chrono::{DateTime, Duration, Utc};

use super::parser::RtpHeader;

/// Up to so many missing packets before one with the marker bit are a loss.
///
/// Where Asterisk takes the audio through its core, it numbers the packets
/// itself: a gap of up to 100 passes through, and a longer one it closes
/// (`rtp_raw_write` in `res_rtp_asterisk.c`). It can set the marker bit after
/// such a gap, so a marked gap of up to 100 may be a real loss.
const MAX_MARKED_LOSS: u32 = 100;

/// How many pauses of one stream are kept with their time. The count of the
/// packets goes on after that.
const MAX_RELAY_PAUSES: usize = 64;

/// What a relay did not pass on, as a PBX does during a hold.
///
/// A fact and not a fault. It is told because a real loss can hide in it: the
/// packets that were lost just before the pause are in the same gap.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct NotForwarded {
    /// The packets of all pauses.
    pub packets: u64,
    /// The pauses, oldest first, at most the first 64.
    pub pauses: Vec<RelayPause>,
}

/// One pause in which a relay passed nothing of a stream on.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RelayPause {
    /// When the last packet before it came.
    pub from: DateTime<Utc>,
    /// How long it was until the next one.
    pub seconds: f64,
    /// How many packets the sender sent in it.
    pub packets: u64,
}

impl std::fmt::Display for RelayPause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} packets not forwarded during a pause of {:.1} s, at {} UTC",
            self.packets,
            self.seconds,
            self.from.format("%H:%M:%S"),
        )
    }
}

// ── Quality interval period ──────────────────────────────────────────

/// How often to snapshot quality metrics into a [`QualityInterval`], unless
/// the operator says otherwise.
///
/// Five seconds is the resolution sipnab shipped, and it is too coarse for at
/// least one failure this project has already recorded: 90 % loss that turned
/// out to be three bursts of half a second disappears into a five-second mean.
/// Raise the resolution with `--quality-interval` or
/// `[limits] quality_interval_secs`; see
/// [`crate::cli::Cli::quality_interval_secs`].
pub const DEFAULT_QUALITY_INTERVAL_SECS: i64 = 5;

/// How much CALL TIME the quality trend retains, whatever the period is.
///
/// The retention used to be a count — 720 entries — which meant an hour only
/// as long as nobody moved the period. The count is derived from this span
/// now, so asking for a finer interval buys resolution instead of quietly
/// buying it WITH history: at one second, 720 entries would have been twelve
/// minutes, and the operator who shortened the interval to see a half-second
/// burst would have lost the other forty-eight minutes of the call to find it
/// in.
pub const QUALITY_HISTORY_SPAN_SECS: i64 = 3600;

/// Narrowest and widest period that is a useful quality interval.
///
/// One second at the bottom because the span is retained regardless, so the
/// finest setting is also the most expensive one: 3600 entries per stream.
/// Five minutes at the top because a period longer than that averages away
/// the very events a trend line exists to show, and an operator asking for it
/// wants the stream-level figure they already have.
pub const PLAUSIBLE_QUALITY_INTERVAL_SECS: std::ops::RangeInclusive<i64> = 1..=300;

/// Quality snapshots a stream retains at a period of `secs`.
///
/// Rounds UP, deliberately: rounding down would retain less than
/// [`QUALITY_HISTORY_SPAN_SECS`] for every period that does not divide it,
/// which is the silent shortening this derivation exists to prevent.
///
/// # Arguments
///
/// * `secs` — the snapshot period. Zero or negative falls back to
///   [`DEFAULT_QUALITY_INTERVAL_SECS`] rather than dividing by zero or
///   returning a negative count. The operator-facing refusal happens earlier,
///   in [`crate::config::LimitsConfig::validate`]; this is the constructor
///   path every stream takes, and a panic here would end the capture rather
///   than the setting.
#[must_use]
pub fn quality_interval_cap(secs: i64) -> usize {
    let secs = if secs > 0 {
        secs
    } else {
        DEFAULT_QUALITY_INTERVAL_SECS
    };
    // Ceiling division on positive integers, without the float round-trip:
    // `(a + b - 1) / b`. Both operands are positive here, so this cannot
    // overflow for any `secs` the range above admits, and it saturates rather
    // than wrapping for one it does not.
    // Ceiling division of a positive span by a positive period cannot reach
    // zero — a period wider than the whole span still yields one — so there is
    // no clamp here. A `.max(1)` was written and removed: within the permitted
    // range it never fired, and a guard that cannot fire is indistinguishable
    // from one that is holding the invariant up.
    QUALITY_HISTORY_SPAN_SECS
        .saturating_add(secs.saturating_sub(1))
        .saturating_div(secs) as usize
}

/// The snapshot period this process declared, in seconds.
///
/// Process-global and written once at startup, the same shape as
/// [`LOST_SEQ_LOG_CAP`] and for the same reason: streams are created on four
/// independent paths, and a value threaded to some of them is a setting
/// honored on some surfaces and ignored on others.
static QUALITY_INTERVAL_SECS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(DEFAULT_QUALITY_INTERVAL_SECS);

/// The snapshot period a newly created stream will use.
#[must_use]
pub fn quality_interval_secs() -> i64 {
    QUALITY_INTERVAL_SECS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Declare the quality-snapshot period for this process. Call once, at
/// startup.
///
/// # Arguments
///
/// * `secs` — seconds between snapshots. Anything outside
///   [`PLAUSIBLE_QUALITY_INTERVAL_SECS`] is treated as the shipped default;
///   the operator-facing refusal happens earlier, in
///   [`crate::config::LimitsConfig::validate`].
///
/// # Side effects
///
/// Stores `secs` into a process-wide atomic (relaxed ordering). Streams
/// created after this call carry it; ones already created keep the period
/// they were created under, along with the retention derived from it.
pub fn set_quality_interval_secs(secs: i64) {
    QUALITY_INTERVAL_SECS.store(
        if PLAUSIBLE_QUALITY_INTERVAL_SECS.contains(&secs) {
            secs
        } else {
            DEFAULT_QUALITY_INTERVAL_SECS
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Shipped cap on the retained `lost_sequences` log (oldest-out when full).
/// This is the only window over which loss/no-loss is known reliably, so
/// burst/gap analysis must not reason about a wider span (see
/// [`RtpStream::burst_window_cap`]).
///
/// One thousand losses is roughly a minute of a call losing 1 % at 50 packets
/// a second — the tail of the call, on exactly the half-hour capture an
/// operator escalates. Raise it with `--max-lost-sequences` or
/// `[limits] max_lost_sequences`; see [`crate::cli::Cli::lost_sequence_log_cap`].
pub const DEFAULT_LOST_SEQ_LOG_CAP: usize = 1000;

/// Sequence numbers the burst/gap bitmap may cover per RETAINED loss.
///
/// The shipped pair — 1000 retained losses over a 10 000-sequence window — is
/// one loss in ten, so the ceiling is stated as that ratio rather than as a
/// second free-standing number. Both halves then move together when an
/// operator raises the log cap, which is what keeps
/// [`RtpStream::burst_gap_analysis`]'s window bounded BY the log rather than
/// by a constant the log has outgrown.
const BURST_WINDOW_PER_RETAINED_LOSS: usize = 10;

/// Widest burst/gap window that means anything: one lap of the 16-bit RTP
/// sequence counter. Past this a serial span repeats itself.
const BURST_WINDOW_SEQ_SPACE: usize = u16::MAX as usize + 1;

/// The retention this process declared, in losses per stream.
///
/// Process-global and written once at startup, the same shape as
/// [`crate::sip::dialog_store::set_max_messages_per_dialog`] and for the same
/// reason: streams are created on four independent paths — the batch runner,
/// the TUI, each `--cores` shard and the WASM entry point — and a value
/// threaded to some of them is a setting honored on some surfaces and
/// ignored on others.
static LOST_SEQ_LOG_CAP: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_LOST_SEQ_LOG_CAP);

/// Losses a newly created stream will retain.
#[must_use]
pub fn lost_seq_log_cap() -> usize {
    LOST_SEQ_LOG_CAP.load(std::sync::atomic::Ordering::Relaxed)
}

/// Declare the per-stream loss-log retention for this process. Call once, at
/// startup.
///
/// # Arguments
///
/// * `cap` — lost sequence numbers each stream retains. `0` is treated as the
///   shipped default; the operator-facing `0` is refused earlier, by
///   `crate::config::LimitsConfig::validate`.
///
/// # Side effects
///
/// Stores `cap` into a process-wide atomic (relaxed ordering). Streams created
/// after this call carry it; ones already created keep the value they were
/// created under.
pub fn set_lost_seq_log_cap(cap: usize) {
    LOST_SEQ_LOG_CAP.store(
        if cap == 0 {
            DEFAULT_LOST_SEQ_LOG_CAP
        } else {
            cap
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Nominal duration charged for a single Comfort Noise frame when its true
/// extent is not observable (the opening/closing frame of a silence period).
/// Interior frames are measured from actual RTP-timestamp spacing instead.
const NOMINAL_CN_FRAME_MS: u32 = 20;

/// Packetization interval assumed when neither the packets nor the SDP say.
///
/// The last resort of [`RtpStream::burst_gap_analysis`], and deliberately the
/// last: it is the G.711 default and nothing more. G.729 at 30 ms and a
/// satellite trunk at 40 ms are ordinary, and charging their frames 20 ms
/// understates every reported burst and gap by a third to a half — a
/// three-second outage published as two.
const DEFAULT_PTIME_MS: f64 = 20.0;

/// Narrowest and widest per-frame interval that can be a real packetization
/// time. Outside it the measurement is describing something else — a paused
/// capture, a stream of one talkspurt — and is discarded rather than believed.
const PLAUSIBLE_PTIME_MS: std::ops::RangeInclusive<f64> = 5.0..=200.0;

/// Expedited Forwarding ([RFC 3246](https://www.rfc-editor.org/rfc/rfc3246.html)),
/// the conventional marking for a voice bearer.
pub const DSCP_EF: u8 = 46;

/// VOICE-ADMIT ([RFC 5865](https://www.rfc-editor.org/rfc/rfc5865.html)): EF for
/// traffic that also passed capacity admission control.
pub const DSCP_VOICE_ADMIT: u8 = 44;

/// The standard name of a Differentiated Services codepoint.
///
/// Covers the codepoints [IANA's DSCP registry](https://www.iana.org/assignments/dscp-registry/dscp-registry.xhtml)
/// names — the class selectors of
/// [RFC 2474 section 4.2.2](https://www.rfc-editor.org/rfc/rfc2474.html#section-4.2.2), the
/// assured-forwarding classes of
/// [RFC 2597 section 6](https://www.rfc-editor.org/rfc/rfc2597.html#section-6), EF, VOICE-ADMIT and
/// LE ([RFC 8622](https://www.rfc-editor.org/rfc/rfc8622.html)).
///
/// Everything else returns `"unassigned"` rather than a fabricated name. Half
/// the 64-value space has no registered meaning and an operator is entitled to
/// use it; inventing a label for `37` would tell a reader the network agreed
/// on something it did not.
///
/// One function so no surface can name a codepoint differently from another —
/// the same rule the MOS scorer is held to.
#[must_use]
pub fn dscp_name(v: u8) -> &'static str {
    match v {
        0 => "CS0 / default (best effort)",
        8 => "CS1",
        10 => "AF11",
        12 => "AF12",
        14 => "AF13",
        16 => "CS2",
        18 => "AF21",
        20 => "AF22",
        22 => "AF23",
        24 => "CS3",
        26 => "AF31",
        28 => "AF32",
        30 => "AF33",
        32 => "CS4",
        34 => "AF41",
        36 => "AF42",
        38 => "AF43",
        40 => "CS5",
        DSCP_VOICE_ADMIT => "VOICE-ADMIT",
        DSCP_EF => "EF",
        48 => "CS6",
        56 => "CS7",
        1 => "LE",
        _ => "unassigned",
    }
}

// ── Public types ─────────────────────────────────────────────────────

/// Unique key for an RTP stream: SSRC combined with the 5-tuple direction,
/// and which call on that SSRC and 5-tuple the stream belongs to.
///
/// Two streams with the same SSRC but different source/destination addresses
/// are treated as distinct (this is common in conferencing topologies).
///
/// Two calls can also carry the same SSRC between the same two sockets: a
/// test tool that replays one recorded media file per call does exactly that.
/// Those are two streams, one per call, told apart by [`Self::session`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamKey {
    /// Synchronization source identifier from the RTP header.
    pub ssrc: u32,
    /// Source socket address (IP + port) of the RTP sender.
    pub src: SocketAddr,
    /// Destination socket address (IP + port) of the RTP receiver.
    pub dst: SocketAddr,
    /// Which stream on this SSRC and socket pair, counting from 0.
    ///
    /// 0 for the first. [`crate::rtp::stream_store::StreamStore`] starts the
    /// next one when SDP from a different Call-ID renegotiated one of the
    /// sockets after the current stream began, so each call's media is
    /// measured on its own: packet counts, duration and jitter that do not
    /// span the gap between two calls.
    pub session: u32,
}

impl StreamKey {
    /// The key of the first stream on `ssrc` from `src` to `dst`.
    #[must_use]
    pub fn new(ssrc: u32, src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            ssrc,
            src,
            dst,
            session: 0,
        }
    }

    /// This key with [`Self::session`] set to 0: the SSRC and socket pair
    /// alone, which is all an RTP or RTCP packet carries.
    #[must_use]
    pub fn flow(&self) -> Self {
        Self {
            session: 0,
            ..self.clone()
        }
    }
}

/// A periodic quality snapshot for trend analysis.
#[derive(Debug, Clone)]
pub struct QualityInterval {
    /// When this interval was recorded.
    pub timestamp: DateTime<Utc>,
    /// Average jitter during this interval (milliseconds).
    pub jitter_ms: f64,
    /// Estimated packet loss percentage during this interval.
    pub loss_pct: f64,
    /// Number of packets received during this interval.
    pub packets: u64,
}

/// Bounded, oldest-first log of [`QualityInterval`] snapshots.
///
/// Backed by a [`VecDeque`](std::collections::VecDeque) so evicting the
/// oldest entry once the history reaches its cap is O(1) (`pop_front`),
/// rather than the O(n) element shift a `Vec::remove(0)` incurs. The public
/// surface mirrors the slice of `Vec` methods consumers rely on (`push`,
/// `iter`, `first`, `last`, `len`, `is_empty`, `clear`, and by-reference
/// iteration) so existing call sites are unaffected.
#[derive(Debug, Clone, Default)]
pub struct QualityHistory {
    /// Snapshots in arrival order; `front` is oldest, `back` is newest.
    inner: std::collections::VecDeque<QualityInterval>,
}

impl QualityHistory {
    /// Append `interval` as the newest entry.
    ///
    /// Does not itself enforce the history cap; callers that need the bound
    /// evict via [`pop_front`](QualityHistory::pop_front) first (see
    /// `RtpStream::record_quality_interval`).
    pub fn push(&mut self, interval: QualityInterval) {
        self.inner.push_back(interval);
    }

    /// Remove and return the oldest entry, or `None` if empty. O(1).
    pub fn pop_front(&mut self) -> Option<QualityInterval> {
        self.inner.pop_front()
    }

    /// Number of snapshots currently retained.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// `true` when no snapshots are retained.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The oldest retained snapshot, or `None` if empty.
    pub fn first(&self) -> Option<&QualityInterval> {
        self.inner.front()
    }

    /// The newest retained snapshot, or `None` if empty.
    pub fn last(&self) -> Option<&QualityInterval> {
        self.inner.back()
    }

    /// Iterate over retained snapshots, oldest first.
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, QualityInterval> {
        self.inner.iter()
    }

    /// Drop all retained snapshots.
    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

impl<'a> IntoIterator for &'a QualityHistory {
    type Item = &'a QualityInterval;
    type IntoIter = std::collections::vec_deque::Iter<'a, QualityInterval>;
    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}

/// A detected silence period from Comfort Noise packets.
#[derive(Debug, Clone)]
pub struct SilencePeriod {
    /// First sequence number in the silence period.
    pub start_seq: u16,
    /// Last sequence number in the silence period.
    pub end_seq: u16,
    /// Silence duration in milliseconds.
    ///
    /// Derived from the observed RTP-timestamp span between the first and
    /// last Comfort Noise packet (converted to milliseconds via the stream
    /// clock rate) plus one nominal final-frame interval
    /// (`NOMINAL_CN_FRAME_MS`). This tracks the *actual* CN packet spacing
    /// — including discontinuous transmission, where CN frames arrive far
    /// more than 20 ms apart — rather than assuming a fixed 20 ms cadence.
    /// It remains a slight lower bound: the final frame's true extent is not
    /// observable, so it is charged one nominal frame.
    pub duration_ms: u32,
}

/// One RTP payload retained for audio export, with the header fields its
/// decode needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedFrame {
    /// The packet's RTP timestamp: where the payload falls on the stream's
    /// clock.
    pub timestamp: u32,
    /// The packet's RTP sequence number. Missing sequence numbers between
    /// two retained frames are packets the capture did not see, which tells
    /// a lost packet from time the sender did not transmit.
    pub sequence: u16,
    /// The payload bytes, after any SRTP decryption.
    pub payload: Vec<u8>,
}

impl RetainedFrame {
    /// The frame of the packet with RTP `timestamp` and `sequence` that
    /// carried `payload`.
    #[must_use]
    pub fn new(timestamp: u32, sequence: u16, payload: Vec<u8>) -> Self {
        Self {
            timestamp,
            sequence,
            payload,
        }
    }
}

/// An RTP media stream tracked as a first-class entity.
///
/// Streams are top-level objects that peer with SIP dialogs via
/// cross-references rather than being children of dialogs (design
/// decision D13). Orphaned streams (no matching dialog) remain visible.
#[derive(Debug, Clone)]
pub struct RtpStream {
    /// Unique identifier for this stream.
    pub key: StreamKey,
    /// Codec name derived from SDP rtpmap or the static PT table.
    pub codec: Option<String>,
    /// RTP clock rate in Hz (from SDP or static PT table, default 8000).
    pub clock_rate: u32,
    /// RTP payload type number.
    pub payload_type: u8,
    /// Pointer to the frame this stream's FIRST packet arrived in, when it
    /// has one.
    ///
    /// The media counterpart of [`SipDialog::first_frame`], and the same
    /// argument: `packet_count`, `jitter` and `lost_packets` are assertions
    /// until a reader can get back to a byte that produced them. A stream is
    /// the object that needs it most, because it is the one that cannot fall
    /// back on anything else — streams peer with dialogs rather than nesting
    /// under them (design decision D13), and an **orphaned** stream has no
    /// `Call-ID`, no dialog and no message list, so its SSRC and its 5-tuple
    /// were the whole of what a reader could check.
    ///
    /// First, never latest. Reassigning it per packet would leave every
    /// long-running stream citing whichever frame happened to arrive last — a
    /// real frame that is not the one described, which is the confident wrong
    /// answer this whole mechanism exists to prevent, and which no
    /// `is_some()` check can tell apart from the right answer. Written once,
    /// at creation, by [`StreamStore::process_rtp`](crate::rtp::stream_store::StreamStore::process_rtp).
    ///
    /// `None` for live capture, HEP and any synthetic stream: absent means
    /// unknown, and is deliberately not an empty string or a zero ordinal,
    /// both of which read as a real pointer to frame 0.
    ///
    /// [`SipDialog::first_frame`]: crate::sip::dialog::SipDialog::first_frame
    pub first_frame: Option<crate::capture::packet::FrameRef>,
    /// Which capture source this stream's MEDIA arrived over.
    ///
    /// Stamped from the packet that created the stream, in the same branch and
    /// for the same reason as [`first_frame`](Self::first_frame): that branch
    /// runs only for a key the store has not seen, so it is by construction
    /// the stream's first packet.
    ///
    /// `None` for a stream built by hand. Absent means unknown, and a stream
    /// that does not know where its media came from must not be compared
    /// against a dialog that does — see
    /// [`dialog_bound_across_sources`](Self::dialog_bound_across_sources).
    pub input_origin: Option<crate::capture::parse::InputOrigin>,
    /// Which capture source delivered the SDP that named this stream's dialog.
    ///
    /// Written at the moment [`associated_dialog`](Self::associated_dialog) is
    /// filled, from the message that advertised the media endpoint, so the two
    /// always describe the same binding.
    ///
    /// `None` when the binding came from a path that carries no provenance —
    /// `StreamStore::link_to_dialog`, which takes a bare `Call-ID` and no
    /// message — or when the stream is still orphaned. Absent is not "same
    /// source": it is "nobody said", and it must not be read as agreement.
    pub dialog_origin: Option<crate::capture::parse::InputOrigin>,
    /// WHO asserted the SDP endpoint that named this stream's dialog.
    ///
    /// Written in the same breath as [`dialog_origin`](Self::dialog_origin),
    /// and separate from it because they answer different questions: that one
    /// says which capture source delivered the assertion, this one says
    /// whether it was a negotiating party describing its own address or a
    /// media relay describing a port it allocated.
    ///
    /// `None` while the stream is orphaned, or when the binding came from a
    /// path carrying no provenance. Absent is "nobody said" — it must not be
    /// read as `Signaled`, because the whole reason to record it is to be able
    /// to distinguish a relay's claim from a party's, and a default would
    /// quietly answer that question without evidence.
    pub dialog_assertion: Option<crate::rtp::stream_store::EndpointAssertion>,
    /// Timestamp of the first packet seen for this stream.
    pub first_seen: DateTime<Utc>,
    /// Timestamp of the most recent packet.
    pub last_seen: DateTime<Utc>,
    /// Total number of RTP packets received.
    pub packet_count: u64,
    /// Total payload octets received.
    pub octet_count: u64,
    /// Last observed RTP sequence number.
    pub last_seq: u16,
    /// Last observed RTP timestamp.
    pub last_timestamp: u32,
    /// Running interarrival jitter estimate (RFC 3550 algorithm) in
    /// milliseconds: `update` converts the RTP timestamp delta to ms via
    /// `clock_rate` before folding it in. Note `process_rtcp` may
    /// overwrite this with a report's jitter value, which is in RTP
    /// timestamp units.
    pub jitter: f64,
    /// Estimated lost packets from sequence number gaps.
    pub lost_packets: u64,
    /// SIP Call-ID if this stream has been linked to a dialog.
    ///
    /// The single source of orphan status — see [`RtpStream::orphaned`].
    pub associated_dialog: Option<String>,
    /// `true` if this stream was discovered via heuristic (no SDP).
    pub heuristic: bool,
    /// Periodic quality snapshots for trend analysis (bounded, oldest-out).
    pub quality_intervals: QualityHistory,
    /// Sequence numbers of lost packets, capped at
    /// [`lost_seq_cap`](Self::lost_seq_cap) most recent entries (oldest-out).
    /// Used for burst/gap analysis and the Packet Loss Map.
    pub lost_sequences: std::collections::VecDeque<u16>,
    /// Count of Comfort Noise (PT=13) frames received.
    pub cn_frames: u32,
    /// Detected silence periods (capped at 100).
    pub silence_periods: Vec<SilencePeriod>,
    /// Raw RTP payloads retained for audio export (G.711 and Opus), oldest
    /// first: the whole stream unless `[limits] max_audio_frames` caps it or
    /// the `[limits] max_audio_bytes` budget released its start.
    /// Each entry is one packet's [`RetainedFrame`]: its RTP timestamp,
    /// sequence number and payload bytes.
    pub payload_buffer: std::collections::VecDeque<RetainedFrame>,
    /// When the first frame came into [`Self::payload_buffer`] while it was
    /// empty: the first of the stream, or the first after its audio was
    /// released. No retained frame is older. `None` while it is empty.
    pub payload_since: Option<DateTime<Utc>>,
    /// Payload frames the ring dropped to stay inside its cap.
    ///
    /// Only an explicit `[limits] max_audio_frames` makes the buffer a ring.
    /// The eviction was silent, and silence made the export lie by omission: a
    /// ten-minute call whose ring holds the last 1500 frames exports as
    /// "30.0s of mu-law audio", which is textually identical to a genuinely
    /// thirty-second call and is read as a fact about the CALL. The duration
    /// is a fact about the BUFFER.
    ///
    /// Counted rather than flagged, because "how much was lost" is the
    /// question an operator asks next, and a bool cannot answer it.
    /// [`LossMap::truncated`](crate::rtp::loss_map::LossMap) marks the same
    /// class of loss for the packet-loss map; this is its equivalent for audio.
    pub payload_frames_dropped: u64,
    /// Payload frames released from the START of this stream because the
    /// `[limits] max_audio_bytes` retention budget across every stream was
    /// reached. The oldest stream holding audio gives up its earliest frames
    /// first, so what remains is the END of the stream, as with a ring wrap,
    /// and the export says PARTIAL with this count and the budget's name.
    pub payload_frames_released: u64,
    /// Payload frames released once this stream's call had its vCon container
    /// written by a live capture, so the audio of ended calls does not
    /// accumulate for the length of the run. An export after that says how
    /// many frames were released and why.
    pub payload_frames_released_after_export: u64,
    /// Whether an SDP media description for this stream's endpoint declared
    /// an SRTP profile (`RTP/SAVP`, `RTP/SAVPF`, `UDP/TLS/RTP/SAVP`,
    /// `UDP/TLS/RTP/SAVPF`).
    ///
    /// On such a stream only payload sipnab decrypted is kept as audio: an
    /// undecrypted SRTP payload is ciphertext, and decoding it as the
    /// negotiated codec produces noise presented as the call's audio.
    pub srtp: bool,
    /// Packets on an [`srtp`](Self::srtp) stream whose payload was not
    /// decrypted, because no key was held or none authenticated them. Their
    /// payload was not kept; the audio export names this count as the
    /// reason it has nothing to decode.
    pub srtp_undecrypted_packets: u64,
    /// Packets whose payload sipnab decrypted from SRTP before recording it.
    ///
    /// Counted on every stream, not only on [`srtp`](Self::srtp) ones,
    /// because `--srtp-keys` can decrypt a stream before any SDP marks it,
    /// and payload kept before the mark is released only when none of it was
    /// decrypted.
    pub srtp_decrypted_packets: u64,
    /// Packetization interval the SDP declared with `a=ptime`, in
    /// milliseconds, when an offer or answer for this endpoint carried one.
    ///
    /// `None` means no SDP said, which is different from 20: the fallback for
    /// "nobody said" is `DEFAULT_PTIME_MS` and it is a guess, while this is
    /// the endpoints' own agreement. Used by
    /// [`burst_gap_analysis`](Self::burst_gap_analysis) when the stream is too
    /// short or too damaged to measure its own cadence.
    pub sdp_ptime_ms: Option<u32>,
    /// How this stream's AMR or AMR-WB payloads are packed, from the SDP
    /// `a=fmtp` for its payload type.
    ///
    /// `None` means no media description reached this stream, or the
    /// negotiation switched interleaving on — see
    /// [`crate::rtp::amr::packing_for`]. Either way the payload headers go
    /// unread, because the two packings put the frame type in different bits
    /// and reading one as the other yields a plausible mode rather than an
    /// error.
    pub amr_packing: Option<crate::rtp::amr::Packing>,
    /// Bit `i` set once a frame of RFC 4867 frame type `i` was observed in
    /// this stream's payloads.
    ///
    /// SPEECH frame types only. A comfort-noise descriptor, a reserved value
    /// and a lost frame each name no bitrate, so recording one would put a
    /// mode on a frame that carried no speech.
    ///
    /// A bitmask rather than a count or a last-seen value, because the
    /// question this answers is whether the sender stayed in ONE mode: AMR's
    /// whole design is that it switches under congestion, and the nine AMR-WB
    /// modes span a full MOS point.
    pub amr_frame_types_seen: u16,
    /// DSCP of the FIRST packet of this stream
    /// ([RFC 2474](https://www.rfc-editor.org/rfc/rfc2474.html)), 0 to 63.
    ///
    /// First rather than latest, matching
    /// [`first_frame`](Self::first_frame): "what was this stream marked with"
    /// has one answer for a healthy stream, and when it has two the
    /// interesting fact is that it CHANGED, which is what
    /// [`dscp_last`](Self::dscp_last) records rather than overwriting the
    /// original.
    ///
    /// `None` means no IP header was observed — a HEP-fed stream — and is not
    /// the same as `Some(0)`, which is a real marking and the usual shape of
    /// "nobody configured QoS for media".
    pub dscp_first: Option<u8>,
    /// DSCP of the most recent packet of this stream.
    ///
    /// Kept beside [`dscp_first`](Self::dscp_first) so a mid-stream re-marking
    /// is visible rather than silently overwritten. A stream that crosses a
    /// boundary where policy re-marks it — an SBC bleaching `EF` to `0`,
    /// typically — reads as clean from either endpoint alone, and this pair is
    /// the only place a capture can say so.
    pub dscp_last: Option<u8>,
    /// The RFC 4733 telephone events decoded on this stream, one per event,
    /// in arrival order, at most [`MAX_KEY_PRESSES`]. Filled only when the
    /// run decodes telephone events (`--telephone-event`, or a
    /// `[[vcon.rule]]` with `dtmf_events`).
    pub key_presses: Vec<crate::rtp::dtmf::DtmfEvent>,

    /// The stream store's SDP binding counter when this stream began.
    ///
    /// Read by the store alone, to tell an SDP endpoint that a later call
    /// renegotiated from one that was already there: see
    /// [`StreamKey::session`].
    pub(crate) binding_seq_at_start: u64,

    /// Whether another call may have taken one of this stream's sockets since
    /// the store last asked.
    ///
    /// Read and written by the store alone. It sets the mark whenever the
    /// answer can change: an SDP endpoint on one of the sockets is bound to a
    /// call it was not bound to, the stream is given a call, or the stores of
    /// a `--cores` run are merged. It clears the mark when the answer is no, so
    /// a packet of a call that nobody renegotiated looks up no endpoint.
    pub(crate) recheck_call: bool,

    /// What the sweeps that count streams which are over know of this one.
    /// Read and written by the store alone.
    pub(crate) watched: crate::event_counts::Watched,

    /// What a relay did not pass on because it was sending other audio, or
    /// none, in its place. Not part of [`Self::lost_packets`].
    pub not_forwarded: NotForwarded,

    /// RTP timestamp units from one packet to the next, from the last two
    /// that came in order. 0 until there are two.
    frame_step: u32,

    /// The marker bit of the last packet.
    last_marker: bool,

    // ── Private state for jitter/interval tracking ───────────────────
    /// Losses this stream retains, read from the process-wide declaration
    /// when the stream was created.
    ///
    /// Carried as a field rather than read from the global at each use so the
    /// two readers — the capture-time eviction in
    /// [`update`](Self::update) and the after-the-fact
    /// [`burst_gap_analysis`](Self::burst_gap_analysis) — can never disagree
    /// about how much of the call the log covers.
    lost_seq_cap: usize,

    /// Seconds between quality snapshots, read from the process-wide
    /// declaration when the stream was created.
    ///
    /// A field for the reason `lost_seq_cap` is one: the period decides when a
    /// snapshot is taken and the retention below is derived from it, so a
    /// stream that read the global twice could close intervals on one period
    /// and size its history for another.
    quality_interval_secs: i64,

    /// Snapshots this stream retains, derived from `quality_interval_secs` by
    /// [`quality_interval_cap`] at construction. Never stored independently:
    /// the pair must always describe the same span.
    quality_interval_cap: usize,
    /// Wall-clock arrival time of the previous packet (for jitter calc).
    prev_arrival: Option<DateTime<Utc>>,
    /// RTP timestamp of the previous packet (for jitter calc).
    prev_rtp_ts: Option<u32>,
    /// Start of the current quality measurement interval.
    interval_start: DateTime<Utc>,
    /// Packets in the current interval.
    interval_packets: u64,
    /// Lost packets in the current interval.
    interval_lost: u64,
}

/// The most telephone events one stream keeps. A stream that sends more is
/// not a person pressing keys, and the list must not grow without bound.
pub const MAX_KEY_PRESSES: usize = 256;

impl RtpStream {
    /// How many DISTINCT AMR speech modes this stream's payloads carried.
    ///
    /// Zero when nothing was read — no AMR codec, no packing from the SDP, or
    /// only comfort noise. That is not the same as "one mode", and the two
    /// must not be collapsed: a stream nobody could read and a stream that
    /// held one mode throughout are opposite confidences.
    #[must_use]
    pub const fn amr_modes_observed(&self) -> u32 {
        self.amr_frame_types_seen.count_ones()
    }

    /// The single AMR or AMR-WB mode, in kbit/s, that every readable frame of
    /// this stream was coded at.
    ///
    /// `None` when the sender switched mode, and `None` when nothing was read
    /// at all. A caller that needs to tell those apart asks
    /// [`amr_modes_observed`](Self::amr_modes_observed) — this is the value
    /// the wideband E-model can be handed, and it exists only when the stream
    /// pins one.
    #[must_use]
    pub fn amr_mode_kbps(&self) -> Option<f64> {
        if self.amr_frame_types_seen.count_ones() != 1 {
            return None;
        }
        let ft = u8::try_from(self.amr_frame_types_seen.trailing_zeros()).ok()?;
        crate::rtp::amr::amr_flavor(self.codec.as_deref())?.mode_kbps(ft)
    }

    /// Fold one RTP payload's first frame type into
    /// [`amr_frame_types_seen`](Self::amr_frame_types_seen).
    ///
    /// A no-op unless the SDP pinned this stream's packing AND its codec is
    /// one of the two AMR families — which is the first check, so a stream
    /// that is not AMR pays one load and one branch per packet on the hot
    /// path.
    pub(crate) fn record_amr_frame(&mut self, payload: &[u8]) {
        let Some(packing) = self.amr_packing else {
            return;
        };
        let Some(flavor) = crate::rtp::amr::amr_flavor(self.codec.as_deref()) else {
            return;
        };
        let Some(ft) = crate::rtp::amr::amr_frame_type(payload, packing) else {
            return;
        };
        if flavor.is_speech_frame_type(ft) {
            self.amr_frame_types_seen |= 1u16 << ft;
        }
    }

    /// Returns `true` when no dialog claims this stream.
    ///
    /// **Derived, never stored.** This was a `bool` field a periodic sweep set
    /// 30 seconds after an unlinked stream's first packet, and the gap between
    /// the field's name and its meaning was a wrong answer every consumer
    /// repeated: on `tests/pcap-samples/codec-negotiation.pcap` — four streams,
    /// zero dialogs — all four reported `orphaned: false`, because the capture
    /// is three seconds long. An agent filtering for orphans to find a NAT or
    /// one-way-audio fault found nothing on a capture that is nothing but
    /// orphans, and a short unclaimed stream is exactly what those faults look
    /// like from the media side.
    ///
    /// The timeout existed to damp a live capture's brief window between a
    /// stream's first packet and the SDP that explains it. That window is real,
    /// and it is not worth answering the question wrongly for the rest of the
    /// run: a caller wanting "unclaimed AND settled" has `first_seen` and can
    /// say so, while a caller wanting "unclaimed" had no way to ask.
    ///
    /// A method rather than an invariant maintained at each association site,
    /// so a future path that sets `associated_dialog` cannot forget to clear a
    /// flag beside it — the drift is unrepresentable rather than merely tested
    /// for.
    #[must_use]
    pub fn orphaned(&self) -> bool {
        self.associated_dialog.is_none()
    }

    /// Did this stream's dialog reach sipnab over a DIFFERENT capture source
    /// than its media?
    ///
    /// A cross-source binding is a weaker tie than a same-source one. sipnab
    /// correlates a dialog to a stream by SDP media endpoint — a bare
    /// `(IpAddr, u16)` that never consults the capture source — which is what
    /// makes a composite run work at all, and also what makes it possible for
    /// the two halves to come from places that disagree: HEP carries what the
    /// proxy believes it did, the wire carries what actually left the box. The
    /// output must say which of those it has, rather than presenting both as
    /// "associated", so an operator can discount a suspicious attribution
    /// instead of trusting it.
    ///
    /// Requires BOTH sides to be known. An absent origin is "nobody said", not
    /// "the same source", and reporting a difference from an unknown would
    /// manufacture exactly the confidence this exists to withhold — so this is
    /// `false` for a stream built by hand and for one bound through a path
    /// that carries no provenance.
    ///
    /// A method rather than a stored flag, for the same reason
    /// [`orphaned`](Self::orphaned) is one: a future path that fills
    /// [`dialog_origin`](Self::dialog_origin) cannot forget to maintain a
    /// second field beside it.
    #[must_use]
    pub fn dialog_bound_across_sources(&self) -> bool {
        match (self.input_origin, self.dialog_origin) {
            (Some(media), Some(signaling)) => media != signaling,
            _ => false,
        }
    }

    /// Was this stream named by a MEDIA RELAY's own control plane, rather
    /// than by signaling?
    ///
    /// The distinction an operator needs on a relay host: such a stream is
    /// attributed to a call whose SIP may be nowhere in this capture, so its
    /// Call-ID came from rtpengine rather than from an INVITE. Reported as a
    /// fact rather than inferred from "has a Call-ID but no dialog here" —
    /// that inference is also true of a dialog dropped by `--limit`, which is
    /// a completely different situation.
    #[must_use]
    pub fn dialog_bound_from_relay(&self) -> bool {
        matches!(
            self.dialog_assertion,
            Some(crate::rtp::stream_store::EndpointAssertion::MediaRelay { .. })
        )
    }

    /// Is this stream marked for the queue voice is supposed to be in?
    ///
    /// `EF` ([RFC 3246](https://www.rfc-editor.org/rfc/rfc3246.html)) is the
    /// expedited-forwarding PHB, and `VOICE-ADMIT`
    /// ([RFC 5865](https://www.rfc-editor.org/rfc/rfc5865.html)) is the
    /// capacity-admitted variant of it. Those two, and nothing else, are the
    /// conventional marking for a bearer.
    ///
    /// `None` when no marking was observed, which is the only honest answer
    /// for a HEP-fed stream: `false` there would read as "marked wrongly"
    /// about a stream whose marking sipnab never saw.
    ///
    /// This is a CONVENTION and not a conformance rule. An operator is free to
    /// run voice on `AF41` or on 0, and plenty do deliberately. Read it as
    /// "does this match what most deployments do", never as a defect.
    #[must_use]
    pub fn dscp_is_expedited(&self) -> Option<bool> {
        self.dscp_first
            .map(|v| matches!(v, DSCP_EF | DSCP_VOICE_ADMIT))
    }

    /// Was this stream re-marked partway through?
    ///
    /// `true` only when both ends of the pair were observed AND they differ,
    /// so an unobserved marking (HEP) reports `false` — "not known to have
    /// changed" — rather than claiming a change nobody saw.
    ///
    /// Derived rather than stored, for the reason
    /// [`orphaned`](Self::orphaned) spells out: a stored flag can drift from
    /// the two values it summarizes, and here the drift would be a re-marking
    /// reported on a stream whose bytes say otherwise.
    #[must_use]
    pub fn dscp_remarked(&self) -> bool {
        matches!((self.dscp_first, self.dscp_last), (Some(a), Some(b)) if a != b)
    }

    /// Returns `true` if the stream has been active within the last 30 seconds
    /// (relative to the current wall clock).
    ///
    /// Thin wrapper over [`is_active_at`](Self::is_active_at) that supplies
    /// `Utc::now()`; the `_at` form takes the reference instant explicitly so
    /// offline replay and tests can evaluate activity deterministically.
    pub fn is_active(&self) -> bool {
        self.is_active_at(Utc::now())
    }

    /// Returns `true` if the stream was active within the 30 seconds preceding
    /// `now`.
    ///
    /// The reference instant is injected rather than read from the wall clock,
    /// so replaying a captured stream (whose `last_seen` is historical) and
    /// unit tests can both get a deterministic answer.
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.last_seen > now - chrono::Duration::seconds(30)
    }

    /// Packet-loss percentage: lost over received-plus-lost, in `0.0..=100.0`;
    /// `0.0` when no packets have been seen.
    ///
    /// The denominator is what the packets that SHOULD have arrived add up to,
    /// so 10 lost out of 100 sent is 10.0% and not the 11.1% that dividing by
    /// the received count alone produces.
    ///
    /// # Why this lives on the stream
    ///
    /// It was a `pub(in crate::tui) fn loss_percent` in `src/tui/stream_list.rs`,
    /// a view module, whose own doc comment called it the *"single source of
    /// truth for the loss figure"* while two byte-identical copies of the same
    /// three lines sat in `src/tui/dashboard.rs` and `src/output/event_exec.rs`.
    /// The second copy is the instructive one: `event_exec` is outside
    /// `crate::tui` and so literally could not call the shared function, which
    /// is how a second implementation gets written instead of a call.
    ///
    /// The figure is derived from two fields of this struct and nothing else,
    /// so this is where it belongs — beside [`is_active_at`](Self::is_active_at)
    /// and [`impossible_rate_multiple`](Self::impossible_rate_multiple), the
    /// other facts about a stream that are computed rather than stored. Public,
    /// so no layer has to earn access before it can stop writing copy number
    /// six.
    ///
    /// Callers that want the figure BUCKETED rather than exact want
    /// `crate::tui::stream_list::classify_stream`, which compares this against
    /// the view's warning/bad thresholds.
    #[must_use]
    pub fn loss_percent(&self) -> f64 {
        let total = self.packet_count + self.lost_packets;
        if total > 0 {
            (self.lost_packets as f64 / total as f64) * 100.0
        } else {
            0.0
        }
    }

    /// Create a new stream from its first observed RTP packet.
    ///
    /// # Arguments
    ///
    /// * `key` — the SSRC + 5-tuple identity of the new stream.
    /// * `header` — parsed header of the first packet; supplies the payload
    ///   type (used to seed codec and clock rate from the static PT table,
    ///   defaulting to 8000 Hz for dynamic types) and the initial
    ///   sequence/timestamp state.
    /// * `timestamp` — wall-clock arrival time of the first packet.
    ///
    /// # Returns
    ///
    /// How far the measured payload rate exceeds what this codec can physically
    /// produce, as a multiple, when it exceeds it at all.
    ///
    /// # Why a physical check earns its place
    ///
    /// Reading two byte-identical copies of a capture as one `-I` set reports a
    /// PCMU stream at 128 kbps across an unchanged 8-second span. G.711 is 64
    /// kbps by definition — the number is not merely surprising, it is
    /// impossible — and sipnab emitted it with no warning. Doubled counts read
    /// as a busier network rather than a duplicated input (#72).
    ///
    /// sipnab already knows both halves: `octet_count` over the observed span,
    /// and `octets_per_ms` from the same RFC 3551 table the `FRAME_SIZE_IMPOSSIBLE`
    /// lint rule reads. Reused rather than re-tabulated — two tables of codec
    /// rates is how they drift.
    ///
    /// This generalizes past duplicate input: a clock-rate error, a timestamp
    /// bug, or a misidentified payload type all land here too. It says a number
    /// cannot be right; it does not claim to know why.
    ///
    /// # Returns
    ///
    /// `None` when the codec is unknown or variable-rate (Opus, AMR — no fixed
    /// ceiling to exceed), when the span is too short to divide by, or when the
    /// rate is within tolerance.
    ///
    /// The tolerance is 15%: RTP header overhead is excluded already (this is
    /// payload only), but a stream whose first and last packets bound a span
    /// slightly shorter than its true duration inflates the quotient, and
    /// comfort noise or a partial final frame perturb it. A 2x duplicate clears
    /// 15% by a mile; ordinary jitter does not.
    #[must_use]
    pub fn impossible_rate_multiple(&self) -> Option<f64> {
        let shape = crate::sip::lint::media::codec_shape(self.codec.as_deref()?)?;
        let span_ms = (self.last_seen - self.first_seen).num_milliseconds();
        // One packet, or a span the clock cannot resolve, divides by ~zero and
        // would report every short stream as impossible.
        if span_ms < 500 || self.packet_count < 2 {
            return None;
        }
        let measured = self.octet_count as f64 / span_ms as f64;
        let ratio = measured / shape.octets_per_ms;
        (ratio > 1.15).then_some(ratio)
    }

    /// Losses this stream retains, fixed when the stream was created.
    ///
    /// Exposed so a caller's retention decision can be asserted against a
    /// stream it created, without feeding a lossy capture through one first —
    /// the same reason `StreamStore::audio_capture` is readable.
    #[must_use]
    pub fn lost_seq_cap(&self) -> usize {
        self.lost_seq_cap
    }

    /// How many packets before `header` a relay held back on purpose, when its
    /// numbers say so.
    ///
    /// A PBX that passes RTP on without touching it keeps the sender's
    /// sequence numbers. During a hold it drops the sender's packets, and
    /// plays music to the other side under another SSRC. After the resume the
    /// old SSRC goes on with the number the sender has reached by then: 502
    /// packets are missing after ten seconds, and nobody lost them.
    ///
    /// Three things together tell that from a loss:
    ///
    /// * The marker bit. Asterisk sets it on the first packet after its source
    ///   changed (`ast_rtp_update_source` in `res_rtp_asterisk.c`). After a
    ///   loss the next packet has none. A sender that marks every packet says
    ///   nothing with it, so the packet before must have had none.
    /// * The timestamp went on by exactly one frame for each missing number,
    ///   so the sender was sending all the time. A sender that marks the start
    ///   of speech after silence
    ///   ([RFC 3551 section 4.1](https://www.rfc-editor.org/rfc/rfc3551.html#section-4.1))
    ///   has a timestamp ahead of its numbers.
    /// * More than [`MAX_MARKED_LOSS`] are missing.
    fn skipped_by_relay(&self, header: &RtpHeader) -> Option<u64> {
        if !header.marker || self.last_marker || self.frame_step == 0 {
            return None;
        }
        let ahead = header.timestamp.wrapping_sub(self.last_timestamp);
        // The upper half of the range is a packet from before.
        if ahead > u32::MAX / 2 || !ahead.is_multiple_of(self.frame_step) {
            return None;
        }
        let skipped = (ahead / self.frame_step).checked_sub(1)?;
        let missing = header.sequence.wrapping_sub(self.last_seq).wrapping_sub(1);
        // The numbers wrap at 65536, which a hold of 22 minutes reaches.
        (skipped > MAX_MARKED_LOSS && skipped % (1 << 16) == u32::from(missing))
            .then_some(u64::from(skipped))
    }

    /// Seconds between this stream's quality snapshots.
    ///
    /// The period the stream was CREATED under, not the current process
    /// declaration: a stream that re-read the declaration would report a
    /// resolution its own history does not have.
    #[must_use]
    pub fn quality_interval_secs(&self) -> i64 {
        self.quality_interval_secs
    }

    /// Quality snapshots this stream retains, derived from
    /// [`quality_interval_secs`](Self::quality_interval_secs).
    #[must_use]
    pub fn quality_interval_cap(&self) -> usize {
        self.quality_interval_cap
    }

    /// Widest sequence span the burst/gap bitmap may cover for this stream.
    ///
    /// Derived from the retention rather than fixed, so the documented
    /// relationship stays true when an operator raises it: the log covers at
    /// most `lost_seq_cap` losses, and at the shipped one-loss-in-ten this is
    /// the 10 000 sequence numbers that ratio implies. Without the derivation,
    /// raising the log to 10 000 losses would retain ten times the history and
    /// then analyze the same 10 000-sequence tail of it.
    ///
    /// Clamped to one lap of the 16-bit sequence counter, past which a serial
    /// span repeats itself and a wider bitmap would allocate for nothing.
    #[must_use]
    pub fn burst_window_cap(&self) -> usize {
        self.lost_seq_cap
            .saturating_mul(BURST_WINDOW_PER_RETAINED_LOSS)
            .min(BURST_WINDOW_SEQ_SPACE)
    }

    /// A stream with `packet_count == 1`, zeroed jitter/loss counters, and
    /// the jitter/interval trackers primed with this packet so the next
    /// `update` produces the first jitter sample.
    ///
    /// Snapshots at the period this process declared. Use
    /// [`with_quality_period`](Self::with_quality_period) to state the period
    /// at the call site instead.
    pub fn new(key: StreamKey, header: &RtpHeader, timestamp: DateTime<Utc>) -> Self {
        Self::with_quality_period(key, header, timestamp, quality_interval_secs())
    }

    /// [`new`](Self::new), with the quality-snapshot period supplied rather
    /// than read from the process declaration.
    ///
    /// The declaration is a process-wide atomic because streams are created on
    /// four independent paths and threading a setting to some of them is how a
    /// setting comes to be honored on some surfaces only. That makes the
    /// period untestable at any value but the default, though: a test that
    /// moved the global would move it for every other test sharing the binary.
    /// So the read happens once, in [`new`](Self::new), and everything below
    /// this line takes the period as an argument.
    ///
    /// # Arguments
    ///
    /// * `quality_interval_secs` — seconds between snapshots. The retention is
    ///   DERIVED from it here, by [`quality_interval_cap`], so the two cannot
    ///   be set to describe different spans.
    pub fn with_quality_period(
        key: StreamKey,
        header: &RtpHeader,
        timestamp: DateTime<Utc>,
        quality_interval_secs: i64,
    ) -> Self {
        let codec = codec_from_pt(header.payload_type).map(String::from);
        let clock_rate = clock_rate_from_pt(header.payload_type).unwrap_or(8000);
        Self {
            key,
            codec,
            clock_rate,
            payload_type: header.payload_type,
            // Not a parameter: this constructor takes a parsed RTP header, and
            // a header has no idea which frame carried it. The one production
            // path that holds both — `StreamStore::process_rtp`, which has the
            // `ParsedPacket` — stamps it immediately after, next to the other
            // corrections that must land before the first packet is folded in.
            first_frame: None,
            // Same reason again: an RTP header does not know which capture
            // source carried it. `process_rtp` stamps this beside
            // `first_frame`, from the same packet.
            input_origin: None,
            // Nothing is bound yet: `associated_dialog` starts `None` and this
            // is written only where that is filled, so the two can never
            // describe different bindings.
            dialog_origin: None,
            dialog_assertion: None,
            first_seen: timestamp,
            last_seen: timestamp,
            packet_count: 1,
            octet_count: 0,
            last_seq: header.sequence,
            last_timestamp: header.timestamp,
            jitter: 0.0,
            lost_packets: 0,
            associated_dialog: None,
            heuristic: false,
            quality_intervals: QualityHistory::default(),
            lost_sequences: std::collections::VecDeque::new(),
            cn_frames: 0,
            silence_periods: Vec::new(),
            payload_buffer: std::collections::VecDeque::new(),
            payload_since: None,
            payload_frames_dropped: 0,
            payload_frames_released: 0,
            payload_frames_released_after_export: 0,
            srtp: false,
            srtp_undecrypted_packets: 0,
            srtp_decrypted_packets: 0,
            binding_seq_at_start: 0,
            recheck_call: false,
            watched: crate::event_counts::Watched::default(),
            not_forwarded: NotForwarded::default(),
            frame_step: 0,
            last_marker: header.marker,
            sdp_ptime_ms: None,
            amr_packing: None,
            amr_frame_types_seen: 0,
            // Same reason as `first_frame`: an RTP header carries no IP
            // header. `StreamStore::process_rtp` holds the `ParsedPacket` and
            // stamps both immediately after construction.
            dscp_first: None,
            dscp_last: None,
            key_presses: Vec::new(),
            lost_seq_cap: lost_seq_log_cap(),
            // Derived from the period, here, so the pair can never describe two
            // different spans however the period arrived.
            quality_interval_secs,
            quality_interval_cap: quality_interval_cap(quality_interval_secs),
            prev_arrival: Some(timestamp),
            prev_rtp_ts: Some(header.timestamp),
            interval_start: timestamp,
            interval_packets: 1,
            interval_lost: 0,
        }
    }

    /// Update stream state with a new RTP packet.
    ///
    /// Calculates RFC 3550 interarrival jitter, detects sequence gaps for
    /// loss estimation, and records quality intervals at fixed periods.
    ///
    /// # Arguments
    ///
    /// * `header` — parsed header of the arriving packet.
    /// * `timestamp` — wall-clock arrival time of the packet.
    /// * `payload_len` — media payload length in bytes (added to
    ///   `octet_count`).
    ///
    /// # Side effects
    ///
    /// * Increments `packet_count`/`octet_count` and refreshes `last_seen`,
    ///   `last_seq`, and `last_timestamp`.
    /// * On a forward sequence gap smaller than 32768 (larger gaps are
    ///   treated as reordering), adds the gap to `lost_packets` and
    ///   `interval_lost` and appends the missing sequence numbers to
    ///   `lost_sequences` (oldest-out, capped at 1000).
    /// * For Comfort Noise packets (PT 13), increments `cn_frames` and
    ///   extends or opens a `SilencePeriod` (list capped at 100).
    /// * Folds the new interarrival delta into `jitter` using the RFC 3550
    ///   Section 6.4.1 estimator `J += (|D| - J) / 16`, in milliseconds.
    /// * Once `QUALITY_INTERVAL_SECS` have elapsed, snapshots and resets
    ///   the current interval via `record_quality_interval`.
    pub fn update(&mut self, header: &RtpHeader, timestamp: DateTime<Utc>, payload_len: usize) {
        self.packet_count += 1;
        self.octet_count += payload_len as u64;
        let previous = std::mem::replace(&mut self.last_seen, timestamp);

        // Detect packet loss from sequence number gaps.
        // Handle wraparound: expected next is last_seq + 1 (mod 65536).
        let expected = self.last_seq.wrapping_add(1);
        if header.sequence == expected {
            // In order: advance the loss cursor.
            self.last_seq = header.sequence;
            self.frame_step = header.timestamp.wrapping_sub(self.last_timestamp);
        } else if let Some(skipped) = self.skipped_by_relay(header) {
            self.not_forwarded.packets += skipped;
            if self.not_forwarded.pauses.len() < MAX_RELAY_PAUSES {
                self.not_forwarded.pauses.push(RelayPause {
                    from: previous,
                    seconds: (timestamp - previous).num_milliseconds() as f64 / 1000.0,
                    packets: skipped,
                });
            }
            self.last_seq = header.sequence;
        } else {
            // Gap accounting, with wraparound: a small forward gap (< 32768) is
            // presumed loss; a large one is a packet that arrived out of order.
            let gap = header.sequence.wrapping_sub(expected) as u64;
            if gap < 32768 {
                self.lost_packets += gap;
                self.interval_lost += gap;
                // Record lost sequence numbers for burst/gap analysis
                // (per-gap and total both capped at `lost_seq_cap`).
                for offset in 0..gap.min(self.lost_seq_cap as u64) {
                    if self.lost_sequences.len() >= self.lost_seq_cap {
                        self.lost_sequences.pop_front();
                    }
                    self.lost_sequences
                        .push_back(expected.wrapping_add(offset as u16));
                }
                self.last_seq = header.sequence;
            } else {
                // A reordered packet: its sequence is behind the cursor. Do NOT
                // rewind `last_seq` — doing so made the next in-order packet
                // read as a fresh gap and double-counted the loss. If this
                // sequence had been presumed lost, it actually arrived: credit
                // it back, best-effort, while it is still in the bounded log.
                if let Some(pos) = self
                    .lost_sequences
                    .iter()
                    .position(|&s| s == header.sequence)
                {
                    self.lost_sequences.remove(pos);
                    self.lost_packets = self.lost_packets.saturating_sub(1);
                    self.interval_lost = self.interval_lost.saturating_sub(1);
                }
            }
        }

        self.last_marker = header.marker;

        // Comfort Noise (PT=13) tracking for silence detection.
        //
        // A silence period's duration is measured from the actual spacing of
        // its CN packets rather than assuming a fixed 20 ms cadence: when a
        // CN packet continues the current period, it extends the duration by
        // the observed RTP-timestamp delta from the previous packet. This
        // stays honest under discontinuous transmission, where CN frames can
        // be many frames apart. `prev_rtp_ts` is the previous packet's RTP
        // timestamp (still unmodified at this point in `update`).
        if header.payload_type == 13 {
            self.cn_frames += 1;
            let prev_rtp_ts = self.last_timestamp;
            let clock_rate = self.clock_rate;
            if let Some(last) = self.silence_periods.last_mut() {
                if header.sequence == last.end_seq.wrapping_add(1) {
                    last.end_seq = header.sequence;
                    // The sender chooses the timestamps, and 2^32 ms is
                    // sixteen of the longest steps they can take.
                    last.duration_ms = last.duration_ms.saturating_add(cn_gap_ms(
                        prev_rtp_ts,
                        header.timestamp,
                        clock_rate,
                    ));
                } else if self.silence_periods.len() < 100 {
                    self.silence_periods.push(SilencePeriod {
                        start_seq: header.sequence,
                        end_seq: header.sequence,
                        duration_ms: NOMINAL_CN_FRAME_MS,
                    });
                }
            } else {
                self.silence_periods.push(SilencePeriod {
                    start_seq: header.sequence,
                    end_seq: header.sequence,
                    duration_ms: NOMINAL_CN_FRAME_MS,
                });
            }
        }

        // RFC 3550 jitter calculation (Section 6.4.1, A.8)
        if let (Some(prev_arrival), Some(prev_rtp_ts)) = (self.prev_arrival, self.prev_rtp_ts) {
            // Microseconds, not milliseconds: on a 20 ms stream the interarrival
            // variation being measured is itself sub-millisecond, so truncating
            // to whole milliseconds quantizes away the entire signal and reports
            // jitter far above what the packets show. `num_microseconds` returns
            // None only past ~292,000 years, where the old behavior is fine.
            let since = timestamp.signed_duration_since(prev_arrival);
            let arrival_diff = since
                .num_microseconds()
                .map_or_else(|| since.num_milliseconds() as f64, |us| us as f64 / 1000.0);
            // Convert RTP timestamp difference to milliseconds. Wrapping
            // subtraction handles rollover; the result is interpreted as a
            // *signed* (i32) transit delta per RFC 3550, so a reordered
            // packet (timestamp lower than its predecessor) yields a small
            // negative delta rather than a ~4.29e9 unsigned spike.
            let rtp_diff = header.timestamp.wrapping_sub(prev_rtp_ts) as i32 as f64;
            let rtp_diff_ms = rtp_diff / (self.clock_rate as f64 / 1000.0);
            let d = (arrival_diff - rtp_diff_ms).abs();
            // J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.prev_arrival = Some(timestamp);
        self.prev_rtp_ts = Some(header.timestamp);
        self.last_timestamp = header.timestamp;

        // Quality interval recording
        self.interval_packets += 1;
        let elapsed = timestamp.signed_duration_since(self.interval_start);
        if elapsed >= Duration::seconds(self.quality_interval_secs) {
            self.record_quality_interval(timestamp);
        }
    }

    /// Force-record a quality interval snapshot.
    ///
    /// # Arguments
    ///
    /// * `timestamp` — wall-clock time stamped onto the snapshot and used
    ///   as the start of the next interval.
    ///
    /// # Side effects
    ///
    /// Appends a `QualityInterval` (current jitter, interval loss
    /// percentage, interval packet count) to `quality_intervals`, evicting
    /// the oldest entry when at this stream's retention, then resets
    /// `interval_start`, `interval_packets`, and `interval_lost`.
    fn record_quality_interval(&mut self, timestamp: DateTime<Utc>) {
        let total_in_interval = self.interval_packets + self.interval_lost;
        let loss_pct = if total_in_interval > 0 {
            (self.interval_lost as f64 / total_in_interval as f64) * 100.0
        } else {
            0.0
        };

        if self.quality_intervals.len() >= self.quality_interval_cap {
            // O(1) oldest-out eviction: QualityHistory is VecDeque-backed, so
            // this is a pop_front rather than an O(n) Vec front-removal.
            self.quality_intervals.pop_front();
        }
        self.quality_intervals.push(QualityInterval {
            timestamp,
            jitter_ms: self.jitter,
            loss_pct,
            packets: self.interval_packets,
        });

        self.interval_start = timestamp;
        self.interval_packets = 0;
        self.interval_lost = 0;
    }

    /// Compute burst/gap analysis from recorded lost sequences.
    ///
    /// Reconstructs a received/lost bitmap over the sequence range the
    /// `lost_sequences` log actually covers — from its oldest to its newest
    /// retained entry — and delegates to `super::quality::analyze_burst_gap`
    /// at this stream's packetization interval (see
    /// [`ptime_ms`](Self::ptime_ms)).
    ///
    /// The window is deliberately bounded to that retained range rather than
    /// to `last_seq` and the total packet count. The log keeps only its most
    /// recent [`lost_seq_cap`](Self::lost_seq_cap) entries, so a wider window
    /// would mark already-evicted losses as "received" and silently understate
    /// burstiness once the log is full — for example, a long clean tail that
    /// advances `last_seq` far past the loss region. Anchoring at the newest
    /// retained loss keeps every loss inside the window known, so bursts are
    /// not undercounted. Allocation is additionally capped at
    /// [`burst_window_cap`](Self::burst_window_cap), which is derived from the
    /// same retention; if the retained span is wider, the most recent
    /// `burst_window_cap()` sequence numbers are analyzed.
    ///
    /// Note: a single gap larger than the retention is itself truncated at
    /// capture time, so an extreme lone burst remains a lower bound; the
    /// eviction-driven undercount above is the case fixed here.
    ///
    /// Returns `None` if there are no lost packets to analyze.
    pub fn burst_gap_analysis(&self) -> Option<super::quality::BurstGapAnalysis> {
        let ptime_ms = self.ptime_ms();

        let lost_set: std::collections::HashSet<u16> =
            self.lost_sequences.iter().copied().collect();

        // The retained log bounds the region we can reason about reliably.
        // `front`/`back` are the oldest and newest retained lost sequences.
        let (front, back) = match (self.lost_sequences.front(), self.lost_sequences.back()) {
            (Some(&front), Some(&back)) => (front, back),
            _ => return None,
        };

        // Reliable span [front, back], capped for allocation. When capped,
        // keep the most recent losses (anchored at `back`).
        let span = back.wrapping_sub(front) as usize + 1;
        let window_size = span.min(self.burst_window_cap());

        // Walk ascending from (back - window_size + 1) up to and including
        // `back`. Every lost sequence in this range is still in the log, so
        // the bitmap is accurate.
        let mut received = Vec::with_capacity(window_size);
        for i in 0..window_size {
            let seq = back.wrapping_sub((window_size - 1 - i) as u16);
            received.push(!lost_set.contains(&seq));
        }

        Some(super::quality::analyze_burst_gap(&received, ptime_ms))
    }

    /// Milliseconds of audio each frame of this stream carries: measured,
    /// else declared, else assumed.
    ///
    /// The order is the whole point. [`inferred_ptime_ms`](Self::inferred_ptime_ms)
    /// is a measurement off the packets that actually arrived and beats any
    /// declaration, because a declaration can be stale or aspirational and the
    /// wire cannot. The SDP `a=ptime` is next: the endpoints agreed on it, and
    /// it is available on the streams too short or too damaged to measure.
    /// `DEFAULT_PTIME_MS` is last and is a guess.
    ///
    /// This used to be a bare `20.0` at the one call site, which meant every
    /// burst and gap duration on a G.729 trunk at 30 ms was understated by a
    /// third and on a 40 ms satellite trunk by half — while the inference this
    /// now consults already existed, one module away, validating exactly this
    /// figure for the ptime-asymmetry detector.
    #[must_use]
    pub fn ptime_ms(&self) -> f64 {
        self.inferred_ptime_ms()
            .or(self.sdp_ptime_ms)
            .filter(|ms| PLAUSIBLE_PTIME_MS.contains(&f64::from(*ms)))
            .map_or(DEFAULT_PTIME_MS, f64::from)
    }

    /// Infer ptime in ms from this stream's wall-clock span and packet count.
    ///
    /// The wall-clock span between the first and last packet covers one
    /// packetization interval per frame that was *transmitted*, so dividing by
    /// the number of intervals yields ms/frame. Lost packets still occupy their
    /// slots on the wire, so the denominator must count them: using only the
    /// received packets would stretch each interval and inflate the inferred
    /// ptime in proportion to the loss. We therefore divide by
    /// `(received + lost − 1)` intervals. We need at least two packets to
    /// estimate.
    ///
    /// Returns `None` when the stream is too short to measure, has no
    /// wall-clock span, or yields a figure outside `PLAUSIBLE_PTIME_MS`.
    #[must_use]
    pub fn inferred_ptime_ms(&self) -> Option<u32> {
        if self.packet_count < 2 {
            return None;
        }
        let dur = (self.last_seen - self.first_seen).num_milliseconds() as f64;
        if dur <= 0.0 {
            return None;
        }
        // Frames spanning the observed window = received + lost; intervals is
        // one fewer. Packets a relay held back took their time as well.
        // `lost_packets` comes from RTP sequence-gap accounting on
        // the stream, so gaps read as their true multi-frame width rather than
        // a single long inter-arrival interval.
        let intervals =
            (self.packet_count + self.lost_packets + self.not_forwarded.packets).saturating_sub(1);
        if intervals == 0 {
            return None;
        }
        let avg_ms = dur / intervals as f64;
        if !PLAUSIBLE_PTIME_MS.contains(&avg_ms) {
            return None;
        }
        // Round to the nearest 10 ms which is the standard quantization for
        // packetization (10/20/30/40 ms are the only realistic values).
        let rounded = ((avg_ms / 10.0).round() * 10.0) as u32;
        Some(rounded)
    }
}

/// Milliseconds a Comfort Noise frame covers, from the RTP-timestamp delta
/// between consecutive CN packets and the stream clock rate.
///
/// The wrapped subtraction is read as a signed (i32) delta per RFC 3550, so
/// a reordered packet yields a small negative value; such deltas (and a zero
/// clock rate) are clamped to `0` rather than corrupting the duration.
fn cn_gap_ms(prev_rtp_ts: u32, rtp_ts: u32, clock_rate: u32) -> u32 {
    if clock_rate == 0 {
        return 0;
    }
    let delta_ts = rtp_ts.wrapping_sub(prev_rtp_ts) as i32;
    let ms = (delta_ts as f64) * 1000.0 / clock_rate as f64;
    ms.round().max(0.0) as u32
}

/// Map a static RTP payload type number to its codec name (RFC 3551).
///
/// Returns `None` for dynamic payload types (96-127) — those require SDP
/// `a=rtpmap` for identification.
pub fn codec_from_pt(pt: u8) -> Option<&'static str> {
    match pt {
        0 => Some("PCMU"),
        3 => Some("GSM"),
        4 => Some("G723"),
        8 => Some("PCMA"),
        9 => Some("G722"),
        13 => Some("CN"), // Comfort Noise
        18 => Some("G729"),
        34 => Some("H263"),
        _ => None,
    }
}

/// RTP clock rate in Hz for well-known static payload types (RFC 3551).
/// Returns `None` for dynamic types (96-127) — caller must derive from SDP.
pub fn clock_rate_from_pt(pt: u8) -> Option<u32> {
    match pt {
        0 => Some(8000),   // PCMU
        3 => Some(8000),   // GSM
        4 => Some(8000),   // G723
        8 => Some(8000),   // PCMA
        9 => Some(8000),   // G722 (RFC 3551: 8000 Hz clock despite 16kHz audio)
        13 => Some(8000),  // CN
        18 => Some(8000),  // G729
        34 => Some(90000), // H263 (video)
        _ => None,
    }
}

/// Slowest and fastest RTP clock sipnab takes for a codec it decodes, in Hz:
/// the narrowest telephone audio and the widest audio Opus carries
/// ([RFC 3551 section 4.1](https://www.rfc-editor.org/rfc/rfc3551.html#section-4.1),
/// [RFC 7587 section 4.1](https://www.rfc-editor.org/rfc/rfc7587.html#section-4.1)).
///
/// The rate sizes the silence and the resampling of an export, so a rate far
/// outside this range is a factor on memory that one SDP line chooses.
const DECODED_CLOCK_HZ: std::ops::RangeInclusive<u32> = 8_000..=48_000;

/// Slowest and fastest RTP clock sipnab takes for any other format, in Hz:
/// real-time text ([RFC 4103](https://www.rfc-editor.org/rfc/rfc4103.html))
/// and uncompressed video ([RFC 3497](https://www.rfc-editor.org/rfc/rfc3497.html)).
const MEDIA_CLOCK_HZ: std::ops::RangeInclusive<u32> = 1_000..=148_500_000;

/// The clock rate a stream takes from the `a=rtpmap` line that names its
/// codec `encoding` and offers `offered` Hz.
///
/// # Returns
///
/// `offered` when it is a rate such a format can have. Otherwise the codec's
/// own rate for a codec sipnab decodes, and `None`, which leaves the stream's
/// rate as it is, for any other.
///
/// # Side effects
///
/// Counts a rate that was not taken as `InputLimit::RtpClockRates`.
pub(crate) fn clock_rate_from_rtpmap(encoding: &str, offered: u32) -> Option<u32> {
    let own = match encoding.to_ascii_uppercase().as_str() {
        "PCMU" | "PCMA" | "G722" | "G729" => Some(8_000),
        "G7291" => Some(16_000),
        "OPUS" => Some(48_000),
        _ => None,
    };
    let taken = if own.is_some() {
        &DECODED_CLOCK_HZ
    } else {
        &MEDIA_CLOCK_HZ
    };
    if taken.contains(&offered) {
        return Some(offered);
    }
    crate::capture::input_limits::InputLimit::RtpClockRates.note(1);
    own
}

/// Unit tests for stream state tracking: initialization, jitter and loss
/// accounting, payload-type tables, sequence wraparound, and history caps.
#[cfg(test)]
mod tests {

    type TestError = Box<dyn std::error::Error>;

    /// A rate no codec can produce is reported as impossible (#72).
    ///
    /// Two byte-identical copies of a capture read as one `-I` set doubled a
    /// PCMU stream to 128 kbps over an unchanged span. G.711 is 64 kbps BY
    /// DEFINITION, so that is not a surprising measurement — it is an
    /// arithmetically impossible one, and sipnab emitted it silently. Doubled
    /// counts read as a busier network rather than a duplicated input.
    #[test]
    fn a_doubled_pcmu_stream_reports_an_impossible_rate() -> Result<(), TestError> {
        let t0 = chrono::Utc::now();
        let mut s = RtpStream::new(make_key(), &make_header(0, 0, 0), t0);
        s.codec = Some("PCMU".to_string());
        s.last_seen = t0 + chrono::Duration::seconds(8);
        s.packet_count = 800;

        // 8 octets/ms is exactly G.711: 64 kbps. Legitimate.
        s.octet_count = 8 * 8_000;
        assert!(
            s.impossible_rate_multiple().is_none(),
            "a stream at exactly its codec rate must NOT be flagged, or the \
             check fires on every clean capture and means nothing"
        );

        // Doubled — the measured duplicate-input case.
        s.octet_count = 2 * 8 * 8_000;
        let m = s
            .impossible_rate_multiple()
            .ok_or("128 kbps of PCMU is physically impossible and must be said")?;
        assert!(
            (m - 2.0).abs() < 0.05,
            "the multiple must name HOW impossible, so 2x reads as duplicate \
             input rather than as an unspecified anomaly: got {m}"
        );
        Ok(())
    }

    /// Short and single-packet streams are not flagged, and neither is a codec
    /// with no fixed ceiling.
    ///
    /// Each of these would otherwise divide by something near zero or compare
    /// against a rate that does not exist, turning the check into noise — and a
    /// warning that fires constantly is one nobody reads.
    #[test]
    fn the_impossible_rate_check_stays_silent_where_it_cannot_know() -> Result<(), TestError> {
        let t0 = chrono::Utc::now();
        let mut s = RtpStream::new(make_key(), &make_header(0, 0, 0), t0);
        s.codec = Some("PCMU".to_string());
        s.last_seen = t0 + chrono::Duration::milliseconds(100);
        s.packet_count = 5;
        s.octet_count = 100_000;
        assert!(
            s.impossible_rate_multiple().is_none(),
            "a 100 ms span cannot support a rate claim"
        );

        s.last_seen = t0 + chrono::Duration::seconds(8);
        s.codec = Some("opus".to_string());
        assert!(
            s.impossible_rate_multiple().is_none(),
            "a variable-rate codec has no ceiling to exceed"
        );

        s.codec = None;
        assert!(
            s.impossible_rate_multiple().is_none(),
            "an unknown codec must not be judged against a rate we guessed"
        );
        Ok(())
    }
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::rtp::parser::RtpHeader;

    /// Build a fixed test StreamKey (SSRC 0x12345678, 10.0.0.1:20000 →
    /// 10.0.0.2:30000).
    pub(super) fn make_key() -> StreamKey {
        StreamKey {
            ssrc: 0x12345678,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        }
    }

    /// Build a minimal RtpHeader with the given sequence, RTP timestamp,
    /// and payload type.
    pub(super) fn make_header(seq: u16, ts: u32, pt: u8) -> RtpHeader {
        RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: pt,
            sequence: seq,
            timestamp: ts,
            ssrc: 0x12345678,
            payload_offset: 12,
        }
    }

    /// Recording more snapshots than the retention holds caps the trend
    /// history and evicts the oldest entries first.
    #[test]
    fn quality_intervals_are_bounded_oldest_out() -> Result<(), TestError> {
        // A long-lived stream must not grow its trend history without
        // bound: one interval per 5 s means a day-long call is 17k
        // entries per stream. The history is a ring capped at the stream's
        // own retention with the oldest entry evicted first.
        //
        // Both bounds are read from the stream rather than written here:
        // the period and the retention move together now, and a test
        // holding its own copy of either would keep passing while the two
        // disagreed.
        let mut s = RtpStream::new(make_key(), &make_header(0, 0, 0), ts(0)?);
        let period = super::quality_interval_secs();
        let cap = super::quality_interval_cap(period);
        let n = cap + 10;
        for i in 1..=n {
            // one packet every `period` seconds closes an interval
            s.update(
                &make_header(i as u16, i as u32 * 160, 0),
                ts(i as i64 * period)?,
                160,
            );
        }
        assert_eq!(
            s.quality_intervals.len(),
            cap,
            "history must be capped at the stream's retention"
        );
        // oldest evicted: the first surviving interval is the 11th
        // recorded one, and order stays oldest-first.
        let first = s.quality_intervals.first().ok_or("non-empty")?;
        let last = s.quality_intervals.last().ok_or("non-empty")?;
        assert!(first.timestamp < last.timestamp, "oldest-first order");
        assert!(
            first.timestamp >= ts(10 * period)?,
            "the ten oldest intervals were evicted"
        );
        Ok(())
    }

    /// Fixed-epoch test clock: `secs` seconds past 1_700_000_000 UTC.
    pub(super) fn ts(secs: i64) -> Result<DateTime<Utc>, TestError> {
        Ok(DateTime::from_timestamp(1_700_000_000 + secs, 0).ok_or("valid timestamp")?)
    }

    /// A reordered packet is not counted as loss. `1, 3, 2, 4` arrives with
    /// nothing actually lost, but the loss cursor rewound on the out-of-order
    /// `2`, so the following `4` read as a fresh gap and a sequence was
    /// double-counted (loss of 2 for a stream that lost nothing). The cursor
    /// now only moves forward, and a presumed-lost sequence that arrives late
    /// is credited back.
    #[test]
    fn a_reordered_packet_is_not_counted_as_loss() -> Result<(), TestError> {
        let mut s = RtpStream::new(make_key(), &make_header(1, 0, 0), ts(0)?);
        s.update(&make_header(3, 0, 0), ts(1)?, 160);
        s.update(&make_header(2, 0, 0), ts(2)?, 160);
        s.update(&make_header(4, 0, 0), ts(3)?, 160);
        assert_eq!(
            s.lost_packets, 0,
            "1,3,2,4 is a reorder of four consecutive packets — none were lost"
        );
        Ok(())
    }

    /// A genuine gap is still counted: after seq 1, seq 4 arrives and 2 and 3
    /// never do, which is two lost.
    #[test]
    fn a_real_sequence_gap_is_still_counted_as_loss() -> Result<(), TestError> {
        let mut s = RtpStream::new(make_key(), &make_header(1, 0, 0), ts(0)?);
        s.update(&make_header(4, 0, 0), ts(1)?, 160);
        assert_eq!(s.lost_packets, 2, "a gap of seq 2 and 3 is two lost");
        Ok(())
    }

    /// Burst/gap analysis must bound its window to the sequence range the
    /// `lost_sequences` log still retains. When the log is full and a long
    /// clean tail has advanced `last_seq` far past the loss region, the old
    /// `last_seq`-anchored window walked past every retained loss and
    /// reported NO burstiness — a silent undercount. Anchoring at the newest
    /// retained loss keeps the retained bursts visible.
    #[test]
    fn burst_gap_window_bounded_to_retained_log() -> Result<(), TestError> {
        let mut stream = RtpStream::new(make_key(), &make_header(0, 0, 0), ts(0)?);

        // Retained log: 250 bursts of 4 consecutive losses, each separated by
        // a single received sequence — lost {1,2,3,4, 6,7,8,9, ...}. front=1,
        // back=1249, exactly `lost_seq_cap()` entries.
        stream.lost_sequences.clear();
        for g in 0..250u16 {
            let base = g * 5 + 1;
            for j in 0..4u16 {
                stream.lost_sequences.push_back(base + j);
            }
        }
        assert_eq!(stream.lost_sequences.len(), stream.lost_seq_cap());
        assert_eq!(stream.lost_sequences.front().copied(), Some(1));
        assert_eq!(stream.lost_sequences.back().copied(), Some(1249));
        stream.lost_packets = stream.lost_seq_cap() as u64;

        // A long clean tail pushes last_seq past back + the burst window, so a
        // last_seq-anchored window of that width would exclude the loss region
        // entirely.
        stream.last_seq = 1249 + stream.burst_window_cap() as u16 + 100;
        stream.packet_count = 20_000;

        let bga = stream.burst_gap_analysis().ok_or("losses present")?;
        assert!(
            bga.is_bursty,
            "retained bursts must stay visible, not undercount to zero"
        );
        assert!(
            bga.burst_count >= 100,
            "expected the ~250 retained bursts, got {}",
            bga.burst_count
        );
        Ok(())
    }

    /// Silence duration is derived from observed CN packet spacing, not a
    /// fixed 20 ms cadence. Under discontinuous transmission the RTP
    /// timestamp jumps between sparse CN frames, and the duration must follow
    /// it rather than assuming one 20 ms frame per packet.
    #[test]
    fn silence_duration_derived_from_cn_spacing() -> Result<(), TestError> {
        // PCMU (8 kHz). CN frames arrive one sequence apart but 1600 RTP
        // timestamp units (200 ms) apart.
        let mut stream = RtpStream::new(make_key(), &make_header(100, 0, 0), ts(0)?);
        for k in 0..4u32 {
            let seq = 101 + k as u16;
            let rtp_ts = 1600 * (k + 1);
            stream.update(&make_header(seq, rtp_ts, 13), ts(1 + k as i64)?, 1);
        }
        let sp = stream.silence_periods.last().ok_or("a silence period")?;
        // Span first→last = 3 × 200 ms = 600 ms, plus one nominal 20 ms
        // frame. The old fixed-20 ms-per-frame estimate reported only 80 ms.
        assert!(
            sp.duration_ms >= 600,
            "duration must track observed CN spacing, got {}ms",
            sp.duration_ms
        );
        assert_eq!(sp.start_seq, 101);
        assert_eq!(sp.end_seq, 104);
        Ok(())
    }

    /// A fresh stream starts with packet_count 1, resolved PCMU codec, and
    /// zeroed jitter/loss/orphan state.
    #[test]
    fn new_stream_initial_values() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        let stream = RtpStream::new(key.clone(), &hdr, ts(0)?);

        assert_eq!(stream.key, key);
        assert_eq!(stream.payload_type, 0);
        assert_eq!(stream.codec.as_deref(), Some("PCMU"));
        assert_eq!(stream.packet_count, 1);
        assert_eq!(stream.octet_count, 0);
        assert_eq!(stream.last_seq, 100);
        assert_eq!(stream.jitter, 0.0);
        assert_eq!(stream.lost_packets, 0);
        assert!(!stream.heuristic);
        assert!(stream.associated_dialog.is_none());
        assert!(
            stream.orphaned(),
            "a brand-new stream is claimed by no dialog, and that IS what \
             orphaned means"
        );
        Ok(())
    }

    /// `is_active_at` decides activity relative to an injected instant, so it
    /// is deterministic for offline replay: a stream is active within 30 s of
    /// its `last_seen` and inactive once the reference instant moves past that
    /// window. The 30 s boundary is exclusive.
    #[test]
    fn is_active_at_is_deterministic() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        // last_seen is seeded to ts(0) by RtpStream::new.
        let stream = RtpStream::new(key, &hdr, ts(0)?);

        // Within the 30 s window (and at last_seen itself) → active.
        assert!(stream.is_active_at(ts(0)?));
        assert!(stream.is_active_at(ts(29)?));
        // Exactly 30 s later is the exclusive boundary → inactive.
        assert!(!stream.is_active_at(ts(30)?));
        // Well past the window → inactive.
        assert!(!stream.is_active_at(ts(120)?));
        Ok(())
    }

    /// Nine sequential updates accumulate packet, octet, and sequence
    /// state correctly.
    #[test]
    fn update_ten_packets() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        for i in 1..10 {
            let h = make_header(100 + i, (i as u32) * 160, 0);
            stream.update(&h, ts(i as i64 * 20 / 1000)?, 160);
        }

        assert_eq!(stream.packet_count, 10);
        assert_eq!(stream.octet_count, 160 * 9); // 9 updates
        assert_eq!(stream.last_seq, 109);
        Ok(())
    }

    /// A reordered packet (RTP timestamp lower than its predecessor) must not
    /// blow up the jitter estimate: the wrapped timestamp difference is a
    /// signed (i32) transit delta per RFC 3550, not a ~4.29e9 unsigned spike.
    #[test]
    fn reordered_packet_does_not_inflate_jitter() -> Result<(), TestError> {
        let key = make_key();
        // 8 kHz PCMU, first packet at RTP ts 16000.
        let hdr = make_header(100, 16_000, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // Second packet arrives 20 ms later but carries an EARLIER RTP
        // timestamp (reordered), one 20 ms frame back: 16000 - 160.
        let reordered = make_header(101, 15_840, 0);
        let arrival = ts(0)? + chrono::Duration::milliseconds(20);
        stream.update(&reordered, arrival, 160);

        // Signed semantics keep the transit delta tiny; the old unsigned cast
        // produced a jitter estimate in the tens of millions of ms.
        assert!(
            stream.jitter < 1000.0,
            "reordered packet must not inflate jitter, got {}",
            stream.jitter
        );
        Ok(())
    }

    /// Skipping sequence numbers 101-103 registers exactly 3 lost packets.
    #[test]
    fn sequence_gap_increments_lost() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // Skip seq 101-103 (gap of 3)
        let h = make_header(104, 640, 0);
        stream.update(&h, ts(1)?, 160);

        assert_eq!(stream.lost_packets, 3);
        assert_eq!(stream.packet_count, 2);
        Ok(())
    }

    /// The jitter estimator runs on every update and stays finite.
    #[test]
    fn jitter_calculated_on_update() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // Send packets with consistent 20ms intervals and 160-sample RTP timestamps
        // (8kHz * 20ms = 160). Perfect timing → jitter stays near 0.
        for i in 1..5 {
            let h = make_header(100 + i, (i as u32) * 160, 0);
            // Exactly 20ms apart in wall-clock (but our timestamp resolution is seconds,
            // so jitter will be non-zero due to granularity; the algorithm still runs)
            stream.update(&h, ts(i as i64)?, 160);
        }

        // Jitter should be calculated (non-NaN, finite)
        assert!(stream.jitter.is_finite());
        Ok(())
    }

    /// Well-known static payload types map to their RFC 3551 codec names.
    #[test]
    fn codec_from_pt_static_types() -> Result<(), TestError> {
        assert_eq!(codec_from_pt(0), Some("PCMU"));
        assert_eq!(codec_from_pt(8), Some("PCMA"));
        assert_eq!(codec_from_pt(9), Some("G722"));
        assert_eq!(codec_from_pt(18), Some("G729"));
        assert_eq!(codec_from_pt(3), Some("GSM"));
        assert_eq!(codec_from_pt(13), Some("CN"));
        Ok(())
    }

    /// Dynamic payload types (96-127) have no static codec mapping.
    #[test]
    fn codec_from_pt_dynamic_returns_none() -> Result<(), TestError> {
        assert_eq!(codec_from_pt(96), None);
        assert_eq!(codec_from_pt(111), None);
        assert_eq!(codec_from_pt(127), None);
        Ok(())
    }

    /// Packets spanning more than 5 seconds produce at least one quality
    /// interval snapshot.
    #[test]
    fn quality_interval_recorded() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // Send packets spanning >5 seconds
        for i in 1..=10 {
            let h = make_header(100 + i, (i as u32) * 160, 0);
            stream.update(&h, ts(i as i64)?, 160);
        }

        // After 10 seconds of packets with 5s intervals, we should have at least 1 interval
        assert!(
            !stream.quality_intervals.is_empty(),
            "Expected at least one quality interval after 10s"
        );
        Ok(())
    }

    /// Static audio payload types report 8000 Hz; H263 video reports
    /// 90000 Hz.
    #[test]
    fn clock_rate_from_pt_static_types() -> Result<(), TestError> {
        // PCMU and other narrowband audio codecs use 8000 Hz
        assert_eq!(clock_rate_from_pt(0), Some(8000));
        assert_eq!(clock_rate_from_pt(3), Some(8000));
        assert_eq!(clock_rate_from_pt(4), Some(8000));
        assert_eq!(clock_rate_from_pt(8), Some(8000));
        assert_eq!(clock_rate_from_pt(9), Some(8000)); // G722: 8000 per RFC 3551
        assert_eq!(clock_rate_from_pt(13), Some(8000));
        assert_eq!(clock_rate_from_pt(18), Some(8000));
        // H263 video uses 90000 Hz
        assert_eq!(clock_rate_from_pt(34), Some(90000));
        Ok(())
    }

    /// Dynamic payload types have no static clock rate.
    #[test]
    fn clock_rate_from_pt_dynamic_returns_none() -> Result<(), TestError> {
        assert_eq!(clock_rate_from_pt(96), None);
        assert_eq!(clock_rate_from_pt(111), None);
        assert_eq!(clock_rate_from_pt(127), None);
        Ok(())
    }

    /// A new PCMU (PT 0) stream resolves its clock rate to 8000 Hz.
    #[test]
    fn new_stream_clock_rate_pcmu() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 0); // PT 0 = PCMU
        let stream = RtpStream::new(key, &hdr, ts(0)?);
        assert_eq!(stream.clock_rate, 8000);
        Ok(())
    }

    /// A new H263 (PT 34) stream resolves its clock rate to 90000 Hz.
    #[test]
    fn new_stream_clock_rate_h263() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 34); // PT 34 = H263 (video)
        let stream = RtpStream::new(key, &hdr, ts(0)?);
        assert_eq!(stream.clock_rate, 90000);
        Ok(())
    }

    /// A new stream on a dynamic PT falls back to the 8000 Hz default.
    #[test]
    fn new_stream_clock_rate_dynamic_defaults_to_8000() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(100, 0, 96); // PT 96 = dynamic
        let stream = RtpStream::new(key, &hdr, ts(0)?);
        // Dynamic types return None from clock_rate_from_pt; RtpStream::new
        // falls back to 8000 via unwrap_or(8000).
        assert_eq!(stream.clock_rate, 8000);
        Ok(())
    }

    /// The jitter calculation scales RTP timestamp deltas by the stream's
    /// own clock rate (90 kHz for H263).
    #[test]
    fn jitter_uses_correct_clock_rate() -> Result<(), TestError> {
        // Verify jitter calculation uses the stream's clock_rate.
        // With H263 (90000 Hz), 1 second = 90000 timestamp units.
        let key = make_key();
        let hdr = make_header(100, 0, 34); // H263
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);
        assert_eq!(stream.clock_rate, 90000);

        // Send a second packet: 1 second later in wall-clock, 90000 ts units later
        // (perfect timing for 90 kHz clock -> jitter stays low).
        let h = make_header(101, 90000, 34);
        stream.update(&h, ts(1)?, 1000);
        assert!(stream.jitter.is_finite());
        Ok(())
    }

    /// A 65535 → 0 sequence wrap registers no false packet loss.
    #[test]
    fn sequence_wraparound_no_false_loss() -> Result<(), TestError> {
        let key = make_key();
        let hdr = make_header(65534, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // seq 65535 (normal increment)
        let h = make_header(65535, 160, 0);
        stream.update(&h, ts(1)?, 160);
        assert_eq!(stream.lost_packets, 0);

        // seq 0 (wraparound)
        let h = make_header(0, 320, 0);
        stream.update(&h, ts(2)?, 160);
        assert_eq!(stream.lost_packets, 0);

        // seq 1 (normal after wrap)
        let h = make_header(1, 480, 0);
        stream.update(&h, ts(3)?, 160);
        assert_eq!(stream.lost_packets, 0);
        Ok(())
    }

    /// The lost-sequence log caps at 1000 entries with correct oldest-out
    /// eviction across successive gaps.
    #[test]
    fn lost_sequences_vecdeque_pop_front_over_1000() -> Result<(), TestError> {
        // Fill lost_sequences beyond the 1000-entry cap and verify
        // pop_front eviction works correctly (no panic, correct count).
        let key = make_key();
        let hdr = make_header(0, 0, 0);
        let mut stream = RtpStream::new(key, &hdr, ts(0)?);

        // Create a huge gap: jump from seq 0 to seq 2001 (gap of 2000).
        // The update loop caps recording at 1000 entries per gap.
        let h = make_header(2001, 2001 * 160, 0);
        stream.update(&h, ts(1)?, 160);

        assert_eq!(stream.lost_packets, 2000, "should detect 2000 lost packets");
        assert_eq!(
            stream.lost_sequences.len(),
            1000,
            "lost_sequences should be capped at 1000"
        );

        // The oldest entry should be seq 1 (first lost), and the deque should
        // contain the first 1000 lost seqs: 1..=1000
        assert_eq!(
            stream.lost_sequences.front().copied(),
            Some(1),
            "first entry should be seq 1"
        );
        assert_eq!(
            stream.lost_sequences.back().copied(),
            Some(1000),
            "last entry should be seq 1000"
        );

        // Now create another gap that forces pop_front evictions.
        // Jump from 2001 to 2502 (gap of 500). This should evict the
        // 500 oldest entries and push 500 new ones.
        let h = make_header(2502, 2502 * 160, 0);
        stream.update(&h, ts(2)?, 160);

        assert_eq!(stream.lost_packets, 2500, "total lost should be 2500");
        assert_eq!(
            stream.lost_sequences.len(),
            1000,
            "still capped at 1000 after second gap"
        );

        // After evicting 500 oldest (1..=500) and adding 500 new (2002..=2501),
        // the deque should now span 501..=1000 ++ 2002..=2501
        assert_eq!(
            stream.lost_sequences.front().copied(),
            Some(501),
            "oldest should now be seq 501"
        );
        assert_eq!(
            stream.lost_sequences.back().copied(),
            Some(2501),
            "newest should be seq 2501"
        );
        Ok(())
    }

    /// A raised retention keeps the whole loss region AND widens the burst/gap
    /// window with it.
    ///
    /// The window is the half that is easy to leave behind: raising only the
    /// log retains ten times the history and then analyzes the same tail of
    /// it, which reads to an operator exactly like the setting doing nothing.
    #[test]
    fn a_raised_retention_widens_both_the_log_and_the_burst_window() -> Result<(), TestError> {
        let mut stream = RtpStream::new(make_key(), &make_header(0, 0, 0), ts(0)?);
        // Set the field rather than the process-wide declaration: this asserts
        // what a stream DOES with its retention, and a test that moved the
        // global would move it for every other test in this binary too.
        stream.lost_seq_cap = 5000;
        assert_eq!(
            stream.burst_window_cap(),
            50_000,
            "the burst window must follow the retention, not a fixed 10 000"
        );

        // One gap of 2000. At the shipped retention exactly half of it would
        // survive; at 5000 all of it does.
        stream.update(&make_header(2001, 2001 * 160, 0), ts(1)?, 160);
        assert_eq!(stream.lost_packets, 2000);
        assert_eq!(
            stream.lost_sequences.len(),
            2000,
            "a retention of 5000 must keep all 2000 losses, not the shipped 1000"
        );
        assert_eq!(stream.lost_sequences.front().copied(), Some(1));
        assert_eq!(stream.lost_sequences.back().copied(), Some(2000));
        Ok(())
    }

    /// The burst window stops growing at one lap of the 16-bit sequence
    /// counter, past which a serial span repeats itself and the extra bitmap
    /// would be allocated for nothing.
    #[test]
    fn the_burst_window_stops_at_one_lap_of_the_sequence_counter() -> Result<(), TestError> {
        let mut stream = RtpStream::new(make_key(), &make_header(0, 0, 0), ts(0)?);
        stream.lost_seq_cap = 1_000_000;
        assert_eq!(stream.burst_window_cap(), BURST_WINDOW_SEQ_SPACE);
        Ok(())
    }

    /// A stream is born with the retention the process declared.
    ///
    /// Read through the accessor rather than the field so the wiring a
    /// `--cores` shard or the WASM entry point relies on — neither of which
    /// can be handed a value — is the thing asserted.
    #[test]
    fn a_new_stream_carries_the_declared_retention() -> Result<(), TestError> {
        let stream = RtpStream::new(make_key(), &make_header(0, 0, 0), ts(0)?);
        assert_eq!(stream.lost_seq_cap(), lost_seq_log_cap());
        Ok(())
    }

    /// A stream of ten packets, 20 ms and 160 timestamp units apart, and
    /// then one that is `missing` numbers and `silence` more timestamp units
    /// further on.
    fn after_a_gap(missing: u32, silence: u32, marker: bool) -> RtpStream {
        let t0 = chrono::Utc::now();
        let mut s = RtpStream::new(make_key(), &make_header(65_530, 0, 0), t0);
        let at = |n: u32| t0 + Duration::milliseconds(i64::from(n) * 20);
        for n in 1..10u32 {
            s.update(
                &make_header(65_530u16.wrapping_add(n as u16), n * 160, 0),
                at(n),
                160,
            );
        }
        let n = 10 + missing;
        let mut header = make_header(65_530u16.wrapping_add(n as u16), n * 160 + silence, 0);
        header.marker = marker;
        s.update(&header, at(n), 160);
        s
    }

    /// The numbers of a hold: what the PBX did not pass on is not lost, also
    /// when the hold was so long that the sequence numbers went round.
    #[test]
    fn packets_a_pbx_held_back_are_not_lost() {
        for missing in [101, 502, 3_000, 40_000, 70_000] {
            let mut s = after_a_gap(missing, 0, true);
            assert_eq!(s.lost_packets, 0, "{missing} held back");
            let told = &s.not_forwarded;
            assert_eq!(told.packets, u64::from(missing), "the count is told");
            assert_eq!(told.pauses.len(), 1, "and when: {told:?}");
            let length = f64::from(missing + 1) * 0.02;
            assert!(
                (told.pauses[0].seconds - length).abs() < 0.002,
                "{missing} held back, {length} s: {told:?}"
            );
            assert_eq!(s.ptime_ms(), 20.0, "{missing} held back: the packet time");

            // A loss burst right after the resume is a loss.
            let n = 10 + missing + 21;
            s.update(
                &make_header(65_530u16.wrapping_add(n as u16), n * 160, 0),
                s.last_seen + Duration::milliseconds(21 * 20),
                160,
            );
            assert_eq!(s.lost_packets, 20, "20 lost after {missing} held back");
        }
    }

    /// What looks like a hold in one thing and not in all is a loss.
    #[test]
    fn a_gap_without_every_sign_of_a_hold_is_a_loss() {
        for (missing, silence, marker, why) in [
            (502, 0, false, "an outage of ten seconds: no marker"),
            (100, 0, true, "so few that Asterisk may mark a real loss"),
            (502, 8_000, true, "the marker of speech after silence"),
        ] {
            let s = after_a_gap(missing, silence, marker);
            assert_eq!(s.lost_packets, u64::from(missing), "{why}");
            assert_eq!(s.not_forwarded, NotForwarded::default(), "{why}");
        }
    }

    /// A sender that marks every packet says nothing with the marker.
    #[test]
    fn a_sender_that_marks_every_packet_can_lose_packets() {
        let t0 = chrono::Utc::now();
        let marked = |seq: u16, ts: u32| {
            let mut header = make_header(seq, ts, 0);
            header.marker = true;
            header
        };
        let mut s = RtpStream::new(make_key(), &marked(1, 0), t0);
        s.update(&marked(2, 160), t0 + Duration::milliseconds(20), 160);
        s.update(
            &marked(505, 504 * 160),
            t0 + Duration::milliseconds(504 * 20),
            160,
        );
        assert_eq!(s.lost_packets, 502, "an outage of ten seconds");
    }

    /// The loss figure is lost over received-PLUS-lost, and an empty stream
    /// is 0%, not a division by zero.
    ///
    /// The fixture is 90 received and 10 lost because that is the pair the
    /// plausible wrong denominator gets wrong: `lost / received` reads 11.1%
    /// where the definition reads 10.0%. A 50/50 fixture cannot tell the two
    /// apart at all, and a 0-loss fixture cannot tell them apart either — so
    /// this is the arithmetic the callers downstream are actually pinned to.
    #[test]
    fn loss_percent_divides_by_received_plus_lost() -> Result<(), TestError> {
        let t0 = chrono::Utc::now();
        let mut s = RtpStream::new(make_key(), &make_header(0, 0, 0), t0);

        s.packet_count = 0;
        s.lost_packets = 0;
        assert_eq!(
            s.loss_percent(),
            0.0,
            "a stream that has seen nothing has lost nothing -- it must not \
             divide by zero and must not report NaN, which formats as 'NaN%' \
             in every consumer"
        );

        s.packet_count = 90;
        s.lost_packets = 10;
        assert!(
            (s.loss_percent() - 10.0).abs() < f64::EPSILON,
            "10 lost out of 100 sent is 10.0%, not 11.1% -- the denominator \
             is received plus lost, not received: got {}",
            s.loss_percent()
        );

        s.packet_count = 0;
        s.lost_packets = 7;
        assert!(
            (s.loss_percent() - 100.0).abs() < f64::EPSILON,
            "a stream where every packet was lost is 100%: got {}",
            s.loss_percent()
        );
        Ok(())
    }
}

/// The quality-interval period and the retention derived from it.
#[cfg(test)]
mod quality_interval_period_tests {
    use super::{
        DEFAULT_QUALITY_INTERVAL_SECS, PLAUSIBLE_QUALITY_INTERVAL_SECS, QUALITY_HISTORY_SPAN_SECS,
        quality_interval_cap,
    };

    type TestError = Box<dyn std::error::Error>;

    /// The shipped pair is unchanged: 720 entries of five seconds is an hour,
    /// which is what the constant used to say directly.
    #[test]
    fn the_shipped_interval_still_retains_an_hour() -> Result<(), TestError> {
        assert_eq!(quality_interval_cap(DEFAULT_QUALITY_INTERVAL_SECS), 720);
        assert_eq!(
            quality_interval_cap(DEFAULT_QUALITY_INTERVAL_SECS) as i64
                * DEFAULT_QUALITY_INTERVAL_SECS,
            QUALITY_HISTORY_SPAN_SECS
        );
        Ok(())
    }

    /// THE point of deriving it. A five-times finer interval against a fixed
    /// count of 720 would have bought resolution by throwing away
    /// fifty minutes of history, and nothing would have said so.
    #[test]
    fn a_finer_interval_keeps_the_span_rather_than_the_count() -> Result<(), TestError> {
        for secs in *PLAUSIBLE_QUALITY_INTERVAL_SECS.start()..=60 {
            let retained = quality_interval_cap(secs) as i64 * secs;
            assert!(
                retained >= QUALITY_HISTORY_SPAN_SECS,
                "an interval of {secs}s retains {retained}s, short of the \
                 {QUALITY_HISTORY_SPAN_SECS}s span every interval must cover"
            );
        }
        Ok(())
    }

    /// The other half: a coarser interval must not hoard entries it has no
    /// use for. An hour at one entry a minute is sixty entries, not 720.
    #[test]
    fn a_coarser_interval_needs_fewer_entries() -> Result<(), TestError> {
        assert_eq!(quality_interval_cap(60), 60);
        assert!(quality_interval_cap(60) < quality_interval_cap(5));
        Ok(())
    }

    /// A period that does not divide the span rounds UP, because rounding down
    /// is the silent shortening this whole derivation exists to prevent.
    #[test]
    fn an_interval_that_does_not_divide_the_span_rounds_up() -> Result<(), TestError> {
        let cap = quality_interval_cap(7);
        assert!(
            cap as i64 * 7 >= QUALITY_HISTORY_SPAN_SECS,
            "7s intervals retained {}s of an {QUALITY_HISTORY_SPAN_SECS}s span",
            cap as i64 * 7
        );
        assert!(
            (cap as i64 - 1) * 7 < QUALITY_HISTORY_SPAN_SECS,
            "and not one entry more than it needs"
        );
        Ok(())
    }

    /// Zero is division by zero and a negative is a period that never elapses.
    /// Neither is reachable through the operator surface, which refuses them
    /// earlier — but this function is what every stream constructor calls, and
    /// a panic here would take the capture down rather than the setting.
    #[test]
    fn a_nonsense_period_falls_back_instead_of_dividing_by_zero() -> Result<(), TestError> {
        for secs in [0, -1, i64::MIN] {
            let cap = quality_interval_cap(secs);
            assert_eq!(
                cap,
                quality_interval_cap(DEFAULT_QUALITY_INTERVAL_SECS),
                "a period of {secs}s must fall back to the shipped retention"
            );
        }
        Ok(())
    }

    /// A stream carries the process declaration, not a constant.
    ///
    /// Read-only: this asserts what a new stream picked up rather than moving
    /// the global, because the global is shared with every other test in this
    /// binary and a period set here would follow them.
    #[test]
    fn a_new_stream_carries_the_declared_period_and_its_retention() -> Result<(), TestError> {
        use super::{RtpStream, StreamKey, quality_interval_secs};
        use crate::rtp::parser::RtpHeader;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let addr = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port);
        let header = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: 1,
            payload_offset: 12,
        };
        let stream = RtpStream::new(
            StreamKey {
                ssrc: 1,
                src: addr(20000),
                dst: addr(30000),
                session: 0,
            },
            &header,
            chrono::Utc::now(),
        );
        assert_eq!(stream.quality_interval_secs, quality_interval_secs());
        assert_eq!(
            stream.quality_interval_cap,
            quality_interval_cap(quality_interval_secs()),
            "the retention must be DERIVED from the period the stream carries, \
             not read separately"
        );
        Ok(())
    }

    /// Owed, for a mutation that survived: hard-coding the retention to 720
    /// changed nothing, because the shipped period derives exactly 720.
    ///
    /// Every period below produces a DIFFERENT retention, so a constant of any
    /// value fails at least one of them.
    #[test]
    fn the_retention_a_stream_carries_is_derived_from_its_period() -> Result<(), TestError> {
        for (period, expected) in [(1, 3600), (5, 720), (10, 360), (60, 60), (300, 12)] {
            let stream = fixture_stream(period)?;
            assert_eq!(
                stream.quality_interval_cap, expected,
                "a {period}s period must retain {expected} snapshots to cover \
                 the {}s span",
                QUALITY_HISTORY_SPAN_SECS
            );
            assert_eq!(stream.quality_interval_secs, period);
        }
        Ok(())
    }

    /// Owed, same mutation, from the other side: the retention must actually
    /// BOUND the history at the derived number rather than merely be recorded
    /// on the stream.
    #[test]
    fn a_wider_period_evicts_at_its_own_retention() -> Result<(), TestError> {
        let period = 60;
        let cap = quality_interval_cap(period);
        let mut s = fixture_stream(period)?;
        for i in 1..=(cap + 5) {
            s.update(
                &super::tests::make_header(i as u16, i as u32 * 160, 0),
                super::tests::ts(i as i64 * period)?,
                160,
            );
        }
        assert_eq!(
            s.quality_intervals.len(),
            cap,
            "a 60s stream must cap at its own 60 snapshots, not at the 720 the \
             shipped period derives"
        );
        Ok(())
    }

    /// Owed, for the second surviving mutation: closing intervals on the
    /// DEFAULT period instead of the stream's changed nothing while every
    /// fixture used the default.
    ///
    /// One minute of packets at one a second. A stream on a 60-second period
    /// closes one interval; a stream that ignored its period and used the
    /// shipped five seconds closes eleven.
    #[test]
    fn a_stream_closes_intervals_on_its_own_period() -> Result<(), TestError> {
        let mut wide = fixture_stream(60)?;
        let mut narrow = fixture_stream(5)?;
        for i in 1..=60u16 {
            let header = super::tests::make_header(i, u32::from(i) * 160, 0);
            let at = super::tests::ts(i64::from(i))?;
            wide.update(&header, at, 160);
            narrow.update(&header, at, 160);
        }
        assert_eq!(
            wide.quality_intervals.len(),
            1,
            "sixty seconds at a sixty-second period is one closed interval"
        );
        assert!(
            narrow.quality_intervals.len() > wide.quality_intervals.len(),
            "the five-second stream must snapshot more often over the same \
             sixty seconds ({} vs {})",
            narrow.quality_intervals.len(),
            wide.quality_intervals.len()
        );
        Ok(())
    }

    /// Owed, same mutation: the period a stream was built with survives a
    /// later change to the process declaration.
    ///
    /// Read-only on the global, so it cannot follow other tests: it asserts
    /// that a stream built with an EXPLICIT period ignores the declaration
    /// entirely, which is the property that makes the three tests above
    /// independent of whatever else this binary has set.
    #[test]
    fn an_explicit_period_ignores_the_process_declaration() -> Result<(), TestError> {
        let declared = super::quality_interval_secs();
        let other = if declared == 300 { 60 } else { 300 };
        let stream = fixture_stream(other)?;
        assert_eq!(stream.quality_interval_secs, other);
        assert_ne!(
            stream.quality_interval_secs, declared,
            "the fixture must differ from the declaration or it proves nothing"
        );
        assert_eq!(stream.quality_interval_cap, quality_interval_cap(other));
        Ok(())
    }

    /// A PCMU stream on an explicit snapshot period.
    fn fixture_stream(period: i64) -> Result<super::RtpStream, TestError> {
        Ok(super::RtpStream::with_quality_period(
            super::tests::make_key(),
            &super::tests::make_header(0, 0, 0),
            super::tests::ts(0)?,
            period,
        ))
    }

    /// The permitted range refuses the two settings that break the derivation:
    /// a period of zero, which divides the span by nothing, and one so wide
    /// that the trend is the stream-level figure with extra steps.
    #[test]
    fn the_permitted_range_excludes_zero_and_the_absurd() -> Result<(), TestError> {
        assert!(!PLAUSIBLE_QUALITY_INTERVAL_SECS.contains(&0));
        assert!(!PLAUSIBLE_QUALITY_INTERVAL_SECS.contains(&-1));
        assert!(!PLAUSIBLE_QUALITY_INTERVAL_SECS.contains(&(QUALITY_HISTORY_SPAN_SECS + 1)));
        assert!(PLAUSIBLE_QUALITY_INTERVAL_SECS.contains(&DEFAULT_QUALITY_INTERVAL_SECS));
        Ok(())
    }

    /// The bound is a real bound: the widest permitted period still retains at
    /// least one entry, so no legal setting produces a history that can hold
    /// nothing.
    #[test]
    fn every_permitted_period_retains_at_least_one_entry() -> Result<(), TestError> {
        for secs in [
            *PLAUSIBLE_QUALITY_INTERVAL_SECS.start(),
            *PLAUSIBLE_QUALITY_INTERVAL_SECS.end(),
        ] {
            assert!(
                quality_interval_cap(secs) >= 1,
                "a period of {secs}s retained nothing"
            );
        }
        Ok(())
    }
}
