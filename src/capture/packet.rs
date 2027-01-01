// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Core packet type for sipnab.
//!
//! [`Packet`] represents a single captured network packet with metadata
//! including timestamp, raw bytes, capture/original lengths, source interface,
//! and link-layer type.

use chrono::{DateTime, Utc};
use std::net::IpAddr;
use std::sync::Arc;

/// What a HEP sender said about a datagram it delivered, beyond the addressing.
///
/// The HEP listener strips the wrapper before the packet reaches the parser, so
/// everything the wrapper said is gone unless it travels here. Two chunks
/// matter downstream and both used to be dropped on the floor:
///
/// - the capture protocol, which is how rtpengine's mirrored `ng` control
///   plane announces itself (`0x3d`), and
/// - the correlation id, which is the ONLY thing naming the call on an `ng`
///   REPLY — a reply body carries no `call-id` at all.
///
/// Without them a relay could mirror its control plane straight at sipnab and
/// sipnab would decode none of it, while the documentation said the method
/// worked.
#[derive(Debug, Clone)]
pub struct HepOrigin {
    /// HEP capture protocol byte, verbatim.
    pub protocol: u8,
    /// HEP correlation id, when the sender set one.
    pub correlation_id: Option<String>,
    /// The UDP destination port the wrapper was SNIFFED on, when `--hep-parse`
    /// unwrapped it off the wire; `None` when a `--hep-listen` socket the
    /// operator bound delivered it.
    ///
    /// The two are believed differently. A delivered datagram reached a
    /// socket `--hep-allow` and `--hep-auth` can guard; a sniffed one was on
    /// its way to somebody else, and rtpengine `ng` inside it is believed only
    /// on the HEP mirror port (`crate::rtpengine::HEP_MIRROR_PORTS`).
    pub sniffed_on_port: Option<u16>,
    /// The `--hep-listen` socket received a JSON event datagram here, not a
    /// HEP packet: an OpenSIPS `E_SIPNAB_TH_MAP` event, whose body starts
    /// with `{` where a HEP v3 packet starts with `HEP3`. Only the listener
    /// sets it, and only for a sender listed in `--hep-allow`.
    pub json_event: bool,
    /// The HEP capture id the sender stamped, when it stamped one.
    ///
    /// rtpengine stamps its `homer-id`, so on its `ng` copies this names the
    /// engine that sent the copy, which is the engine the request reached.
    pub capture_id: Option<u32>,
}

/// What a stored vCon container said about one message rebuilt from it.
///
/// A vCon names each message's transport in words (`UDP`, `TLS`, `WSS`), not
/// as an IP protocol number, and TLS, WS and WSS have no IP protocol number
/// of their own. The name is carried as the transport it names, so the
/// rebuilt message reports what the container stored rather than what a
/// number could be made to mean. Its presence is also what marks the packet
/// as rebuilt from a vCon rather than captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VconOrigin {
    /// The transport the container stored for this message.
    pub transport: crate::net::TransportProto,
}

/// Pre-parsed addressing metadata for packets that arrive from a source
/// which already knows the inner addresses (e.g. a HEP listener that
/// reads `src_addr` / `dst_addr` from HEP chunks). When present, the
/// parser short-circuits the link/IP/transport header walk and produces
/// a parsed packet directly from this metadata plus the payload bytes.
#[derive(Debug, Clone)]
pub struct PreParsed {
    /// Source IP address.
    pub src_addr: IpAddr,
    /// Destination IP address.
    pub dst_addr: IpAddr,
    /// Source transport port.
    pub src_port: u16,
    /// Destination transport port.
    pub dst_port: u16,
    /// IANA IP protocol number (17 = UDP, 6 = TCP, 132 = SCTP), as the source
    /// stated it. From a HEP sender it may also be 22 or 50, the numbers
    /// OpenSIPS and Kamailio use to name a decrypted TLS or WebSocket message.
    /// The parser honors those, and reads the top Via to tell WS and WSS
    /// apart, only when `hep` is set.
    pub ip_protocol: u8,
    /// What the HEP wrapper said, when this packet came through a HEP source.
    ///
    /// `None` for every other pre-parsed source (uprobe reads, synthetic test
    /// packets), which is the honest value: nothing wrapped them.
    pub hep: Option<HepOrigin>,
    /// What the vCon said, when this packet was rebuilt from a stored vCon
    /// container (`-I` reading a `*.vcon.json`). `None` for every other
    /// source.
    pub vcon: Option<VconOrigin>,
}

/// Where in its source a packet was read from.
///
/// Half of a provenance pointer. The other half is [`Packet::interface`],
/// which names the source — together they identify one frame, and
/// [`Packet::frame_ref`] pairs them.
///
/// # Why the ordinal is per source, not per run
///
/// A frame's identity is the file it lives in plus its position in that file.
/// Counting across the whole run instead would give the same bytes a different
/// name depending on how the run was invoked: frame 40 of `b.pcap` would be
/// "packet 4,212" when `a.pcap` was read first and "packet 40" when it was
/// read alone. A pointer that changes with the command line cannot be compared
/// between two runs, which is the one thing a provenance pointer is for.
///
/// `read_opened_inner` keeps this counter separately from the run-global one
/// it already threads through for `--count` and the summary line, because
/// those two answer different questions and only one of them resets per file.
#[derive(Debug, Clone, Copy)]
pub struct FrameOrigin {
    /// 0-based position of this frame within its source.
    pub ordinal: u64,
    /// Digest of the frame's bytes as they were read, when one was computed.
    ///
    /// This is what lets a resolver tell "here is your frame" apart from "the
    /// capture changed under you". Following a pointer to the WRONG frame is
    /// worse than not following it at all — it manufactures confidence, the
    /// same way the pcapng writer naming the wrong input file did — so a
    /// resolver holding a digest that does not match must refuse rather than
    /// return bytes.
    ///
    /// `None` when the run did not compute one. A resolver must then say the
    /// frame is UNVERIFIED rather than implying it checked.
    pub digest: Option<u64>,
    /// Whether this frame's source can be READ AGAIN, so a digest is worth
    /// computing for it.
    ///
    /// A digest exists to tell "here is your frame" apart from "the capture
    /// changed under you", which is a question only a re-readable source can be
    /// asked. A capture file can be reopened; a device or a HEP listener cannot,
    /// and a pointer into one names bytes that are simply gone.
    ///
    /// This carries the READER's answer to the retention site, because that is
    /// the only place that knows it. It used to be implicit in whether the
    /// reader had already stamped `digest`: the file readers hashed as they
    /// read and the live counter left `None`. Moving the hash to retention
    /// erased that distinction and started stamping live frames, which changed
    /// a rendered pointer from `eth9#0` to `eth9#0@<hash>` and was caught by
    /// `a_live_captured_stream_has_a_resolvable_first_frame`. The distinction
    /// is now written down instead of inferred.
    pub verifiable: bool,
}

// `verifiable` is deliberately NOT part of any of these.
//
// It describes the SOURCE -- whether those bytes can be read again -- and a
// pointer's text form has no room to say so: `eth9#0` and `capture.pcap#0`
// carry an ordinal and an optional digest and nothing else. So a pointer
// parsed back from text cannot know it, and deriving equality over it made a
// round-trip compare unequal to itself, which
// `a_live_captured_stream_has_a_resolvable_first_frame` caught immediately.
//
// Two pointers naming the same frame of the same source with the same digest
// ARE the same pointer, whichever reader happened to mint one of them.
impl PartialEq for FrameOrigin {
    fn eq(&self, other: &Self) -> bool {
        self.ordinal == other.ordinal && self.digest == other.digest
    }
}

impl Eq for FrameOrigin {}

impl PartialOrd for FrameOrigin {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FrameOrigin {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.ordinal, self.digest).cmp(&(other.ordinal, other.digest))
    }
}

/// One capture source's own frame counter.
///
/// The offline readers numbered their frames all along; the live and HEP
/// readers stamped only a source NAME, and [`Packet::frame_ref`] requires both
/// halves. So every dialog and every stream built from those two sources
/// reported no opening frame at all, and a mixed live-plus-HEP run — the whole
/// point of `docs/design/simultaneous-capture-sources.md` — could not say
/// which packet any fact came from. This is that counter, spelled once so a
/// third reader cannot invent a different rule.
///
/// **One instance per SOURCE, never per run.** A frame's identity is its
/// source plus its position within that source, so two sources sharing a
/// counter would hand each of them a sequence full of holes — a pointer naming
/// a position no reader of that source can find, which is worse than no
/// pointer because it looks like one. [`FrameOrigin`]'s own docs make the same
/// argument for capture files.
///
/// # Why no digest
///
/// [`FrameOrigin::digest`] exists so a resolver can prove it found the same
/// bytes a second time. A live frame and a HEP datagram are gone the instant
/// they are read: there is no capture to seek back into, so a digest here
/// would attest to bytes nobody can re-read. [`FrameRef::uprobe`] refuses one
/// for exactly this reason. It would not be free either — hashing in a serial
/// read stage cost 39% of two-core throughput when `--cores` did it, which is
/// why `--cores` leaves it to the workers.
#[derive(Debug, Default, Clone)]
pub struct FrameCounter {
    /// Position the next frame from this source will be given, 0-based to
    /// match every other reader.
    next: u64,
}

impl FrameCounter {
    /// A counter for a source whose first frame has not been read yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Position of the next frame from this source, and advance.
    ///
    /// Saturating rather than wrapping. At 10 Mpps a `u64` takes ~58,000 years
    /// to overflow, so this cannot happen in practice — but wrapping to 0
    /// would silently mint a SECOND frame 0 for the same source, which is the
    /// one outcome a provenance pointer must never produce. Repeating the last
    /// ordinal instead is visible in the output as a stuck number.
    pub fn next_origin(&mut self) -> FrameOrigin {
        let ordinal = self.next;
        self.next = self.next.saturating_add(1);
        FrameOrigin {
            ordinal,
            digest: None,
            // A device cannot be rewound. The ordinal still names the frame
            // within the run; nothing can verify it afterwards, and claiming
            // otherwise would render a pointer that looks checkable.
            verifiable: false,
        }
    }
}

/// Where `needle` sits inside `hay`, when exactly one place does.
///
/// One place, or none at all. A second match makes the anchor ambiguous, and an
/// ambiguous byte range is the manufactured confidence this mechanism exists to
/// prevent: a reader quoting `frame[start..end]` would be quoting bytes chosen
/// by a coin toss.
///
/// Lives here rather than beside either caller, because two of them now want
/// this rule -- anchoring a transport payload inside its frame, and narrowing a
/// lint finding's pointer to the text it observed -- and two copies of one rule
/// agree today and drift silently.
#[must_use]
pub fn unique_offset(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let mut hits = memchr::memmem::find_iter(hay, needle);
    let first = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    Some(first)
}

/// FNV-1a over a frame's bytes.
///
/// Deliberately not `DefaultHasher`: its output is explicitly not guaranteed
/// stable across Rust releases, and a digest that changes when the toolchain
/// changes would make every stored pointer unverifiable after an upgrade —
/// silently, and in the direction that refuses valid frames. FNV-1a is fixed
/// by its specification, so a digest written today still means the same thing
/// to a build from next year.
///
/// Not cryptographic, and does not need to be. It answers "did these bytes
/// change", not "did someone change these bytes on purpose".
#[must_use]
pub fn frame_digest(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(FNV_START, |digest, byte| fnv_step(digest, *byte))
}

/// The value FNV-1a starts from.
const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a: `digest` with one more byte taken in.
#[inline(always)]
fn fnv_step(digest: u64, byte: u8) -> u64 {
    (digest ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
}

/// [`frame_digest`] of four frames at once.
///
/// Each step of FNV-1a waits for the one before it, so one frame leaves the
/// processor mostly idle. Four frames do not wait for each other: together
/// they take about as long as the longest of them alone.
#[cfg(feature = "native")]
fn four_frame_digests(frames: [&[u8]; 4]) -> [u64; 4] {
    let shortest = frames.iter().map(|f| f.len()).min().unwrap_or_default();
    let mut digests = [FNV_START; 4];
    let ([a, b, c, d], tails) = {
        let halves = frames.map(|f| f.split_at(shortest));
        (halves.map(|h| h.0), halves.map(|h| h.1))
    };
    for (((a, b), c), d) in a.iter().zip(b).zip(c).zip(d) {
        digests = [
            fnv_step(digests[0], *a),
            fnv_step(digests[1], *b),
            fnv_step(digests[2], *c),
            fnv_step(digests[3], *d),
        ];
    }
    for (digest, tail) in digests.iter_mut().zip(tails) {
        *digest = tail.iter().fold(*digest, |h, byte| fnv_step(h, *byte));
    }
    digests
}

/// Compute the digest of every packet in a group that is likely to need one,
/// four at a time.
///
/// Those are the frames that end with a line feed, as a SIP message does: a
/// call keeps a pointer to each of its messages, and nothing keeps one to most
/// other frames. The last byte is only a guess. A frame it misses gets its
/// digest where a pointer to it is kept, with the same value.
#[cfg(feature = "native")]
pub(crate) fn digest_text_frames<'a>(packets: impl Iterator<Item = &'a mut Packet>) {
    let mut group = smallvec::SmallVec::<[(&[u8], &mut Option<u64>); 4]>::new();
    for packet in packets {
        let Some(origin) = packet.origin.as_mut() else {
            continue;
        };
        if !origin.verifiable || origin.digest.is_some() || packet.data.last() != Some(&b'\n') {
            continue;
        }
        group.push((&packet.data, &mut origin.digest));
        if let [a, b, c, d] = &mut group[..] {
            let digests = four_frame_digests([a.0, b.0, c.0, d.0]);
            for ((_, digest), computed) in group.drain(..).zip(digests) {
                *digest = Some(computed);
            }
        }
    }
    for (frame, digest) in group {
        *digest = Some(frame_digest(frame));
    }
}

/// A frame pointer's two halves, both `Copy`, carried through the pipeline
/// without touching a refcount.
///
/// [`FrameRef`] owns an `Arc<str>` for its source, so building one costs an
/// atomic increment and dropping it costs a decrement. `parse_packet` used to
/// build a `FrameRef` for EVERY packet — a profile put ~40% of the packet
/// path in outlined atomics, and `parse_packet`'s share of them was the second
/// largest driver — while only the frames that end up keeping a pointer need
/// one. On a carrier capture that is roughly 35,000 of 535,000.
///
/// The source here is `&'static str` rather than `Arc<str>` precisely so this
/// is `Copy`: it is interned once per capture source by [`intern_source`], and
/// a pointer is only materialized as a `FrameRef` at the two sites that
/// actually retain one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLocator {
    /// The interned source name — a capture file path, device, or listener.
    pub source: &'static str,
    /// Where in that source the frame sat.
    pub origin: FrameOrigin,
}

impl FrameLocator {
    /// Materialize the owned pointer. Pays one refcount, at the point a fact
    /// actually keeps the pointer rather than once per packet.
    #[must_use]
    pub fn to_frame_ref(self) -> FrameRef {
        FrameRef {
            source: source_arc(self.source),
            origin: self.origin,
            kind: FrameSource::from_source_name(self.source),
            // A pointer minted for a frame means the WHOLE frame.
            bytes: None,
        }
    }
}

thread_local! {
    /// Last `(Arc source, interned)` pair this thread saw, and the owned `Arc`
    /// it hands back out.
    ///
    /// One entry is enough because the source changes once per capture FILE,
    /// not per packet — a whole file's frames hit the same entry. The hit test
    /// is `Arc::ptr_eq`, a pointer comparison, so the common path costs no
    /// allocation, no hash, and no atomic.
    static SOURCE_MEMO: std::cell::RefCell<Option<(Arc<str>, &'static str)>> =
        const { std::cell::RefCell::new(None) };
    static ARC_MEMO: std::cell::RefCell<Option<(&'static str, Arc<str>)>> =
        const { std::cell::RefCell::new(None) };
}

/// The default for `[limits] max_capture_sources` / `--max-capture-sources`:
/// the most distinct capture sources the process remembers by name.
///
/// Each distinct name is leaked once, which is what lets a frame pointer be
/// `Copy`. The names are a capture file's path, a device, a HEP sender
/// (`capture_id@address`, and the roster tracks at most `max_tracked_peers` of
/// those) or a uprobe's `comm/pid`, so a real run holds a handful to a few
/// thousand. The cap is what keeps "one per distinct source" a bound when the
/// sources themselves are unbounded, a long run of short-lived processes under
/// uprobe capture for one. Past it, a packet from a NEW source carries no frame
/// pointer, and that is counted; nothing more is leaked.
pub const DEFAULT_MAX_CAPTURE_SOURCES: usize = 65_536;

/// Every distinct source name, interned once for the life of the process.
#[derive(Debug)]
pub(crate) struct SourceInterner {
    /// The most names this interns.
    cap: usize,
    /// The names interned so far.
    names: std::collections::HashSet<&'static str>,
    /// New names refused because the table was full.
    refused: u64,
}

impl SourceInterner {
    /// An interner that holds at most `cap` names.
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            names: std::collections::HashSet::new(),
            refused: 0,
        }
    }

    /// The interned copy of `name`: the one already held, or a new one while
    /// there is room. `None`, counted, once the table is full.
    pub(crate) fn intern(&mut self, name: &str) -> Option<&'static str> {
        let got = self.lookup_or_insert(name);
        if got.is_none() {
            self.refused += 1;
        }
        got
    }

    /// As [`Self::intern`], without counting a refusal: `None` when the table
    /// is full and `name` is new.
    pub(crate) fn lookup_or_insert(&mut self, name: &str) -> Option<&'static str> {
        if let Some(held) = self.names.get(name) {
            return Some(*held);
        }
        if self.names.len() >= self.cap {
            return None;
        }
        let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
        self.names.insert(leaked);
        Some(leaked)
    }

    /// How many names are interned.
    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }

    /// How many new names were refused because the table was full.
    pub(crate) fn refused(&self) -> u64 {
        self.refused
    }
    /// Change the cap. Names already held stay; the cap decides only what
    /// may be added from now on.
    pub(crate) fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
    }

    /// The cap.
    pub(crate) fn cap(&self) -> usize {
        self.cap
    }

    /// The warning to log for the `intern` that answered `got`: one, on the
    /// table's FIRST refusal. Every later refusal is only counted, so a flood
    /// of new sources does not become a flood of log lines.
    pub(crate) fn refusal_warning(&self, got: Option<&'static str>) -> Option<String> {
        (got.is_none() && self.refused == 1).then(|| {
            format!(
                "max_capture_sources ({}) reached: packets from new capture \
                 sources now carry no frame pointer (counted in \
                 sipnab_capture_sources_refused_total)",
                self.cap
            )
        })
    }
}

/// The capture-source table's counts, for `/metrics`, `runtime_stats` and
/// `capture_health`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureSourceCounts {
    /// Distinct capture sources held.
    pub held: u64,
    /// The most it holds (`max_capture_sources`).
    pub limit: u64,
    /// New sources refused because it was full.
    pub refused: u64,
}

/// Apply `max_capture_sources` to the process's table. Called once at
/// startup, before any capture begins.
pub fn set_max_capture_sources(limit: usize) {
    source_table().lock().set_cap(limit);
}

/// The process's capture-source counts.
#[must_use]
pub fn capture_source_counts() -> CaptureSourceCounts {
    let table = source_table().lock();
    CaptureSourceCounts {
        held: table.len() as u64,
        limit: table.cap() as u64,
        refused: table.refused(),
    }
}

/// The process's source table.
fn source_table() -> &'static parking_lot::Mutex<SourceInterner> {
    static TABLE: std::sync::OnceLock<parking_lot::Mutex<SourceInterner>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| parking_lot::Mutex::new(SourceInterner::new(DEFAULT_MAX_CAPTURE_SOURCES)))
}

/// Intern a capture source so it can be carried as `Copy`.
///
/// One leaked `str` per distinct source NAME for the process lifetime, capped
/// at [`DEFAULT_MAX_CAPTURE_SOURCES`]. The name is the key, not the `Arc`: the HEP
/// listener and the uprobe readers build a fresh source `Arc` for every packet,
/// so the pointer says nothing about whether the name is new. Memory stays
/// flat under HEP, however many packets one source sends.
///
/// The common path takes no lock: a per-thread memo answers when the source is
/// the same `Arc` as last time (a pointer comparison) or the same text (a
/// short compare). Only a source this thread did not see last takes the table.
///
/// `None` once the table is full and this is a new name; the packet then
/// carries no frame pointer, which is honest, rather than leaking.
#[must_use]
pub fn intern_source(source: &Arc<str>) -> Option<&'static str> {
    SOURCE_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if let Some((cached, interned)) = m.as_ref()
            && (Arc::ptr_eq(cached, source) || **cached == **source)
        {
            return Some(*interned);
        }
        let interned = {
            let mut table = source_table().lock();
            let got = table.intern(source);
            if let Some(warning) = table.refusal_warning(got) {
                tracing::warn!("{warning}");
            }
            got
        }?;
        *m = Some((Arc::clone(source), interned));
        Some(interned)
    })
}

/// The owned `Arc<str>` for an interned source, memoized per thread.
fn source_arc(source: &'static str) -> Arc<str> {
    ARC_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if let Some((cached, arc)) = m.as_ref()
            && std::ptr::eq(*cached, source)
        {
            return Arc::clone(arc);
        }
        let arc: Arc<str> = Arc::from(source);
        *m = Some((source, Arc::clone(&arc)));
        arc
    })
}

/// The name of the source a packet came from, carried on every packet.
///
/// A reader stamps the SAME name on every packet of a file or a socket, and
/// the packet is dropped on another thread. Carried as an `Arc<str>`, that is
/// one atomic increment on the reader and one decrement on the consumer per
/// packet, all on ONE counter that the reader and every worker share, so the
/// cache line moves between cores on every packet. Profiled on main at
/// 86a902663 over the carrier corpus, it was 9.4% of all samples at
/// `--cores 1` and 6.5% at `--cores 4`, half of it on the reader, which is the
/// serial stage of a parallel run.
///
/// So a reader names its source once with [`SourceName::interned`], and the
/// per-packet clone is a copy of a `&'static str`: no refcount, no
/// allocation. The table is the one [`FrameLocator`] already uses, so the names
/// it holds and its cap do not change.
///
/// A source that is not interned is carried as a shared `Arc<str>`, which is
/// what every packet carried before. That form is for the sources that build
/// their name per packet (a HEP sender, a uprobe's process) and for a name
/// the full table refused; interning those per packet would take the table's
/// lock per packet.
#[derive(Clone)]
pub struct SourceName(SourceRepr);

/// The two ways a [`SourceName`] holds its text.
#[derive(Clone)]
enum SourceRepr {
    /// Held in the process's source table; cloning copies a pointer.
    Interned(&'static str),
    /// Not interned; cloning is a refcount increment.
    Shared(Arc<str>),
}

impl SourceName {
    /// The name for a source that stamps it on a whole stream of packets: a
    /// capture file, a device, a socket. Interned once, so every per-packet
    /// clone is free; carried shared instead when the table is full.
    ///
    /// A full table is not counted as a refusal here. The frame pointer
    /// asks the table again for each packet, as it always did, and that is
    /// where a refusal is counted and logged, so the counts stay what they
    /// were.
    #[must_use]
    pub fn interned(name: &str) -> Self {
        Self::interned_in(&mut source_table().lock(), name)
    }

    /// [`Self::interned`] against a given table.
    pub(crate) fn interned_in(table: &mut SourceInterner, name: &str) -> Self {
        match table.lookup_or_insert(name) {
            Some(held) => Self(SourceRepr::Interned(held)),
            None => Self(SourceRepr::Shared(Arc::from(name))),
        }
    }

    /// The name's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            SourceRepr::Interned(s) => s,
            SourceRepr::Shared(s) => s,
        }
    }

    /// Whether this name is held in the process's source table, so that
    /// cloning it touches no refcount.
    #[must_use]
    pub fn is_interned(&self) -> bool {
        matches!(self.0, SourceRepr::Interned(_))
    }

    /// The interned form a [`FrameLocator`] carries: this name itself when it
    /// is interned, otherwise the table's answer for its text, which counts a
    /// refusal when the table is full (see [`intern_source`]).
    #[must_use]
    pub fn locator_source(&self) -> Option<&'static str> {
        match &self.0 {
            SourceRepr::Interned(s) => Some(s),
            SourceRepr::Shared(s) => intern_source(s),
        }
    }

    /// The name as an owned `Arc<str>`, for a pointer that is kept.
    #[must_use]
    pub fn to_arc(&self) -> Arc<str> {
        match &self.0 {
            SourceRepr::Interned(s) => source_arc(s),
            SourceRepr::Shared(s) => Arc::clone(s),
        }
    }
}

impl std::ops::Deref for SourceName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for SourceName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::borrow::Borrow<str> for SourceName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Equal when the text is equal, whichever way each side holds it.
impl PartialEq for SourceName {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for SourceName {}

impl PartialEq<str> for SourceName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for SourceName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl std::hash::Hash for SourceName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

/// The text alone, as `Arc<str>` printed it, so a `{:?}` of a packet reads as
/// it did.
impl std::fmt::Debug for SourceName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl std::fmt::Display for SourceName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Arc<str>> for SourceName {
    fn from(name: Arc<str>) -> Self {
        Self(SourceRepr::Shared(name))
    }
}

impl From<&Arc<str>> for SourceName {
    fn from(name: &Arc<str>) -> Self {
        Self(SourceRepr::Shared(Arc::clone(name)))
    }
}

impl From<String> for SourceName {
    fn from(name: String) -> Self {
        Self(SourceRepr::Shared(Arc::from(name)))
    }
}

impl From<&str> for SourceName {
    fn from(name: &str) -> Self {
        Self(SourceRepr::Shared(Arc::from(name)))
    }
}

/// What kind of thing a pointer's source names.
///
/// The distinction exists because one of these has no bytes behind it, ever.
/// Everything sipnab captured off a wire — a file, a device, a HEP listener —
/// at least *had* a frame, so a resolver can talk about finding it, missing it,
/// or finding it changed. Plaintext lifted out of a process's TLS library never
/// was a frame: there is no ordinal on any wire, no byte offset in any capture,
/// and nothing a resolver could seek to even in principle.
///
/// Keeping that in the type rather than in a naming convention is deliberate.
/// A resolver that guessed from the source string would report a missing FILE
/// for these, which reads as "your capture moved" — a confident wrong answer
/// about evidence, which is the failure this whole pointer system exists to
/// prevent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameSource {
    /// Bytes that existed on a wire and were captured.
    Wire,
    /// Plaintext read out of a process's TLS library by a uprobe. Never a frame.
    Uprobe {
        /// The process's command name, as the kernel reports it.
        comm: Arc<str>,
        /// The process it was read from.
        pid: u32,
    },
}

impl FrameSource {
    /// Recover the kind from a source name.
    ///
    /// One rule, in one place, used both when a pointer is MINTED from a
    /// capture source and when one is read back from text. Two functions here
    /// would be two chances to disagree about the same string, and the
    /// disagreement would be silent.
    ///
    /// `uprobe:<comm>/<pid>` is minted only by
    /// [`FrameRef::uprobe`] and by the uprobe capture path; anything that does
    /// not parse as that exact shape is a wire source, including a path that
    /// merely starts with the word. The pid must be there and must be a number.
    ///
    /// Misclassifying in the unlikely direction — a capture file genuinely
    /// named `uprobe:x/1` — costs a refusal to resolve, not a fabricated
    /// answer, which is the safe way round.
    #[must_use]
    pub fn from_source_name(source: &str) -> Self {
        let Some(rest) = source.strip_prefix("uprobe:") else {
            return Self::Wire;
        };
        let Some((comm, pid)) = rest.rsplit_once('/') else {
            return Self::Wire;
        };
        match pid.parse::<u32>() {
            Ok(pid) if !comm.is_empty() => Self::Uprobe {
                comm: Arc::from(comm),
                pid,
            },
            _ => Self::Wire,
        }
    }
}

/// A resolvable pointer to the bytes a fact came from.
///
/// Produced by [`Packet::frame_ref`]. Rendered as `<source>#<ordinal>`, which
/// is the form that appears in output and the form a resolver accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRef {
    /// The source the frame was read from — a capture file path for replay,
    /// a device name for live capture, a listener address for HEP.
    pub source: Arc<str>,
    /// Where in that source it sat.
    pub origin: FrameOrigin,
    /// Whether there was ever a frame behind this pointer.
    ///
    /// Not derived from `source`: see [`FrameSource`].
    pub kind: FrameSource,
    /// Bytes WITHIN the frame this pointer means, when it means some of them.
    ///
    /// A lint finding cites a message; the malformed thing is usually one
    /// header, and a reader handed a whole INVITE still has to go and find it.
    /// This is what turns "this message is wrong" into "these bytes are
    /// wrong", and it became possible when the parser started recording a span
    /// per header.
    ///
    /// `None` means the WHOLE frame, which is what every pointer minted before
    /// this meant and still means. A range is never invented for a pointer
    /// that did not carry one: narrowing a citation on a guess would answer a
    /// different question than the one asked, confidently.
    pub bytes: Option<std::ops::Range<u32>>,
}

impl FrameRef {
    /// Mint a pointer for plaintext read out of a process, which never was a
    /// frame on any wire.
    ///
    /// `ordinal` counts reads observed from that process, so the pointer still
    /// says *which* message it means. It is honest about position without
    /// implying a position in a capture.
    #[must_use]
    pub fn uprobe(comm: &str, pid: u32, ordinal: u64) -> Self {
        Self {
            source: Arc::from(format!("uprobe:{comm}/{pid}").as_str()),
            origin: FrameOrigin {
                ordinal,
                // No digest, and none is possible: a digest exists so a
                // Read out of a process, never a frame on a wire. There is
                // nothing to re-read, so there is nothing a digest could check.
                verifiable: false,
                // resolver can prove it found the same bytes again, and these
                // bytes cannot be read a second time.
                digest: None,
            },
            kind: FrameSource::Uprobe {
                comm: Arc::from(comm),
                pid,
            },
            // Plaintext read out of a process; the read is the unit, and a
            // byte range within it would name an offset into a buffer no
            // reader can fetch.
            bytes: None,
        }
    }

    /// What kind of source this pointer names.
    #[must_use]
    pub fn source_kind(&self) -> &FrameSource {
        &self.kind
    }
}

impl std::fmt::Display for FrameRef {
    /// `<source>#<ordinal>` — plus `@<digest>` when the reader recorded one.
    ///
    /// The digest has to survive being written down. A pointer is only useful
    /// once it leaves the process, and the moment it is a string in a JSON
    /// document the in-memory `u64` is gone; without it in the text, following
    /// the pointer later can return bytes but can never tell you the capture
    /// was rotated or truncated first. That is the confident-wrong-answer this
    /// feature exists to prevent, so the verifiable form is the default one.
    ///
    /// The short form stays legal on input, because `capture.pcap#4212` is
    /// what a human types. It resolves UNVERIFIED and says so.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}#{}", self.source, self.origin.ordinal)?;
        if let Some(d) = self.origin.digest {
            write!(f, "@{d:016x}")?;
        }
        // After the digest, so the frame's identity reads first and the range
        // narrows it. `+` rather than another `@`: the tail after the last `#`
        // belongs to this format, but keeping the two suffixes distinct means
        // a reader never has to count separators to know which is which.
        if let Some(range) = &self.bytes {
            write!(f, "+{}-{}", range.start, range.end)?;
        }
        Ok(())
    }
}

/// A captured network packet with metadata.
///
/// Carries the raw bytes from the link layer along with timing and source
/// information needed for downstream parsing and output. When `pre_parsed`
/// is `Some`, `data` is the inner transport-layer payload only and the
/// parser should not attempt to walk link/IP/transport headers.
#[derive(Debug, Clone)]
pub struct Packet {
    /// When the packet was captured (UTC).
    pub timestamp: DateTime<Utc>,
    /// Raw packet bytes (refcounted; payload slices view this buffer).
    /// Starts at the link layer when `pre_parsed` is `None`; is the
    /// transport-layer payload only when `pre_parsed` is `Some`.
    pub data: bytes::Bytes,
    /// Number of bytes actually captured (may be less than `origlen`).
    pub caplen: usize,
    /// Original length of the packet on the wire.
    pub origlen: usize,
    /// Where this packet came from: the capture device for live capture, the
    /// capture FILE for replay, the listener address for HEP. `None` only for
    /// sources that genuinely have no identity (synthetic packets).
    ///
    /// This is what the pcapng writer turns into an Interface Description
    /// Block, so it is the export's claim about the packet's origin — see
    /// [`crate::capture::writer::PcapWriter::write`].
    ///
    /// A [`SourceName`] rather than a `String` because the value is CONSTANT
    /// for the whole of a source and is stamped on every packet: an owned
    /// `String` would be one allocation per packet of the same bytes, and an
    /// `Arc<str>` one refcount per packet on a counter every thread shares. A
    /// reader names its source once with [`SourceName::interned`] and the
    /// per-packet stamp is a pointer copy; construct with
    /// [`Packet::with_source`] to reuse the handle.
    pub interface: Option<SourceName>,
    /// Pcap link-layer header type (e.g., `1` for `DLT_EN10MB`). Ignored
    /// when `pre_parsed` is `Some`.
    pub link_type: i32,
    /// Pre-parsed addressing metadata when the packet's source already
    /// knows the inner addresses (e.g. HEP listener). When `Some`, the
    /// parser uses this directly and `data` is the transport payload.
    pub pre_parsed: Option<PreParsed>,
    /// Where in [`Packet::interface`] this frame sat.
    ///
    /// `None` for sources that cannot number their frames, and for synthetic
    /// packets that were never read from anything. A `None` here is not a
    /// gap to be filled in later by a downstream guess: a fact built from a
    /// packet with no origin has no provenance, and must say so rather than
    /// borrow the previous packet's.
    pub origin: Option<FrameOrigin>,
}

impl Packet {
    /// This packet's provenance pointer, when it has one.
    ///
    /// Requires BOTH halves. A source with no ordinal cannot name a frame, and
    /// an ordinal with no source does not say which file it counts within — so
    /// either alone is unresolvable, and returning it would be the fabrication
    /// this whole mechanism exists to prevent.
    /// The digest is computed HERE when the source supports one and the reader
    /// did not already record it.
    ///
    /// This is not the accessor inventing provenance, which
    /// `a_frame_ref_needs_both_halves_or_it_is_not_offered` rightly forbids:
    /// `verifiable` is the READER's statement that these bytes can be read
    /// again, and a packet that does not carry it gets no digest here either.
    /// What changed is only WHEN a verifiable frame is hashed. Hashing every
    /// frame as it was read spent ~93% of the work on pointers nobody keeps and
    /// cost 29% of two-core throughput; this method is called when something
    /// wants an OWNED pointer, which is already the decision to retain one.
    pub fn frame_ref(&self) -> Option<FrameRef> {
        let source = self.interface.as_ref()?.to_arc();
        let mut origin = (self.origin)?;
        if origin.verifiable && origin.digest.is_none() {
            origin.digest = Some(frame_digest(&self.data));
        }
        Some(FrameRef {
            kind: FrameSource::from_source_name(&source),
            source,
            origin,
            // A packet's own pointer means the whole frame. Narrowing it is
            // something a CALLER does, holding a span it read from the parse.
            bytes: None,
        })
    }

    /// This packet's provenance as a `Copy` locator — the cheap form.
    ///
    /// Same requirement as [`Packet::frame_ref`]: BOTH halves or nothing, for
    /// the same reason. The difference is what it costs. `frame_ref` clones an
    /// `Arc<str>`, which is an atomic increment now and a decrement when the
    /// pointer drops; this interns the source instead and hands back something
    /// `Copy`.
    ///
    /// `parse_packet` calls THIS for every packet, and the retention sites turn
    /// the survivor into a `FrameRef`. On a carrier capture that is ~35,000
    /// materialisations instead of 535,000 — the other ~93% were built and
    /// dropped without anyone reading them.
    #[must_use]
    pub fn frame_locator(&self) -> Option<FrameLocator> {
        Some(FrameLocator {
            source: self.interface.as_ref()?.locator_source()?,
            origin: self.origin?,
        })
    }

    /// Whether the capture cut this frame short: it holds fewer bytes than
    /// crossed the wire (`caplen < origlen`), which is what a snaplen does.
    ///
    /// A fact from the capture RECORD, not from the frame's bytes, so it is
    /// known before any decoding and holds whether or not the frame decodes.
    /// [`crate::capture::decode_captured_frame`] is the one place that counts
    /// it.
    #[must_use]
    pub fn is_snapped(&self) -> bool {
        self.caplen < self.origlen
    }

    /// Like [`Packet::with_source`], but takes bytes that already exist.
    ///
    /// The offline reader cuts every frame from a shared block, so its bytes
    /// arrive as a `Bytes` view of one allocation rather than as a freshly
    /// allocated `Vec`. Going through `with_source` would mean handing it an
    /// empty `Vec` and assigning `data` afterwards, which sidesteps the
    /// `caplen == data.len()` check that constructor exists to enforce — and
    /// that check earned its keep here, catching exactly that mistake.
    #[must_use]
    pub fn from_bytes(
        timestamp: DateTime<Utc>,
        data: bytes::Bytes,
        caplen: usize,
        origlen: usize,
        source: Option<SourceName>,
        link_type: i32,
    ) -> Self {
        debug_assert_eq!(
            caplen,
            data.len(),
            "Packet::from_bytes: caplen ({caplen}) must equal data.len() ({})",
            data.len(),
        );
        // A snapped frame is NOT counted here. It once was, on the belief that
        // every reader built its packets through this constructor; only the
        // `--cores` reader does, so every other reader counted nothing. It is
        // counted where a captured frame is decoded, which every reader
        // reaches — see [`crate::capture::decode_captured_frame`].
        Self {
            timestamp,
            data,
            caplen,
            origlen,
            interface: source,
            link_type,
            pre_parsed: None,
            origin: None,
        }
    }

    /// Create a new packet from raw capture data starting at the link layer.
    ///
    /// Pure constructor: converts `data` into refcounted `bytes::Bytes` and
    /// leaves `pre_parsed` as `None`, so the parser walks the full
    /// link/IP/transport header chain.
    ///
    /// # Arguments
    ///
    /// * `timestamp` — capture time of the packet (UTC).
    /// * `data` — raw packet bytes beginning at the link layer.
    /// * `caplen` — number of bytes actually captured (may be < `origlen`
    ///   when the capture used a snap length).
    /// * `origlen` — original on-the-wire length of the packet in bytes.
    /// * `interface` — name of the source this packet came from, if known.
    /// * `link_type` — pcap link-layer header type (e.g. 1 = `DLT_EN10MB`).
    ///
    /// # Returns
    ///
    /// A `Packet` whose `data` starts at the link layer.
    pub fn new(
        timestamp: DateTime<Utc>,
        data: Vec<u8>,
        caplen: usize,
        origlen: usize,
        interface: Option<String>,
        link_type: i32,
    ) -> Self {
        Self::with_source(
            timestamp,
            data,
            caplen,
            origlen,
            interface.map(SourceName::from),
            link_type,
        )
    }

    /// As [`new`](Self::new), but takes an already-interned source handle.
    ///
    /// The source name is the same string for every packet of a capture file
    /// or device, so a reader interns it once and clones the handle per
    /// packet — a refcount increment instead of an allocation. Use this on
    /// any path that stamps a source onto a whole stream;
    /// [`new`](Self::new) is the convenience wrapper for the one-off callers
    /// that already hold a `String`.
    ///
    /// # Arguments
    ///
    /// * `timestamp` — capture time of the packet (UTC).
    /// * `data` — raw packet bytes beginning at the link layer.
    /// * `caplen` — number of bytes actually captured (may be < `origlen`).
    /// * `origlen` — original on-the-wire length of the packet in bytes.
    /// * `source` — interned name of the device/file/listener it came from.
    /// * `link_type` — pcap link-layer header type (e.g. 1 = `DLT_EN10MB`).
    ///
    /// # Returns
    ///
    /// A `Packet` whose `data` starts at the link layer.
    pub fn with_source(
        timestamp: DateTime<Utc>,
        data: Vec<u8>,
        caplen: usize,
        origlen: usize,
        source: Option<SourceName>,
        link_type: i32,
    ) -> Self {
        // `data` holds exactly the captured bytes, so `caplen` must equal
        // `data.len()` (snap-length truncation shortens `data` too; only
        // `origlen` may exceed it). Catch a desynced caller in debug builds
        // without changing release behavior.
        debug_assert_eq!(
            caplen,
            data.len(),
            "Packet::with_source: caplen ({caplen}) must equal data.len() ({})",
            data.len(),
        );
        Self {
            timestamp,
            data: data.into(),
            caplen,
            origlen,
            interface: source,
            link_type,
            pre_parsed: None,
            origin: None,
        }
    }

    /// Create a new packet whose addressing is already known from its
    /// source (e.g. a HEP listener that reads addresses from HEP chunks).
    /// `data` is the transport-layer payload only — no link/IP/transport
    /// headers. The parser short-circuits to produce a parsed packet
    /// directly from `pre_parsed` + `data`.
    ///
    /// # Arguments
    ///
    /// * `timestamp` — capture time of the packet (UTC).
    /// * `data` — transport-layer payload bytes only (e.g. the SIP message).
    /// * `interface` — logical source name (e.g. `"hep:0.0.0.0:9060"`).
    /// * `pre_parsed` — addressing metadata supplied by the source.
    ///
    /// # Returns
    ///
    /// A `Packet` with `caplen`/`origlen` both set to `data.len()`,
    /// `link_type` set to 0 (ignored on this path), and `pre_parsed`
    /// populated so the parser skips the header walk.
    pub fn with_pre_parsed(
        timestamp: DateTime<Utc>,
        data: Vec<u8>,
        interface: Option<String>,
        pre_parsed: PreParsed,
    ) -> Self {
        let len = data.len();
        Self {
            timestamp,
            data: data.into(),
            caplen: len,
            origlen: len,
            interface: interface.map(SourceName::from),
            link_type: 0,
            pre_parsed: Some(pre_parsed),
            origin: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Packet `n` of a group: `len` bytes ending in `last`.
    #[cfg(feature = "native")]
    fn numbered(n: u64, len: usize, last: u8) -> Packet {
        let mut data: Vec<u8> = (0..len).map(|i| (i as u64 * 31 + n) as u8).collect();
        if let Some(end) = data.last_mut() {
            *end = last;
        }
        let mut packet = Packet::from_bytes(Utc::now(), data.into(), len, len, None, 1);
        packet.origin = Some(FrameOrigin {
            ordinal: n,
            digest: None,
            verifiable: true,
        });
        packet
    }

    /// The digest `packet` carries.
    #[cfg(feature = "native")]
    fn digest_of(packet: &Packet) -> Option<u64> {
        packet.origin.and_then(|origin| origin.digest)
    }

    /// Groups of every size, of frames of different lengths: each text frame
    /// gets the digest it gets alone, in its own place.
    #[cfg(feature = "native")]
    #[test]
    fn a_group_gives_each_text_frame_its_own_digest() {
        const LENGTHS: [usize; 11] = [377, 1, 620, 340, 2, 1500, 377, 64, 9, 800, 5];
        for size in 0..=LENGTHS.len() {
            let mut group: Vec<Packet> = (0..)
                .zip(&LENGTHS[..size])
                .map(|(n, len)| numbered(n, *len, b'\n'))
                .collect();
            group.insert(size / 2, numbered(99, 214, 0x80));
            digest_text_frames(group.iter_mut());
            for packet in &group {
                let text = packet.data.last() == Some(&b'\n');
                let alone = text.then(|| frame_digest(&packet.data));
                assert_eq!(digest_of(packet), alone, "{size} text frames");
            }
        }
    }

    /// A frame that cannot be read again gets no digest, an empty one is left
    /// alone, and a digest that is already there stays.
    #[cfg(feature = "native")]
    #[test]
    fn a_group_leaves_other_pointers_as_they_are() {
        let mut live = numbered(0, 50, b'\n');
        let mut stamped = numbered(1, 50, b'\n');
        if let (Some(a), Some(b)) = (live.origin.as_mut(), stamped.origin.as_mut()) {
            a.verifiable = false;
            b.digest = Some(7);
        }
        let mut nowhere = numbered(2, 50, b'\n');
        nowhere.origin = None;
        let mut group = [live, stamped, nowhere, numbered(3, 0, b'\n')];
        digest_text_frames(group.iter_mut());
        let digests = group.each_ref().map(digest_of);
        assert_eq!(digests, [None, Some(7), None, None], "only the one it had");
    }

    /// A name compares, hashes and prints by its text, whichever way it is
    /// held, and prints as the `Arc<str>` it replaced did.
    #[test]
    fn a_source_name_is_its_text_however_it_is_held() {
        use std::hash::BuildHasher;
        let mut table = SourceInterner::new(8);
        let interned = SourceName::interned_in(&mut table, "eth0");
        let shared = SourceName::from("eth0");
        assert!(interned.is_interned(), "a table with room interns");
        assert!(!shared.is_interned(), "From<&str> carries the name shared");
        assert_eq!(interned, shared, "equal text is an equal name");
        assert_eq!(interned, "eth0", "a name equals its text");
        assert_ne!(interned, SourceName::from("eth1"), "different text differs");
        let hasher = std::collections::hash_map::RandomState::new();
        assert_eq!(
            hasher.hash_one(&interned),
            hasher.hash_one(&shared),
            "both forms hash as their text"
        );
        assert_eq!(
            hasher.hash_one(&interned),
            hasher.hash_one("eth0"),
            "a name hashes as its str, as Borrow<str> requires"
        );
        let arc: Arc<str> = Arc::from("eth0");
        assert_eq!(
            format!("{interned:?}"),
            format!("{arc:?}"),
            "Debug prints as the Arc<str> it replaced"
        );
        assert_eq!(format!("{shared}"), "eth0", "Display is the bare text");
        assert_eq!(&*interned.to_arc(), "eth0", "to_arc keeps the text");
        assert_eq!(&*shared.to_arc(), "eth0", "to_arc keeps the text");
    }

    /// Interning the same text twice hands back the same table entry, so
    /// every packet of a source points at one copy of its name.
    #[test]
    fn interning_a_name_twice_reuses_its_entry() {
        let mut table = SourceInterner::new(8);
        let a = SourceName::interned_in(&mut table, "trace.pcap");
        let b = SourceName::interned_in(&mut table, "trace.pcap");
        assert!(
            std::ptr::eq(a.as_str(), b.as_str()),
            "the second intern returns the first entry"
        );
        assert_eq!(table.len(), 1, "one name, one entry");
    }

    /// A full table still names the source, carried shared, and counts no
    /// refusal: the frame pointer's own lookup is where a refusal is counted,
    /// so a reader naming its source must not count a second one.
    #[test]
    fn a_full_table_carries_the_name_shared_and_counts_nothing() {
        let mut table = SourceInterner::new(1);
        let first = SourceName::interned_in(&mut table, "a.pcap");
        let second = SourceName::interned_in(&mut table, "b.pcap");
        assert!(first.is_interned(), "the first name fits the table");
        assert!(!second.is_interned(), "the full table carries it shared");
        assert_eq!(second, "b.pcap", "the shared form keeps the text");
        assert_eq!(table.refused(), 0, "naming a source counts no refusal");
        assert_eq!(table.len(), 1, "nothing was added past the cap");
    }

    /// Cloning an interned name allocates nothing; that is the point of it.
    #[test]
    fn cloning_an_interned_name_allocates_nothing() {
        let mut table = SourceInterner::new(8);
        let name = Some(SourceName::interned_in(&mut table, "eth0"));
        let (allocations, copy) = crate::test_alloc::allocations_during(|| name.clone());
        assert_eq!(allocations, 0, "an interned clone copies a pointer");
        assert_eq!(copy, name, "the clone is the same name");
    }

    /// Build a packet with the given source name.
    fn packet_from(source: &str) -> Packet {
        Packet {
            timestamp: chrono::Utc::now(),
            data: bytes::Bytes::from_static(b"INVITE sip:x SIP/2.0\r\n\r\n"),
            caplen: 24,
            origlen: 24,
            interface: Some(SourceName::from(source)),
            link_type: 1,
            pre_parsed: None,
            origin: Some(FrameOrigin {
                verifiable: false,
                ordinal: 3,
                digest: None,
            }),
        }
    }

    /// A uprobe-sourced packet must mint a pointer that KNOWS it is not a
    /// frame. The kind is recovered from the source name by the same function
    /// that recovers it from a written-down pointer, so there is one rule
    /// rather than two that can disagree.
    #[test]
    fn a_uprobe_source_name_mints_a_uprobe_pointer() -> Result<(), TestError> {
        let r = packet_from("uprobe:opensips/1234")
            .frame_ref()
            .ok_or("a source name and an origin make a pointer")?;
        assert!(
            matches!(r.source_kind(), FrameSource::Uprobe { pid: 1234, .. }),
            "a uprobe packet must not mint a Wire pointer: {:?}",
            r.source_kind()
        );
        Ok(())
    }

    /// An ordinary capture source is still Wire, so the recovery cannot
    /// quietly reclassify real frames as something with no bytes behind them.
    #[test]
    fn an_ordinary_source_name_still_mints_a_wire_pointer() -> Result<(), TestError> {
        let r = packet_from("eth0").frame_ref().ok_or("pointer")?;
        assert!(matches!(r.source_kind(), FrameSource::Wire));
        let r = packet_from("/pcaps/calls.pcap")
            .frame_ref()
            .ok_or("pointer")?;
        assert!(matches!(r.source_kind(), FrameSource::Wire));
        Ok(())
    }

    // ── Interning a source never leaks per packet ────────────────────────

    #[test]
    fn the_interner_holds_one_copy_per_name() -> Result<(), TestError> {
        let mut t = SourceInterner::new(8);
        let a = t.intern("hep:1@10.0.0.1").ok_or("room")?;
        for _ in 0..100 {
            let again = t.intern(&String::from("hep:1@10.0.0.1")).ok_or("held")?;
            assert!(std::ptr::eq(a, again));
        }
        assert_eq!(t.len(), 1);
        Ok(())
    }

    #[test]
    fn a_lowered_cap_refuses_new_names_and_keeps_the_ones_held() -> Result<(), TestError> {
        let mut t = SourceInterner::new(10);
        let a = t.intern("a").ok_or("room")?;
        t.intern("b").ok_or("room")?;
        t.set_cap(2);
        assert_eq!(t.cap(), 2);
        assert!(
            t.intern("c").is_none(),
            "at the new cap a new name is refused"
        );
        assert!(
            std::ptr::eq(t.intern("a").ok_or("held")?, a),
            "held names still answer"
        );
        t.set_cap(3);
        assert!(
            t.intern("c").is_some(),
            "a raised cap admits new names again"
        );
        Ok(())
    }

    #[test]
    fn the_process_table_reports_its_counts_and_takes_its_limit() -> Result<(), TestError> {
        // Only ever RAISED here: the table is shared by every test in this
        // binary, and lowering it could refuse another test's source.
        set_max_capture_sources(DEFAULT_MAX_CAPTURE_SOURCES + 1);
        let before = capture_source_counts();
        assert_eq!(before.limit, (DEFAULT_MAX_CAPTURE_SOURCES + 1) as u64);
        let _ = per_packet_source_packet("99@10.9.9.9-counts", 0).frame_locator();
        let after = capture_source_counts();
        assert!(
            after.held >= before.held.max(1),
            "a new source is counted as held"
        );
        set_max_capture_sources(DEFAULT_MAX_CAPTURE_SOURCES);
        Ok(())
    }

    #[test]
    fn a_full_interner_refuses_new_names_counts_them_and_keeps_the_old() -> Result<(), TestError> {
        let mut t = SourceInterner::new(2);
        let a = t.intern("a").ok_or("room")?;
        t.intern("b").ok_or("room")?;
        assert!(
            t.intern("c").is_none(),
            "past the cap a new name is refused"
        );
        assert!(t.intern("d").is_none());
        assert_eq!(t.refused(), 2, "and counted");
        assert_eq!(t.len(), 2, "nothing more was leaked");
        assert!(
            std::ptr::eq(t.intern("a").ok_or("still held")?, a),
            "names already held still answer"
        );
        Ok(())
    }

    /// The process table is shared by every test in this binary, so the
    /// warning `intern_source` logs is decided here, on a private table: once,
    /// on the first refusal, naming the cap and the counter that keeps
    /// counting after it.
    #[test]
    fn only_the_first_refusal_carries_a_warning_naming_the_cap_and_the_metric()
    -> Result<(), TestError> {
        let mut t = SourceInterner::new(1);
        let got = t.intern("a");
        assert_eq!(
            t.refusal_warning(got),
            None,
            "an admitted name warns nothing"
        );
        let got = t.intern("b");
        let w = t.refusal_warning(got).ok_or("the first refusal warns")?;
        assert!(
            w.contains("max_capture_sources (1)")
                && w.contains("sipnab_capture_sources_refused_total"),
            "{w}"
        );
        let got = t.intern("a");
        assert_eq!(
            t.refusal_warning(got),
            None,
            "a held name right after the first refusal warns nothing"
        );
        let got = t.intern("c");
        assert_eq!(
            t.refusal_warning(got),
            None,
            "later refusals are only counted"
        );
        Ok(())
    }

    /// A HEP or uprobe packet, built the way their readers build one: a fresh
    /// `format!`ed source per packet, and an origin, so parsing interns it.
    fn per_packet_source_packet(label: &str, ordinal: u64) -> Packet {
        let mut p = Packet::with_pre_parsed(
            Utc::now(),
            b"OPTIONS sip:a SIP/2.0\r\n\r\n".to_vec(),
            Some(format!("hep:{label}")),
            PreParsed {
                src_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 0, 1)),
                dst_addr: IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 1)),
                src_port: 5060,
                dst_port: 5060,
                ip_protocol: 17,
                hep: None,
                vcon: None,
            },
        );
        p.origin = Some(FrameOrigin {
            ordinal,
            digest: None,
            verifiable: false,
        });
        p
    }

    /// `intern_source` recognizes a source by its name and not by its `Arc`
    /// pointer, because the HEP listener and the uprobe readers build a new
    /// source `Arc` for every packet. One name takes memory once, for the
    /// whole life of the process, and resident memory holds flat on a steady
    /// workload with a steady set of sources. The same text
    /// must intern to the same pointer, however many `Arc`s carry it.
    #[test]
    fn a_source_rebuilt_for_every_packet_is_interned_once() -> Result<(), TestError> {
        let first = per_packet_source_packet("7@10.1.0.1-once", 0)
            .frame_locator()
            .ok_or("both halves")?
            .source;
        for ordinal in 1..1_000 {
            let again = per_packet_source_packet("7@10.1.0.1-once", ordinal)
                .frame_locator()
                .ok_or("both halves")?
                .source;
            assert!(
                std::ptr::eq(first, again),
                "packet {ordinal} interned its source anew: a leaked copy per packet"
            );
        }
        Ok(())
    }

    /// Two senders taking turns must not leak on every switch, which a
    /// remember-the-last-one cache would.
    #[test]
    fn alternating_sources_intern_once_each() -> Result<(), TestError> {
        let a0 = per_packet_source_packet("1@10.1.0.1-alt", 0)
            .frame_locator()
            .ok_or("a")?
            .source;
        let b0 = per_packet_source_packet("2@10.1.0.2-alt", 1)
            .frame_locator()
            .ok_or("b")?
            .source;
        for n in 0..500u64 {
            let a = per_packet_source_packet("1@10.1.0.1-alt", 2 * n)
                .frame_locator()
                .ok_or("a")?
                .source;
            let b = per_packet_source_packet("2@10.1.0.2-alt", 2 * n + 1)
                .frame_locator()
                .ok_or("b")?
                .source;
            assert!(
                std::ptr::eq(a, a0) && std::ptr::eq(b, b0),
                "switch {n} leaked a copy"
            );
        }
        Ok(())
    }
}
