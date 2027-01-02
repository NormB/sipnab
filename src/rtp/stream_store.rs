// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! RTP stream storage and lifecycle management.
//!
//! `StreamStore` maintains an indexed collection of `RtpStream`s,
//! creating or updating streams as RTP/RTCP packets arrive. It handles
//! dialog linking (from SDP), orphan detection, and capacity eviction.

use crate::sip::call_reuse::occurrence_of;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};

use indexmap::IndexMap;

use chrono::{DateTime, Utc};

use super::parser::RtpHeader;
use super::quality::MosDelay;
use super::rtcp::{ExtendedReport, ReceptionReport, RtcpPacket, RttSource, VoipMetrics, XrBlock};
use super::stream::{RetainedFrame, RtpStream, StreamKey, clock_rate_from_rtpmap};
use crate::capture::ParsedPacket;
use crate::event_counts::{Look, QUIET_SWEEPS, StreamCounts, StreamQuality};
use crate::sip::sdp::SdpMedia;

// Per-thread count of `StreamStore::streams_for` calls, test-only: pins that
// a pass over every dialog groups the streams once rather than scanning the
// store per dialog (thread-local so parallel tests cannot cross-talk).
#[cfg(test)]
thread_local! {
    /// Test-only per-thread count of [`StreamStore::streams_for`] calls.
    pub(crate) static STREAMS_FOR_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Test-only per-thread count of the streams [`StreamStore::streams_for`]
    /// examined to answer: what one call's question costs.
    pub(crate) static STREAMS_FOR_VISITED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Every linked stream of a [`StreamStore`], grouped by the Call-ID it is
/// linked to, from one pass over the store ([`StreamStore::by_call`]).
///
/// For each call, [`Self::of`] gives the streams [`StreamStore::streams_for`]
/// gives, in the same order, without a pass over the store per call.
#[derive(Debug, Default)]
pub struct StreamsByCall<'a> {
    /// Each linked Call-ID's streams, in store order.
    groups: std::collections::HashMap<&'a str, Vec<&'a RtpStream>>,
}

impl<'a> StreamsByCall<'a> {
    /// The streams linked to `call_id`, in store order; empty for a call
    /// that owns none.
    #[must_use]
    pub fn of(&self, call_id: &str) -> &[&'a RtpStream] {
        self.groups.get(call_id).map_or(&[], Vec::as_slice)
    }

    /// How many calls own at least one stream.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.groups.len()
    }
}

/// How an ICMP error's quoted datagram was tied to tracked media.
///
/// Ordered by how much the tie proves, strongest first. The variant is carried
/// into every surface rather than collapsed to a boolean because the tiers are
/// not equally strong: [`Flow`](Self::Flow) means sipnab watched that exact
/// datagram's stream, while [`SdpEndpoint`](Self::SdpEndpoint) means only that
/// a call negotiated that address. A reader deciding whether to act on a
/// finding needs to know which of those they have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaMatch {
    /// The quoted datagram's directed 5-tuple is exactly a tracked stream.
    Flow,
    /// The SSRC in the quoted payload names a tracked stream. The tie that
    /// carries RTCP, which runs on a port no stream is keyed on.
    Ssrc,
    /// One of the two sockets is an endpoint of a tracked stream.
    Endpoint,
    /// One of the two sockets was advertised in SDP, or is the RTCP companion
    /// port of one. Works when no media was captured at all.
    SdpEndpoint,
    /// Nothing matched. The evidence is still real — only the stream is
    /// unknown — so callers count it rather than dropping it.
    #[default]
    None,
}

/// What a media ICMP quote was tied to, and by which rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaAttribution {
    /// The strongest tier that matched.
    pub matched: MediaMatch,
    /// How many tracked streams the tier matched. Zero for an SDP-only match,
    /// which by definition has no stream behind it.
    pub streams: usize,
    /// `Call-ID`s of the dialogs the matched media belongs to, deduplicated.
    /// Empty when the streams matched were never linked to a dialog.
    pub call_ids: Vec<String>,
}

/// A media endpoint negotiated in SDP, retained so an RTP stream that appears
/// *after* its SDP (the usual order — INVITE/200 precede the first RTP packet,
/// and in offline pcap replay always do) resolves its codec, clock rate, and
/// dialog the moment it is created. Resolving the clock at creation is what
/// keeps RFC 3550 jitter correct: jitter is accumulated per packet scaled by
/// the clock rate, so a dynamic payload type left at the 8 kHz default until a
/// post-hoc fixup would bake in a wrong (≈11× inflated for 90 kHz) estimate
/// that cannot be recomputed (SNB-0007).
#[derive(Debug, Clone)]
struct SdpEndpoint {
    /// Call-ID of the SIP dialog whose SDP negotiated this endpoint.
    call_id: String,
    /// `a=rtpmap` entries as `(payload_type, encoding, clock_rate)`.
    rtpmap: Vec<(u8, String, u32)>,
    /// `a=ptime` in milliseconds, when the media description declared one.
    ///
    /// Kept beside the rtpmap because it answers the same kind of question —
    /// what the endpoints agreed the media would look like — and reaches the
    /// stream by the same two routes (an endpoint learned before its RTP, and
    /// one learned after). `RtpStream::ptime_ms` prefers a measurement, and
    /// falls back to this on the streams too short to measure.
    ptime: Option<u32>,
    /// Which capture source delivered the message that advertised it, and
    /// when. See [`SdpProvenance`].
    provenance: SdpProvenance,
    /// The media description's `a=fmtp` lines, when one reached this endpoint.
    ///
    /// `None` and an empty `Vec` are different answers and the distinction is
    /// load-bearing. `None` means no media description was ever supplied for
    /// this endpoint, so nothing is known about packing; an empty `Vec` means
    /// a description arrived and carried no format parameters, which
    /// [RFC 4867 section 8.1](https://www.rfc-editor.org/rfc/rfc4867.html#section-8.1) settles as the bandwidth-efficient default. Collapsing the two
    /// would let an endpoint learned from a relay's control plane assert a
    /// packing nobody negotiated.
    media_formats: Option<Vec<String>>,
    /// Whether a media description for this endpoint declared an SRTP
    /// profile. See [`RtpStream::srtp`].
    srtp: bool,
    /// The store's [`StreamStore::binding_seq`] when this endpoint was first
    /// recorded or last moved to a different Call-ID.
    ///
    /// Compared with the same counter as a stream saw it when the stream
    /// began: an endpoint that names another call and is NEWER than the
    /// stream is a renegotiation for a later call, and the stream's next
    /// packet starts that call's stream. A sequence number rather than a
    /// capture time, because an SDP endpoint does not always carry a time
    /// and two clocks in a composite run need not agree.
    bound_seq: u64,
}

/// Where in a run's read order a remembered endpoint or `a=rtcp` port was
/// first recorded and last refreshed: the frames [`StreamStore::learning_at`]
/// named. Kept only by a `--cores` worker, the only store a merge reads it
/// from, in tables beside the entries rather than in them, so the entries a
/// single-threaded run looks up for every RTP packet stay as small as they
/// were.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Learned {
    /// The frame that first recorded it.
    first: Option<crate::capture::packet::FrameLocator>,
    /// The frame that last refreshed it.
    last: Option<crate::capture::packet::FrameLocator>,
}

impl Learned {
    /// Learned now, at `frame`.
    fn at(frame: Option<crate::capture::packet::FrameLocator>) -> Self {
        Self {
            first: frame,
            last: frame,
        }
    }

    /// Refreshed now, at `frame`.
    fn refresh(&mut self, frame: Option<crate::capture::packet::FrameLocator>) {
        self.last = frame;
    }
}

/// Where a `--cores` worker learned the entries of one of its remembered
/// tables, by the entry's index in the table. See [`Learned`].
///
/// Empty until something is learned with a frame, and then a prefix of the
/// table: entry `i` of the column is entry `i` of the table, an entry past
/// the column's end was learned without a frame, and the column drops its
/// front as the table does. An index rather than a key, so a worker pays no
/// second hash per SDP it learns.
#[derive(Debug, Clone, Default)]
struct LearnedColumn(Vec<Learned>);

impl LearnedColumn {
    /// Note that entry `index` of a table now `len` long was learned at
    /// `frame`: recorded afresh when `fresh` (just inserted) or never
    /// recorded, refreshed otherwise. A frameless learning changes nothing.
    fn note(
        &mut self,
        index: usize,
        len: usize,
        fresh: bool,
        frame: Option<crate::capture::packet::FrameLocator>,
    ) {
        if frame.is_none() {
            if fresh && self.0.len() > index {
                self.0[index] = Learned::default();
            }
            return;
        }
        if self.0.len() < len {
            self.0.resize(len, Learned::default());
        }
        let slot = &mut self.0[index];
        if fresh || slot.first.is_none() {
            *slot = Learned::at(frame);
        } else {
            slot.refresh(frame);
        }
    }

    /// Keep `learned`, a merged entry's positions, for entry `index` of a
    /// table now `len` long. Nothing is kept for an entry learned without a
    /// frame, unless the column already covers it.
    fn keep(&mut self, index: usize, len: usize, learned: Learned) {
        if learned.first.is_none() && learned.last.is_none() && self.0.len() <= index {
            return;
        }
        if self.0.len() < len {
            self.0.resize(len, Learned::default());
        }
        self.0[index] = learned;
    }

    /// The table dropped its first `n` entries.
    fn drop_front(&mut self, n: usize) {
        let n = n.min(self.0.len());
        self.0.drain(0..n);
    }

    /// Where entry `index` was learned, if it was with a frame.
    fn get(&self, index: usize) -> Learned {
        self.0.get(index).copied().unwrap_or_default()
    }
}

/// WHO asserted a media endpoint — as opposed to how the assertion reached
/// sipnab, which is [`crate::capture::parse::InputOrigin`].
///
/// These are two independent axes, and collapsing them loses a real
/// distinction. `InputOrigin` is a TRANSPORT fact: the bytes arrived on the
/// wire, over HEP, or out of a process. This is a fact about the CLAIM: an
/// endpoint parsed from a SIP body is a negotiating party describing where it
/// wants media sent, while an endpoint taken from rtpengine's `ng` control
/// plane is a relay describing a port it has itself already allocated.
///
/// The two cross freely. A relay's assertion reaches sipnab over HEP today and
/// could reach it off the wire tomorrow through the same decoder, and ordinary
/// signaling arrives over every origin there is. So `origin` cannot answer
/// this question, and a fourth `InputOrigin` variant would have made every
/// match on transport handle a value that is not about transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EndpointAssertion {
    /// An SDP body carried in signaling: the party's own advertised address.
    ///
    /// The default, because it is what every pre-existing caller means. A new
    /// source of endpoints has to say it is something else.
    #[default]
    Signaled,
    /// A media relay describing its OWN allocation.
    ///
    /// Stronger than a signaled endpoint in one way and weaker in another. The
    /// relay cannot be wrong about which port it opened, so the address is
    /// authoritative. But it is a statement about the relay's socket, not
    /// about either party's, so it names the leg's midpoint rather than its
    /// far end.
    ///
    /// Carries WHICH relay said so and HOW the claim arrived, because those
    /// decide what it is worth. An estate running two relays gets two claims
    /// with different trust properties, and a bare datagram read off the wire
    /// is authenticated by nothing whoever sent it.
    MediaRelay {
        /// The relay that made the claim.
        implementation: crate::relay_vocab::RelayImplementation,
        /// The path the claim arrived over.
        delivery: crate::relay_vocab::ControlDelivery,
    },
}

impl EndpointAssertion {
    /// A relay's claim about its own allocation, naming the relay and the path.
    ///
    /// A constructor rather than a bare variant literal, so a caller cannot
    /// reach one without saying both facts. That is the same reason
    /// [`SdpProvenance::relay_asserted`] exists instead of a boolean on
    /// `observed`.
    #[must_use]
    pub fn media_relay(
        implementation: crate::relay_vocab::RelayImplementation,
        delivery: crate::relay_vocab::ControlDelivery,
    ) -> Self {
        Self::MediaRelay {
            implementation,
            delivery,
        }
    }

    /// Which relay asserted this, or `None` for a signaled endpoint.
    #[must_use]
    pub fn implementation(self) -> Option<crate::relay_vocab::RelayImplementation> {
        match self {
            Self::Signaled => None,
            Self::MediaRelay { implementation, .. } => Some(implementation),
        }
    }

    /// How the claim arrived, or `None` for a signaled endpoint.
    ///
    /// SDP is not a control plane, so there is no path to describe -- which is
    /// a different answer from "it arrived unauthenticated".
    #[must_use]
    pub fn delivery(self) -> Option<crate::relay_vocab::ControlDelivery> {
        match self {
            Self::Signaled => None,
            Self::MediaRelay { delivery, .. } => Some(delivery),
        }
    }

    /// Whether anything vouched for this claim.
    ///
    /// `false` for a bare datagram, and that is the answer VAL8 established: a
    /// sniffed assertion is authenticated by nothing. Signaled endpoints are
    /// `false` too, for a different reason -- SDP is a party's own assertion,
    /// not a vouched one.
    #[must_use]
    pub fn is_authenticated(self) -> bool {
        matches!(
            self.delivery(),
            Some(crate::relay_vocab::ControlDelivery::Encapsulated)
        )
    }

    /// The name this assertion is written under on every output surface.
    ///
    /// One spelling in one place, for the same reason
    /// [`crate::capture::parse::InputOrigin::as_str`] has one.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signaled => "signaled",
            Self::MediaRelay { .. } => "media-relay",
        }
    }
}

/// Where an SDP media endpoint came from, and when.
///
/// Both halves answer questions a single-source run never had to ask. **Which
/// source** decides whether a binding made from this endpoint is a
/// cross-source one, which is a weaker tie than a same-source one and has to
/// say so ([`crate::rtp::stream::RtpStream::dialog_bound_across_sources`]).
/// **When** decides whether the endpoint may still name a NEW stream's dialog
/// at all: a media gateway cycles a finite RTP port range, so on a process
/// running for days — the deployment shape this feature is for, unlike the
/// minutes-long pcap read the map's insertion-order eviction was sized for — a
/// stale entry can outlive its call and claim the next stream on that socket
/// (F3 in `docs/design/simultaneous-capture-sources.md`).
///
/// Both are `Option`, and absent means "nobody said" rather than a default. An
/// endpoint with no time cannot be judged stale and one with no source cannot
/// be judged cross-source; in each case the answer is to withhold the claim,
/// not to invent one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SdpProvenance {
    /// Capture source the advertising message arrived over.
    pub origin: Option<crate::capture::parse::InputOrigin>,
    /// Capture-clock time of that message.
    ///
    /// The capture clock, never `Utc::now()`: replaying a saved capture must
    /// reach the same answer as the live run that produced it, and a
    /// wall-clock TTL would expire every endpoint in an archived file.
    pub observed_at: Option<DateTime<Utc>>,
    /// Who made the claim. See [`EndpointAssertion`].
    ///
    /// Not an `Option`: every endpoint was asserted by someone, and
    /// [`EndpointAssertion::Signaled`] is what the existing callers mean.
    pub asserted_by: EndpointAssertion,
}

impl SdpProvenance {
    /// What a caller holding no message knows: nothing.
    ///
    /// Named rather than spelled `Default::default()` at each site, so the
    /// absence reads as a decision. The callers that genuinely have no message
    /// — [`StreamStore::link_endpoint`], the post-merge re-link, tests that
    /// build an rtpmap by hand — say this and get no cross-source claim and no
    /// expiry.
    #[must_use]
    pub fn unknown() -> Self {
        Self::default()
    }

    /// What the capture pipeline knows: the message's source and its capture
    /// time.
    #[must_use]
    pub fn observed(
        origin: crate::capture::parse::InputOrigin,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            origin: Some(origin),
            observed_at: Some(observed_at),
            asserted_by: EndpointAssertion::Signaled,
        }
    }

    /// What sipnab learned by ASKING the relay, rather than by capturing it.
    ///
    /// Same claim as [`Self::relay_asserted`] -- a relay describing its own
    /// allocation -- and a different provenance, because this endpoint did not
    /// arrive over a capture source at all. There is no honest
    /// [`crate::capture::parse::InputOrigin`] for it: `Wire`, `Hep` and
    /// `Uprobe` all assert that addressing was OBSERVED somewhere, and this
    /// was not. So the origin is absent, and a binding made from it withholds
    /// the cross-source claim rather than inventing one.
    #[must_use]
    pub fn relay_queried(
        implementation: crate::relay_vocab::RelayImplementation,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            origin: None,
            observed_at: Some(observed_at),
            // sipnab opened this connection itself, so the answer came back
            // over a path it chose rather than one it read off the wire.
            asserted_by: EndpointAssertion::media_relay(
                implementation,
                crate::relay_vocab::ControlDelivery::Encapsulated,
            ),
        }
    }

    /// What the rtpengine control plane knows: the relay's own allocation.
    ///
    /// Same two transport facts as [`Self::observed`], and a different claim.
    /// Kept as its own constructor rather than a flag on `observed`, so a
    /// caller cannot reach a relay assertion by passing a boolean it did not
    /// think about.
    #[must_use]
    pub fn relay_asserted(
        implementation: crate::relay_vocab::RelayImplementation,
        delivery: crate::relay_vocab::ControlDelivery,
        origin: crate::capture::parse::InputOrigin,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            origin: Some(origin),
            observed_at: Some(observed_at),
            asserted_by: EndpointAssertion::media_relay(implementation, delivery),
        }
    }
}

/// Sockets the orphan buffer holds before it stops accepting more.
///
/// A CHOICE sized to bound memory, not a measurement: two entries per stream,
/// so this is 2048 unexplained streams waiting to be offered to the
/// reconciler. The consumer drains continuously, so reaching it means the
/// reconciler is not keeping up or is not running at all -- and
/// [`StreamStore::orphan_sockets_dropped`] is what keeps that from reading as
/// "there were no more".
const MAX_PENDING_ORPHAN_SOCKETS: usize = 4096;

/// How long an SDP media endpoint may sit before it stops being allowed to
/// name a NEW stream's dialog (F3).
///
/// Grounded on the longest an offer can legitimately wait for its media.
/// [RFC 3261 section 16.8](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.8)
/// requires a proxy's Timer C to be **greater than 3 minutes**; when it fires
/// the INVITE transaction is canceled and no media follows. So an offer
/// unclaimed for longer than that will not be claimed legitimately through a
/// compliant proxy.
///
/// 300 s is the next round figure above that floor. The margin is a CHOICE and
/// not a measurement: it covers a proxy configured above the RFC minimum.
/// Wrong in the short direction this withholds a true binding, which surfaces
/// as an orphan; wrong in the long direction it permits a false one, which
/// arrives looking like a measurement. That asymmetry is why the margin is
/// small.
///
/// It bounds only the window in which an UNREFRESHED entry can mis-claim. A
/// re-offer for the same socket refreshes the entry, so a long call is
/// unaffected — its stream is created at first RTP, and the entry is not what
/// holds the binding afterwards.
const SDP_ENDPOINT_TTL_SECS: i64 = 300;

/// The RTP port whose RTCP companion `port` is, if it can be one.
///
/// [RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11): when RTP is on an even port, RTCP is on the next
/// port up, and no SDP line ever mentions it. So an odd port's companion is
/// the even port below it, and an even port has none. One rule for the two
/// readers that need it: placing an ICMP quote on a call, and naming the call
/// an RTCP report belongs to.
fn rtcp_companion_of(port: u16) -> Option<u16> {
    port.checked_sub(1).filter(|rtp| rtp % 2 == 0)
}

/// Has this endpoint sat long enough that a stream starting `now` must not be
/// bound from it?
///
/// Forward staleness only. A NEGATIVE difference means the media is older than
/// the offer describing it, which is ordinary in a composite run rather than
/// suspicious: a HEP hop is a network delay, so locally captured RTP routinely
/// reaches the pipeline before the mirrored INVITE (F5), and the two members'
/// timestamps come from two clocks with nothing disciplining them (F4).
/// Expiring on that would refuse exactly the bindings this feature exists to
/// make.
///
/// The skew cuts the other way too: a HEP sender running minutes AHEAD of this
/// host makes its offers look older than they are, and one running far enough
/// ahead ages a live offer out early. That costs an orphan — a missing
/// attribution, which is the safe direction — and it needs a clock more than
/// five minutes out, which `two_clocks_warning` already tells the operator to
/// go and fix.
fn sdp_endpoint_expired(endpoint: &SdpEndpoint, now: DateTime<Utc>) -> bool {
    let Some(learned) = endpoint.provenance.observed_at else {
        // Nobody recorded when it was learned, so nothing here can call it
        // stale. Guessing an age would be the fabrication the TTL exists to
        // prevent, one layer down.
        return false;
    };
    now.signed_duration_since(learned).num_seconds() > SDP_ENDPOINT_TTL_SECS
}

/// How a stream's RTP clock rate — the divisor every jitter figure depends on
/// — came to be known.
///
/// Jitter is an RTP-timestamp difference converted to milliseconds by the
/// clock rate, so a wrong clock rate does not make the answer imprecise, it
/// makes it meaningless: at 8 kHz assumed for a 90 kHz stream every sample is
/// 11.25x too large. The three cases are worth distinguishing because only the
/// first two are measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClockGrounding {
    /// A static payload type with a clock rate fixed by RFC 3551 Tables 4/5.
    Rfc3551,
    /// A dynamic payload type resolved from an SDP `a=rtpmap`.
    Rtpmap,
    /// Neither: a payload type outside RFC 3551 with no `a=rtpmap` for it.
    /// The clock rate is a placeholder and any jitter derived from it is not a
    /// measurement — see [`StreamStore::measured_jitter_ms`].
    Assumed,
}

/// A reception report a **remote** endpoint asserted about a stream.
///
/// Kept beside sipnab's own measurement rather than replacing it, for two
/// reasons that are easy to lose sight of once the numbers are in the same
/// field:
///
/// - **Provenance.** RTCP is unauthenticated and trivially spoofable. A number
///   that arrived in a datagram and a number sipnab computed from the media it
///   observed cannot be shown to an operator as the same kind of fact.
/// - **Vantage.** The report describes the path from the source to *the
///   reporter*. On a mid-path capture that is a different segment than the one
///   sipnab is watching, so the two disagreeing is normal and informative —
///   overwriting one with the other destroys exactly that signal.
///
/// Nothing here feeds MOS. MOS is scored from sipnab's own jitter and loss, so
/// a forged RTCP report cannot move it.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct RemoteReceptionReport {
    /// SSRC of the endpoint that sent the report (the receiver, not the
    /// source being reported on).
    pub reporter_ssrc: u32,
    /// Loss fraction over the reporting interval, times 256
    /// ([RFC 3550 section 6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1)). See [`Self::fraction_lost_pct`].
    pub fraction_lost: u8,
    /// Packets lost since the reporter began receiving — a cumulative count
    /// over the reporter's whole session, not a rate and not scoped to the
    /// capture window. See
    /// [`ReceptionReport::cumulative_lost`](crate::rtp::rtcp::ReceptionReport::cumulative_lost).
    pub cumulative_lost: i32,
    /// Extended highest sequence number the reporter received.
    pub highest_seq: u32,
    /// Interarrival jitter as it appears on the wire: RTP timestamp units.
    pub jitter_timestamp_units: u32,
    /// The same jitter in milliseconds, or `None` when the stream's clock rate
    /// is [`ClockGrounding::Assumed`] — the conversion needs a clock rate, and
    /// a guessed one produces a number that only looks like milliseconds.
    pub jitter_ms: Option<f64>,
    /// Round trip derived from this block's SR echo
    /// ([`rtt_from_sender_report_echo`](crate::rtp::rtcp::rtt_from_sender_report_echo)),
    /// or `None` when none can be — the reporter had seen no SR, or the two
    /// clocks disagree by more than the quantity being measured.
    ///
    /// `None` is not zero and must not become zero on the way to an operator:
    /// latency is the third of the three numbers that decide whether a call was
    /// acceptable, and a call with clean jitter and no loss can still be
    /// unusable on delay alone. Reporting "no measurement" as 0 ms turns the
    /// one unanswered question into a passing grade.
    pub round_trip_ms: Option<f64>,
    /// The frame this report arrived in, when the source could name one.
    ///
    /// RTCP is where a remote endpoint's CLAIM enters sipnab's numbers, so it
    /// is the place a reader most needs to get back to the bytes. Both halves
    /// are kept, because an ordinal with no source does not say which file it
    /// counts within, and a source with no ordinal names no frame.
    ///
    /// It also carries the SOURCE's own answer about whether those bytes can
    /// be read again: a capture file can be reopened and gets a digest, a
    /// device or a HEP listener cannot and gets `verifiable: false`. A pointer
    /// that looked checkable into bytes nobody can fetch would manufacture
    /// confidence, which is the one thing provenance must not do.
    ///
    /// A [`FrameLocator`](crate::capture::packet::FrameLocator) rather than an
    /// owned [`FrameRef`](crate::capture::packet::FrameRef): the source name is
    /// interned, so this stays `Copy` and costs no refcount per report. Call
    /// [`FrameLocator::to_frame_ref`](crate::capture::packet::FrameLocator::to_frame_ref)
    /// where a pointer is actually rendered.
    ///
    /// `None` when the packet reached the store naming no frame — a synthetic
    /// packet, or a source that cannot number its frames.
    pub origin: Option<crate::capture::packet::FrameLocator>,
    /// How many report blocks about this stream have been folded in. The other
    /// fields hold the most recent; this says whether that is one sample or a
    /// long-running exchange.
    pub reports_seen: u64,
}

impl RemoteReceptionReport {
    /// [`Self::fraction_lost`] as a percentage over the reporting interval.
    ///
    /// This, not `cumulative_lost`, is the report's rate quantity — though it
    /// is still the *reporter's* rate on the *reporter's* path segment.
    #[must_use]
    pub fn fraction_lost_pct(&self) -> f64 {
        f64::from(self.fraction_lost) * 100.0 / 256.0
    }
}

/// What an endpoint asserted about a stream in an RTCP XR VoIP Metrics block
/// (RFC 3611 Section 4.7) — never sipnab's own measurement.
///
/// This is the far end telling you what *it* experienced: its own R factor,
/// its own MOS-LQ and MOS-CQ, its burst and gap loss densities, its round-trip
/// and end-system delay, its jitter buffer sizing. Some of that sipnab cannot
/// measure from a capture at any vantage point — discard rate counts packets
/// that arrived and were then thrown away by the jitter buffer, and end-system
/// delay is entirely inside the endpoint.
///
/// Kept beside sipnab's own figures for the same two reasons
/// [`RemoteReceptionReport`] is:
///
/// - **Provenance.** RTCP is unauthenticated. An endpoint-asserted MOS of 4.4
///   and a sipnab-estimated MOS of 2.1 are different kinds of fact, and an
///   operator has to be able to tell which they are reading.
/// - **Vantage.** These metrics describe the path as far as *the reporter*. On
///   a mid-path capture that is a different segment, so the two disagreeing is
///   the finding, not a problem to resolve by overwrite.
///
/// Nothing here feeds [`estimate_mos`](crate::rtp::quality::estimate_mos), the
/// stream's `jitter`, its `lost_packets`, or any quality interval. A forged XR
/// cannot move a single number sipnab computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoteVoipMetrics {
    /// SSRC of the endpoint that sent the XR — the reporter, not the source
    /// being reported on.
    pub reporter_ssrc: u32,
    /// The block exactly as it arrived. Read it through the accessors on
    /// [`VoipMetrics`], which apply RFC 3611's "unavailable" sentinels and the
    /// two's-complement signal and noise levels.
    pub metrics: VoipMetrics,
    /// How many VoIP Metrics blocks about this stream have been folded in.
    /// [`Self::metrics`] holds the most recent; this says whether that is a
    /// single sample or a long-running report.
    pub reports_seen: u64,
    /// The frame this block arrived in, on the same terms as
    /// [`RemoteReceptionReport::origin`].
    pub origin: Option<crate::capture::packet::FrameLocator>,
}

/// Per-stream facts that are about the *provenance* of a stream's numbers
/// rather than about the media, kept in the store so `RtpStream` stays a
/// record of what was observed.
#[derive(Debug, Clone, Default)]
struct StreamProvenance {
    /// The most recent RTCP reception report about this stream, if any.
    remote: Option<RemoteReceptionReport>,
    /// The most recent RTCP XR VoIP Metrics block about this stream, if any.
    voip_metrics: Option<RemoteVoipMetrics>,
    /// `packet_count` at which the jitter estimator was restarted because the
    /// clock rate was corrected after packets had already been folded in at
    /// the wrong one. `None` means it was never restarted.
    jitter_restart_at: Option<u64>,
}

/// Packets the RFC 3550 jitter estimator needs to forget a restart.
///
/// `J += (|D| - J) / 16` has a 16-sample time constant, so after a restart the
/// estimate is dominated by the seed (zero) until roughly that many samples
/// have been folded in. Reporting it before then would publish "no jitter" for
/// a stream that has simply not been measured yet.
const JITTER_CONVERGENCE_PACKETS: u64 = 16;

/// RTP clock rate in Hz for a static payload type, per RFC 3551 Tables 4 and 5.
///
/// `None` for every payload type RFC 3551 leaves unassigned or reserved,
/// including the dynamic range 96-127 — those are knowable only from an SDP
/// `a=rtpmap`, and there is no defensible default. Mirrors
/// [`crate::sip::sdp::static_payload_name`], which answers the same question
/// for the codec name.
///
/// Note this is a superset of [`crate::rtp::stream::clock_rate_from_pt`], which
/// knows eight of the twenty-four assigned types and answers 8000 Hz for the
/// rest by way of its caller's `unwrap_or`. Every video type in Table 5 is
/// 90 kHz, so that default was wrong by a factor of 11.25 for JPEG, H.261,
/// MPV and MP2T, and by 11.25 / 5.5 / 2.75 / 1.4 for MPA, L16, DVI4/22050 and
/// DVI4/11025.
fn rfc3551_clock_rate(payload_type: u8) -> Option<u32> {
    Some(match payload_type {
        // Table 4 — audio.
        0 => 8000,        // PCMU
        3 => 8000,        // GSM
        4 => 8000,        // G723
        5 => 8000,        // DVI4
        6 => 16000,       // DVI4
        7 => 8000,        // LPC
        8 => 8000,        // PCMA
        9 => 8000,        // G722 (8 kHz RTP clock despite 16 kHz audio)
        10 | 11 => 44100, // L16 stereo / mono
        12 => 8000,       // QCELP
        13 => 8000,       // CN
        14 => 90000,      // MPA
        15 => 8000,       // G728
        16 => 11025,      // DVI4
        17 => 22050,      // DVI4
        18 => 8000,       // G729
        // Table 5 — video and one audio/video multiplex, all 90 kHz.
        25 | 26 | 28 | 31 | 32 | 33 | 34 => 90000,
        // 1-2 reserved, 19-24/27/29-30/35-95 unassigned, 96-127 dynamic.
        _ => return None,
    })
}

/// Bytes one slot of a stream's retained-audio buffer occupies: one
/// [`RetainedFrame`], whose RTP timestamp, sequence number and the `Vec` that
/// owns the payload take 32 on a 64-bit target.
///
/// Charged per slot of the buffer's CAPACITY rather than per frame held, so
/// the spare room a `VecDeque` keeps after it doubles is charged too.
pub const AUDIO_SLOT_BYTES: usize = std::mem::size_of::<RetainedFrame>();

/// The fixed part of what one retained payload allocation is charged beyond
/// its length. See [`audio_payload_charge`].
pub const AUDIO_PAYLOAD_ALLOC_OVERHEAD_BYTES: usize = 32;

/// Default `[limits] max_audio_bytes`: 1 GiB of retained audio across every
/// stream in the process.
///
/// A two-way 20 ms G.711 call is charged 2 x 50 x (232 + 32) = 26,400 bytes
/// per second, so 1 GiB holds 40,672 call-seconds: 67 concurrent ten-minute
/// calls, or 225 concurrent three-minute calls, kept whole. The charge is an
/// upper bound; the same audio measured 192.6 bytes per frame under the
/// allocator the binary ships with, so the heap it really holds at the budget
/// is about 0.73 GiB.
pub const DEFAULT_MAX_AUDIO_BYTES: u64 = 1024 * 1024 * 1024;

/// Smallest `[limits] max_audio_bytes` the config accepts: 1 MiB.
///
/// Above the largest RTP payload a UDP datagram can carry, so one frame can
/// always be retained.
pub const MIN_MAX_AUDIO_BYTES: u64 = 1024 * 1024;

/// What one retained payload of `len` bytes is charged against the budget.
///
/// An upper bound on what the allocator spends on it, not the length alone.
/// Measured on aarch64 Linux, 256 streams of 4096 frames each, resident set
/// size per frame minus the 32 byte slot: under mimalloc 0.1.52 (the binary's
/// allocator) a 160 byte payload costs 160 bytes and a 641 byte one, just
/// above a size class, 772; under glibc 2.41 a 160 byte payload costs 176
/// and a 1 byte one 32. mimalloc rounds up to a size class less than a
/// quarter above the request, and glibc adds at most 8 bytes of header and 15
/// of alignment with a 32 byte minimum, so `len + len / 4 + 32` covers both.
#[must_use]
pub const fn audio_payload_charge(len: usize) -> usize {
    len + len / 4 + AUDIO_PAYLOAD_ALLOC_OVERHEAD_BYTES
}

/// The audio retention limits a stream store applies: one rule, read from
/// `[limits]` in one place.
///
/// Every mode that builds a stream store (the terminal UI, a headless live
/// capture, a single-core file read and each `--cores` worker) takes its
/// limits from [`AudioLimits::from_config`], so the default cannot differ by
/// mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioLimits {
    /// Per-stream frame cap, `[limits] max_audio_frames`. `None` keeps the
    /// whole stream.
    pub max_frames: Option<usize>,
    /// Bytes charged across every stream before the oldest stream's earliest
    /// frames are released, `[limits] max_audio_bytes`.
    pub max_bytes: usize,
}

impl Default for AudioLimits {
    fn default() -> Self {
        Self {
            max_frames: None,
            max_bytes: usize::try_from(DEFAULT_MAX_AUDIO_BYTES).unwrap_or(usize::MAX),
        }
    }
}

impl AudioLimits {
    /// The limits `[limits] max_audio_frames` and `max_audio_bytes` set, with
    /// the defaults (whole stream, [`DEFAULT_MAX_AUDIO_BYTES`]) where unset.
    #[must_use]
    pub fn from_config(max_frames: Option<u64>, max_bytes: Option<u64>) -> Self {
        let default = Self::default();
        Self {
            max_frames: max_frames
                .map(|f| usize::try_from(f).unwrap_or(usize::MAX))
                .or(default.max_frames),
            max_bytes: max_bytes.map_or(default.max_bytes, |b| {
                usize::try_from(b).unwrap_or(usize::MAX)
            }),
        }
    }

    /// The share one of `workers` parallel stores gets, so the run as a whole
    /// stays inside the budget. The frame cap is per stream and is not split.
    #[must_use]
    pub fn per_worker(self, workers: usize) -> Self {
        Self {
            max_frames: self.max_frames,
            max_bytes: self.max_bytes / workers.max(1),
        }
    }
}

/// Central store for all tracked RTP streams.
///
/// Streams are indexed by `StreamKey` for O(1) lookup. When the store
/// reaches its capacity limit, the oldest stream (by insertion order) is
/// evicted to make room.
///
/// # Examples
///
/// ```
/// use sipnab::StreamStore;
/// use sipnab::rtp::parser::parse_rtp_header;
///
/// let mut store = StreamStore::new(4096);
/// assert!(store.is_empty());
///
/// // Streams are created by feeding parsed RTP packets to
/// // `process_rtp` and linked to SIP dialogs via the SDP linkers;
/// // `streams_for` then yields exactly one call's media:
/// assert_eq!(store.streams_for("no-such-call@example.com").count(), 0);
/// ```
#[derive(Debug)]
pub struct StreamStore {
    /// All tracked streams, keyed by `StreamKey` in insertion order.
    streams: IndexMap<StreamKey, RtpStream, ahash::RandomState>,
    /// SSRC → keys of streams carrying it, in insertion order. RTCP
    /// reports identify streams by SSRC only; without this, every report
    /// block linear-scanned the whole store. Kept consistent on
    /// insert/evict/clear.
    ssrc_index: std::collections::HashMap<u32, VecDeque<StreamKey>, ahash::RandomState>,
    /// Maximum number of concurrent streams before eviction.
    max_streams: usize,
    /// Per-stream frame cap for retained audio; `None` keeps the whole stream.
    max_audio_frames: Option<usize>,
    /// Budget for retained audio across every stream, in charged bytes.
    max_audio_bytes: usize,
    /// Charged bytes the streams' audio buffers hold now: every buffer's
    /// capacity times [`AUDIO_SLOT_BYTES`] plus [`audio_payload_charge`] of
    /// every payload held.
    audio_bytes_retained: usize,
    /// Where the search for the oldest stream with audio to release resumes,
    /// so a run of emptied streams at the front is walked once rather than
    /// on every frame.
    audio_release_cursor: usize,
    /// Whether G.711/Opus payloads are cloned into per-stream buffers for
    /// WAV export / playback. On by default (the TUI exports on demand);
    /// batch mode turns it off — nothing there ever reads the buffers, so
    /// buffering was a per-packet allocation for nothing.
    audio_capture: bool,
    /// SDP-negotiated media endpoints seen so far, keyed by `(addr, port)` in
    /// insertion order. Consulted when a stream is first created so dynamic
    /// payload types resolve from packet one (see `SdpEndpoint`). Bounded to
    /// `max_streams` with oldest-out eviction so a flood of unique calls can't
    /// grow it without limit (mirrors the stream cap, SNB-0004 robustness).
    sdp_endpoints: IndexMap<(IpAddr, u16), SdpEndpoint, ahash::RandomState>,
    /// `a=rtcp` ports: the RTCP endpoint an SDP named, mapped to the RTP
    /// endpoint whose `sdp_endpoints` entry it belongs to. Bounded like
    /// `sdp_endpoints`. Read by [`StreamStore::call_for_rtcp`].
    rtcp_ports: IndexMap<(IpAddr, u16), (IpAddr, u16), ahash::RandomState>,
    /// Whether to record the sockets of streams nothing explains.
    record_new_orphans: bool,
    /// Those sockets, until something drains them.
    new_orphan_sockets: Vec<(IpAddr, u16)>,
    /// Orphan streams never offered to the reconciler because the buffer was
    /// full. See [`StreamStore::orphan_sockets_dropped`].
    orphan_sockets_dropped: u64,
    /// `(addr, port)` → keys of streams whose src OR dst is that endpoint.
    /// Without it, linking an SDP media endpoint to its stream(s) linear-scanned
    /// the whole store on every SDP-bearing SIP message — O(streams) per message,
    /// O(calls²) overall (SNB-0015). Kept consistent on insert/evict/clear, just
    /// like `ssrc_index`.
    endpoint_index:
        std::collections::HashMap<(IpAddr, u16), VecDeque<StreamKey>, ahash::RandomState>,
    /// Call-ID → keys of the streams linked to that call. Without it,
    /// [`Self::streams_for`] scanned the whole store for each call, and a
    /// batch `--filter` reading a stream field asked once per SIP message:
    /// O(streams) per message. A stream's `associated_dialog` is set only
    /// while it is unset, so a key joins one call's list, once; the list is
    /// kept on insert, link, evict, merge and clear, like `ssrc_index`.
    call_index: std::collections::HashMap<Box<str>, VecDeque<StreamKey>, ahash::RandomState>,
    /// Provenance side-table: what the far end asserted about a stream, and
    /// whether its jitter estimator was restarted. Separate from `streams` so
    /// a remote assertion can never be mistaken for a local measurement by a
    /// caller reading `RtpStream`. Kept consistent on evict/clear/merge, like
    /// the other indexes.
    provenance: std::collections::HashMap<StreamKey, StreamProvenance, ahash::RandomState>,
    /// Probe (SNB-0015): cumulative count of per-stream visits performed while
    /// linking SDP endpoints to streams. This is the work that was O(calls²); the
    /// endpoint index keeps it O(calls). Read via `link_scan_iters` and exposed
    /// in batch stats so the scaling is observable and any regression is caught.
    link_scan_iters: u64,
    /// Probe (SNB-0015): cumulative number of entries shifted while evicting
    /// streams once the store is at `max_streams`. `IndexMap::shift_remove_index(0)`
    /// is O(n), so evicting one-at-a-time under sustained cap pressure was
    /// O(streams) per packet → O(calls²). Batched eviction amortizes it to O(1)
    /// per insertion. A value near evictions×max_streams means the regression is back.
    evict_shift_work: u64,
    /// Streams discarded at `max_streams`, for the life of the store; a
    /// merge adds its workers'. Read by
    /// [`StreamStore::total_capacity_streams_evicted`].
    capacity_streams_evicted: u64,
    /// What `/metrics` publishes as counters about these streams.
    counts: StreamCounts,
    /// Structural-change counter for cache invalidation — see
    /// `Self::generation`.
    generation: u64,
    /// Relay control traffic's retried commands, per control socket (RP4).
    /// Here rather than beside the relay's pairing table because that table
    /// outlives a capture, and a capture opened twice would read every
    /// command of the second pass as a retry of the first.
    relay_control: crate::relay_vocab::ControlChannels,
    /// SSRC and socket pair (session 0) → the session of the stream that
    /// currently receives its packets, for the pairs whose first stream a
    /// later call replaced. A pair absent here is on session 0. See
    /// [`StreamKey::session`].
    live_sessions: std::collections::HashMap<StreamKey, u32, ahash::RandomState>,
    /// For each Call-ID more than one call used, the newest call's key (see
    /// [`crate::sip::call_reuse`]): what [`Self::newest_call`] answers. Set
    /// by [`Self::follow_call`]; at most `max_streams`, oldest forgotten first.
    newest_calls: IndexMap<String, String, ahash::RandomState>,
    /// Counter bumped each time an SDP endpoint is recorded for the first
    /// time or moved to a different Call-ID. See `SdpEndpoint::bound_seq`.
    binding_seq: u64,
    /// The frame whose SDP or relay control is being learned, while
    /// [`StreamStore::learning_at`] runs.
    learning_frame: Option<crate::capture::packet::FrameLocator>,
    /// Where each SDP endpoint was learned, for the entries learned with a
    /// frame: only a `--cores` worker's.
    endpoints_learned: LearnedColumn,
    /// Where each `a=rtcp` port was learned, as `endpoints_learned`.
    rtcp_learned: LearnedColumn,
}

/// Whether a stream bound to `stream_call`, which began when the store's
/// binding counter read `began_at`, now carries a different call.
///
/// `endpoints` are the SDP endpoints currently recorded for the stream's two
/// sockets, as `(call_id, bound_seq)`. The answer is yes when one of them
/// names another Call-ID AND was bound after the stream began: SDP from a
/// later call renegotiated a socket this stream uses. Both conditions, and
/// each for a reason:
///
/// - A stream bound to no call has nothing to be replaced by: the SDP that
///   names its call binds it, and that is not a second call.
/// - An endpoint already naming another call when the stream began is not a
///   change. A signaling-only B2BUA forwards one party's SDP under a second
///   Call-ID, so one socket can be named by two calls for a whole call; with
///   the age test missing, a stream there would split on every packet.
#[must_use]
fn renegotiated_by_another_call<'a>(
    stream_call: Option<&str>,
    began_at: u64,
    endpoints: impl IntoIterator<Item = (&'a str, u64)>,
) -> bool {
    let Some(mine) = stream_call else {
        return false;
    };
    endpoints
        .into_iter()
        .any(|(call, bound_seq)| bound_seq > began_at && call != mine)
}

impl StreamStore {
    /// Create a new store with the given stream capacity limit.
    pub fn new(max_streams: usize) -> Self {
        Self {
            streams: IndexMap::with_capacity_and_hasher(
                max_streams.min(1024),
                ahash::RandomState::default(),
            ),
            ssrc_index: std::collections::HashMap::default(),
            max_streams,
            max_audio_frames: AudioLimits::default().max_frames,
            max_audio_bytes: AudioLimits::default().max_bytes,
            audio_bytes_retained: 0,
            audio_release_cursor: 0,
            audio_capture: true,
            sdp_endpoints: IndexMap::default(),
            rtcp_ports: IndexMap::default(),
            record_new_orphans: false,
            new_orphan_sockets: Vec::new(),
            orphan_sockets_dropped: 0,
            endpoint_index: std::collections::HashMap::default(),
            call_index: std::collections::HashMap::default(),
            provenance: std::collections::HashMap::default(),
            link_scan_iters: 0,
            evict_shift_work: 0,
            capacity_streams_evicted: 0,
            counts: StreamCounts::default(),
            generation: 0,
            relay_control: crate::relay_vocab::ControlChannels::default_capacity(),
            live_sessions: std::collections::HashMap::default(),
            newest_calls: IndexMap::default(),
            binding_seq: 0,
            learning_frame: None,
            endpoints_learned: LearnedColumn::default(),
            rtcp_learned: LearnedColumn::default(),
        }
    }

    /// Remember that `key` is the newest call that uses `sip_call_id`, so what
    /// names a call by its Call-ID alone, a media relay's control traffic,
    /// links to that one.
    pub fn follow_call(&mut self, sip_call_id: &str, key: &str) {
        if let Some(held) = self.newest_calls.get_mut(sip_call_id) {
            // A late message of an earlier call does not make it the newest.
            if occurrence_of(key) > occurrence_of(held) {
                key.clone_into(held);
            }
            return;
        }
        if self.newest_calls.len() >= self.max_streams.max(1) {
            self.newest_calls.shift_remove_index(0);
        }
        self.newest_calls
            .insert(sip_call_id.to_owned(), key.to_owned());
    }

    /// Forget what [`Self::follow_call`] remembered of `sip_call_id`: the dialog
    /// store holds one call with it again, under the Call-ID itself.
    pub fn forget_reuse(&mut self, sip_call_id: &str) {
        if !self.newest_calls.is_empty() {
            self.newest_calls.shift_remove(sip_call_id);
        }
    }

    /// The key of the newest call that uses `sip_call_id`: the Call-ID itself
    /// unless more than one call used it.
    #[must_use]
    pub fn newest_call<'a>(&'a self, sip_call_id: &'a str) -> &'a str {
        self.newest_calls
            .get(sip_call_id)
            .map_or(sip_call_id, String::as_str)
    }

    /// Link each stream to the call `call_at` names for the call it is linked
    /// to and the time of its first packet.
    ///
    /// For a `--cores` merge: each worker tells the calls that reused a
    /// Call-ID apart from the messages it read alone, and only the merged
    /// dialogs say which calls there were.
    pub fn relink(&mut self, call_at: impl Fn(&str, DateTime<Utc>) -> Option<String>) {
        let moved: Vec<(StreamKey, String, String)> = self
            .streams
            .iter()
            .filter_map(|(key, stream)| {
                let from = stream.associated_dialog.as_deref()?;
                let to = call_at(from, stream.first_seen)?;
                (to != from).then(|| (key.clone(), from.to_owned(), to))
            })
            .collect();
        for (key, from, to) in moved {
            self.unindex_call(&key, &from);
            self.index_call(&key, &to);
            if let Some(stream) = self.streams.get_mut(&key) {
                stream.associated_dialog = Some(to);
                stream.recheck_call = true;
                self.generation += 1;
            }
        }
    }

    /// Run `learn` with `frame` as the read position of every SDP endpoint
    /// and `a=rtcp` port it records or refreshes.
    ///
    /// For a `--cores` worker, whose store is merged with the others' at the
    /// end of the run: the merge keeps, for an endpoint several workers
    /// learned, the entry the LATEST read refreshed, which is the entry a
    /// single store fed every packet in read order holds (see
    /// [`Self::merge_in_read_order`]). Every other caller learns without
    /// one, and nothing reads the position there.
    ///
    /// # Side effects
    ///
    /// None beyond `learn`'s: the position is cleared again when it returns.
    pub fn learning_at<R>(
        &mut self,
        frame: Option<crate::capture::packet::FrameLocator>,
        learn: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let outer = std::mem::replace(&mut self.learning_frame, frame);
        let out = learn(self);
        self.learning_frame = outer;
        out
    }

    /// The key of the stream that receives packets on `flow`'s SSRC and
    /// socket pair now. `flow.session` is ignored.
    fn live_key(&self, flow: &StreamKey) -> StreamKey {
        let flow = flow.flow();
        match self.live_sessions.get(&flow) {
            Some(&session) => StreamKey { session, ..flow },
            None => flow,
        }
    }

    /// Whether `key` is the stream receiving its pair's packets now, rather
    /// than one a later call on the same SSRC and sockets replaced.
    fn is_live(&self, key: &StreamKey) -> bool {
        self.live_key(key).session == key.session
    }

    /// The stream that a packet with `flow`'s SSRC, source and destination
    /// belongs to now.
    ///
    /// [`Self::get`] answers for one exact key, and an RTP packet carries no
    /// session: when two calls reused the SSRC and sockets, this is the later
    /// call's stream. `flow.session` is ignored.
    #[must_use]
    pub fn get_live(&self, flow: &StreamKey) -> Option<&RtpStream> {
        self.streams.get(&self.live_key(flow))
    }

    /// The `a=rtpmap` bindings of the session that owns the stream `flow`
    /// belongs to now, or `None` when no SDP ties the stream to one.
    ///
    /// Read from the SDP endpoint on the stream's source or destination socket
    /// that names the stream's own dialog: the same two sockets, and the same
    /// Call-ID, that [`Self::link_endpoint_from`] and `resolve_from_sdp` bound
    /// the stream through. So a stream sent from a socket nobody advertised
    /// (NAT, a media relay) reads the rtpmap of the SDP that advertised its
    /// destination, exactly as it is linked to that SDP's dialog, and an
    /// endpoint another call's SDP named on the other socket is never read.
    ///
    /// `None` for a stream with no dialog, and for one whose endpoint the
    /// bounded endpoint map has since evicted.
    #[must_use]
    pub fn negotiated_rtpmap(&self, flow: &StreamKey) -> Option<&[(u8, String, u32)]> {
        let stream = self.get_live(flow)?;
        let call_id = stream.associated_dialog.as_deref()?;
        [stream.key.src, stream.key.dst]
            .into_iter()
            .filter_map(|socket| self.sdp_endpoints.get(&(socket.ip(), socket.port())))
            .find(|endpoint| endpoint.call_id == call_id)
            .map(|endpoint| endpoint.rtpmap.as_slice())
    }

    /// Record one decoded telephone event on the stream `flow` belongs to
    /// now, up to [`crate::rtp::stream::MAX_KEY_PRESSES`] per stream. A flow
    /// with no stream records nothing.
    pub fn record_key_press(&mut self, flow: &StreamKey, press: crate::rtp::dtmf::DtmfEvent) {
        let key = self.live_key(flow);
        if let Some(stream) = self.streams.get_mut(&key)
            && stream.key_presses.len() < crate::rtp::stream::MAX_KEY_PRESSES
        {
            stream.key_presses.push(press);
        }
    }

    /// Whether the live stream at `index`, keyed `key`, must give way to a new
    /// one because a different call renegotiated one of its sockets after it
    /// began.
    ///
    /// Takes the index the caller already looked up, so a packet pays one
    /// hash of its key in `streams`, not one here and another to update it.
    ///
    /// Looks the endpoints up only when [`RtpStream::recheck_call`] says that
    /// the answer can have changed, and clears the mark when it is no. The
    /// answer depends on the stream's call and on the call and the age of the
    /// endpoints on its two sockets; everything that writes one of them sets
    /// the mark.
    fn call_changed(&mut self, index: usize, key: &StreamKey) -> bool {
        let Some((_, stream)) = self.streams.get_index_mut(index) else {
            return false;
        };
        // A debug build asks anyway, so that every test finds a write that
        // changed the answer and left the mark clear.
        if !stream.recheck_call && !cfg!(debug_assertions) {
            return false;
        }
        let endpoints = [key.src, key.dst].into_iter().filter_map(|sock| {
            self.sdp_endpoints
                .get(&(sock.ip(), sock.port()))
                .map(|e| (e.call_id.as_str(), e.bound_seq))
        });
        let changed = renegotiated_by_another_call(
            stream.associated_dialog.as_deref(),
            stream.binding_seq_at_start,
            endpoints,
        );
        debug_assert!(
            stream.recheck_call || !changed,
            "another call took a socket of this stream and recheck_call was not set"
        );
        stream.recheck_call = changed;
        changed
    }

    /// Monotonic structural-change counter: bumped when the stream SET, a
    /// stream's dialog association or its resolved codec changes (new
    /// stream, link, merge, clear) — NOT by per-packet counter/last-seen
    /// updates. The TUI keys its cached per-dialog codec segments (and the
    /// ladder layout derived from them) on this, so live RTP on an
    /// established call keeps hitting the cache while anything that could
    /// change what `streams_for` yields invalidates it.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Cumulative per-stream visits during SDP-endpoint linking (SNB-0015 probe).
    /// With the endpoint index this grows ~linearly with calls; a quadratic value
    /// signals the index was bypassed (the old full-store scan).
    pub fn link_scan_iters(&self) -> u64 {
        self.link_scan_iters
    }

    /// Cumulative entries shifted during stream eviction (SNB-0015 probe). With
    /// batched eviction this stays ~O(streams); a value near evictions×max_streams
    /// signals the O(n)-per-eviction regression returned.
    pub fn evict_shift_work(&self) -> u64 {
        self.evict_shift_work
    }

    /// Streams discarded at `--max-streams` over the store's life, a merge's
    /// workers included: each is media that left every report.
    #[must_use]
    pub fn total_capacity_streams_evicted(&self) -> u64 {
        self.capacity_streams_evicted
    }

    /// What was counted about the streams since the process started. Nothing
    /// that leaves the store takes from it, [`Self::clear`] included.
    #[must_use]
    pub fn counts(&self) -> &StreamCounts {
        &self.counts
    }

    /// Count each stream a call claimed, and the quality of each stream that
    /// is over, unless they were counted before; see
    /// [`crate::event_counts::count_ended`].
    ///
    /// A stream is over when no packet of it came for [`QUIET_SWEEPS`]. One
    /// that sends again after that is not counted again.
    pub(crate) fn count_ended(&mut self, look: Look) {
        self.count_ended_among(self.streams.len(), look);
    }

    /// [`Self::count_ended`] for the oldest `n` streams.
    fn count_ended_among(&mut self, n: usize, look: Look) {
        let mut counts = std::mem::take(&mut self.counts);
        for index in 0..n {
            let Some((_, stream)) = self.streams.get_index_mut(index) else {
                break;
            };
            if stream.watched.ended {
                continue;
            }
            if !stream.watched.claimed && !stream.orphaned() {
                stream.watched.claimed = true;
                counts.claimed += 1;
            }
            if stream.watched.look(look, stream.packet_count) < QUIET_SWEEPS {
                continue;
            }
            stream.watched.ended = true;
            if !stream.watched.claimed {
                counts.unclaimed += 1;
            }
            let Some((_, stream)) = self.streams.get_index(index) else {
                break;
            };
            counts.ended(StreamQuality {
                mos: MosDelay::from_capture(self).score(stream),
                jitter_ms: stream.jitter,
                loss_percent: (stream.packet_count + stream.lost_packets > 0)
                    .then(|| stream.loss_percent()),
            });
        }
        self.counts = counts;
    }

    /// Enable or disable audio payload buffering (see the field docs).
    pub fn set_audio_capture(&mut self, enabled: bool) {
        self.audio_capture = enabled;
    }

    /// Whether this store is buffering audio payloads.
    ///
    /// Exposed so a caller's retention decision can be asserted against the
    /// store it configured, without routing RTP through it first. The setter
    /// alone left the resulting state unobservable, so a caller that computed
    /// the right answer and failed to apply it read exactly like one that
    /// applied it — which is how `app::batch` shipped a run that retained
    /// audio nothing in it could read.
    pub fn audio_capture(&self) -> bool {
        self.audio_capture
    }

    /// Cap the audio frames retained per stream; the oldest frame goes first
    /// and is counted in [`RtpStream::payload_frames_dropped`]. Without a cap
    /// a stream's whole call is retained, inside the budget.
    pub fn set_max_audio_frames(&mut self, max: usize) {
        self.max_audio_frames = Some(max);
    }

    /// Set the budget for retained audio across every stream, in charged bytes
    /// (see [`audio_payload_charge`] and [`AUDIO_SLOT_BYTES`]).
    pub fn set_max_audio_bytes(&mut self, max: usize) {
        self.max_audio_bytes = max;
    }

    /// Apply both audio retention limits.
    pub fn set_audio_limits(&mut self, limits: AudioLimits) {
        self.max_audio_frames = limits.max_frames;
        self.max_audio_bytes = limits.max_bytes;
    }

    /// The audio retention limits this store applies.
    ///
    /// Readable for the reason [`Self::audio_capture`] is: a caller that
    /// computed the right limits and failed to apply them reads exactly like
    /// one that applied them until a long call arrives.
    #[must_use]
    pub fn audio_limits(&self) -> AudioLimits {
        AudioLimits {
            max_frames: self.max_audio_frames,
            max_bytes: self.max_audio_bytes,
        }
    }

    /// Charged bytes every stream's retained audio holds now.
    #[must_use]
    pub fn audio_bytes_retained(&self) -> usize {
        self.audio_bytes_retained
    }

    /// Release every frame of audio retained for `call_id`'s streams and give
    /// the buffers' memory back, counting the frames on each stream in
    /// [`RtpStream::payload_frames_released_after_export`].
    ///
    /// A live run calls this once the call's vCon container is written, so
    /// the audio of ended calls does not accumulate for the length of the
    /// run. Returns how many frames were released.
    pub fn release_audio_for(&mut self, call_id: &str) -> u64 {
        let mut released = 0u64;
        for stream in self.streams.values_mut() {
            if stream.associated_dialog.as_deref() != Some(call_id) {
                continue;
            }
            let frames = stream.payload_buffer.len() as u64;
            self.audio_bytes_retained = self
                .audio_bytes_retained
                .saturating_sub(buffer_charge(&stream.payload_buffer));
            stream.payload_buffer = std::collections::VecDeque::new();
            stream.payload_since = None;
            stream.payload_frames_released_after_export = stream
                .payload_frames_released_after_export
                .saturating_add(frames);
            released = released.saturating_add(frames);
        }
        released
    }

    /// Retain one frame of `audio` on the stream at `index`, then apply the
    /// per-stream cap and the budget.
    ///
    /// The cap drops the stream's own oldest frame. The budget releases the
    /// earliest frames of the OLDEST stream that holds any, which is normally
    /// an ended call, until the total is back inside it. Both are counted on
    /// the stream that lost the frames, so its export says PARTIAL and why.
    fn retain_payload(&mut self, index: usize, frame: RetainedFrame, at: DateTime<Utc>) {
        let Some((_, stream)) = self.streams.get_index_mut(index) else {
            return;
        };
        let buffer = &mut stream.payload_buffer;
        if let Some(cap) = self.max_audio_frames
            && buffer.len() >= cap
            && let Some(old) = buffer.pop_front()
        {
            self.audio_bytes_retained = self
                .audio_bytes_retained
                .saturating_sub(audio_payload_charge(old.payload.len()));
            // Counted, so the export can say the ring wrapped rather than
            // reporting the buffer's duration as the call's.
            stream.payload_frames_dropped = stream.payload_frames_dropped.saturating_add(1);
        }
        if stream.payload_buffer.is_empty() {
            stream.payload_since = Some(at);
        }
        let buffer = &mut stream.payload_buffer;
        let capacity_before = buffer.capacity();
        let charge = audio_payload_charge(frame.payload.len());
        buffer.push_back(frame);
        let grown = buffer.capacity().saturating_sub(capacity_before);
        self.audio_bytes_retained = self
            .audio_bytes_retained
            .saturating_add(charge)
            .saturating_add(grown * AUDIO_SLOT_BYTES);
        while self.audio_bytes_retained > self.max_audio_bytes {
            if !self.release_oldest_frame() {
                break;
            }
        }
    }

    /// Release the earliest retained frame of the oldest stream holding any,
    /// counted in [`RtpStream::payload_frames_released`]. A buffer emptied
    /// this way gives its memory back. `false` when no stream holds audio.
    fn release_oldest_frame(&mut self) -> bool {
        let n = self.streams.len();
        for _ in 0..=n {
            if self.audio_release_cursor >= n {
                self.audio_release_cursor = 0;
            }
            let Some((_, stream)) = self.streams.get_index_mut(self.audio_release_cursor) else {
                return false;
            };
            if let Some(old) = stream.payload_buffer.pop_front() {
                let mut freed = audio_payload_charge(old.payload.len());
                if stream.payload_buffer.is_empty() {
                    freed += stream.payload_buffer.capacity() * AUDIO_SLOT_BYTES;
                    stream.payload_buffer = std::collections::VecDeque::new();
                    stream.payload_since = None;
                }
                stream.payload_frames_released = stream.payload_frames_released.saturating_add(1);
                self.audio_bytes_retained = self.audio_bytes_retained.saturating_sub(freed);
                return true;
            }
            self.audio_release_cursor += 1;
        }
        false
    }

    /// Process an RTP packet: create a new stream or update an existing one.
    ///
    /// Uses the packet's 5-tuple (src/dst addresses and ports) combined with
    /// the RTP SSRC to form the stream key.
    ///
    /// # Arguments
    ///
    /// * `parsed` — the captured packet (addresses, ports, raw payload).
    /// * `rtp` — the already-parsed RTP header for that payload.
    /// * `timestamp` — wall-clock arrival time fed to the stream trackers.
    ///
    /// # Side effects
    ///
    /// * Existing stream: delegates to `RtpStream::update` (jitter, loss,
    ///   interval accounting) and, when audio capture is on and the codec
    ///   is capturable, appends the payload to the stream's ring buffer
    ///   (oldest-out at `max_audio_frames`). No generation bump.
    /// * New stream: may batch-evict the oldest streams via
    ///   `ensure_capacity`, resolves codec/clock/dialog from any
    ///   previously seen SDP endpoint, registers the key in the SSRC and
    ///   endpoint indexes, inserts the stream, and bumps the generation.
    pub fn process_rtp(
        &mut self,
        parsed: &ParsedPacket,
        rtp: &RtpHeader,
        timestamp: DateTime<Utc>,
    ) {
        self.record_rtp(parsed, rtp, timestamp, false);
    }

    /// [`process_rtp`](Self::process_rtp) for a packet whose payload sipnab
    /// decrypted from SRTP: `parsed.payload` holds the plaintext.
    ///
    /// A separate entry point so that "this payload is plaintext" is said by
    /// the one caller that knows it, the capture pipeline's SRTP branch, and
    /// every other caller keeps meaning "as captured".
    pub fn process_decrypted_rtp(
        &mut self,
        parsed: &ParsedPacket,
        rtp: &RtpHeader,
        timestamp: DateTime<Utc>,
    ) {
        self.record_rtp(parsed, rtp, timestamp, true);
    }

    /// The body of [`process_rtp`](Self::process_rtp) and
    /// [`process_decrypted_rtp`](Self::process_decrypted_rtp).
    fn record_rtp(
        &mut self,
        parsed: &ParsedPacket,
        rtp: &RtpHeader,
        timestamp: DateTime<Utc>,
        decrypted: bool,
    ) {
        let mut key = self.live_key(&StreamKey::new(
            rtp.ssrc,
            SocketAddr::new(parsed.src_addr, parsed.src_port),
            SocketAddr::new(parsed.dst_addr, parsed.dst_port),
        ));
        // One lookup of the key in `streams` serves the renegotiation check,
        // the update and the audio retention below.
        let mut found = self.streams.get_index_of(&key);
        // A later call renegotiated this stream's sockets and reuses its
        // SSRC: this packet is that call's, and starts its own stream. The
        // finished one stays in the store under its own session, bound to
        // its own call, with only its own packets.
        if found.is_some_and(|index| self.call_changed(index, &key)) {
            key.session += 1;
            self.live_sessions.insert(key.flow(), key.session);
            found = self.streams.get_index_of(&key);
        }

        // RFC 3550 §5.1 padding is not payload. Counting it inflated the
        // octet total that becomes the reported bitrate, and put padding
        // octets into the audio buffer where they became exported samples.
        let payload_len = rtp.payload(&parsed.payload).len();

        if let Some((index, stream)) =
            found.and_then(|index| Some((index, self.streams.get_index_mut(index)?.1)))
        {
            stream.update(rtp, timestamp, payload_len);
            // What mode the sender actually used, which no SDP can answer:
            // AMR switches per frame under congestion, and the nine AMR-WB
            // modes span a full MOS point.
            stream.record_amr_frame(rtp.payload(&parsed.payload));
            // Latest marking, so a mid-stream re-marking becomes visible
            // against `dscp_first`. Guarded on `is_some` rather than assigned
            // unconditionally: a stream that mixes observed frames with
            // HEP-fed ones must not have its last known marking erased by a
            // packet that carried none.
            if parsed.dscp.is_some() {
                stream.dscp_last = parsed.dscp;
            }
            let keep = note_protection(stream, decrypted);
            // Capture G.711 payload for audio export, inside the per-stream
            // cap and the budget (see `retain_payload`). Only packets of the
            // stream's own payload type: Comfort Noise (RFC 3389) and DTMF
            // events (RFC 4733) share the SSRC, and decoded as speech they put
            // noise in the file and repeated timestamps on its timeline.
            let capturable = keep
                && self.audio_capture
                && rtp.payload_type == stream.payload_type
                && is_audio_capturable(stream.codec.as_deref());
            let audio_slice = rtp.payload(&parsed.payload);
            if capturable && !audio_slice.is_empty() {
                self.retain_payload(
                    index,
                    RetainedFrame::new(rtp.timestamp, rtp.sequence, audio_slice.to_vec()),
                    timestamp,
                );
            }
        } else {
            self.ensure_capacity();
            let mut stream = RtpStream::new(key.clone(), rtp, timestamp);
            stream.octet_count = payload_len as u64;
            stream.binding_seq_at_start = self.binding_seq;
            // Where this stream began, recorded once and never again (#128).
            // This branch runs only for a key the store has not seen, so it is
            // by construction the first packet of the stream — writing it in
            // the `get_mut` branch above instead would leave every stream
            // citing its most recent frame rather than its first.
            //
            // Cloning an `Option<FrameRef>` is a refcount bump on an `Arc<str>`
            // already interned once per source, plus two words. Paid per
            // STREAM, not per packet: a 425-packet call pays it once.
            //
            // `None` when the packet had no origin (live capture, HEP, a
            // synthetic packet). Left `None` rather than filled in from a
            // neighbor — a stream with no provenance must say so.
            // STREAM, not per packet -- and now the refcount is paid here
            // too, once per stream, rather than once per parsed frame.
            stream.first_frame = parsed.retained_frame_ref();
            // Which source carried the media, stamped in the same branch and
            // from the same packet as `first_frame`. Without it a stream can
            // be told which source its DIALOG came from and still not know
            // whether that is the same one — so the cross-source flag would be
            // unanswerable from the half that is easiest to record.
            stream.input_origin = Some(parsed.input_origin);
            // The marking this stream started with, stamped in the same branch
            // and for the same reason as `first_frame`: this is by
            // construction the first packet of the key. `dscp_last` starts
            // equal, so `dscp_remarked()` is false for a one-packet stream
            // rather than reading an absent second value as a change.
            stream.dscp_first = parsed.dscp;
            stream.dscp_last = parsed.dscp;
            // RFC 3551 knows the clock rate for twenty-four static payload
            // types; `RtpStream::new` knows eight of them and answers 8000 Hz
            // for the rest. Correct it here, before the first packet feeds the
            // jitter estimate — the same reason the SDP resolution below runs
            // at creation (SNB-0007): a jitter sample folded in at the wrong
            // clock cannot be recomputed later.
            if let Some(hz) = rfc3551_clock_rate(rtp.payload_type) {
                stream.clock_rate = hz;
            }
            // Resolve codec/clock/dialog from any SDP already seen for this
            // endpoint, before any packet feeds the jitter estimate (SNB-0007).
            self.resolve_from_sdp(&mut stream);
            // After the resolve, which is what supplies the packing.
            stream.record_amr_frame(rtp.payload(&parsed.payload));
            // RE4's second trigger fires HERE, at creation, and only when
            // nothing explained the stream. Recording it at creation is what
            // makes "on an unexplained stream" an event rather than a periodic
            // rescan of the store.
            if self.record_new_orphans && stream.associated_dialog.is_none() {
                if self.new_orphan_sockets.len() + 2 <= MAX_PENDING_ORPHAN_SOCKETS {
                    self.new_orphan_sockets.push((key.src.ip(), key.src.port()));
                    self.new_orphan_sockets.push((key.dst.ip(), key.dst.port()));
                } else {
                    // Counted, not silently dropped: a stream that was never
                    // offered to the reconciler is a stream it was never given
                    // the chance to name, and that is a different fact from
                    // the relay not holding it.
                    self.orphan_sockets_dropped += 1;
                }
            }
            let keep = note_protection(&mut stream, decrypted);
            // Capture G.711 payload for audio export (first packet), charged
            // like every later one once the stream is in the store.
            let capturable =
                keep && self.audio_capture && is_audio_capturable(stream.codec.as_deref());
            self.ssrc_index
                .entry(key.ssrc)
                .or_default()
                .push_back(key.clone());
            self.index_endpoints(&key);
            // Linked at creation when SDP for this endpoint came first.
            if let Some(call_id) = stream.associated_dialog.as_deref() {
                self.index_call(&key, call_id);
            }
            let (index, _) = self.streams.insert_full(key, stream);
            self.generation += 1;
            let audio_slice = rtp.payload(&parsed.payload);
            if capturable && !audio_slice.is_empty() {
                self.retain_payload(
                    index,
                    RetainedFrame::new(rtp.timestamp, rtp.sequence, audio_slice.to_vec()),
                    timestamp,
                );
            }
        }
    }

    /// Record what RTCP asserted **beside** each stream's own measurement.
    ///
    /// Reception reports (SR/RR) are filed in the provenance side-table,
    /// readable via [`Self::remote_report`]; XR VoIP Metrics blocks are filed
    /// alongside them, readable via [`Self::remote_voip_metrics`]. Neither
    /// touches `RtpStream::jitter` or `RtpStream::lost_packets`, which stay
    /// what sipnab measured from the media it observed, and neither can
    /// therefore move MOS.
    ///
    /// This used to assign `stream.lost_packets = report.cumulative_lost` and
    /// `stream.jitter` from the report. Both were wrong twice over:
    ///
    /// - **The value.** `cumulative_lost` counts losses since the *reporter*
    ///   began receiving, on the *reporter's* path segment. Combining it with
    ///   a locally observed `packet_count` — which is what every loss
    ///   percentage in sipnab does — divides one endpoint's session-long count
    ///   by another observer's capture-window count. On real traffic that
    ///   turned streams with zero measured loss into streams reported at up to
    ///   50% loss with a MOS near the 1.0 floor, and no arithmetic recovers a
    ///   rate from those two numbers.
    /// - **The provenance.** RTCP is unauthenticated. Once the far end's claim
    ///   is written into the same field as sipnab's measurement, an operator
    ///   cannot tell which they are reading, a spoofed report moves the quality
    ///   score, and on a mid-path capture the two legitimately describe
    ///   different path segments — a disagreement worth seeing, not resolving
    ///   by overwrite.
    ///
    /// # Side effects
    ///
    /// For every reception report block inside an SR or RR, records the block
    /// against **every** tracked stream carrying the reported SSRC (a source
    /// relayed through the capture point appears under more than one 5-tuple;
    /// filing the report against an arbitrary one of them was itself a
    /// misattribution), incrementing that stream's `reports_seen`. For every
    /// VoIP Metrics block inside an XR, the same treatment against the same
    /// index, readable via [`Self::remote_voip_metrics`]. Other RTCP packet
    /// types and unknown SSRCs are ignored. Does not bump the generation — no
    /// stream's identity, dialog or codec changes.
    pub fn process_rtcp(
        &mut self,
        packets: &[RtcpPacket],
        observed_at: DateTime<Utc>,
        origin: Option<crate::capture::packet::FrameLocator>,
    ) {
        for pkt in packets {
            if let RtcpPacket::ExtendedReport(xr) = pkt {
                self.record_extended_report(xr, origin);
                continue;
            }
            let reports: &[ReceptionReport] = match pkt {
                RtcpPacket::SenderReport(sr) => &sr.reports,
                RtcpPacket::ReceiverReport(rr) => &rr.reports,
                _ => continue,
            };
            let reporter_ssrc = match pkt {
                RtcpPacket::SenderReport(sr) => sr.ssrc,
                RtcpPacket::ReceiverReport(rr) => rr.ssrc,
                _ => continue,
            };

            for report in reports {
                // O(1) via the SSRC index. Every matching stream is recorded,
                // not just the first: the index exists because one SSRC can
                // legitimately appear on several 5-tuples.
                let Some(keys) = self.ssrc_index.get(&report.ssrc) else {
                    continue;
                };
                let keys = keys.clone();
                for key in &keys {
                    // A stream a later call replaced is finished: a report
                    // about this SSRC now is about the live call's media.
                    if !self.is_live(key) {
                        continue;
                    }
                    let Some(stream) = self.streams.get(key) else {
                        continue;
                    };
                    // Milliseconds only when the clock rate is a fact. An
                    // assumed clock produces a number that looks like
                    // milliseconds and is not; the wire value is kept either
                    // way so nothing is lost.
                    let jitter_ms = (Self::grounding_of(stream) != ClockGrounding::Assumed
                        && stream.clock_rate > 0)
                        .then(|| f64::from(report.jitter) * 1000.0 / f64::from(stream.clock_rate));
                    let entry = self.provenance.entry(key.clone()).or_default();
                    let reports_seen = entry.remote.map_or(0, |r| r.reports_seen).saturating_add(1);
                    // Anchored on when sipnab SAW this report, which is what a
                    // passive tap has. `rtt_from_sender_report_echo` documents
                    // what that anchor costs; the short version is that it is
                    // the real round trip when the tap sits with the SR sender
                    // and a lower bound otherwise.
                    let round_trip_ms = crate::rtp::rtcp::rtt_from_sender_report_echo(
                        observed_at,
                        report.last_sr,
                        report.delay_since_sr,
                    );
                    entry.remote = Some(RemoteReceptionReport {
                        origin,
                        reporter_ssrc,
                        fraction_lost: report.fraction_lost,
                        cumulative_lost: report.cumulative_lost,
                        highest_seq: report.highest_seq,
                        jitter_timestamp_units: report.jitter,
                        jitter_ms,
                        round_trip_ms,
                        reports_seen,
                    });
                }
            }
        }
    }

    /// File an XR's VoIP Metrics blocks in the provenance side-table.
    ///
    /// The same rule as [`Self::process_rtcp`]: filed **beside** the stream's
    /// own numbers, never into them. RFC 3611 lets one XR carry several block
    /// types; only VoIP Metrics (BT=7) names a source SSRC whose reception it
    /// describes in figures comparable with sipnab's own, so it is the only
    /// one recorded here. The rest are decoded by
    /// [`parse_rtcp`](crate::rtp::rtcp::parse_rtcp) and go unrecorded, which
    /// is the honest state until something consumes them.
    ///
    /// # Side effects
    ///
    /// Records each block against **every** tracked stream carrying the
    /// reported SSRC — one source relayed through the capture point appears
    /// under more than one 5-tuple, and picking an arbitrary one of them is a
    /// misattribution. Unknown SSRCs are ignored. Does not bump the
    /// generation: no stream's identity, dialog or codec changes.
    fn record_extended_report(
        &mut self,
        xr: &ExtendedReport,
        origin: Option<crate::capture::packet::FrameLocator>,
    ) {
        for block in &xr.blocks {
            let XrBlock::VoipMetrics(metrics) = block else {
                continue;
            };
            let Some(keys) = self.ssrc_index.get(&metrics.ssrc) else {
                continue;
            };
            let keys = keys.clone();
            for key in &keys {
                // Live streams only, for the reason `process_rtcp` gives.
                if !self.streams.contains_key(key) || !self.is_live(key) {
                    continue;
                }
                let entry = self.provenance.entry(key.clone()).or_default();
                let reports_seen = entry
                    .voip_metrics
                    .map_or(0, |m| m.reports_seen)
                    .saturating_add(1);
                entry.voip_metrics = Some(RemoteVoipMetrics {
                    origin,
                    reporter_ssrc: xr.ssrc,
                    metrics: *metrics,
                    reports_seen,
                });
            }
        }
    }

    /// What a remote endpoint most recently asserted about this stream, if
    /// anything — never sipnab's own measurement. See
    /// [`RemoteReceptionReport`] for why the two are kept apart.
    pub fn remote_report(&self, key: &StreamKey) -> Option<&RemoteReceptionReport> {
        self.provenance.get(key).and_then(|p| p.remote.as_ref())
    }

    /// What an endpoint most recently asserted about this stream in an RTCP XR
    /// VoIP Metrics block, if anything — never sipnab's own measurement. See
    /// [`RemoteVoipMetrics`] for why the two are kept apart.
    pub fn remote_voip_metrics(&self, key: &StreamKey) -> Option<&RemoteVoipMetrics> {
        self.provenance
            .get(key)
            .and_then(|p| p.voip_metrics.as_ref())
    }

    /// The best round-trip figure available for this stream, and where it came
    /// from — or `None` when nothing reported one.
    ///
    /// # Why this needs a resolver at all
    ///
    /// Latency is the third of the three numbers that decide whether a call was
    /// acceptable, and it is the one sipnab cannot measure for itself: a
    /// passive tap sees one point on the path, and a round trip is by
    /// definition about two. So every figure here is somebody else's, and the
    /// two possible somebodies disagree in kind:
    ///
    /// - An XR VoIP Metrics block carries the reporting endpoint's OWN round
    ///   trip between the two RTP interfaces. That is the quantity ITU-T G.114
    ///   sets its ~150 ms guidance against, and it describes the call.
    /// - An RR's SR echo yields a figure anchored on the capture point, which
    ///   is the whole round trip only when the tap sits with the SR sender.
    ///
    /// XR therefore wins whenever one exists, and the source is returned beside
    /// the number rather than folded away, because an operator escalating on
    /// 200 ms needs to know whether that is the call or a path segment.
    ///
    /// XR is also rare — most stacks never emit one — which is why the echo
    /// path exists at all. Before it, `round_trip_delay` was parsed out of the
    /// XR block and dropped, so the answer to "was this call acceptable?" was
    /// unavailable on essentially every capture.
    ///
    /// # The cost of preferring evidence quality over recency
    ///
    /// This ranks by KIND, not by age, and that has a failure mode worth
    /// naming: an endpoint that sends one XR early and then only RRs leaves
    /// this reporting the opening figure for the rest of the call, while
    /// fresher echo-derived numbers go unused. On a path that degrades
    /// mid-call, the reported round trip is then the one from before it
    /// degraded.
    ///
    /// It is still the right ranking — the echo figure is anchored on the
    /// capture point and is a lower bound on most topologies, so a fresh weak
    /// measurement is not obviously better than a stale strong one — but the
    /// choice is a judgement, not a fact, and neither entry currently records
    /// WHEN it was filed, so nothing here could compare ages even if it wanted
    /// to. Fixing that means timestamping the provenance entries.
    ///
    /// # Returns
    ///
    /// `None` means NOT MEASURED, and callers must keep that distinct from a
    /// measured zero all the way to their own output. A stream with clean
    /// jitter, no loss and an unknown round trip is not a healthy stream; it is
    /// a stream with one unanswered question.
    pub fn round_trip(&self, key: &StreamKey) -> Option<(f64, RttSource)> {
        let p = self.provenance.get(key)?;
        // An XR that reports 0 ms is reported as 0 ms: that is the endpoint's
        // measurement, and second-guessing it here would be sipnab overwriting
        // a remote figure, which is the thing this whole side-table exists to
        // avoid.
        if let Some(xr) = p.voip_metrics.as_ref() {
            return Some((
                f64::from(xr.metrics.round_trip_delay),
                RttSource::XrVoipMetrics,
            ));
        }
        p.remote
            .as_ref()
            .and_then(|r| r.round_trip_ms)
            .map(|ms| (ms, RttSource::SenderReportEcho))
    }

    /// [`Self::round_trip`] for a stream you already hold.
    ///
    /// Every surface iterates `&RtpStream` rather than keys, and a stream
    /// carries its own key, so this saves each of them reaching into the key to
    /// ask a question about the stream in front of them.
    pub fn round_trip_for(&self, stream: &RtpStream) -> Option<(f64, RttSource)> {
        self.round_trip(&stream.key)
    }

    /// How a stream's RTP clock rate came to be known, or `None` if the stream
    /// is not tracked.
    pub fn clock_grounding(&self, key: &StreamKey) -> Option<ClockGrounding> {
        self.streams.get(key).map(Self::grounding_of)
    }

    /// A stream's measured interarrival jitter in milliseconds, or `None` when
    /// there is no honest number to give.
    ///
    /// `None` in two cases, both of which the bare `RtpStream::jitter` field
    /// reports as a plain `f64` that reads like a measurement:
    ///
    /// - The clock rate is [`ClockGrounding::Assumed`]. Jitter is an RTP
    ///   timestamp difference divided by the clock rate; with the wrong
    ///   divisor the result is not an imprecise measurement but a different
    ///   quantity. A dynamic payload type with no `a=rtpmap` gives no basis to
    ///   pick one, and the 8 kHz that gets assumed anyway produced jitter
    ///   figures in the millions of milliseconds on captured video.
    /// - The clock rate was corrected *after* packets had been folded in at
    ///   the wrong one, and the estimator has not yet re-converged
    ///   (`JITTER_CONVERGENCE_PACKETS` samples).
    ///
    /// Callers that must print something can still read `RtpStream::jitter`;
    /// this is the accessor for callers that would rather say "unknown".
    pub fn measured_jitter_ms(&self, key: &StreamKey) -> Option<f64> {
        let stream = self.streams.get(key)?;
        if Self::grounding_of(stream) == ClockGrounding::Assumed {
            return None;
        }
        if let Some(restart) = self.provenance.get(key).and_then(|p| p.jitter_restart_at)
            && stream.packet_count.saturating_sub(restart) < JITTER_CONVERGENCE_PACKETS
        {
            return None;
        }
        Some(stream.jitter)
    }

    /// Classify a stream's clock rate without borrowing the whole store.
    ///
    /// A dynamic payload type carries a codec name only because an SDP
    /// `a=rtpmap` supplied one, and the rtpmap that named the codec is the
    /// same line that supplied the clock rate — so `codec.is_some()` on a
    /// non-RFC-3551 payload type is exactly "resolved from rtpmap".
    fn grounding_of(stream: &RtpStream) -> ClockGrounding {
        if rfc3551_clock_rate(stream.payload_type).is_some() {
            ClockGrounding::Rfc3551
        } else if stream.codec.is_some() {
            ClockGrounding::Rtpmap
        } else {
            ClockGrounding::Assumed
        }
    }

    /// Every linked stream grouped by its Call-ID, from one pass over the
    /// store: for each call, the streams [`Self::streams_for`] gives, in the
    /// same order. For a caller that reads the streams of every dialog.
    #[must_use]
    pub fn by_call(&self) -> StreamsByCall<'_> {
        let mut groups: std::collections::HashMap<&str, Vec<&RtpStream>> =
            std::collections::HashMap::new();
        for stream in self.iter() {
            if let Some(call_id) = stream.associated_dialog.as_deref() {
                groups.entry(call_id).or_default().push(stream);
            }
        }
        StreamsByCall { groups }
    }

    /// All streams linked (via SDP or heuristics) to the given dialog's
    /// Call-ID. The one sanctioned way to answer "which streams belong to
    /// this call" — callers used to hand-roll this filter at ten sites.
    ///
    /// Each call costs the call's own streams, through the per-call index,
    /// not a pass over the store; the streams come in store order. A caller
    /// that asks for every dialog's streams can still group them in one pass
    /// with [`Self::by_call`].
    pub fn streams_for<'a>(&'a self, call_id: &'a str) -> impl Iterator<Item = &'a RtpStream> {
        #[cfg(test)]
        STREAMS_FOR_CALLS.with(|c| c.set(c.get() + 1));
        let mut positions: Vec<usize> = self
            .call_index
            .get(call_id)
            .map(|keys| {
                keys.iter()
                    .filter_map(|key| self.streams.get_index_of(key))
                    .collect()
            })
            .unwrap_or_default();
        // Store order, which a re-sort or a merge may have changed since the
        // keys were indexed.
        positions.sort_unstable();
        #[cfg(test)]
        STREAMS_FOR_VISITED.with(|c| c.set(c.get() + positions.len()));
        // Debug builds hold the index to the pass it replaces, on every call.
        debug_assert!(
            positions.iter().copied().eq(self
                .streams
                .values()
                .enumerate()
                .filter(|(_, s)| s.associated_dialog.as_deref() == Some(call_id))
                .map(|(i, _)| i)),
            "the per-call index for {call_id:?} disagrees with the store"
        );
        positions
            .into_iter()
            .filter_map(|i| self.streams.get_index(i).map(|(_, stream)| stream))
    }

    /// Record that the stream `key` is linked to `call_id`. Each caller is a
    /// stream's one link (its `associated_dialog` going from unset to set) or
    /// the insert of a key the map does not hold, so a key is never pushed
    /// twice.
    fn index_call(&mut self, key: &StreamKey, call_id: &str) {
        match self.call_index.get_mut(call_id) {
            Some(keys) => keys.push_back(key.clone()),
            None => {
                self.call_index
                    .insert(call_id.into(), VecDeque::from([key.clone()]));
            }
        }
    }

    /// Forget that the stream `key` is linked to `call_id`.
    fn unindex_call(&mut self, key: &StreamKey, call_id: &str) {
        if let Some(keys) = self.call_index.get_mut(call_id) {
            remove_key(keys, key);
            if keys.is_empty() {
                self.call_index.remove(call_id);
            }
        }
    }

    /// The RTP packets sipnab measured for one call: the sum of `packet_count`
    /// over the streams linked to that Call-ID (ST7 / C4).
    ///
    /// This is sipnab's OWN count -- packets it captured and correlated -- the
    /// `sipnab_measured` side of `--relay-compare`. It is bounded by what
    /// reached the capture point, which is not the same as what the relay saw,
    /// and the comparison's note says so. A call with no linked streams measures
    /// zero, which is a real answer (sipnab saw none), distinct from a relay
    /// that does not hold the call.
    #[must_use]
    pub fn measured_packet_count_for(&self, call_id: &str) -> u64 {
        self.streams_for(call_id).map(|s| s.packet_count).sum()
    }

    /// Link streams to a SIP dialog by matching the SDP media endpoint.
    ///
    /// When SDP is parsed from a SIP message, call this with the negotiated
    /// media address and port plus the dialog's Call-ID. Any stream whose
    /// source or destination matches the media endpoint gets linked.
    ///
    /// # Side effects
    ///
    /// Sets `associated_dialog` on each matching stream that is not yet
    /// linked -- which is what makes it no longer an orphan, since
    /// [`RtpStream::orphaned`] is derived from that field -- bumping the
    /// generation per newly linked stream; already-linked streams are left untouched. Also
    /// advances the `link_scan_iters` probe counter.
    pub fn link_to_dialog(&mut self, media_addr: IpAddr, media_port: u16, call_id: &str) {
        // Indexed: visit only the streams on this endpoint, not the whole store.
        let Some(keys) = self.endpoint_index.get(&(media_addr, media_port)) else {
            return;
        };
        let keys = keys.clone();
        self.link_scan_iters += keys.len() as u64;
        for key in &keys {
            if let Some(stream) = self.streams.get_mut(key)
                && stream.associated_dialog.is_none()
            {
                stream.associated_dialog = Some(call_id.to_string());
                stream.recheck_call = true;
                self.generation += 1;
                self.index_call(key, call_id);
            }
        }
    }

    /// Link streams to a SIP dialog and enrich codec/clock_rate from SDP.
    ///
    /// Like `Self::link_to_dialog`, but also propagates codec name and clock rate
    /// from SDP `a=rtpmap` entries to streams with dynamic payload types.
    /// This enables audio capture and export for codecs like Opus that use
    /// dynamic PT numbers (96-127).
    pub fn link_to_dialog_with_sdp(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        media: &SdpMedia,
    ) {
        self.link_to_dialog_with_sdp_from(
            media_addr,
            media_port,
            call_id,
            media,
            SdpProvenance::unknown(),
        );
    }

    /// [`link_to_dialog_with_sdp`](Self::link_to_dialog_with_sdp) plus where
    /// the advertising message came from and when.
    ///
    /// Split rather than added to the existing signature, following the same
    /// rule as the `ptime` split below: the callers that genuinely hold no
    /// message say nothing and get [`SdpProvenance::unknown`], instead of every
    /// call site growing two trailing arguments it has no answer for. The
    /// capture pipeline holds both and passes them.
    ///
    /// # Side effects
    ///
    /// As [`link_to_dialog_with_sdp`](Self::link_to_dialog_with_sdp), and
    /// additionally records the endpoint's provenance so a stream created
    /// later can be aged out (F3) and can say whether its binding crossed
    /// sources.
    pub fn link_to_dialog_with_sdp_from(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        media: &SdpMedia,
        provenance: SdpProvenance,
    ) {
        let rtpmap: Vec<(u8, String, u32)> = media
            .rtpmap
            .iter()
            .map(|rm| (rm.payload_type, rm.encoding.clone(), rm.clock_rate))
            .collect();
        self.link_endpoint_owned(
            media_addr,
            media_port,
            call_id,
            rtpmap,
            media.ptime,
            provenance,
        );
        // After the link, so the codec this depends on is already resolved on
        // every stream the endpoint index reached.
        self.remember_media_formats(media_addr, media_port, &media.fmtp);
        self.remember_media_protection(media_addr, media_port, is_srtp_profile(&media.proto));
        if let Some(rtcp_port) = media.rtcp_port {
            self.remember_rtcp_port(media_addr, media_port, rtcp_port);
        }
    }

    /// Associate every RTP stream on `media_addr:media_port` to `call_id` and,
    /// for dynamic payload types with no static codec, resolve codec + clock
    /// rate from the SDP `a=rtpmap` (`(payload_type, encoding, clock_rate)`).
    ///
    /// Idempotent and order-independent: it only fills an unset association /
    /// unknown codec, so it is safe to run both inline (as each SDP is seen)
    /// and again as a post-capture pass — the latter is what resolves streams
    /// created *after* their SDP, e.g. offline pcap replay where the INVITE/200
    /// is parsed before any RTP packet exists (SNB-0007).
    ///
    /// # Side effects
    ///
    /// What is known about the SDP endpoint registered for `(addr, port)`.
    ///
    /// Exposed because provenance is an ANSWER, not just an internal guard: it
    /// is what separates "a party advertised this address" from "a media relay
    /// allocated this port", and a caller diagnosing an attribution needs to
    /// be able to ask which one it got.
    #[must_use]
    pub fn sdp_endpoint_provenance(&self, addr: IpAddr, port: u16) -> Option<SdpProvenance> {
        self.sdp_endpoints.get(&(addr, port)).map(|e| e.provenance)
    }

    /// The Call-ID of the call an RTCP report between `src` and `dst` belongs
    /// to, from the media endpoints the calls' SDP set up.
    ///
    /// What `--hep-send` puts in the correlation chunk, so HOMER files the
    /// report under the call. Each end of the flow is tried, `src` first as
    /// heplify does (`CorrelateRTCP`, `src/decoder/correlator.go`), and an end
    /// belongs to a call when it is, on the address the SDP named:
    ///
    /// 1. the RTP port itself, which is where RTCP multiplexed with RTP
    ///    arrives ([RFC 5761 section 4](https://www.rfc-editor.org/rfc/rfc5761.html#section-4)). Taken whether or not the SDP said
    ///    `a=rtcp-mux`: the caller has already judged these bytes to be RTCP,
    ///    and they are on the call's media socket;
    /// 2. the port an `a=rtcp` attribute named ([RFC 3605 section 2.1](https://www.rfc-editor.org/rfc/rfc3605.html#section-2.1));
    /// 3. the RTCP companion of an even RTP port, one above it
    ///    ([RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11)), by `rtcp_companion_of`, the same rule
    ///    [`Self::attribute_media_quote`] places an ICMP quote with.
    ///
    /// An endpoint past its TTL at `at` claims nothing, as it claims no new
    /// RTP stream: the socket may belong to a later call by now.
    ///
    /// Two heplify behaviors are not reproduced. heplify also files the
    /// RTCP port under the address the SIP message came FROM, for a party
    /// behind NAT whose SDP names a private address; sipnab's endpoints are
    /// the addresses the SDP names. And heplify reads an address out of
    /// `a=rtcp:<port> IN IP4 <addr>`; sipnab's SDP parser keeps the port, so
    /// the port is taken on the media address.
    #[must_use]
    pub fn call_for_rtcp(
        &self,
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        at: DateTime<Utc>,
    ) -> Option<&str> {
        [src, dst].into_iter().find_map(|(ip, port)| {
            [
                Some((ip, port)),
                self.rtcp_ports.get(&(ip, port)).copied(),
                rtcp_companion_of(port).map(|rtp| (ip, rtp)),
            ]
            .into_iter()
            .flatten()
            .find_map(|rtp_endpoint| {
                let endpoint = self.sdp_endpoints.get(&rtp_endpoint)?;
                (!sdp_endpoint_expired(endpoint, at)).then_some(endpoint.call_id.as_str())
            })
        })
    }

    /// Remember that `a=rtcp` put the RTCP of `addr`:`rtp_port` on
    /// `rtcp_port`, for [`Self::call_for_rtcp`]. Bounded and evicted oldest
    /// first, as `sdp_endpoints` is, so a flood of offers cannot grow it.
    fn remember_rtcp_port(&mut self, addr: IpAddr, rtp_port: u16, rtcp_port: u16) {
        if !self.rtcp_ports.contains_key(&(addr, rtcp_port))
            && self.max_streams > 0
            && self.rtcp_ports.len() >= self.max_streams
        {
            let batch = (self.max_streams / 10).max(1).min(self.rtcp_ports.len());
            self.rtcp_ports.drain(0..batch);
            self.rtcp_learned.drop_front(batch);
        }
        let (index, known) = self
            .rtcp_ports
            .insert_full((addr, rtcp_port), (addr, rtp_port));
        self.rtcp_learned.note(
            index,
            self.rtcp_ports.len(),
            known.is_none(),
            self.learning_frame,
        );
    }

    /// Records/refreshes the endpoint in `sdp_endpoints` (for streams
    /// created later), then for each already-existing matching stream
    /// fills an unset `associated_dialog` and/or resolves an unknown
    /// codec + clock rate from the rtpmap, bumping the generation for
    /// each change. Advances the `link_scan_iters` probe counter.
    pub fn link_endpoint(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        rtpmap: &[(u8, String, u32)],
    ) {
        self.link_endpoint_with_ptime(media_addr, media_port, call_id, rtpmap, None);
    }

    /// [`link_endpoint`](Self::link_endpoint) plus the media description's
    /// `a=ptime`, which reaches `RtpStream::sdp_ptime_ms`.
    ///
    /// Split from `link_endpoint` rather than added to it so the callers that
    /// genuinely have no media description — the post-capture re-link sweep and
    /// the tests that build an rtpmap by hand — say `None` by not saying
    /// anything, instead of every call site growing a trailing argument it has
    /// no answer for.
    ///
    /// # Side effects
    ///
    /// As [`link_endpoint`](Self::link_endpoint), and additionally writes
    /// `sdp_ptime_ms` on every already-existing matching stream that has none.
    pub fn link_endpoint_with_ptime(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        rtpmap: &[(u8, String, u32)],
        ptime: Option<u32>,
    ) {
        self.link_endpoint_from(
            media_addr,
            media_port,
            call_id,
            rtpmap,
            ptime,
            SdpProvenance::unknown(),
        );
    }

    /// [`link_endpoint_with_ptime`](Self::link_endpoint_with_ptime) plus where
    /// the advertising message came from and when — the one that does the
    /// work; the three above are its no-provenance spellings.
    ///
    /// # Side effects
    ///
    /// As [`link_endpoint_with_ptime`](Self::link_endpoint_with_ptime), and
    /// additionally stores `provenance` against the endpoint and stamps
    /// `RtpStream::dialog_origin` on every stream this call binds.
    pub fn link_endpoint_from(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        rtpmap: &[(u8, String, u32)],
        ptime: Option<u32>,
        provenance: SdpProvenance,
    ) {
        let rtpmap = rtpmap.to_vec();
        self.link_endpoint_owned(media_addr, media_port, call_id, rtpmap, ptime, provenance);
    }

    /// [`Self::link_endpoint_from`] with an rtpmap the caller is done with,
    /// which is copied only for an endpoint that has streams already.
    fn link_endpoint_owned(
        &mut self,
        media_addr: IpAddr,
        media_port: u16,
        call_id: &str,
        rtpmap: Vec<(u8, String, u32)>,
        ptime: Option<u32>,
        provenance: SdpProvenance,
    ) {
        // Indexed lookup (SNB-0015): the endpoint index yields exactly the streams
        // whose src or dst is this endpoint — the same set the old full-store scan
        // matched, but without visiting unrelated streams. So the per-message link
        // is O(matches) instead of O(streams), collapsing the overall cost from
        // O(calls²) back to O(calls).
        let keys = self.endpoint_index.get(&(media_addr, media_port)).cloned();
        let known = keys.as_ref().map(|_| rtpmap.clone());
        // Remember this endpoint so a stream created *later* (the common
        // ordering) resolves codec/clock/dialog at creation — see process_rtp.
        let rebound =
            self.remember_sdp_endpoint(media_addr, media_port, call_id, rtpmap, ptime, provenance);
        let (Some(keys), Some(rtpmap)) = (keys, known) else {
            return;
        };
        self.link_scan_iters += keys.len() as u64;
        for key in &keys {
            let Some(stream) = self.streams.get_mut(key) else {
                continue;
            };
            let linked = stream.associated_dialog.is_none();
            if rebound || linked {
                stream.recheck_call = true;
            }
            if linked {
                stream.associated_dialog = Some(call_id.to_string());
                // The RTP-before-SDP direction of the same binding
                // `resolve_from_sdp` makes, so it records the same fact. Both
                // sites write this beside `associated_dialog` rather than
                // afterwards, so a binding without a recorded source is
                // unrepresentable rather than merely tested for.
                stream.dialog_origin = provenance.origin;
                stream.dialog_assertion = Some(provenance.asserted_by);
                self.generation += 1;
            }
            // Only fills an unset one, for the same reason the codec branch
            // below does: a re-offer that drops `a=ptime` must not erase what
            // the original exchange declared.
            if stream.sdp_ptime_ms.is_none()
                && let Some(ms) = ptime
            {
                stream.sdp_ptime_ms = Some(ms);
                self.generation += 1;
            }
            // Enrich codec info from SDP rtpmap for dynamic payload types. Only
            // update if the stream's codec is unknown (dynamic PT, no static map).
            if stream.codec.is_none()
                && let Some((_, encoding, clock_rate)) =
                    rtpmap.iter().find(|(pt, _, _)| *pt == stream.payload_type)
            {
                let was = stream.clock_rate;
                stream.codec = Some(encoding.clone());
                if let Some(hz) = clock_rate_from_rtpmap(encoding, *clock_rate) {
                    stream.clock_rate = hz;
                }
                self.generation += 1;
                // A stream created before its SDP accumulated jitter against
                // the placeholder clock, and RFC 3550's estimator is a running
                // average with no history to rescale — the samples already
                // folded in cannot be recovered. Restart it rather than leave a
                // permanently wrong figure (an 8 kHz assumption on a 90 kHz
                // stream is 11.25x too large), and remember where, so
                // `measured_jitter_ms` withholds the estimate until it has
                // re-converged instead of publishing the zero seed.
                if was != stream.clock_rate && stream.packet_count > 1 {
                    stream.jitter = 0.0;
                    let at = stream.packet_count;
                    self.provenance
                        .entry(key.clone())
                        .or_default()
                        .jitter_restart_at = Some(at);
                }
            }
            if linked {
                self.index_call(key, call_id);
            }
        }
    }

    /// Record an SDP-negotiated endpoint for later stream resolution, bounded
    /// to `max_streams` entries (oldest-out). A repeated offer/answer for the
    /// same endpoint refreshes it; a re-offer that drops the rtpmap or the
    /// `a=ptime` does not clobber a previously-learned one.
    ///
    /// Returns whether the endpoint is now bound to a call it was not bound to
    /// before: seen for the first time, or moved to another Call-ID.
    fn remember_sdp_endpoint(
        &mut self,
        addr: IpAddr,
        port: u16,
        call_id: &str,
        rtpmap: Vec<(u8, String, u32)>,
        ptime: Option<u32>,
        provenance: SdpProvenance,
    ) -> bool {
        let frame = self.learning_frame;
        let len = self.sdp_endpoints.len();
        match self.sdp_endpoints.get_full_mut(&(addr, port)) {
            Some((index, _, existing)) => {
                self.endpoints_learned.note(index, len, false, frame);
                let rebound = existing.call_id != call_id;
                if rebound {
                    self.binding_seq += 1;
                    existing.bound_seq = self.binding_seq;
                    call_id.clone_into(&mut existing.call_id);
                }
                if !rtpmap.is_empty() {
                    existing.rtpmap = rtpmap;
                }
                if ptime.is_some() {
                    existing.ptime = ptime;
                }
                // Each half refreshed only when the caller HAS one, for the
                // same reason the rtpmap and the ptime are: a re-offer that
                // arrives through a path carrying no provenance must not erase
                // what the original exchange recorded. The time half matters
                // most — clearing it would make an entry unexpirable, which is
                // the F3 failure with the guard removed.
                if provenance.origin.is_some() {
                    existing.provenance.origin = provenance.origin;
                }
                if provenance.observed_at.is_some() {
                    existing.provenance.observed_at = provenance.observed_at;
                }
                rebound
            }
            None => {
                // Batched oldest-out eviction (SNB-0015 pattern): `shift_remove_index(0)`
                // is O(n), so evicting one entry per insert would pay a full-map shift on
                // every insert once the map is full. The stream and dialog caps drain in
                // batches for the same reason. Drain the oldest ~10% in a single
                // shift so the O(n) cost amortizes to O(1) per insertion (mirrors
                // `ensure_capacity` and `DialogStore::evict_oldest`). `.max(1)` keeps small
                // caps evicting singly; the cap stays a hard upper bound, though the map may
                // briefly sit just under it.
                if self.max_streams > 0 && self.sdp_endpoints.len() >= self.max_streams {
                    let batch = (self.max_streams / 10).max(1).min(self.sdp_endpoints.len());
                    self.sdp_endpoints.drain(0..batch);
                    self.endpoints_learned.drop_front(batch);
                }
                self.sdp_endpoints.insert(
                    (addr, port),
                    SdpEndpoint {
                        call_id: call_id.to_string(),
                        rtpmap,
                        ptime,
                        provenance,
                        media_formats: None,
                        srtp: false,
                        bound_seq: {
                            self.binding_seq += 1;
                            self.binding_seq
                        },
                    },
                );
                let len = self.sdp_endpoints.len();
                self.endpoints_learned.note(len - 1, len, true, frame);
                true
            }
        }
    }

    /// Resolve a freshly-created stream's dialog + (for dynamic payload types)
    /// codec/clock from any SDP endpoint seen earlier for its source or
    /// destination. Run at creation so the clock rate is correct before the
    /// first jitter sample (SNB-0007).
    fn resolve_from_sdp(&self, stream: &mut RtpStream) {
        for (ip, port) in [
            (stream.key.src.ip(), stream.key.src.port()),
            (stream.key.dst.ip(), stream.key.dst.port()),
        ] {
            let Some(endpoint) = self.sdp_endpoints.get(&(ip, port)) else {
                continue;
            };
            // The ONE place the TTL bites, and deliberately so. This is the
            // path where an endpoint learned earlier claims a stream that did
            // not exist yet — the F3 shape exactly. The other direction
            // (`link_endpoint_with_ptime`) sweeps streams that already exist
            // using an entry it has just written, so there is nothing stale
            // there to guard against.
            //
            // Measured against the stream's own first packet, not `now()`: a
            // replay of a saved capture has to reach the same answer as the
            // live run that produced it.
            if sdp_endpoint_expired(endpoint, stream.first_seen) {
                continue;
            }
            if stream.associated_dialog.is_none() {
                stream.associated_dialog = Some(endpoint.call_id.clone());
                // Written in the same breath as the binding, so the two can
                // never describe different things.
                stream.dialog_origin = endpoint.provenance.origin;
                stream.dialog_assertion = Some(endpoint.provenance.asserted_by);
            }
            if stream.sdp_ptime_ms.is_none() {
                stream.sdp_ptime_ms = endpoint.ptime;
            }
            if endpoint.srtp {
                stream.srtp = true;
            }
            if stream.codec.is_none()
                && let Some((_, encoding, clock_rate)) = endpoint
                    .rtpmap
                    .iter()
                    .find(|(pt, _, _)| *pt == stream.payload_type)
            {
                stream.codec = Some(encoding.clone());
                if let Some(hz) = clock_rate_from_rtpmap(encoding, *clock_rate) {
                    stream.clock_rate = hz;
                }
            }
            // After the codec, because the packing is only meaningful once we
            // know this is AMR — and only from an endpoint that actually
            // carried a media description.
            if stream.amr_packing.is_none()
                && crate::rtp::amr::amr_flavor(stream.codec.as_deref()).is_some()
                && let Some(fmtp) = endpoint.media_formats.as_deref()
            {
                stream.amr_packing = crate::rtp::amr::packing_for(fmtp, stream.payload_type);
            }
        }
    }

    /// Record a media description's `a=fmtp` lines against an endpoint, and
    /// give every AMR stream already on it the packing they select.
    ///
    /// A separate entry point rather than another argument on
    /// [`link_endpoint_from`](Self::link_endpoint_from), for the reason
    /// [`link_endpoint_with_ptime`](Self::link_endpoint_with_ptime) is
    /// separate from it: the post-capture re-link sweep and the tests that
    /// build an rtpmap by hand have no media description, and every one of
    /// them would otherwise grow a trailing argument it has no answer for.
    pub fn remember_media_formats(&mut self, addr: IpAddr, port: u16, fmtp: &[String]) {
        if let Some(endpoint) = self.sdp_endpoints.get_mut(&(addr, port)) {
            endpoint.media_formats = Some(fmtp.to_vec());
        }
        let Some(keys) = self.endpoint_index.get(&(addr, port)) else {
            return;
        };
        let keys = keys.clone();
        for key in &keys {
            let Some(stream) = self.streams.get_mut(key) else {
                continue;
            };
            if crate::rtp::amr::amr_flavor(stream.codec.as_deref()).is_none() {
                continue;
            }
            stream.amr_packing = crate::rtp::amr::packing_for(fmtp, stream.payload_type);
        }
    }

    /// Record whether a media description for an endpoint declared an SRTP
    /// profile, and mark every stream already on it.
    ///
    /// A separate entry point for the reason
    /// [`remember_media_formats`](Self::remember_media_formats) is. Only ever
    /// sets the mark: a later description without a profile (a relay's
    /// control plane, a re-offer this capture parsed partially) does not make
    /// SRTP plaintext.
    ///
    /// A stream marked here may already hold payload kept as plain RTP,
    /// because its packets arrived before the SDP did. If none of its packets
    /// was decrypted, that payload is ciphertext and is released, with the
    /// budget refunded and the packets counted in
    /// [`RtpStream::srtp_undecrypted_packets`].
    pub fn remember_media_protection(&mut self, addr: IpAddr, port: u16, srtp: bool) {
        if !srtp {
            return;
        }
        if let Some(endpoint) = self.sdp_endpoints.get_mut(&(addr, port)) {
            endpoint.srtp = true;
        }
        let Some(keys) = self.endpoint_index.get(&(addr, port)) else {
            return;
        };
        let keys = keys.clone();
        for key in &keys {
            let Some(stream) = self.streams.get_mut(key) else {
                continue;
            };
            if stream.srtp {
                continue;
            }
            stream.srtp = true;
            stream.srtp_undecrypted_packets = stream
                .packet_count
                .saturating_sub(stream.srtp_decrypted_packets);
            if stream.srtp_decrypted_packets == 0 {
                self.audio_bytes_retained = self
                    .audio_bytes_retained
                    .saturating_sub(buffer_charge(&stream.payload_buffer));
                stream.payload_buffer = std::collections::VecDeque::new();
            }
            self.generation += 1;
        }
    }

    /// Report the sockets of streams nothing explains, for RE4's second
    /// trigger.
    ///
    /// OFF by default and cheap when off: a run with no relay to ask must not
    /// pay a push per orphan stream, and an undrained buffer must not grow
    /// without a ceiling on a capture full of media the relay never touched.
    pub fn record_new_orphans(&mut self, on: bool) {
        self.record_new_orphans = on;
        if !on {
            self.new_orphan_sockets.clear();
        }
    }

    /// Orphan streams the buffer had no room to offer the reconciler.
    ///
    /// Non-zero means this run asked about FEWER unexplained streams than it
    /// saw, which the consumer has to say rather than reporting the rest as
    /// streams the relay disowned.
    #[must_use]
    pub fn orphan_sockets_dropped(&self) -> u64 {
        self.orphan_sockets_dropped
    }

    /// Take the sockets recorded since the last call.
    ///
    /// Both ends of the stream are reported: sipnab cannot tell which side is
    /// the relay's from the packet alone, and the reconciler answers a socket
    /// it does not hold for free from its own index.
    pub fn drain_new_orphan_sockets(&mut self) -> Vec<(IpAddr, u16)> {
        std::mem::take(&mut self.new_orphan_sockets)
    }

    /// Look up a stream by its key.
    pub fn get(&self, key: &StreamKey) -> Option<&RtpStream> {
        self.streams.get(key)
    }

    /// Tie an ICMP error's quoted datagram to the media this store tracked.
    ///
    /// An ICMP error about media carries no `Call-ID` — a media datagram has
    /// none to carry — so the signaling side's association key does not exist
    /// here. What the quote does carry is the failed datagram's own 5-tuple
    /// and, when the router quoted more than RFC 792's 8-byte minimum, an RTP
    /// or RTCP header with an SSRC. Those are matched here, most specific
    /// first, and the tier that succeeded is returned so a reader can see how
    /// strong the tie is rather than being handed a bare "matched".
    ///
    /// The tiers, and why each exists:
    ///
    /// 1. [`MediaMatch::Flow`] — the quoted directed 5-tuple is exactly a
    ///    tracked stream. The quote describes a datagram sipnab itself saw as
    ///    RTP; nothing weaker is needed and nothing stronger exists.
    /// 2. [`MediaMatch::Ssrc`] — the quoted payload named a tracked stream's
    ///    SSRC. This is what carries the commonest real case: RTCP runs one
    ///    port above RTP ([RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11)), so an error about RTCP can never
    ///    match a stream's 5-tuple, and in one real corpus the media errors
    ///    were predominantly RTCP.
    /// 3. [`MediaMatch::Endpoint`] — one of the two sockets is an endpoint of
    ///    a tracked stream, in either direction. Covers a capture that saw
    ///    only one half of the media.
    /// 4. [`MediaMatch::SdpEndpoint`] — the socket was advertised in SDP, or
    ///    is the RTCP companion (one port above) of one. This is the only tier
    ///    that works when no media was captured at all, which is exactly the
    ///    case an operator asks about when they say "the call connected and
    ///    there was no audio".
    /// 5. [`MediaMatch::None`] — nothing matched. The caller counts it as
    ///    unattributed; it is never discarded, because the endpoint it names
    ///    is real whether or not this capture holds its stream.
    ///
    /// Both sockets are tried at tiers 3 and 4, destination first: the ICMP
    /// error is *about* the destination, but the source is our own media port
    /// and identifies the call just as well when the destination is unknown.
    ///
    /// # Arguments
    ///
    /// * `src` — the quoted datagram's source: the socket that sent the media.
    /// * `dst` — the quoted datagram's destination: the socket that did not
    ///   answer.
    /// * `ssrc` — SSRC read out of the quoted payload, when the quote reached
    ///   it. `None` is the RFC 792 case, not a failure.
    ///
    /// # Returns
    ///
    /// The strongest tier that matched, with the `Call-ID`s it named
    /// (deduplicated, in stream insertion order). `MediaMatch::None` with no
    /// call IDs when nothing matched.
    pub fn attribute_media_quote(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        ssrc: Option<u32>,
    ) -> MediaAttribution {
        let dst_ep = (dst.ip(), dst.port());
        let src_ep = (src.ip(), src.port());

        // 1. The quoted 5-tuple is a stream, exactly and directionally.
        if let Some(keys) = self.endpoint_index.get(&dst_ep) {
            let exact: Vec<&StreamKey> = keys
                .iter()
                .filter(|k| k.src == src && k.dst == dst)
                .collect();
            if !exact.is_empty() {
                return self.attribution(MediaMatch::Flow, exact.into_iter());
            }
        }

        // 2. The quoted payload named a tracked SSRC.
        if let Some(keys) = ssrc.and_then(|s| self.ssrc_index.get(&s))
            && !keys.is_empty()
        {
            return self.attribution(MediaMatch::Ssrc, keys.iter());
        }

        // 3. Either socket is an endpoint of a tracked stream.
        for ep in [&dst_ep, &src_ep] {
            if let Some(keys) = self.endpoint_index.get(ep)
                && !keys.is_empty()
            {
                return self.attribution(MediaMatch::Endpoint, keys.iter());
            }
        }

        // 4. Either socket was advertised in SDP, or is its RTCP companion.
        for sock in [dst, src] {
            let companion = rtcp_companion_of(sock.port());
            for port in [Some(sock.port()), companion].into_iter().flatten() {
                if let Some(ep) = self.sdp_endpoints.get(&(sock.ip(), port)) {
                    return MediaAttribution {
                        matched: MediaMatch::SdpEndpoint,
                        streams: 0,
                        call_ids: vec![ep.call_id.clone()],
                    };
                }
            }
        }

        MediaAttribution::default()
    }

    /// Collect the dialogs behind a set of matched stream keys.
    ///
    /// Split out so each tier above states only its own matching rule; the
    /// answer they all produce — how many streams, and which calls — is built
    /// once here and cannot drift between tiers.
    fn attribution<'a>(
        &self,
        matched: MediaMatch,
        keys: impl Iterator<Item = &'a StreamKey>,
    ) -> MediaAttribution {
        let mut streams = 0usize;
        let mut call_ids: Vec<String> = Vec::new();
        for key in keys {
            let Some(stream) = self.streams.get(key) else {
                continue;
            };
            streams += 1;
            if let Some(id) = &stream.associated_dialog
                && !call_ids.iter().any(|c| c == id)
            {
                call_ids.push(id.clone());
            }
        }
        // Every key came from an index this store maintains, so a zero here
        // would mean the index outlived its streams. Report no match rather
        // than a match onto nothing.
        if streams == 0 {
            return MediaAttribution::default();
        }
        MediaAttribution {
            matched,
            streams,
            call_ids,
        }
    }

    /// Insert a pre-built stream directly (unit tests only) — bypasses
    /// packet processing but keeps the SSRC index and generation honest.
    /// Gated on the features of its consumers (the dashboard tests under
    /// `tui`, the `export_vcon` media tests under `mcp` with `vcon`), so a
    /// test build with neither does not see it as dead code.
    #[cfg(all(test, any(feature = "tui", all(feature = "mcp", feature = "vcon"))))]
    pub(crate) fn insert_for_test(&mut self, s: RtpStream) {
        self.ssrc_index
            .entry(s.key.ssrc)
            .or_default()
            .push_back(s.key.clone());
        if let Some(call_id) = s.associated_dialog.as_deref() {
            self.index_call(&s.key, call_id);
        }
        self.streams.insert(s.key.clone(), s);
        self.generation += 1;
    }

    /// Iterate over all tracked streams.
    pub fn iter(&self) -> impl Iterator<Item = &RtpStream> {
        self.streams.values()
    }

    /// Total number of tracked streams.
    /// The cap this store evicts against.
    #[must_use]
    pub fn max_streams(&self) -> usize {
        self.max_streams
    }

    /// How many streams the store holds.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// Whether the store contains no streams.
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Remove all streams from the store, clearing the SSRC and endpoint
    /// indexes AND the remembered SDP endpoints with them, and bumping the
    /// generation. Dropping `sdp_endpoints` matters: a stream created after
    /// a clear must not resolve its dialog from a pre-clear endpoint,
    /// resurrecting a dead association.
    ///
    /// The streams it removes are over, and are counted as such in
    /// [`Self::counts`], which it does not reset.
    pub fn clear(&mut self) {
        self.count_ended(Look::End);
        self.streams.clear();
        self.audio_bytes_retained = 0;
        self.audio_release_cursor = 0;
        self.ssrc_index.clear();
        self.endpoint_index.clear();
        self.call_index.clear();
        self.sdp_endpoints.clear();
        self.rtcp_ports.clear();
        self.endpoints_learned = LearnedColumn::default();
        self.rtcp_learned = LearnedColumn::default();
        self.provenance.clear();
        self.live_sessions.clear();
        self.newest_calls.clear();
        self.relay_control = crate::relay_vocab::ControlChannels::default_capacity();
        self.generation += 1;
    }

    /// Reorder the streams by `key`, keeping equal keys in their current order.
    ///
    /// For a merged `--cores` store, whose order is the workers' rather than
    /// the capture's (see `crate::parallel`). The SSRC and endpoint indexes
    /// list keys in insertion order, so they are rebuilt in the new order;
    /// the audio release cursor is a position, so it starts again at the
    /// front.
    pub fn sort_streams_by_key<K: Ord>(&mut self, mut key: impl FnMut(&RtpStream) -> K) {
        self.streams.sort_by_cached_key(|_, stream| key(stream));
        let keys: Vec<StreamKey> = self.streams.keys().cloned().collect();
        self.ssrc_index.clear();
        self.endpoint_index.clear();
        for key in &keys {
            self.ssrc_index
                .entry(key.ssrc)
                .or_default()
                .push_back(key.clone());
            self.index_endpoints(key);
        }
        self.audio_release_cursor = 0;
        self.generation += 1;
    }

    /// Register a stream key under both its src and dst endpoints (SNB-0015).
    fn index_endpoints(&mut self, key: &StreamKey) {
        let src_ep = (key.src.ip(), key.src.port());
        let dst_ep = (key.dst.ip(), key.dst.port());
        self.endpoint_index
            .entry(src_ep)
            .or_default()
            .push_back(key.clone());
        if dst_ep != src_ep {
            self.endpoint_index
                .entry(dst_ep)
                .or_default()
                .push_back(key.clone());
        }
    }

    /// Remove a stream key from its src/dst endpoint buckets (on eviction).
    fn unindex_endpoints(&mut self, key: &StreamKey) {
        let src_ep = (key.src.ip(), key.src.port());
        let dst_ep = (key.dst.ip(), key.dst.port());
        if let Some(keys) = self.endpoint_index.get_mut(&src_ep) {
            remove_key(keys, key);
            if keys.is_empty() {
                self.endpoint_index.remove(&src_ep);
            }
        }
        if dst_ep != src_ep
            && let Some(keys) = self.endpoint_index.get_mut(&dst_ep)
        {
            remove_key(keys, key);
            if keys.is_empty() {
                self.endpoint_index.remove(&dst_ep);
            }
        }
    }

    /// Count of streams no dialog claims, per [`RtpStream::orphaned`].
    pub fn orphaned_count(&self) -> usize {
        self.streams.values().filter(|s| s.orphaned()).count()
    }

    /// Fold another worker's store into this one (multi-core merge, `--cores N`):
    /// [`Self::merge_in_read_order`] with no read positions, so this store's
    /// streams and endpoints come first and an endpoint both hold keeps this
    /// store's entry.
    pub fn merge(&mut self, other: StreamStore) {
        self.merge_in_read_order([other], |_| ());
    }

    /// Fold the workers' stores of a `--cores N` run into this one, giving the
    /// store `--cores 1` builds from the same packets as far as one can be
    /// rebuilt from the parts.
    ///
    /// # Streams
    ///
    /// Sharded by host pair, so no stream is on two workers and the streams
    /// are a union. They are admitted in the read order of their first packet
    /// (`read_position` of [`RtpStream::first_frame`]), the order a single
    /// store creates them in, and each admission makes room as creation does
    /// (`ensure_capacity`): `--max-streams` bounds the merged store,
    /// and the streams it evicts are the ones a single store evicts. Each
    /// worker enforced the cap only on its own shard, and inserting without
    /// it let `--cores N` hold up to N x `--max-streams`.
    ///
    /// What cannot be rebuilt: a stream a single store evicted and then saw
    /// again is created afresh there, holding only the packets after its
    /// return. A worker that did not evict it kept one stream of all its
    /// packets, and the merge admits that one stream at its first packet, so
    /// it is evicted whole. This needs streams past the cap to keep sending
    /// after newer ones were created.
    ///
    /// # Remembered endpoints
    ///
    /// The SDP endpoints and `a=rtcp` ports every worker learned. A worker
    /// learns the SDP of every packet that can carry it, its own and the
    /// copies of other workers' (see `crate::parallel`), so the workers'
    /// tables normally agree. Where they do not (SDP no copy carried, such as
    /// SIP inside a tunnel), an endpoint several workers hold keeps the entry
    /// the latest READ refreshed, as one store's last write wins, rather than
    /// the first worker's. The entries are then ordered by the read position
    /// that first recorded them and bounded as one store bounds them, oldest
    /// out. Positions are those [`Self::learning_at`] stamped; an entry with
    /// none sorts as `read_position(None)` places it. An SRTP mark from any
    /// worker stands, as one store never clears it.
    ///
    /// # Arguments
    ///
    /// * `others` — the worker stores, consumed; this store's own streams and
    ///   endpoints come first and break ties.
    /// * `read_position` — where a frame sits in the run's read order.
    ///
    /// # Side effects
    ///
    /// Rebuilds the SSRC and endpoint indexes, carries each stream's
    /// provenance and retained-audio charge, accumulates the probe counters,
    /// merges relay control counts, keeps the highest binding counter, and
    /// bumps the generation for every stream admitted.
    pub fn merge_in_read_order<K: Ord>(
        &mut self,
        others: impl IntoIterator<Item = StreamStore>,
        read_position: impl Fn(Option<&crate::capture::packet::FrameRef>) -> K,
    ) {
        // One pointer for all frames of a source in a row: only `origin`
        // differs between them, and a new pointer for each compares the source
        // name with the known ones and counts a reference.
        let mut last: Option<(&'static str, crate::capture::packet::FrameRef)> = None;
        let mut locator_position = |frame: Option<crate::capture::packet::FrameLocator>| {
            let Some(frame) = frame else {
                return read_position(None);
            };
            match &mut last {
                Some((source, pointer)) if std::ptr::eq(*source, frame.source) => {
                    pointer.origin = frame.origin;
                    read_position(Some(pointer))
                }
                _ => read_position(Some(&last.insert((frame.source, frame.to_frame_ref())).1)),
            }
        };
        let mut streams = Vec::new();
        let mut endpoints: Vec<Remembered<SdpEndpoint>> = Vec::new();
        let mut rtcp: Vec<Remembered<(IpAddr, u16)>> = Vec::new();
        let mut take = |store: &mut StreamStore, streams: &mut Vec<_>| {
            let mut provenance = std::mem::take(&mut store.provenance);
            for (key, stream) in std::mem::take(&mut store.streams) {
                let p = provenance.remove(&key);
                streams.push((key, stream, p));
            }
            let learned = std::mem::take(&mut store.endpoints_learned);
            endpoints.extend(
                std::mem::take(&mut store.sdp_endpoints)
                    .into_iter()
                    .enumerate()
                    .map(|(i, (k, v))| (k, v, learned.get(i))),
            );
            let learned = std::mem::take(&mut store.rtcp_learned);
            rtcp.extend(
                std::mem::take(&mut store.rtcp_ports)
                    .into_iter()
                    .enumerate()
                    .map(|(i, (k, v))| (k, v, learned.get(i))),
            );
        };
        take(self, &mut streams);
        self.ssrc_index.clear();
        self.endpoint_index.clear();
        self.call_index.clear();
        self.audio_bytes_retained = 0;
        self.audio_release_cursor = 0;
        for mut other in others {
            take(&mut other, &mut streams);
            for (flow, session) in other.live_sessions {
                let live = self.live_sessions.entry(flow).or_insert(session);
                *live = (*live).max(session);
            }
            self.binding_seq = self.binding_seq.max(other.binding_seq);
            self.link_scan_iters += other.link_scan_iters;
            self.evict_shift_work += other.evict_shift_work;
            self.capacity_streams_evicted = self
                .capacity_streams_evicted
                .saturating_add(other.capacity_streams_evicted);
            self.relay_control.merge(other.relay_control);
        }
        // Stable: equal positions keep the order the stores were given in.
        streams.sort_by_cached_key(|(_, stream, _)| read_position(stream.first_frame.as_ref()));
        for (key, mut stream, provenance) in streams {
            if self.streams.contains_key(&key) {
                continue;
            }
            // The endpoints below may come from another store than the stream.
            stream.recheck_call = true;
            self.ensure_capacity();
            self.ssrc_index
                .entry(key.ssrc)
                .or_default()
                .push_back(key.clone());
            self.index_endpoints(&key);
            if let Some(call_id) = stream.associated_dialog.as_deref() {
                self.index_call(&key, call_id);
            }
            // Carry the stream's provenance across with it: dropping it
            // would silently turn "the far end claimed X" into "nobody
            // reported anything" on every multi-core run.
            if let Some(p) = provenance {
                self.provenance.insert(key.clone(), p);
            }
            self.audio_bytes_retained = self
                .audio_bytes_retained
                .saturating_add(buffer_charge(&stream.payload_buffer));
            self.streams.insert(key, stream);
            self.generation += 1;
        }
        // A flow whose live session went with an evicted stream starts again
        // at session 0, as `ensure_capacity` leaves it.
        let streams = &self.streams;
        self.live_sessions.retain(|flow, session| {
            streams.contains_key(&StreamKey {
                session: *session,
                ..flow.clone()
            })
        });

        let srtp: std::collections::HashSet<(IpAddr, u16)> = endpoints
            .iter()
            .filter(|(_, e, _)| e.srtp)
            .map(|(k, ..)| *k)
            .collect();
        for (ep, mut entry, learned) in latest_read(endpoints, &mut locator_position) {
            if self.max_streams > 0 && self.sdp_endpoints.len() >= self.max_streams {
                let batch = (self.max_streams / 10).max(1).min(self.sdp_endpoints.len());
                self.sdp_endpoints.drain(0..batch);
                self.endpoints_learned.drop_front(batch);
            }
            entry.srtp |= srtp.contains(&ep);
            let (index, _) = self.sdp_endpoints.insert_full(ep, entry);
            self.endpoints_learned
                .keep(index, self.sdp_endpoints.len(), learned);
        }
        for (port, entry, learned) in latest_read(rtcp, &mut locator_position) {
            if self.max_streams > 0 && self.rtcp_ports.len() >= self.max_streams {
                let batch = (self.max_streams / 10).max(1).min(self.rtcp_ports.len());
                self.rtcp_ports.drain(0..batch);
                self.rtcp_learned.drop_front(batch);
            }
            let (index, _) = self.rtcp_ports.insert_full(port, entry);
            self.rtcp_learned
                .keep(index, self.rtcp_ports.len(), learned);
        }
    }

    /// Count one relay control datagram toward its socket's retries (RP4).
    pub fn record_relay_control(&mut self, control: &crate::relay_vocab::ControlCookie) {
        self.relay_control.record(control);
    }

    /// Retried relay commands per control socket, as this capture saw them.
    #[must_use]
    pub fn relay_control_summary(&self) -> Vec<crate::relay_vocab::ControlChannelCounts> {
        self.relay_control.summary()
    }

    /// Globally (re)link every stream to its dialog via the merged SDP endpoints.
    /// Needed after `merge`: when a stream and the SDP naming its
    /// call were processed on different workers, the inline association never ran.
    /// Idempotent and order-independent (only fills unset associations), so it
    /// reproduces the single-threaded result. O(total streams) via the endpoint
    /// index.
    pub fn reassociate_all(&mut self) {
        let eps: Vec<((IpAddr, u16), SdpEndpoint)> = self
            .sdp_endpoints
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for ((addr, port), ep) in eps {
            // Carried through, not defaulted: this re-link is a REPLAY of
            // endpoints already learned, so dropping their provenance would
            // silently turn every cross-source binding a `--cores` run makes
            // into one that looks same-source, and would clear the time that
            // makes an entry expirable.
            self.link_endpoint_from(addr, port, &ep.call_id, &ep.rtpmap, ep.ptime, ep.provenance);
            // The SRTP mark is replayed too: a stream recorded on one worker
            // while the SDP declaring it SRTP was parsed on another kept its
            // ciphertext as audio, and this is the first point both meet.
            self.remember_media_protection(addr, port, ep.srtp);
        }
    }

    /// Make room for one new stream if the store is at capacity.
    ///
    /// # Side effects
    ///
    /// When at `max_streams`, batch-evicts the oldest ~10% of streams
    /// (at least one) in insertion order, removing their SSRC and
    /// endpoint index entries and advancing the `evict_shift_work` probe
    /// counter. Does not bump the generation.
    fn ensure_capacity(&mut self) {
        if self.streams.len() >= self.max_streams && !self.streams.is_empty() {
            // Evicting one-at-a-time with shift_remove_index(0) shifts O(n) entries
            // PER new stream once at capacity → O(calls²) under sustained pressure
            // (SNB-0015). Batch-evict the oldest ~10% in a single `drain`, so the
            // O(n) IndexMap shift amortizes to O(1) per insertion — mirrors
            // DialogStore::evict_oldest. `.max(1)` keeps small caps evicting singly.
            let batch = (self.max_streams / 10).max(1).min(self.streams.len());
            self.count_ended_among(batch, Look::End);
            self.evict_shift_work += self.streams.len().saturating_sub(batch) as u64;
            let mut freed = 0usize;
            let mut evicted_links: Vec<(StreamKey, String)> = Vec::new();
            let evicted: Vec<StreamKey> = self
                .streams
                .drain(0..batch)
                .map(|(k, stream)| {
                    freed = freed.saturating_add(buffer_charge(&stream.payload_buffer));
                    if let Some(call_id) = stream.associated_dialog {
                        evicted_links.push((k.clone(), call_id));
                    }
                    k
                })
                .collect();
            for (key, call_id) in &evicted_links {
                self.unindex_call(key, call_id);
            }
            self.audio_bytes_retained = self.audio_bytes_retained.saturating_sub(freed);
            self.audio_release_cursor = self.audio_release_cursor.saturating_sub(batch);
            // Counted and said HERE, on the one path that discards, so every
            // caller (a packet, a merge) is covered by construction. It
            // logged nothing before: the oldest streams left every report
            // and no line said so.
            let before = self.capacity_streams_evicted;
            self.capacity_streams_evicted = before.saturating_add(batch as u64);
            if crate::capture::count_warning_due(before, self.capacity_streams_evicted) {
                tracing::warn!(
                    "{}",
                    stream_eviction_warning(self.max_streams, batch, self.capacity_streams_evicted)
                );
            }
            for key in &evicted {
                if let Some(keys) = self.ssrc_index.get_mut(&key.ssrc) {
                    remove_key(keys, key);
                    if keys.is_empty() {
                        self.ssrc_index.remove(&key.ssrc);
                    }
                }
                self.unindex_endpoints(key);
                // The provenance table is keyed by StreamKey and must not
                // outlive the stream, or a later stream reusing the same
                // 5-tuple + SSRC would inherit a stranger's RTCP report.
                self.provenance.remove(key);
                // The pair's earlier sessions are older than its live one, so
                // they were evicted before it or with it: once the live one
                // goes, the pair starts again at session 0 with nothing to
                // collide with.
                if self.live_sessions.get(&key.flow()) == Some(&key.session) {
                    self.live_sessions.remove(&key.flow());
                }
            }
        }
    }
}

/// Take `key` out of an index list that holds it at most once.
///
/// The lists are in insertion order and the store evicts in insertion order,
/// so the key is the first of its list and comes off in constant time, also
/// for a socket that carries every stream of a relay. Any other key is looked
/// for in the list.
fn remove_key(keys: &mut VecDeque<StreamKey>, key: &StreamKey) {
    if keys.front() == Some(key) {
        keys.pop_front();
    } else if let Some(at) = keys.iter().position(|k| k == key) {
        keys.remove(at);
    }
}

/// The WARN line for an eviction: the cap, this batch, the lifetime total
/// and both ways to raise the cap.
fn stream_eviction_warning(cap: usize, batch: usize, total: u64) -> String {
    format!(
        "the RTP stream store reached its cap of {cap} streams and discarded the {batch} \
         oldest to make room ({total} stream(s) discarded so far): their media is in no \
         report or output. Raise --max-streams or [limits] max_streams to keep more."
    )
}

/// One remembered entry of a worker's table, by its key, with where the
/// worker learned it.
type Remembered<V> = ((IpAddr, u16), V, Learned);

/// An entry [`latest_read`] keeps, by its key: the read positions of its
/// first recording and last refresh, the entry, and the frames of both.
type Chosen<K, V> = ((IpAddr, u16), (K, K, V, Learned));

/// One entry per key from `entries`, as a single store fed every learning in
/// read order holds it: the one whose LAST refresh was read latest (the first
/// given on a tie), in the read order of the FIRST recording of each.
///
/// For [`StreamStore::merge_in_read_order`]'s remembered endpoints.
fn latest_read<V, K: Ord>(
    entries: Vec<Remembered<V>>,
    mut position: impl FnMut(Option<crate::capture::packet::FrameLocator>) -> K,
) -> Vec<Remembered<V>> {
    let mut chosen: IndexMap<(IpAddr, u16), (K, K, V, Learned), ahash::RandomState> =
        IndexMap::default();
    for (key, value, seen) in entries {
        // The workers' tables normally agree, and then a position need not be
        // looked up again to find the same one.
        if chosen.get(&key).is_some_and(|kept| kept.3 == seen) {
            continue;
        }
        let (first, last) = (position(seen.first), position(seen.last));
        match chosen.get_mut(&key) {
            Some(kept) => {
                if first < kept.0 {
                    kept.0 = first;
                    kept.3.first = seen.first;
                }
                if last > kept.1 {
                    kept.1 = last;
                    kept.2 = value;
                    kept.3.last = seen.last;
                }
            }
            None => {
                chosen.insert(key, (first, last, value, seen));
            }
        }
    }
    let mut ordered: Vec<Chosen<K, V>> = chosen.into_iter().collect();
    ordered.sort_by(|a, b| a.1.0.cmp(&b.1.0));
    ordered
        .into_iter()
        .map(|(key, (_, _, v, learned))| (key, v, learned))
        .collect()
}

/// The refusal for a Call-ID that neither the dialog store nor any RTP stream
/// holds.
///
/// Says what was searched, because on a media-relay host -- which sees RTP
/// and never the SIP -- a bare "not found" cannot be told apart from a lookup
/// that only ever consulted the dialogs. Every media surface that answers a
/// Call-ID from its streams when no dialog is held refuses with this one
/// sentence, so the MCP tools and the REST routes cannot drift apart.
#[must_use]
pub fn call_not_carried(call_id: &str) -> String {
    format!("no SIP dialog and no RTP stream associated with call_id '{call_id}' in this capture")
}

/// What a stream's retained-audio buffer is charged against the budget: its
/// capacity in slots and every payload it holds.
fn buffer_charge(buffer: &std::collections::VecDeque<RetainedFrame>) -> usize {
    buffer.capacity() * AUDIO_SLOT_BYTES
        + buffer
            .iter()
            .map(|frame| audio_payload_charge(frame.payload.len()))
            .sum::<usize>()
}

/// Check if a codec supports audio payload capture for playback/export.
///
/// Delegates rather than deciding. This used to list Opus's spellings itself
/// -- `"opus" | "OPUS" | "Opus"` -- while the exporter compared
/// case-insensitively, so a legal `OpUs` label was never buffered here and was
/// still called decodable there. The export then reported that retention was
/// off, which was a true-sounding statement about the wrong thing.
fn is_audio_capturable(codec: Option<&str>) -> bool {
    crate::rtp::audio_export::is_capturable_audio_codec(codec)
}

/// Whether an SDP `m=` transport protocol is an SRTP profile: `RTP/SAVP`
/// ([RFC 3711](https://www.rfc-editor.org/rfc/rfc3711.html)), `RTP/SAVPF`
/// ([RFC 5124](https://www.rfc-editor.org/rfc/rfc5124.html)), and their DTLS-SRTP
/// forms `UDP/TLS/RTP/SAVP` and `UDP/TLS/RTP/SAVPF`
/// ([RFC 5764](https://www.rfc-editor.org/rfc/rfc5764.html)). Compared without
/// regard to case, as SDP tokens are.
fn is_srtp_profile(proto: &str) -> bool {
    let proto = proto.to_ascii_uppercase();
    proto.ends_with("RTP/SAVP") || proto.ends_with("RTP/SAVPF")
}

/// Count one packet's protection on its stream and answer whether its
/// payload may be kept as audio.
///
/// Decrypted payload is plaintext and may be kept. On a stream the SDP
/// marked SRTP, undecrypted payload is ciphertext and may not. On any other
/// stream the payload is kept as captured, as it always was.
fn note_protection(stream: &mut crate::rtp::stream::RtpStream, decrypted: bool) -> bool {
    if decrypted {
        stream.srtp_decrypted_packets = stream.srtp_decrypted_packets.saturating_add(1);
        return true;
    }
    if stream.srtp {
        stream.srtp_undecrypted_packets = stream.srtp_undecrypted_packets.saturating_add(1);
        return false;
    }
    true
}

/// Unit tests for the stream store: creation/update, SDP linking in both
/// orderings, RTCP matching, eviction and index consistency, multi-worker
/// merge, and the SNB-0015 performance probes.
#[cfg(test)]
mod tests {

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A cleared store forgets relay retries. Re-scanning a capture clears
    /// and reads it again; without this every command of the second pass
    /// would count as a retry of the first.
    #[test]
    fn clearing_the_store_forgets_relay_retries() -> Result<(), TestError> {
        let cookie = crate::relay_vocab::ControlCookie {
            relay: "192.0.2.40:7722"
                .parse()
                .map_err(|e| format!("addr: {e:?}"))?,
            peer: "192.0.2.10:43000"
                .parse()
                .map_err(|e| format!("addr: {e:?}"))?,
            implementation: crate::relay_vocab::RelayImplementation::Rtpproxy,
            cookie: "c1".to_string(),
            command: true,
        };
        let mut store = StreamStore::new(16);
        store.record_relay_control(&cookie);
        store.clear();
        store.record_relay_control(&cookie);
        let rows = store.relay_control_summary();
        assert_eq!(rows[0].commands, 1);
        assert_eq!(rows[0].retried_commands, 0, "the first pass was forgotten");
        Ok(())
    }
    /// The buffering gate and the export gate must answer identically.
    ///
    /// They diverged for real: this side matched Opus's three canonical
    /// spellings exactly, the export side compared case-insensitively as SDP
    /// requires, and a stream labeled `OpUs` fell in the gap -- never
    /// buffered, still called decodable, and the export blamed retention.
    ///
    /// The existing test beside the exporter asserted "the two predicates must
    /// agree" while checking two predicates in that same file, so it could not
    /// see the pair that actually disagreed. This one spans the boundary.
    #[test]
    fn the_buffering_gate_agrees_with_the_export_gate() -> Result<(), TestError> {
        for codec in [
            Some("PCMU"),
            Some("PCMA"),
            Some("opus"),
            Some("OPUS"),
            Some("Opus"),
            // The spelling that fell in the gap. Legal SDP, and what several
            // stacks emit.
            Some("OpUs"),
            Some("oPuS"),
            // Must be refused by BOTH, or the buffer fills with what nothing
            // can decode.
            Some("G729"),
            Some("H264"),
            Some(""),
            None,
        ] {
            assert_eq!(
                super::is_audio_capturable(codec),
                crate::rtp::audio_export::is_capturable_audio_codec(codec),
                "buffering and export disagree about {codec:?}; a codec kept by \
                 one and refused by the other produces an empty buffer that the \
                 export explains with the wrong reason"
            );
        }
        Ok(())
    }

    /// RE3: an endpoint rtpengine asserted about ITSELF is not the same claim
    /// as one observed in signaling, and the difference must survive into
    /// provenance rather than being flattened at the point of use.
    ///
    /// The two are deliberately separable from transport: both of these arrive
    /// over HEP, so `origin` alone cannot tell them apart. That is the whole
    /// reason this is a field rather than a fourth `InputOrigin`.
    #[test]
    fn a_relay_asserted_endpoint_is_distinguishable_from_a_signaled_one() -> Result<(), TestError> {
        use super::{EndpointAssertion, SdpProvenance};
        let t = chrono::Utc::now();
        let origin = crate::capture::parse::InputOrigin::Hep;
        let signaled = SdpProvenance::observed(origin, t);
        let relay = SdpProvenance::relay_asserted(
            crate::relay_vocab::RelayImplementation::Rtpengine,
            crate::relay_vocab::ControlDelivery::BareDatagram,
            origin,
            t,
        );

        assert_eq!(
            signaled.origin, relay.origin,
            "both arrived over the same transport"
        );
        assert_ne!(signaled, relay, "but they are not the same claim");
        assert_eq!(signaled.asserted_by, EndpointAssertion::Signaled);
        assert_eq!(
            relay.asserted_by,
            EndpointAssertion::media_relay(
                crate::relay_vocab::RelayImplementation::Rtpengine,
                crate::relay_vocab::ControlDelivery::BareDatagram
            )
        );
        assert_eq!(
            SdpProvenance::unknown().asserted_by,
            EndpointAssertion::Signaled,
            "the no-message default must not silently claim a relay said it"
        );
        Ok(())
    }

    use std::net::Ipv4Addr;

    use super::*;
    use crate::net::TransportProto;
    use crate::rtp::parser::RtpHeader;

    /// Build a UDP ParsedPacket from 10.0.0.1:`src_port` to
    /// 10.0.0.2:`dst_port` with a zeroed 12-byte-header + `payload_len`
    /// payload.
    /// RE4's second trigger needs to know a stream turned up that nothing
    /// explains -- at the moment it is CREATED, not by rescanning the store.
    #[test]
    fn a_stream_nothing_explains_reports_both_its_sockets() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.record_new_orphans(true);

        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0xCAFE, 1),
            ts(0),
        );

        let mut got = store.drain_new_orphan_sockets();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![
                (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
                (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            ],
            "both ends are reported: which one is the relay's is not knowable \
             from the packet"
        );
        assert!(
            store.drain_new_orphan_sockets().is_empty(),
            "a drained socket must not be reported twice -- the reconciler \
             would spend a transaction re-asking about it"
        );
        Ok(())
    }

    /// A stream the signaling already explains is not an orphan, and asking a
    /// relay about it would spend a transaction to learn what sipnab knows.
    #[test]
    fn a_stream_the_signaling_explains_reports_nothing() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.record_new_orphans(true);
        store.link_endpoint(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000, "call-a", &[]);

        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0xCAFE, 1),
            ts(0),
        );

        assert!(
            store.drain_new_orphan_sockets().is_empty(),
            "the SDP endpoint named this stream's dialog at creation"
        );
        Ok(())
    }

    /// The buffer has a ceiling, and reaching it is COUNTED. A capture full
    /// of media the relay never touched must not grow this without bound, and
    /// the streams it could not hold must not read as streams that did not
    /// exist.
    #[test]
    fn a_full_orphan_buffer_counts_what_it_could_not_hold() -> Result<(), TestError> {
        let mut store = StreamStore::new(10_000);
        store.record_new_orphans(true);

        let fits = MAX_PENDING_ORPHAN_SOCKETS / 2;
        for i in 0..fits {
            let port = 20_000 + u16::try_from(i).map_err(|e| format!("fits in u16: {e:?}"))?;
            store.process_rtp(
                &make_parsed(port, 30000, 160),
                &make_rtp_header(
                    0xC000_0000 + u32::try_from(i).map_err(|e| format!("fits: {e:?}"))?,
                    1,
                ),
                ts(0),
            );
        }
        assert_eq!(
            store.orphan_sockets_dropped(),
            0,
            "everything up to the ceiling is offered"
        );

        let port = 20_000 + u16::try_from(fits).map_err(|e| format!("fits in u16: {e:?}"))?;
        store.process_rtp(
            &make_parsed(port, 30000, 160),
            &make_rtp_header(0xD000_0000, 1),
            ts(0),
        );
        assert_eq!(
            store.orphan_sockets_dropped(),
            1,
            "the stream past the ceiling is counted, not silently discarded"
        );
        assert_eq!(
            store.drain_new_orphan_sockets().len(),
            MAX_PENDING_ORPHAN_SOCKETS,
            "and the buffer stops at its ceiling"
        );
        Ok(())
    }

    /// Off by default: a run with no relay to ask pays nothing.
    #[test]
    fn orphan_sockets_are_not_recorded_unless_asked_for() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);

        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0xCAFE, 1),
            ts(0),
        );

        assert!(
            store.drain_new_orphan_sockets().is_empty(),
            "recording must cost nothing on a run that will never ask a relay"
        );
        Ok(())
    }

    fn make_parsed(src_port: u16, dst_port: u16, payload_len: usize) -> ParsedPacket {
        ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
            src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port,
            dst_port,
            transport: TransportProto::Udp,
            payload: vec![0u8; 12 + payload_len].into(), // 12 for RTP header
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        }
    }

    /// WS4.3c: the TUI keys its cached RTP codec segments (and hence the
    /// cached ladder layout) on this generation — structural changes (new
    /// stream, dialog link, codec resolution, clear) must bump it, while a
    /// per-packet update to an existing stream must NOT, or the cache
    /// would miss on every RTP packet of a live call.
    #[test]
    fn generation_bumps_on_structural_changes_not_per_packet_updates() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        let g0 = store.generation();

        // New stream → bump.
        store.process_rtp(
            &make_parsed(40000, 30000, 160),
            &make_rtp_header(0xCCCC, 1),
            ts(0),
        );
        let g1 = store.generation();
        assert!(g1 > g0, "new stream must bump the generation");

        // Same stream, next packet → counters/last_seen only, NO bump.
        store.process_rtp(
            &make_parsed(40000, 30000, 160),
            &make_rtp_header(0xCCCC, 2),
            ts(1),
        );
        assert_eq!(
            store.generation(),
            g1,
            "a per-packet update must not bump the generation"
        );

        // Linking the stream's media endpoint to a dialog → bump (the
        // stream now appears in streams_for("gen-call@test")).
        store.link_to_dialog(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "gen-call@test",
        );
        let g2 = store.generation();
        assert!(g2 > g1, "a dialog link must bump the generation");

        // Re-linking the same (already linked) endpoint is a no-op → no bump.
        store.link_to_dialog(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "other-call@test",
        );
        assert_eq!(
            store.generation(),
            g2,
            "an idempotent re-link must not bump the generation"
        );

        // clear() → bump.
        store.clear();
        assert!(store.generation() > g2, "clear must bump the generation");
        Ok(())
    }

    /// One INVITE offering audio (static PT) and video (dynamic PT) yields
    /// two codec-resolved streams linked to the same dialog.
    #[test]
    fn multi_mline_audio_and_video_both_link_and_resolve_codecs() -> Result<(), TestError> {
        // A single INVITE offering audio (m=audio, PCMU) AND video (m=video,
        // dynamic PT 96 = H264) must produce two independently-tracked,
        // codec-resolved streams associated with the same dialog.
        let sdp_body = b"v=0\r\n\
o=- 1 1 IN IP4 10.0.0.2\r\n\
s=call\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=audio 30000 RTP/AVP 0\r\n\
a=rtpmap:0 PCMU/8000\r\n\
m=video 30002 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n";
        let sdp = crate::sip::sdp::parse_sdp(sdp_body).map_err(|e| format!("SDP parses: {e:?}"))?;
        assert_eq!(sdp.media.len(), 2, "both m= lines must be parsed");

        let mut store = StreamStore::new(16);
        // Link every media description (mirrors the pipeline loop).
        for media in &sdp.media {
            let addr = crate::sip::sdp::effective_address(media, &sdp)
                .and_then(|a| a.parse::<IpAddr>().ok())
                .ok_or("media address")?;
            store.link_to_dialog_with_sdp(addr, media.port, "av-call@test", media);
        }

        // Audio RTP: PT 0 (PCMU) to :30000.
        store.process_rtp(
            &make_parsed(40000, 30000, 160),
            &make_rtp_header(0xAAAA, 1),
            ts(0),
        );
        // Video RTP: dynamic PT 96 to :30002.
        let mut video_hdr = make_rtp_header(0xBBBB, 1);
        video_hdr.payload_type = 96;
        store.process_rtp(&make_parsed(40002, 30002, 900), &video_hdr, ts(0));

        let linked: Vec<_> = store.streams_for("av-call@test").collect();
        assert_eq!(linked.len(), 2, "audio and video must both be tracked");

        let audio = linked
            .iter()
            .find(|s| s.key.dst.port() == 30000)
            .ok_or("audio stream linked")?;
        let video = linked
            .iter()
            .find(|s| s.key.dst.port() == 30002)
            .ok_or("video stream linked")?;
        assert_eq!(audio.codec.as_deref(), Some("PCMU"));
        assert_eq!(
            video.codec.as_deref(),
            Some("H264"),
            "dynamic video PT must resolve from the second m= line's rtpmap"
        );
        Ok(())
    }

    /// streams_for yields only streams linked to the requested Call-ID.
    #[test]
    fn streams_for_returns_only_linked_streams() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        // Two streams on different endpoints.
        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0x1111, 1),
            DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
        );
        store.process_rtp(
            &make_parsed(22000, 32000, 160),
            &make_rtp_header(0x2222, 1),
            DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000),
        );
        // Link only the first to a dialog.
        store.link_to_dialog(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000, "call-a");

        let linked: Vec<_> = store.streams_for("call-a").collect();
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].key.ssrc, 0x1111);
        assert!(store.streams_for("call-b").next().is_none());
        Ok(())
    }

    /// A store of six streams, ports 20000.., linked in turn to three calls
    /// (`call-a`, `call-b`, `call-a`, `call-c`, `call-a`, none), so one call
    /// holds streams that are not next to each other in store order.
    fn interleaved_store() -> StreamStore {
        let mut store = StreamStore::new(16);
        let at = DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        let calls = [
            Some("call-a"),
            Some("call-b"),
            Some("call-a"),
            Some("call-c"),
            Some("call-a"),
            None,
        ];
        for (i, call) in calls.iter().enumerate() {
            let port = 20000 + 2 * i as u16;
            store.process_rtp(
                &make_parsed(port, 30000 + 2 * i as u16, 160),
                &make_rtp_header(0x1000 + i as u32, 1),
                at,
            );
            if let Some(call) = call {
                store.link_to_dialog(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port, call);
            }
        }
        store
    }

    /// The SSRCs of `streams`, in order.
    fn ssrcs_of(streams: &[&RtpStream]) -> Vec<u32> {
        streams.iter().map(|s| s.key.ssrc).collect()
    }

    /// `by_call` gives each call the streams `streams_for` gives it, in the
    /// same order, for a call whose streams are spread through the store.
    #[test]
    fn by_call_agrees_with_streams_for_for_every_call() {
        let store = interleaved_store();
        let by_call = store.by_call();
        for call in ["call-a", "call-b", "call-c"] {
            let one_pass = ssrcs_of(by_call.of(call));
            let per_call: Vec<u32> = store.streams_for(call).map(|s| s.key.ssrc).collect();
            assert_eq!(one_pass, per_call, "{call}: by_call must equal streams_for");
        }
    }

    /// The streams of a call keep store order, the order `streams_for` has.
    #[test]
    fn by_call_keeps_store_order_within_a_call() {
        let store = interleaved_store();
        assert_eq!(
            ssrcs_of(store.by_call().of("call-a")),
            vec![0x1000, 0x1002, 0x1004],
            "call-a holds the first, third and fifth stream, in that order"
        );
    }

    /// A call that owns no stream gets an empty slice, not a missing entry.
    #[test]
    fn by_call_answers_an_unknown_call_with_no_streams() {
        let store = interleaved_store();
        assert!(
            store.by_call().of("no-such-call").is_empty(),
            "a call with no linked stream has none"
        );
    }

    /// A stream linked to no call is in no group.
    #[test]
    fn by_call_leaves_out_an_unlinked_stream() {
        let store = interleaved_store();
        let by_call = store.by_call();
        let grouped: usize = ["call-a", "call-b", "call-c"]
            .iter()
            .map(|c| by_call.of(c).len())
            .sum();
        assert_eq!(grouped, 5, "five of the six streams are linked");
        assert_eq!(store.len(), 6, "the sixth stream is still in the store");
        assert_eq!(by_call.calls(), 3, "three calls own streams");
    }

    /// An empty store groups nothing.
    #[test]
    fn by_call_of_an_empty_store_is_empty() {
        let store = StreamStore::new(16);
        let by_call = store.by_call();
        assert_eq!(by_call.calls(), 0, "no call owns a stream");
        assert!(by_call.of("call-a").is_empty(), "no streams for any call");
    }

    /// The empty Call-ID is a key like any other: it matches only a stream
    /// linked to the empty Call-ID, as `streams_for("")` does.
    #[test]
    fn by_call_treats_the_empty_call_id_as_streams_for_does() {
        let store = interleaved_store();
        assert_eq!(
            store.by_call().of("").len(),
            store.streams_for("").count(),
            "no stream is linked to the empty Call-ID"
        );
    }

    /// Building the groups reads the store once; it never asks
    /// `streams_for`, whose every call is a pass over the whole store.
    #[test]
    fn by_call_does_not_call_streams_for() {
        let store = interleaved_store();
        STREAMS_FOR_CALLS.with(|c| c.set(0));
        let by_call = store.by_call();
        let _ = by_call.of("call-a");
        assert_eq!(
            STREAMS_FOR_CALLS.with(std::cell::Cell::get),
            0,
            "by_call must not scan the store once per call"
        );
    }

    // ── streams_for by the per-call index ──────────────────────────

    /// A store of `calls` calls with two streams each, plus `orphans`
    /// streams linked to no call, interleaved in store order.
    fn many_call_store(calls: u16, orphans: u16) -> StreamStore {
        let mut store = StreamStore::new(4 * usize::from(calls + orphans) + 16);
        let at = DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        let caller = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        for i in 0..calls + orphans {
            for leg in 0..2u16 {
                let port = 20000 + 4 * i + 2 * leg;
                store.process_rtp(
                    &make_parsed(port, 40000 + 4 * i + 2 * leg, 160),
                    &make_rtp_header(0x10_0000 + u32::from(4 * i + leg), 1),
                    at,
                );
                if i < calls {
                    store.link_to_dialog(caller, port, &format!("call-{i}"));
                }
            }
        }
        store
    }

    /// Asking for one call's streams examines that call's streams, not the
    /// store's: on a store of 1,000 streams the question for a two-stream
    /// call examines two. Each per-message `--filter 'rtp.packets > 0'`
    /// examined every stream, which made a 100,000-call batch run 15 times
    /// slower than the same run with no filter.
    #[test]
    fn streams_for_examines_only_the_calls_own_streams() {
        let store = many_call_store(450, 50);
        assert_eq!(store.len(), 1000, "fixture size");
        for (call, want) in [
            ("call-0", 2),
            ("call-449", 2),
            ("call-200", 2),
            ("no-such-call", 0),
        ] {
            STREAMS_FOR_VISITED.with(|c| c.set(0));
            let found = store.streams_for(call).count();
            let visited = STREAMS_FOR_VISITED.with(std::cell::Cell::get);
            assert_eq!(found, want, "{call}: streams found");
            assert!(
                visited <= want,
                "{call}: examined {visited} streams for {want}"
            );
        }
    }

    /// The streams of `call_id` by a pass over the whole store: the answer
    /// `streams_for` must give, in the same order.
    fn scanned(store: &StreamStore, call_id: &str) -> Vec<u32> {
        store
            .iter()
            .filter(|s| s.associated_dialog.as_deref() == Some(call_id))
            .map(|s| s.key.ssrc)
            .collect()
    }

    /// Every Call-ID linked in `store`, plus one no stream is linked to.
    fn every_call(store: &StreamStore) -> Vec<String> {
        let mut calls: Vec<String> = store
            .iter()
            .filter_map(|s| s.associated_dialog.clone())
            .collect();
        calls.sort();
        calls.dedup();
        calls.push("no-such-call".to_string());
        calls
    }

    /// `streams_for` gives each call exactly the streams a pass over the
    /// store gives, in store order, and the per-call index holds one entry
    /// per linked stream: none left behind by a stream that left, none twice.
    fn assert_streams_for_matches_a_scan(store: &StreamStore, step: &str) {
        for call in every_call(store) {
            let got: Vec<u32> = store.streams_for(&call).map(|s| s.key.ssrc).collect();
            assert_eq!(got, scanned(store, &call), "{step}: {call}");
        }
        let indexed: usize = store.call_index.values().map(VecDeque::len).sum();
        let linked = store
            .iter()
            .filter(|s| s.associated_dialog.is_some())
            .count();
        assert_eq!(
            indexed, linked,
            "{step}: index entries for {linked} linked streams"
        );
    }

    /// After each change a store goes through (links, a stream linked at
    /// creation from SDP seen first, eviction at the cap, a re-sort, a merge
    /// of worker stores, a re-association, a clear) `streams_for` answers as
    /// a pass over the store does.
    #[test]
    fn streams_for_matches_a_scan_after_every_change() {
        let at = DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        let caller = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut store = interleaved_store();
        assert_streams_for_matches_a_scan(&store, "links after RTP");

        // SDP first: the stream is linked when it is created.
        store.link_endpoint(caller, 21000, "call-sdp-first", &[]);
        store.process_rtp(
            &make_parsed(21000, 31000, 160),
            &make_rtp_header(0x2000, 1),
            at,
        );
        assert_eq!(
            scanned(&store, "call-sdp-first").len(),
            1,
            "linked at creation"
        );
        assert_streams_for_matches_a_scan(&store, "linked at creation");

        // RTP first, then the SDP naming its endpoint links it.
        store.process_rtp(
            &make_parsed(21002, 31002, 160),
            &make_rtp_header(0x2001, 1),
            at,
        );
        store.link_endpoint(caller, 21002, "call-rtp-first", &[]);
        assert_eq!(
            scanned(&store, "call-rtp-first").len(),
            1,
            "linked by the SDP"
        );
        assert_streams_for_matches_a_scan(&store, "linked by SDP after RTP");

        // A second link of a linked endpoint keeps the first call.
        store.link_to_dialog(caller, 20000, "call-z");
        assert_streams_for_matches_a_scan(&store, "relink refused");

        // Eviction at the cap (16): the oldest streams leave with their links.
        for i in 0..20u16 {
            let port = 22000 + 2 * i;
            store.process_rtp(
                &make_parsed(port, 32000 + 2 * i, 160),
                &make_rtp_header(0x3000 + u32::from(i), 1),
                at,
            );
            store.link_to_dialog(caller, port, &format!("call-e{}", i % 3));
        }
        assert!(
            store.capacity_streams_evicted > 0,
            "the cap evicted streams"
        );
        assert_streams_for_matches_a_scan(&store, "after eviction");

        // A re-sort changes store order; the answer follows it.
        store.sort_streams_by_key(|s| std::cmp::Reverse(s.key.ssrc));
        assert_streams_for_matches_a_scan(&store, "after a re-sort");

        // A merge of a worker store, linked and unlinked streams both.
        let mut other = StreamStore::new(16);
        other.process_rtp(
            &make_parsed(23000, 33000, 160),
            &make_rtp_header(0x4000, 1),
            at,
        );
        other.link_to_dialog(caller, 23000, "call-e1");
        other.process_rtp(
            &make_parsed(23002, 33002, 160),
            &make_rtp_header(0x4001, 1),
            at,
        );
        other.link_endpoint(caller, 23002, "call-merged", &[]);
        store.merge(other);
        assert_streams_for_matches_a_scan(&store, "after a merge");
        store.reassociate_all();
        assert_streams_for_matches_a_scan(&store, "after re-association");

        store.clear();
        assert_streams_for_matches_a_scan(&store, "after a clear");
        store.process_rtp(
            &make_parsed(24000, 34000, 160),
            &make_rtp_header(0x5000, 1),
            at,
        );
        store.link_to_dialog(caller, 24000, "call-a");
        assert_eq!(
            scanned(&store, "call-a").len(),
            1,
            "a new link after the clear"
        );
        assert_streams_for_matches_a_scan(&store, "a link after a clear");
    }

    /// Streams evicted at the cap leave no trace in a call's answer, and a
    /// call whose streams were all evicted has none.
    #[test]
    fn streams_for_forgets_evicted_streams() {
        let mut store = many_call_store(8, 0);
        let at = DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        // Cap is 4 * 8 + 16 = 48; 40 more streams evict the oldest batches.
        for i in 0..40u16 {
            store.process_rtp(
                &make_parsed(26000 + 2 * i, 36000 + 2 * i, 160),
                &make_rtp_header(0x6000 + u32::from(i), 1),
                at,
            );
        }
        assert!(
            store.capacity_streams_evicted > 0,
            "the cap evicted streams"
        );
        assert_eq!(
            store.streams_for("call-0").count(),
            0,
            "call-0's streams were the oldest"
        );
        assert_streams_for_matches_a_scan(&store, "after eviction");
    }

    /// Build a PT 0 (PCMU) RtpHeader with a 160-ticks-per-packet timestamp.
    fn make_rtp_header(ssrc: u32, seq: u16) -> RtpHeader {
        RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: seq,
            timestamp: seq as u32 * 160,
            ssrc,
            payload_offset: 12,
        }
    }

    /// A parsed packet carrying an explicit RTP payload after the 12-byte
    /// header, so a test can put a real AMR table-of-contents on the wire.
    fn make_parsed_with_payload(src_port: u16, dst_port: u16, amr: &[u8]) -> ParsedPacket {
        let mut payload = vec![0u8; 12];
        payload.extend_from_slice(amr);
        ParsedPacket {
            payload: payload.into(),
            ..make_parsed(src_port, dst_port, 0)
        }
    }

    /// An octet-aligned AMR payload whose first frame carries `ft`.
    ///
    /// Built here from [RFC 4867 section 4.4.2](https://www.rfc-editor.org/rfc/rfc4867.html#section-4.4.2)'s layout rather than reused from
    /// `crate::rtp::amr`'s own tests, so a wrong layout in the reader cannot
    /// be canceled out by the same wrong layout in its fixture.
    fn amr_octet_aligned_payload(ft: u8) -> Vec<u8> {
        vec![0xF0, ((ft & 0x0F) << 3) | 0x04, 0x00, 0x00, 0x00, 0x00]
    }

    /// One audio media description, parsed from real SDP text.
    fn sdp_media(rtpmap: &str, fmtp: Option<&str>) -> Result<crate::sip::sdp::SdpMedia, TestError> {
        let mut sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\n\
             m=audio 30000 RTP/AVP 96\r\na=rtpmap:{rtpmap}\r\n"
        );
        if let Some(f) = fmtp {
            sdp.push_str(&format!("a=fmtp:{f}\r\n"));
        }
        Ok(crate::sip::sdp::parse_sdp(sdp.as_bytes())
            .map_err(|e| format!("test SDP parses: {e:?}"))?
            .media
            .remove(0))
    }

    /// Link the endpoint 10.0.0.2:30000 to a dialog with the given media.
    fn link_media(store: &mut StreamStore, media: &crate::sip::sdp::SdpMedia) {
        store.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "amr-call-1",
            media,
            SdpProvenance::unknown(),
        );
    }

    /// Feed `n` AMR packets carrying frame type `ft`.
    fn feed_amr(store: &mut StreamStore, ssrc: u32, fts: &[u8]) -> Result<(), TestError> {
        for (i, ft) in fts.iter().enumerate() {
            let seq = u16::try_from(i).map_err(|e| format!("few packets: {e:?}"))?;
            let parsed = make_parsed_with_payload(20000, 30000, &amr_octet_aligned_payload(*ft));
            let rtp = rtp_pkt(ssrc, seq, 96, u32::from(seq) * 320);
            store.process_rtp(&parsed, &rtp, ts(i64::from(seq)));
        }
        Ok(())
    }

    fn only_stream(
        store: &StreamStore,
        ssrc: u32,
    ) -> Result<&crate::rtp::stream::RtpStream, TestError> {
        Ok(store
            .get(&StreamKey {
                ssrc,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
                dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
                session: 0,
            })
            .ok_or("stream exists")?)
    }

    /// An AMR-WB stream whose SDP pinned the packing records the mode its
    /// payloads actually carried.
    ///
    /// This is what the wideband E-model has been waiting for since it was
    /// written: `crate::rtp::emodel_wb` can score all nine modes and needs the
    /// mode, which the codec name does not carry.
    #[test]
    fn an_amr_wb_stream_records_the_mode_its_payloads_carried() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA1, &[2, 2, 2])?;

        let stream = only_stream(&store, 0xA1)?;
        assert_eq!(stream.codec.as_deref(), Some("AMR-WB"));
        assert_eq!(stream.amr_modes_observed(), 1);
        assert_eq!(stream.amr_mode_kbps(), Some(12.65));
        Ok(())
    }

    /// The stream's very FIRST packet is read, not only the ones after it.
    ///
    /// Creation and update are two branches of `process_rtp` and each records
    /// separately. With three packets the update branch alone satisfies the
    /// assertion, so removing the recording at creation changed nothing —
    /// this is the one-packet case that tells them apart.
    #[test]
    fn the_first_packet_of_a_stream_is_read() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xAA, &[4])?;

        assert_eq!(only_stream(&store, 0xAA)?.amr_mode_kbps(), Some(15.85));
        Ok(())
    }

    /// The SDP may arrive AFTER the first RTP packet, which is the ordering a
    /// live capture produces, and the mode must still be read from the
    /// packets that follow.
    #[test]
    fn the_mode_is_read_when_the_sdp_arrives_after_the_rtp() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        feed_amr(&mut store, 0xA2, &[2])?;
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA2, &[2, 2])?;

        let stream = only_stream(&store, 0xA2)?;
        assert_eq!(stream.amr_mode_kbps(), Some(12.65));
        Ok(())
    }

    /// A sender that switched mode pins nothing, and says so as a count
    /// rather than by returning one of the modes it used.
    #[test]
    fn a_stream_that_switched_modes_pins_no_single_mode() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA3, &[2, 5, 2, 8])?;

        let stream = only_stream(&store, 0xA3)?;
        assert_eq!(stream.amr_modes_observed(), 3);
        assert_eq!(stream.amr_mode_kbps(), None);
        Ok(())
    }

    /// Comfort noise is not a mode, and a stream carrying only comfort noise
    /// reports nothing observed rather than the slowest mode.
    #[test]
    fn comfort_noise_alone_records_no_mode() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA4, &[9, 9, 15])?;

        let stream = only_stream(&store, 0xA4)?;
        assert_eq!(stream.amr_modes_observed(), 0);
        assert_eq!(stream.amr_mode_kbps(), None);
        Ok(())
    }

    /// Without a media description the packing is unknown, and a guess would
    /// produce a plausible wrong mode rather than an error.
    #[test]
    fn without_the_sdp_no_mode_is_read() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        feed_amr(&mut store, 0xA5, &[2, 2, 2])?;

        let stream = only_stream(&store, 0xA5)?;
        assert_eq!(stream.amr_packing, None);
        assert_eq!(stream.amr_modes_observed(), 0);
        Ok(())
    }

    /// Interleaving moves every offset in the payload, so the reader is kept
    /// away from it entirely.
    #[test]
    fn an_interleaved_stream_is_not_read() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR-WB/16000", Some("96 octet-align=1; interleaving=2"))?,
        );
        feed_amr(&mut store, 0xA6, &[2, 2, 2])?;

        let stream = only_stream(&store, 0xA6)?;
        assert_eq!(stream.amr_packing, None);
        assert_eq!(stream.amr_modes_observed(), 0);
        Ok(())
    }

    /// A stream that is not AMR at all records nothing, whatever its payload
    /// bytes happen to look like.
    #[test]
    fn a_non_amr_stream_records_no_mode() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(&mut store, &sdp_media("96 opus/48000/2", None)?);
        feed_amr(&mut store, 0xA7, &[2, 2, 2])?;

        let stream = only_stream(&store, 0xA7)?;
        assert_eq!(stream.codec.as_deref(), Some("opus"));
        assert_eq!(stream.amr_modes_observed(), 0);
        assert_eq!(stream.amr_mode_kbps(), None);
        // And it carries no packing either. `amr_packing` says how THIS
        // stream's AMR payloads are packed; on a stream that has none, a
        // recorded value would be a fact about a codec it does not use, and
        // the only thing keeping the recorder off it would be a second check
        // somewhere else.
        assert_eq!(stream.amr_packing, None);
        Ok(())
    }

    /// SECURITY. One SDP line cannot size the export: a clock rate no G.711
    /// sender has is not taken, whichever of the SDP and the RTP came first,
    /// so two packets a second apart stay two packets of audio and at most
    /// that second of silence.
    #[test]
    fn an_absurd_g711_clock_rate_does_not_size_the_export() -> Result<(), TestError> {
        for (rtpmap, sdp_first) in [
            ("96 PCMU/96000000", true),
            ("96 PCMU/96000000", false),
            ("96 PCMA/1", true),
            ("96 PCMA/1", false),
        ] {
            let mut store = StreamStore::new(100);
            let media = sdp_media(rtpmap, None)?;
            let refused = crate::capture::input_limits::InputLimit::RtpClockRates;
            let mut played: Result<(), TestError> = Ok(());
            let counted = refused.counted_during(|| {
                if sdp_first {
                    link_media(&mut store, &media);
                }
                // The step is longer than a second at 8 kHz, and a fiftieth
                // of one at 96 MHz.
                for (seq, stamp) in [(0u16, 0u32), (1, 2_000_000)] {
                    let parsed = make_parsed_with_payload(20000, 30000, &[0xFF; 160]);
                    let rtp = rtp_pkt(0xB1, seq, 96, stamp);
                    store.process_rtp(&parsed, &rtp, ts(i64::from(seq)));
                    if !sdp_first {
                        link_media(&mut store, &media);
                    }
                }
                played = only_stream(&store, 0xB1).and_then(|stream| {
                    assert_eq!(stream.clock_rate, 8000, "{rtpmap}, SDP first: {sdp_first}");
                    let audio = crate::rtp::audio_export::decode_dialog_audio(&[stream])?;
                    assert_eq!(audio.sample_rate, 8000, "{rtpmap}: G.711's own rate");
                    assert!(
                        audio.duration_secs < 1.1,
                        "{rtpmap}: {} s of audio from one second",
                        audio.duration_secs
                    );
                    Ok(())
                });
            });
            played?;
            assert_eq!(counted, 1, "{rtpmap}: the refused rate is counted once");
        }
        Ok(())
    }

    /// EDGE. A rate at either end of what a decoded codec can have is taken as
    /// offered; a format sipnab does not decode keeps rates of its own kind,
    /// and one no format has leaves the stream's rate alone.
    #[test]
    fn a_clock_rate_a_format_can_have_is_taken_as_offered() {
        for (encoding, offered, taken) in [
            ("PCMU", 8_000, Some(8_000)),
            ("pcma", 16_000, Some(16_000)),
            ("opus", 48_000, Some(48_000)),
            ("PCMU", 7_999, Some(8_000)),
            ("opus", 48_001, Some(48_000)),
            ("G7291", 1, Some(16_000)),
            ("t140", 1_000, Some(1_000)),
            ("H264", 90_000, Some(90_000)),
            ("SMPTE292M", 148_500_000, Some(148_500_000)),
            ("H264", 148_500_001, None),
            ("L16", 999, None),
        ] {
            assert_eq!(
                clock_rate_from_rtpmap(encoding, offered),
                taken,
                "{encoding}/{offered}"
            );
        }
    }

    /// A non-AMR stream that already existed when its SDP arrived learns no
    /// packing either.
    ///
    /// The ordering matters and is the whole point of this test. With the SDP
    /// first, the stream is created afterwards and picks its packing up in
    /// `resolve_from_sdp`, whose own codec check masks the one in
    /// `remember_media_formats` — so removing the second check broke nothing
    /// that any test could see.
    #[test]
    fn a_non_amr_stream_learns_no_packing_when_the_sdp_follows_the_rtp() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        feed_amr(&mut store, 0xAB, &[2])?;
        link_media(&mut store, &sdp_media("96 opus/48000/2", None)?);
        feed_amr(&mut store, 0xAB, &[2])?;

        let stream = only_stream(&store, 0xAB)?;
        assert_eq!(stream.codec.as_deref(), Some("opus"));
        assert_eq!(stream.amr_packing, None);
        assert_eq!(stream.amr_modes_observed(), 0);
        Ok(())
    }

    /// An endpoint learned WITHOUT a media description pins no packing, even
    /// for a stream whose codec is AMR-WB.
    ///
    /// `link_endpoint` is the rtpmap-only path — the post-capture re-link
    /// sweep and the relay control plane both reach it — and an endpoint that
    /// arrived that way has never carried an `a=fmtp`. RFC 4867's
    /// bandwidth-efficient default settles what an SDP that stayed SILENT
    /// means; it says nothing about an SDP nobody saw, and reading the second
    /// as the first would let a relay's port allocation assert a packing no
    /// party negotiated.
    #[test]
    fn an_endpoint_with_no_media_description_pins_no_packing() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.link_endpoint(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "amr-call-2",
            &[(96, "AMR-WB".to_string(), 16000)],
        );
        feed_amr(&mut store, 0xAC, &[2, 2])?;

        let stream = only_stream(&store, 0xAC)?;
        assert_eq!(stream.codec.as_deref(), Some("AMR-WB"));
        assert_eq!(stream.amr_packing, None);
        assert_eq!(stream.amr_modes_observed(), 0);
        Ok(())
    }

    /// Narrowband AMR is read too, against its own eight-mode table.
    ///
    /// G.113 publishes no impairment for it, so this pins a BITRATE and not a
    /// score — but the bitrate is the fact an operator asks for when a call
    /// sounds thin, and the two tables must not be crossed: narrowband frame
    /// type 8 is comfort noise where wideband frame type 8 is 23.85 kbit/s.
    #[test]
    fn narrowband_amr_is_read_against_its_own_table() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR/8000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA8, &[7, 7])?;
        assert_eq!(only_stream(&store, 0xA8)?.amr_mode_kbps(), Some(12.2));

        let mut store = StreamStore::new(100);
        link_media(
            &mut store,
            &sdp_media("96 AMR/8000", Some("96 octet-align=1"))?,
        );
        feed_amr(&mut store, 0xA9, &[8, 8])?;
        assert_eq!(
            only_stream(&store, 0xA9)?.amr_modes_observed(),
            0,
            "narrowband frame type 8 is comfort noise, not 23.85 kbit/s"
        );
        Ok(())
    }

    /// Fixed-epoch test clock: `secs` seconds past 1_700_000_000 UTC.
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000 + secs)
    }

    /// Fixed-epoch test clock with millisecond resolution.
    fn ts_ms(ms: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + chrono::TimeDelta::milliseconds(1_700_000_000_000 + ms)
    }

    /// Build an RtpHeader with explicit payload type and RTP timestamp.
    fn rtp_pkt(ssrc: u32, seq: u16, payload_type: u8, rtp_ts: u32) -> RtpHeader {
        RtpHeader {
            payload_type,
            sequence: seq,
            timestamp: rtp_ts,
            ..make_rtp_header(ssrc, seq)
        }
    }

    // SNB-0007: the SDP (carrying `a=rtpmap`) is normally processed BEFORE the
    // first RTP packet — always so in offline pcap replay. The endpoint is
    // remembered, so when the stream is created its dynamic payload type
    // resolves to codec + clock + dialog from packet one, not "Codec ?".
    /// SDP-before-RTP ordering: a stream created after its SDP resolves
    /// codec, clock rate, and dialog at creation (SNB-0007).
    #[test]
    fn dynamic_pt_resolved_at_creation_when_sdp_seen_first() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let port = 20000u16;
        // H.264 on dynamic PT 96 @ 90 kHz — no static payload-type mapping.
        let rtpmap = vec![(96u8, "H264".to_string(), 90000u32)];

        // SDP link runs first; no stream exists yet, so it creates none.
        store.link_endpoint(addr, port, "call-1", &rtpmap);
        assert_eq!(store.len(), 0, "an SDP link must not create a stream");

        // RTP arrives -> stream created and immediately resolved from the SDP.
        let parsed = make_parsed(port, 30000, 160);
        store.process_rtp(&parsed, &rtp_pkt(0x00C0FFEE, 1, 96, 0), ts(0));
        let key = StreamKey {
            ssrc: 0x00C0FFEE,
            src: SocketAddr::new(addr, port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let s = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(
            s.codec.as_deref(),
            Some("H264"),
            "codec resolved from rtpmap"
        );
        assert_eq!(s.clock_rate, 90000, "clock resolved from rtpmap");
        assert_eq!(s.associated_dialog.as_deref(), Some("call-1"), "associated");
        Ok(())
    }

    /// The stream 10.0.0.1:`src_port` -> 10.0.0.2:`dst_port` on SSRC
    /// `0x0D7F_0001`, created from one PCMA packet.
    fn pcma_stream(store: &mut StreamStore, src_port: u16, dst_port: u16) -> StreamKey {
        let parsed = make_parsed(src_port, dst_port, 160);
        store.process_rtp(&parsed, &rtp_pkt(0x0D7F_0001, 1, 8, 0), ts(0));
        StreamKey {
            ssrc: 0x0D7F_0001,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), src_port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), dst_port),
            session: 0,
        }
    }

    /// A stream sent from a socket no SDP advertised, to the socket its
    /// dialog's SDP did, reads that SDP's rtpmap: the link that ties the
    /// stream to the dialog is the one that names the session.
    #[test]
    fn the_rtpmap_follows_the_endpoint_that_links_the_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let callee = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let rtpmap = vec![
            (8u8, "PCMA".to_string(), 8000u32),
            (96, "telephone-event".to_string(), 8000),
        ];
        store.link_endpoint(callee, 4376, "call-1", &rtpmap);
        let key = pcma_stream(&mut store, 5004, 4376);
        assert_eq!(
            store.get(&key).and_then(|s| s.associated_dialog.as_deref()),
            Some("call-1")
        );
        assert_eq!(store.negotiated_rtpmap(&key), Some(rtpmap.as_slice()));
        Ok(())
    }

    /// An endpoint on the stream's other socket that another call's SDP named
    /// is not the stream's session, and its rtpmap is not read, even on the
    /// socket looked at first.
    #[test]
    fn another_calls_rtpmap_on_the_other_socket_is_not_read() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let caller = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let callee = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let own = vec![(97u8, "telephone-event".to_string(), 8000u32)];
        let other = vec![(96u8, "telephone-event".to_string(), 8000u32)];
        // RTP first, then the destination's SDP binds the stream to call-1;
        // the source's SDP for call-2 arrives after and does not rebind it.
        let key = pcma_stream(&mut store, 5004, 4376);
        store.link_endpoint(callee, 4376, "call-1", &own);
        store.link_endpoint(caller, 5004, "call-2", &other);
        assert_eq!(
            store.get(&key).and_then(|s| s.associated_dialog.as_deref()),
            Some("call-1")
        );
        assert_eq!(store.negotiated_rtpmap(&key), Some(own.as_slice()));
        Ok(())
    }

    /// A stream no SDP linked to a dialog has no session to read an rtpmap
    /// from, even when an endpoint too old to bind it sits on its socket.
    #[test]
    fn a_stream_with_no_dialog_has_no_rtpmap() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let callee = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let stale = vec![(96u8, "telephone-event".to_string(), 8000u32)];
        store.link_endpoint_from(
            callee,
            4376,
            "call-1",
            &stale,
            None,
            SdpProvenance::observed(crate::capture::parse::InputOrigin::Wire, ts(-1000)),
        );
        let key = pcma_stream(&mut store, 5004, 4376);
        assert!(
            store
                .get(&key)
                .is_some_and(|s| s.associated_dialog.is_none())
        );
        assert_eq!(store.negotiated_rtpmap(&key), None);
        Ok(())
    }

    /// The media description of `sdp_tail` on 10.0.0.2:30000, parsed from
    /// real SDP text, so `a=rtcp` and `a=rtcp-mux` reach the store the way
    /// the capture path delivers them.
    fn media_on_30000(sdp_tail: &str) -> Result<crate::sip::sdp::SdpMedia, TestError> {
        let sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\n\
             m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n{sdp_tail}"
        );
        crate::sip::sdp::parse_sdp(sdp.as_bytes())
            .map_err(|e| format!("test SDP parses: {e:?}"))?
            .media
            .into_iter()
            .next()
            .ok_or_else(|| "the test SDP has a media description".into())
    }

    /// A store that learned 10.0.0.2:30000 for `rtcp-call` at `ts(0)`.
    fn store_with_rtcp_call(sdp_tail: &str) -> Result<StreamStore, TestError> {
        let mut store = StreamStore::new(64);
        store.link_to_dialog_with_sdp_from(
            v4(10, 0, 0, 2),
            30000,
            "rtcp-call",
            &media_on_30000(sdp_tail)?,
            SdpProvenance::observed(crate::capture::parse::InputOrigin::Wire, ts(0)),
        );
        Ok(store)
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// The far end of the RTCP flows in these tests: an address no SDP named.
    const STRANGER: (IpAddr, u16) = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 40001);

    /// RTCP on the RTP port plus one belongs to the call that negotiated the
    /// RTP port ([RFC 3264 section 5.1](https://www.rfc-editor.org/rfc/rfc3264.html#section-5.1)), found from either end of the
    /// flow, source first as heplify looks.
    #[test]
    fn rtcp_on_the_rtp_port_plus_one_belongs_to_that_call() -> Result<(), TestError> {
        let store = store_with_rtcp_call("")?;
        let ours = (v4(10, 0, 0, 2), 30001);
        assert_eq!(
            store.call_for_rtcp(ours, STRANGER, ts(5)),
            Some("rtcp-call")
        );
        assert_eq!(
            store.call_for_rtcp(STRANGER, ours, ts(5)),
            Some("rtcp-call")
        );
        Ok(())
    }

    /// RTCP multiplexed onto the RTP port ([RFC 5761 section 4](https://www.rfc-editor.org/rfc/rfc5761.html#section-4)) belongs to
    /// that call too.
    #[test]
    fn rtcp_on_the_rtp_port_itself_belongs_to_that_call() -> Result<(), TestError> {
        let store = store_with_rtcp_call("a=rtcp-mux\r\n")?;
        let ours = (v4(10, 0, 0, 2), 30000);
        assert_eq!(
            store.call_for_rtcp(STRANGER, ours, ts(5)),
            Some("rtcp-call")
        );
        Ok(())
    }

    /// An explicit `a=rtcp` port ([RFC 3605 section 2.1](https://www.rfc-editor.org/rfc/rfc3605.html#section-2.1)) belongs to the
    /// call, though it is nowhere near the RTP port.
    #[test]
    fn rtcp_on_an_explicit_a_rtcp_port_belongs_to_that_call() -> Result<(), TestError> {
        let store = store_with_rtcp_call("a=rtcp:31555\r\n")?;
        let ours = (v4(10, 0, 0, 2), 31555);
        assert_eq!(
            store.call_for_rtcp(ours, STRANGER, ts(5)),
            Some("rtcp-call")
        );
        assert_eq!(
            store.call_for_rtcp(STRANGER, ours, ts(5)),
            Some("rtcp-call")
        );
        Ok(())
    }

    /// Nothing the SDP named: no call. Not the neighboring port, not the
    /// same port on another address, not a port two above.
    #[test]
    fn rtcp_nothing_named_belongs_to_no_call() -> Result<(), TestError> {
        let store = store_with_rtcp_call("a=rtcp:31555\r\n")?;
        for ep in [
            (v4(10, 0, 0, 2), 30003),
            (v4(10, 0, 0, 2), 29999),
            (v4(10, 0, 0, 3), 30001),
            (v4(10, 0, 0, 3), 31555),
            STRANGER,
        ] {
            assert_eq!(store.call_for_rtcp(ep, STRANGER, ts(5)), None, "{ep:?}");
        }
        assert_eq!(
            StreamStore::new(64).call_for_rtcp(STRANGER, STRANGER, ts(5)),
            None,
            "an empty store knows no call"
        );
        Ok(())
    }

    /// An endpoint learned long enough ago to belong to a previous call on
    /// the same socket claims no RTCP, by the same TTL that keeps it from
    /// claiming a new RTP stream (F3).
    #[test]
    fn rtcp_does_not_reach_a_call_whose_endpoint_has_expired() -> Result<(), TestError> {
        let store = store_with_rtcp_call("a=rtcp:31555\r\n")?;
        let after = ts(SDP_ENDPOINT_TTL_SECS + 1);
        for ours in [
            (v4(10, 0, 0, 2), 30001),
            (v4(10, 0, 0, 2), 30000),
            (v4(10, 0, 0, 2), 31555),
        ] {
            assert_eq!(store.call_for_rtcp(ours, STRANGER, after), None, "{ours:?}");
            assert_eq!(
                store.call_for_rtcp(ours, STRANGER, ts(SDP_ENDPOINT_TTL_SECS)),
                Some("rtcp-call"),
                "{ours:?} at the TTL itself"
            );
        }
        Ok(())
    }

    // ── --cores merge in read order ──────────────────────────────────

    /// A frame of the test set at `ordinal`.
    fn frame_at(ordinal: u64) -> crate::capture::packet::FrameLocator {
        crate::capture::packet::FrameLocator {
            source: "set",
            origin: crate::capture::packet::FrameOrigin {
                ordinal,
                digest: None,
                verifiable: true,
            },
        }
    }

    /// The read position the merge tests order by: the frame's ordinal.
    fn ordinal_of(frame: Option<&crate::capture::packet::FrameRef>) -> Option<u64> {
        frame.map(|f| f.origin.ordinal)
    }

    /// A store of `cap` streams holding one stream per ordinal, SSRC
    /// `0x100 + ordinal`, each first read at that ordinal.
    fn store_with_streams(cap: usize, ordinals: &[u64]) -> Result<StreamStore, TestError> {
        let mut store = StreamStore::new(cap);
        for &ordinal in ordinals {
            let port = 20_000 + u16::try_from(ordinal)? * 2;
            let pp = ParsedPacket {
                frame: Some(frame_at(ordinal)),
                ..make_parsed(port, 30_000, 160)
            };
            store.process_rtp(
                &pp,
                &make_rtp_header(0x100 + u32::try_from(ordinal)?, 1),
                ts(0),
            );
        }
        Ok(store)
    }

    /// The SSRCs a store holds, in its order.
    fn ssrcs(store: &StreamStore) -> Vec<u32> {
        store.iter().map(|s| s.key.ssrc).collect()
    }

    /// Over the cap, the merge admits the workers' streams in the read order
    /// of their first packets and evicts the oldest, as one store does: never
    /// more than `--max-streams`.
    #[test]
    fn a_merge_over_the_stream_cap_keeps_what_one_store_keeps() -> Result<(), TestError> {
        let one = store_with_streams(4, &[0, 1, 2, 3, 4, 5])?;
        let mut merged = StreamStore::new(4);
        merged.merge_in_read_order(
            [
                store_with_streams(4, &[0, 2, 4])?,
                store_with_streams(4, &[1, 3, 5])?,
            ],
            ordinal_of,
        );
        assert_eq!(merged.len(), 4, "the cap bounds the merged store");
        assert_eq!(ssrcs(&merged), ssrcs(&one), "the streams one store keeps");
        assert_eq!(
            ssrcs(&merged),
            vec![0x102, 0x103, 0x104, 0x105],
            "the two oldest by first packet are evicted"
        );
        Ok(())
    }

    /// Under the cap, every stream is kept, in read order whatever order the
    /// workers are merged in.
    #[test]
    fn a_merge_under_the_stream_cap_keeps_every_stream_in_read_order() -> Result<(), TestError> {
        for flip in [false, true] {
            let (a, b) = (
                store_with_streams(8, &[0, 3])?,
                store_with_streams(8, &[1, 2])?,
            );
            let workers = if flip { [b, a] } else { [a, b] };
            let mut merged = StreamStore::new(8);
            merged.merge_in_read_order(workers, ordinal_of);
            assert_eq!(
                ssrcs(&merged),
                vec![0x100, 0x101, 0x102, 0x103],
                "flip {flip}"
            );
        }
        Ok(())
    }

    /// A store that learned `socket` for `call` at read position `ordinal`.
    fn store_learning(
        cap: usize,
        socket: (IpAddr, u16),
        call: &str,
        ordinal: u64,
    ) -> Result<StreamStore, TestError> {
        let mut store = StreamStore::new(cap);
        let media = media_on_30000("a=rtcp:31555\r\n")?;
        store.learning_at(Some(frame_at(ordinal)), |s| {
            s.link_to_dialog_with_sdp_from(
                socket.0,
                socket.1,
                call,
                &media,
                SdpProvenance::observed(crate::capture::parse::InputOrigin::Wire, ts(0)),
            );
        });
        Ok(store)
    }

    /// An endpoint two workers learned differently keeps the entry the LATER
    /// read refreshed, as one store's last write wins, in either merge order.
    #[test]
    fn a_merge_keeps_the_endpoint_the_latest_read_refreshed() -> Result<(), TestError> {
        let socket = (v4(10, 0, 0, 2), 30000);
        for flip in [false, true] {
            let late = store_learning(64, socket, "late-call", 9)?;
            let early = store_learning(64, socket, "early-call", 5)?;
            let workers = if flip { [early, late] } else { [late, early] };
            let mut merged = StreamStore::new(64);
            merged.merge_in_read_order(workers, ordinal_of);
            assert_eq!(
                merged.call_for_rtcp(socket, STRANGER, ts(1)),
                Some("late-call"),
                "flip {flip}"
            );
        }
        Ok(())
    }

    /// Endpoints learned from two files stand in the order the files were
    /// read, however a worker's learnings alternate between them, and the
    /// later file's refresh is the one kept.
    #[test]
    fn a_merge_orders_endpoints_of_two_files_by_file_then_frame() {
        // (file, ordinal, port, call), in the order one worker learned them.
        type Learning = (&'static str, u64, u16, &'static str);
        let first: [Learning; 4] = [
            ("a", 5, 1000, "early"),
            ("b", 1, 1002, "second file"),
            ("a", 7, 1004, "back in the first"),
            ("b", 3, 1008, "second file again"),
        ];
        let second: [Learning; 2] = [("b", 0, 1000, "late"), ("a", 6, 1006, "between")];
        let store = |learnings: &[Learning]| {
            let mut store = StreamStore::new(64);
            for &(source, ordinal, port, call) in learnings {
                let frame = crate::capture::packet::FrameLocator {
                    source,
                    ..frame_at(ordinal)
                };
                store.learning_at(Some(frame), |s| {
                    s.link_endpoint(v4(10, 0, 0, 2), port, call, &[]);
                });
            }
            store
        };
        for flip in [false, true] {
            let (a, b) = (store(&first), store(&second));
            let workers = if flip { [b, a] } else { [a, b] };
            let mut merged = StreamStore::new(64);
            merged.merge_in_read_order(workers, |frame| {
                frame.map(|f| (f.source.to_string(), f.origin.ordinal))
            });
            let order: Vec<(u16, &str)> = merged
                .sdp_endpoints
                .iter()
                .map(|((_, port), e)| (*port, &*e.call_id))
                .collect();
            assert_eq!(
                order,
                [
                    (1000, "late"),
                    (1006, "between"),
                    (1004, "back in the first"),
                    (1002, "second file"),
                    (1008, "second file again"),
                ],
                "flip {flip}"
            );
        }
    }

    /// Refreshing an endpoint moves its read position: a worker that learned
    /// it first and refreshed it last is the one whose entry is kept.
    #[test]
    fn a_refresh_moves_an_endpoints_read_position() -> Result<(), TestError> {
        let socket = (v4(10, 0, 0, 2), 30000);
        let mut refreshed = store_learning(64, socket, "first", 1)?;
        refreshed.learning_at(Some(frame_at(9)), |s| {
            s.link_endpoint(socket.0, socket.1, "refreshed", &[])
        });
        let middle = store_learning(64, socket, "middle", 5)?;
        let mut merged = StreamStore::new(64);
        merged.merge_in_read_order([middle, refreshed], ordinal_of);
        assert_eq!(
            merged.call_for_rtcp(socket, STRANGER, ts(1)),
            Some("refreshed"),
            "refreshed at 9, after the other worker's 5"
        );
        Ok(())
    }

    /// An endpoint a worker evicted takes its read position with it: the
    /// endpoints the worker still holds keep their own positions, so the
    /// worker's later learnings still win the merge.
    #[test]
    fn an_evicted_endpoint_takes_its_read_position_with_it() -> Result<(), TestError> {
        let at = |i: u8| (v4(10, 0, 2, i), 30000);
        let media = media_on_30000("a=rtcp:31555\r\n")?;
        let learn = |store: &mut StreamStore, i: u8, call: &str, ordinal: u64| {
            store.learning_at(Some(frame_at(ordinal)), |s| {
                s.link_to_dialog_with_sdp_from(
                    at(i).0,
                    at(i).1,
                    call,
                    &media,
                    SdpProvenance::observed(crate::capture::parse::InputOrigin::Wire, ts(0)),
                );
            });
        };
        // A worker of two endpoints learns three: the first, at 0, is
        // evicted; the second is learned at 3; the third at 4, refreshed at 9.
        let mut worker = StreamStore::new(2);
        learn(&mut worker, 0, "w0", 0);
        learn(&mut worker, 1, "w1", 3);
        learn(&mut worker, 2, "w2-early", 4);
        learn(&mut worker, 2, "w2-late", 9);
        // Another worker learned the second at 2 and the third at 5.
        let mut other = StreamStore::new(2);
        learn(&mut other, 1, "other1", 2);
        learn(&mut other, 2, "other2", 5);
        let mut merged = StreamStore::new(2);
        merged.merge_in_read_order([other, worker], ordinal_of);
        assert_eq!(
            merged.call_for_rtcp(at(1), STRANGER, ts(1)),
            Some("w1"),
            "the worker's second endpoint keeps its own position, 3, after the first is evicted"
        );
        assert_eq!(
            merged.call_for_rtcp(at(2), STRANGER, ts(1)),
            Some("w2-late"),
            "the worker's refresh at 9 is the latest read"
        );
        Ok(())
    }

    /// The merged endpoints and `a=rtcp` ports are bounded as one store bounds
    /// them: the newest by first recording survive.
    #[test]
    fn a_merge_bounds_the_remembered_endpoints_and_rtcp_ports() -> Result<(), TestError> {
        let at = |i: u8| (v4(10, 0, 1, i), 30000);
        let mut a = store_learning(2, at(0), "c0", 0)?;
        a.merge(store_learning(2, at(2), "c2", 2)?);
        let mut b = store_learning(2, at(1), "c1", 1)?;
        b.merge(store_learning(2, at(3), "c3", 3)?);
        let mut merged = StreamStore::new(2);
        merged.merge_in_read_order([a, b], ordinal_of);
        assert_eq!(
            merged.sdp_endpoints.len(),
            2,
            "endpoints bounded at the cap"
        );
        assert_eq!(
            merged.rtcp_ports.len(),
            2,
            "a=rtcp ports bounded at the cap"
        );
        for i in [2, 3] {
            assert!(
                merged.sdp_endpoint_provenance(at(i).0, at(i).1).is_some(),
                "{i} kept"
            );
        }
        for i in [0, 1] {
            assert!(
                merged.sdp_endpoint_provenance(at(i).0, at(i).1).is_none(),
                "{i} evicted"
            );
        }
        Ok(())
    }

    /// An SRTP mark one worker learned stands after the merge, whichever
    /// worker's entry is kept: one store never clears it.
    #[test]
    fn a_merge_keeps_an_srtp_mark_from_any_worker() -> Result<(), TestError> {
        let socket = (v4(10, 0, 0, 2), 30000);
        let mut marked = store_learning(64, socket, "call", 1)?;
        marked.remember_media_protection(socket.0, socket.1, true);
        let later = store_learning(64, socket, "call", 2)?;
        let mut merged = StreamStore::new(64);
        merged.merge_in_read_order([marked, later], ordinal_of);
        let entry = merged.sdp_endpoints.get(&socket).ok_or("the endpoint")?;
        assert!(entry.srtp, "the later entry is kept, and the mark with it");
        Ok(())
    }

    /// With no read positions, the first store's endpoint stands, as the
    /// merge always kept it.
    #[test]
    fn a_merge_without_positions_keeps_the_first_stores_endpoint() -> Result<(), TestError> {
        let socket = (v4(10, 0, 0, 2), 30000);
        let mut first = StreamStore::new(64);
        first.link_endpoint(socket.0, socket.1, "first-call", &[]);
        let mut second = StreamStore::new(64);
        second.link_endpoint(socket.0, socket.1, "second-call", &[]);
        first.merge(second);
        assert_eq!(
            first.call_for_rtcp(socket, STRANGER, ts(1)),
            Some("first-call"),
            "a tie keeps the first store's entry"
        );
        Ok(())
    }

    /// Merging no stores into an empty one leaves it empty.
    #[test]
    fn a_merge_of_no_stores_is_empty() {
        let mut merged = StreamStore::new(4);
        merged.merge_in_read_order(std::iter::empty(), ordinal_of);
        assert_eq!(merged.len(), 0, "no streams to admit");
        assert!(merged.sdp_endpoints.is_empty(), "no endpoints to keep");
    }

    /// merge() carries an `a=rtcp` port learned on another worker, as it
    /// carries the SDP endpoint it belongs to.
    #[test]
    fn merge_carries_rtcp_ports() -> Result<(), TestError> {
        let mut store = StreamStore::new(64);
        store.merge(store_with_rtcp_call("a=rtcp:31555\r\n")?);
        assert_eq!(
            store.call_for_rtcp((v4(10, 0, 0, 2), 31555), STRANGER, ts(5)),
            Some("rtcp-call")
        );
        Ok(())
    }

    /// clear() must drop remembered SDP endpoints along with the streams:
    /// a stream created *after* a clear must not resolve its dialog from an
    /// endpoint learned before the clear, resurrecting a dead association.
    #[test]
    fn clear_drops_remembered_sdp_endpoints() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let port = 20000u16;

        // SDP endpoint learned for a dialog, then the session is cleared.
        store.link_endpoint(addr, port, "old-call@test", &[]);
        store.clear();

        // A matching stream appearing after the clear must start unlinked.
        store.process_rtp(
            &make_parsed(port, 30000, 160),
            &make_rtp_header(0xDEAD, 1),
            ts(0),
        );
        let s = store.iter().next().ok_or("stream should exist")?;
        assert_eq!(
            s.associated_dialog, None,
            "a post-clear stream must not re-link to a pre-clear dialog via a stale SDP endpoint"
        );
        Ok(())
    }

    /// Under a unique-endpoint flood, the `sdp_endpoints` cap must evict the
    /// OLDEST endpoints and keep the NEWEST — a stream created for a
    /// recently-seen endpoint still resolves its dialog, while one for an
    /// evicted (oldest) endpoint does not. Guards the batched-eviction rewrite:
    /// batching amortizes the O(n) `shift_remove_index(0)` but must not change
    /// which endpoints survive (newest-in, oldest-out).
    #[test]
    fn sdp_endpoint_eviction_keeps_newest_drops_oldest() -> Result<(), TestError> {
        let cap = 100usize;
        let flood = 300u16;
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)); // make_parsed src ip
        let mut store = StreamStore::new(cap);

        // Remember `flood` distinct endpoints (port i → "call-i"), overflowing
        // the sdp_endpoints cap many times over. No streams exist yet, so
        // link_endpoint only records the endpoint (its linking loop is a no-op).
        for i in 0..flood {
            store.link_endpoint(addr, 20_000 + i, &format!("call-{i}"), &[]);
        }

        // Newest endpoint (last inserted) must survive: a stream on it resolves
        // its dialog at creation via resolve_from_sdp.
        let newest = flood - 1;
        store.process_rtp(
            &make_parsed(20_000 + newest, 30_000, 160),
            &make_rtp_header(0x0000_0001, 1),
            ts(0),
        );
        let s_new = store
            .iter()
            .find(|s| s.key.src.port() == 20_000 + newest)
            .ok_or("newest-endpoint stream exists")?;
        assert_eq!(
            s_new.associated_dialog.as_deref(),
            Some(format!("call-{newest}").as_str()),
            "the newest remembered endpoint must survive eviction and resolve its dialog"
        );

        // Oldest endpoint (first inserted) must have been evicted: a stream on
        // it stays unassociated.
        store.process_rtp(
            &make_parsed(20_000, 31_000, 160),
            &make_rtp_header(0x0000_0002, 1),
            ts(0),
        );
        let s_old = store
            .iter()
            .find(|s| s.key.src.port() == 20_000 && s.key.dst.port() == 31_000)
            .ok_or("oldest-endpoint stream exists")?;
        assert_eq!(
            s_old.associated_dialog, None,
            "the oldest remembered endpoint must have been evicted (no stale resolution)"
        );
        Ok(())
    }

    // SNB-0015 (eviction): once the store is at capacity, evicting streams
    // one-at-a-time with shift_remove_index(0) shifts O(streams) entries PER new
    // stream → O(calls²) under sustained cap pressure (the dominant carrier-scale
    // cliff). Batched eviction must keep the cumulative shift work ~O(streams seen),
    // not O(overflow × cap). Drive `cap + overflow` distinct streams through a
    // small cap and assert the probe stays bounded — and that eviction is still
    // correct (store stays capped, oldest gone, indexes consistent).
    /// Sustained cap pressure keeps cumulative eviction shift work ~O(N)
    /// (batched eviction), with the store bounded and indexes consistent.
    #[test]
    fn eviction_shift_work_is_amortized_and_correct() -> Result<(), TestError> {
        let cap = 1_000usize;
        let overflow = 3_000usize;
        let mut store = StreamStore::new(cap);
        for i in 0..(cap + overflow) as u32 {
            // Each iteration is a genuinely new stream: a unique ssrc AND a
            // unique src port, so no two iterations collide onto one StreamKey
            // (which would UPDATE rather than insert, understating cap
            // pressure). i < cap + overflow (= 4_000 < 64_512), so 1_024 + i
            // neither aliases another iteration nor overflows u16.
            let mut p = make_parsed(20_000, 30_000, 160);
            p.src_port = 1_024 + i as u16;
            store.process_rtp(&p, &make_rtp_header(0x0100_0000 + i, 1), ts(0));
        }
        // Store stayed bounded by the cap (batch eviction may dip just under).
        assert!(
            store.len() <= cap,
            "store must stay within cap: {}",
            store.len()
        );
        assert!(
            store.len() > cap - cap / 50,
            "store should sit near the cap"
        );
        // Performance contract: cumulative eviction shift work must be ~O(streams
        // seen), NOT O(overflow × cap). One-at-a-time shifting gives ≈overflow×cap.
        let quadratic = overflow as u64 * cap as u64;
        assert!(
            store.evict_shift_work() <= 20 * (cap + overflow) as u64,
            "SNB-0015: eviction shift work {} must be ~O(N)={}, not O(overflow×cap)={}",
            store.evict_shift_work(),
            cap + overflow,
            quadratic
        );
        // Indexes stayed consistent: no dangling endpoint/ssrc keys for evicted streams.
        let live: usize = store.iter().count();
        assert_eq!(live, store.len(), "iter and len agree after eviction");
        Ok(())
    }

    /// With every stream on one socket, as behind a relay that uses one port,
    /// an eviction takes exactly the evicted streams out of that socket's
    /// list and leaves the rest in store order. The streams are linked to
    /// their call newest first, so the call's list is not in the order the
    /// store evicts in.
    #[test]
    fn eviction_on_a_shared_socket_keeps_the_indexes_whole() {
        let relay = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30_000);
        let caller = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut store = StreamStore::new(20);
        for i in 0..100u16 {
            store.process_rtp(
                &make_parsed(20_000 + i, relay.1, 160),
                &make_rtp_header(0x0100_0000 + u32::from(i), 1),
                ts(0),
            );
            if i % 5 == 4 {
                for linked in (i - 4..=i).rev() {
                    store.link_to_dialog(caller, 20_000 + linked, "shared@example.com");
                }
            }
            let listed: Vec<&StreamKey> = store.endpoint_index[&relay].iter().collect();
            let held: Vec<&StreamKey> = store.iter().map(|s| &s.key).collect();
            assert_eq!(listed, held, "after stream {i}");
            assert_streams_for_matches_a_scan(&store, "shared socket");
        }
        assert_eq!(
            store.endpoint_index.len(),
            store.len() + 1,
            "one list for each caller port and one for the relay"
        );
        assert_eq!(store.ssrc_index.len(), store.len(), "one list per SSRC");
    }

    // SNB-0015: linking an SDP endpoint to its stream(s) must NOT scan the whole
    // store. With N streams each on a distinct endpoint and one SDP link per
    // endpoint, a full-store scan is O(N²); an endpoint index is O(N). The probe
    // counter makes the work observable: assert it stays ~O(N), and assert the
    // index links exactly the same streams a scan would (correctness preserved).
    /// SDP-endpoint linking visits O(N) streams via the endpoint index
    /// (not O(N²)) while linking exactly the streams a full scan would.
    #[test]
    fn endpoint_linking_is_subquadratic_and_correct() -> Result<(), TestError> {
        let n: u16 = 300;
        let mut store = StreamStore::new(100_000);
        let src_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        // N streams: stream i has src 10.0.0.1:(20000+i), dst 10.0.0.2:(30000+i).
        for i in 0..n {
            let parsed = make_parsed(20000 + i, 30000 + i, 160);
            store.process_rtp(&parsed, &make_rtp_header(0x1000 + i as u32, 1), ts(0));
        }
        assert_eq!(store.len(), n as usize);

        let base = store.link_scan_iters();
        // One SDP link per endpoint — each matches exactly its own stream's src.
        for i in 0..n {
            store.link_endpoint(src_ip, 20000 + i, "call", &[]);
        }
        let iters = store.link_scan_iters() - base;
        let quadratic = n as u64 * n as u64;
        assert!(
            iters <= 8 * n as u64,
            "SNB-0015: link scan visits {iters} must be O(N)≈{n}, not O(N²)={quadratic}"
        );

        // Correctness: every stream got linked to its endpoint's call (same result
        // a full scan produced), and an unrelated endpoint links nothing.
        for s in store.iter() {
            assert_eq!(
                s.associated_dialog.as_deref(),
                Some("call"),
                "stream linked"
            );
        }
        let before = store.link_scan_iters();
        store.link_endpoint(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1, "nope", &[]);
        assert!(
            store.link_scan_iters() - before <= 1,
            "an endpoint with no streams must visit ~0, not scan the store"
        );
        Ok(())
    }

    // Multi-core (--cores): a call's SDP (SIP) and its RTP can be sharded to
    // DIFFERENT workers — in the carrier corpus the SDP advertises a separate
    // media IP. Worker A sees the SDP (remembers the endpoint, no stream); worker
    // B sees the RTP (creates the stream, no SDP → unassociated). merge() unions
    // them and reassociate_all() links the stream to its call — reproducing the
    // single-threaded result where association happens at stream creation.
    /// merge + reassociate_all links a stream whose SDP was processed on a
    /// different worker, matching the single-threaded result.
    /// A sort reorders the streams and leaves both indexes pointing at them:
    /// the SSRC index lists keys in the new order, and the endpoint index
    /// still links a stream to the call whose SDP names its port.
    #[test]
    fn sorting_the_streams_keeps_the_ssrc_and_endpoint_indexes_whole() -> Result<(), TestError> {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)); // make_parsed src ip
        let mut store = StreamStore::new(1000);
        for (port, ssrc) in [(20000u16, 0xA1u32), (20002, 0xA2), (20004, 0xA3)] {
            let parsed = make_parsed(port, 30000, 160);
            store.process_rtp(&parsed, &make_rtp_header(ssrc, 1), ts(0));
        }
        // Reverse the insertion order.
        store.sort_streams_by_key(|s| std::cmp::Reverse(s.key.ssrc));
        let order: Vec<u32> = store.iter().map(|s| s.key.ssrc).collect();
        assert_eq!(order, [0xA3, 0xA2, 0xA1]);
        for ssrc in [0xA1u32, 0xA2, 0xA3] {
            let keys = store
                .ssrc_index
                .get(&ssrc)
                .ok_or("SSRC lost from the index")?;
            assert_eq!(keys.len(), 1, "SSRC {ssrc:#x} indexed {} times", keys.len());
            assert!(
                store.get(&keys[0]).is_some(),
                "SSRC {ssrc:#x} points at no stream"
            );
        }
        store.link_endpoint(addr, 20002, "call-2", &[]);
        store.reassociate_all();
        let linked: Vec<Option<&str>> = store
            .iter()
            .map(|s| s.associated_dialog.as_deref())
            .collect();
        assert_eq!(linked, [None, Some("call-2"), None]);
        Ok(())
    }

    #[test]
    fn merge_reassociates_streams_whose_sdp_was_on_another_worker() -> Result<(), TestError> {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)); // make_parsed src ip
        let port = 20000u16;

        let mut a = StreamStore::new(1000); // the "SIP" worker
        a.link_endpoint(addr, port, "call-1", &[]);
        assert_eq!(a.len(), 0, "SDP alone creates no stream");

        let mut b = StreamStore::new(1000); // the "RTP" worker
        let parsed = make_parsed(port, 30000, 160);
        b.process_rtp(&parsed, &make_rtp_header(0xABCD, 1), ts(0));
        assert_eq!(b.len(), 1);
        assert!(
            b.iter()
                .next()
                .ok_or("b.iter().next() is None")?
                .associated_dialog
                .is_none(),
            "no SDP on the RTP worker → stream is unassociated"
        );

        a.merge(b);
        assert_eq!(a.len(), 1, "merge unions the stream in");
        assert!(
            a.iter()
                .next()
                .ok_or("a.iter().next() is None")?
                .associated_dialog
                .is_none(),
            "still unlinked until the global pass"
        );
        a.reassociate_all();
        assert_eq!(
            a.iter()
                .next()
                .ok_or("a.iter().next() is None")?
                .associated_dialog
                .as_deref(),
            Some("call-1"),
            "reassociate_all links the merged stream to its call's SDP"
        );
        Ok(())
    }

    // The other ordering: RTP first (stream exists, dynamic PT unknown), then
    // the SDP — link_endpoint must enrich the existing stream + associate it.
    /// RTP-before-SDP ordering: link_endpoint enriches and associates the
    /// already-existing stream.
    #[test]
    fn dynamic_pt_resolved_when_rtp_precedes_sdp() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let port = 20000u16;
        let parsed = make_parsed(port, 30000, 160);

        store.process_rtp(&parsed, &rtp_pkt(0x00C0FFEE, 1, 96, 0), ts(0));
        let key = StreamKey {
            ssrc: 0x00C0FFEE,
            src: SocketAddr::new(addr, port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert!(
            store
                .get(&key)
                .ok_or("store.get(&key) is None")?
                .codec
                .is_none(),
            "dynamic PT 96 has no static codec before SDP"
        );

        store.link_endpoint(addr, port, "call-1", &[(96, "H264".to_string(), 90000)]);
        let s = store.get(&key).ok_or("store.get(&key) is None")?;
        assert_eq!(s.codec.as_deref(), Some("H264"));
        assert_eq!(s.clock_rate, 90000);
        assert_eq!(s.associated_dialog.as_deref(), Some("call-1"));
        Ok(())
    }

    // Resolving the clock at creation is what keeps jitter correct: a 90 kHz
    // video stream whose frames (3000 ticks) arrive at the matching 33 ms pace
    // has near-zero jitter. The dynamic PT 96 resolved from SDP must yield the
    // SAME jitter as the static 90 kHz PT 34 — and far less than the inflated
    // estimate produced if it were left at the 8 kHz default.
    /// An SDP-resolved dynamic PT produces the same near-zero jitter as
    /// the static 90 kHz PT, unlike the inflated 8 kHz-default estimate.
    #[test]
    fn dynamic_pt_jitter_matches_static_clock() -> Result<(), TestError> {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let port = 20000u16;
        let parsed = make_parsed(port, 30000, 160);
        let key = StreamKey {
            ssrc: 0xBEEF,
            src: SocketAddr::new(addr, port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        // Feed a 90 kHz, 33 ms-spaced stream of `pt` to a store, optionally
        // seeding the SDP for the endpoint first; return the final jitter (ms).
        let run = |pt: u8, sdp: bool| -> Result<f64, TestError> {
            let mut store = StreamStore::new(100);
            if sdp {
                store.link_endpoint(addr, port, "c", &[(96, "H264".to_string(), 90000)]);
            }
            for i in 0..8u32 {
                store.process_rtp(
                    &parsed,
                    &rtp_pkt(0xBEEF, i as u16 + 1, pt, i * 3000),
                    ts_ms(i as i64 * 33),
                );
            }
            Ok(store.get(&key).ok_or("the stream is tracked")?.jitter)
        };

        let static_90k = run(34, false)?; // static 90 kHz reference
        let dynamic_resolved = run(96, true)?; // PT 96 resolved to 90 kHz via SDP
        let dynamic_unresolved = run(96, false)?; // PT 96 left at 8 kHz default (the bug)

        assert!(
            static_90k < 5.0,
            "static 90 kHz stream is near-zero jitter: {static_90k}"
        );
        assert!(
            (dynamic_resolved - static_90k).abs() < 1.0,
            "resolved dynamic PT jitter ({dynamic_resolved}) must match static ({static_90k})"
        );
        assert!(
            dynamic_unresolved > 10.0 * dynamic_resolved.max(0.1),
            "unresolved (8 kHz) jitter ({dynamic_unresolved}) is wildly inflated vs resolved ({dynamic_resolved})"
        );
        Ok(())
    }

    /// The first packet of a new 5-tuple+SSRC creates a tracked stream.
    #[test]
    fn process_rtp_creates_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        let rtp = make_rtp_header(0xAAAA, 1);

        store.process_rtp(&parsed, &rtp, ts(0));
        assert_eq!(store.len(), 1);

        let key = StreamKey {
            ssrc: 0xAAAA,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(stream.packet_count, 1);
        assert_eq!(stream.payload_type, 0);
        Ok(())
    }

    /// A stream cites the frame it began in, and never moves that pointer.
    ///
    /// The failure this rules out is the cheap implementation: assigning the
    /// pointer on every `process_rtp` rather than only at creation. A stream
    /// updated by ten thousand packets would then cite whichever frame arrived
    /// last, which is a real frame that is not the one the stream began in —
    /// the confident wrong answer this mechanism exists to prevent, and one
    /// that `is_some()` cannot tell apart from the right answer.
    ///
    /// Asserted against a SECOND packet carrying a DIFFERENT pointer, so the
    /// two implementations genuinely disagree here. With both packets carrying
    /// the same frame the test would pass either way and prove nothing.
    #[test]
    fn a_stream_cites_the_frame_it_began_in_not_its_latest() -> Result<(), TestError> {
        use crate::capture::packet::FrameOrigin;

        // A parsed packet now carries the Copy locator, so the fixture builds
        // that; the store materializes the owned FrameRef when it keeps one.
        let pointer = |ordinal: u64| {
            Some(crate::capture::packet::FrameLocator {
                source: "calls.pcap",
                origin: FrameOrigin {
                    verifiable: false,
                    ordinal,
                    digest: Some(0x0102_0304_0506_0708),
                },
            })
        };

        let mut store = StreamStore::new(100);
        let mut first = make_parsed(20000, 30000, 160);
        first.frame = pointer(7);
        let mut later = make_parsed(20000, 30000, 160);
        later.frame = pointer(4211);

        store.process_rtp(&first, &make_rtp_header(0xDDDD, 1), ts(0));
        store.process_rtp(&later, &make_rtp_header(0xDDDD, 2), ts(1));

        let key = StreamKey {
            ssrc: 0xDDDD,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(stream.packet_count, 2, "both packets must reach the stream");
        assert_eq!(
            stream.first_frame,
            pointer(7).map(|l| l.to_frame_ref()),
            "the stream must cite the frame its FIRST packet arrived in; \
             citing frame 4211 means the pointer is reassigned per packet and \
             every long stream names the wrong frame"
        );

        // A source that cannot number its frames must leave the stream with no
        // pointer rather than a default. This is the live-capture path.
        let mut anonymous = make_parsed(20000, 30001, 160);
        anonymous.frame = None;
        store.process_rtp(&anonymous, &make_rtp_header(0xDDDD, 1), ts(2));
        let orphan_key = StreamKey {
            ssrc: 0xDDDD,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30001),
            session: 0,
        };
        assert!(
            store
                .get(&orphan_key)
                .ok_or("second stream should exist")?
                .first_frame
                .is_none(),
            "a packet with no pointer must not yield a stream that claims one"
        );
        Ok(())
    }

    /// A second packet on the same key updates the stream instead of
    /// creating a duplicate.
    #[test]
    fn process_same_ssrc_updates_not_duplicates() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        let rtp1 = make_rtp_header(0xBBBB, 1);
        let rtp2 = make_rtp_header(0xBBBB, 2);

        store.process_rtp(&parsed, &rtp1, ts(0));
        store.process_rtp(&parsed, &rtp2, ts(1));

        assert_eq!(store.len(), 1);
        let key = StreamKey {
            ssrc: 0xBBBB,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(stream.packet_count, 2);
        Ok(())
    }

    /// Exceeding the capacity of 2 evicts the oldest stream.
    #[test]
    fn max_streams_evicts_oldest() -> Result<(), TestError> {
        let mut store = StreamStore::new(2);

        // Stream 1: ts=0
        let p1 = make_parsed(20000, 30000, 160);
        let r1 = make_rtp_header(0x1111, 1);
        store.process_rtp(&p1, &r1, ts(0));

        // Stream 2: ts=1
        let p2 = make_parsed(20001, 30001, 160);
        let r2 = make_rtp_header(0x2222, 1);
        store.process_rtp(&p2, &r2, ts(1));

        assert_eq!(store.len(), 2);

        // Stream 3: should evict stream 1 (oldest)
        let p3 = make_parsed(20002, 30002, 160);
        let r3 = make_rtp_header(0x3333, 1);
        store.process_rtp(&p3, &r3, ts(2));

        assert_eq!(store.len(), 2);

        // Stream 1 should be gone
        let key1 = StreamKey {
            ssrc: 0x1111,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert!(
            store.get(&key1).is_none(),
            "oldest stream should be evicted"
        );
        Ok(())
    }

    /// Linking a media endpoint sets the stream's Call-ID and clears
    /// orphaned.
    #[test]
    fn link_to_dialog_sets_call_id() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        let rtp = make_rtp_header(0xCCCC, 1);
        store.process_rtp(&parsed, &rtp, ts(0));

        store.link_to_dialog(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "call-123@example.com",
        );

        let key = StreamKey {
            ssrc: 0xCCCC,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(
            stream.associated_dialog.as_deref(),
            Some("call-123@example.com")
        );
        assert!(!stream.orphaned());
        Ok(())
    }

    /// An unclaimed stream counts as an orphan from its FIRST packet.
    ///
    /// This replaces `mark_orphaned_flags_unlinked_streams`, which pinned the
    /// behavior being fixed: the sweep left a stream unflagged for its first
    /// 30 seconds of capture time, so every consumer of `orphaned` reported
    /// `false` for a stream no dialog would ever claim. A three-second capture
    /// of nothing but unclaimed media reported no orphans at all.
    ///
    /// The age is asserted alongside the count, because "0 seconds old and
    /// orphaned" is the whole claim — a test that only counted would still pass
    /// against a 30-second rule.
    #[test]
    fn an_unclaimed_stream_is_orphaned_from_its_first_packet() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        let rtp = make_rtp_header(0xDDDD, 1);
        store.process_rtp(&parsed, &rtp, ts(0));

        let stream = store.iter().next().ok_or("one stream")?;
        assert_eq!(
            stream.first_seen, stream.last_seen,
            "the fixture must be a stream of exactly one packet, or this test \
             is not about a young stream at all"
        );
        assert!(
            stream.orphaned(),
            "a stream no dialog claims is an orphan the moment it exists; \
             waiting 30 s to say so is what made a short NAT-broken stream \
             invisible"
        );
        assert_eq!(store.orphaned_count(), 1);
        Ok(())
    }

    /// A dialog-linked stream is never an orphan, however young or old.
    #[test]
    fn linked_streams_not_orphaned() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        let rtp = make_rtp_header(0xEEEE, 1);
        store.process_rtp(&parsed, &rtp, ts(0));
        assert_eq!(
            store.orphaned_count(),
            1,
            "unclaimed before the SDP arrives"
        );

        store.link_to_dialog(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000, "call-456");

        assert_eq!(
            store.orphaned_count(),
            0,
            "linking to a dialog is what ends orphan status, and nothing else \
             has to happen for the answer to change"
        );
        Ok(())
    }

    /// A reception report names the frame it arrived in.
    ///
    /// RTCP is where a remote endpoint's CLAIM enters sipnab's numbers, which
    /// makes it the place a reader most needs to get back to the bytes. Until
    /// now the frame stopped at the pipeline boundary: `process_rtcp` took the
    /// parsed packets and a timestamp and nothing that could be followed.
    #[test]
    fn a_reception_report_names_the_frame_it_arrived_in() -> Result<(), TestError> {
        use crate::capture::packet::{FrameLocator, FrameOrigin};
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0xABCD, 1), ts(0));

        let key = StreamKey {
            ssrc: 0xABCD,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x1111,
                reports: vec![ReceptionReport {
                    ssrc: 0xABCD,
                    fraction_lost: 25,
                    cumulative_lost: 10,
                    highest_seq: 500,
                    jitter: 42,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            chrono::Utc::now(),
            Some(FrameLocator {
                source: "capture.pcap",
                origin: FrameOrigin {
                    ordinal: 4_212,
                    digest: Some(0xDEAD_BEEF),
                    verifiable: true,
                },
            }),
        );

        let origin = store
            .remote_report(&key)
            .ok_or("the report was filed")?
            .origin
            .ok_or("and it names its frame")?;
        assert_eq!(
            origin.source, "capture.pcap",
            "both halves, or it names no frame"
        );
        assert_eq!(origin.origin.ordinal, 4_212);
        assert_eq!(origin.origin.digest, Some(0xDEAD_BEEF));
        assert!(origin.origin.verifiable, "a capture file can be read again");
        Ok(())
    }

    /// A report from a source nobody can re-read says so.
    ///
    /// A live device and a HEP listener hand over bytes that are gone the
    /// instant they are read. The ordinal still names the frame within the run;
    /// nothing can verify it afterwards, and a digest here would attest to
    /// bytes nobody can fetch. The report carries the source's own answer
    /// rather than implying a resolver could check it.
    #[test]
    fn a_report_from_an_unreadable_source_does_not_claim_to_be_verifiable() -> Result<(), TestError>
    {
        use crate::capture::packet::{FrameLocator, FrameOrigin};
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0xBEEF, 1), ts(0));

        let key = StreamKey {
            ssrc: 0xBEEF,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x1111,
                reports: vec![ReceptionReport {
                    ssrc: 0xBEEF,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq: 1,
                    jitter: 0,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            chrono::Utc::now(),
            Some(FrameLocator {
                source: "eth9",
                origin: FrameOrigin {
                    ordinal: 7,
                    digest: None,
                    verifiable: false,
                },
            }),
        );

        let origin = store
            .remote_report(&key)
            .ok_or("filed")?
            .origin
            .ok_or("a live frame still has an ordinal")?;
        assert_eq!(origin.origin.ordinal, 7);
        assert!(
            origin.origin.digest.is_none() && !origin.origin.verifiable,
            "a pointer into bytes nobody can re-read must not look checkable"
        );
        Ok(())
    }

    /// A report about a stream nobody is tracking files no pointer.
    ///
    /// The failure mode a provenance pointer must never have: an RTCP packet
    /// naming an SSRC this store has never seen leaves nothing behind, so no
    /// later reader can be handed a frame for a fact that was never recorded.
    #[test]
    fn a_report_for_an_unknown_stream_files_no_pointer() -> Result<(), TestError> {
        use crate::capture::packet::{FrameLocator, FrameOrigin};
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0x0001, 1), ts(0));

        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x1111,
                reports: vec![ReceptionReport {
                    ssrc: 0xFFFF_FFFF, // no such stream
                    fraction_lost: 99,
                    cumulative_lost: 99,
                    highest_seq: 99,
                    jitter: 99,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            chrono::Utc::now(),
            Some(FrameLocator {
                source: "capture.pcap",
                origin: FrameOrigin {
                    ordinal: 99,
                    digest: Some(1),
                    verifiable: true,
                },
            }),
        );

        let key = StreamKey {
            ssrc: 0x0001,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert!(
            store.remote_report(&key).is_none(),
            "a report about another SSRC must not attach its frame to this \
              stream, which would hand a reader bytes that say nothing about it"
        );
        Ok(())
    }

    /// An XR VoIP Metrics block names its frame too.
    ///
    /// The other half of the same boundary. XR is where a remote endpoint
    /// asserts a MOS, which is the single number an operator is most likely to
    /// quote onward, so it is the one that most needs to be traceable to the
    /// packet that carried it.
    #[test]
    fn an_xr_voip_metrics_block_names_the_frame_it_arrived_in() -> Result<(), TestError> {
        use crate::capture::packet::{FrameLocator, FrameOrigin};
        use crate::rtp::rtcp::{ExtendedReport, VoipMetrics, XrBlock};

        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0x5151, 1), ts(0));

        let key = StreamKey {
            ssrc: 0x5151,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let metrics = VoipMetrics {
            ssrc: 0x5151,
            loss_rate: 10,
            discard_rate: 0,
            burst_density: 0,
            gap_density: 0,
            burst_duration: 0,
            gap_duration: 0,
            round_trip_delay: 40,
            end_system_delay: 0,
            signal_level: 0,
            noise_level: 127,
            rerl: 0,
            gmin: 16,
            r_factor: 90,
            ext_r_factor: 127,
            mos_lq: 40,
            mos_cq: 40,
            rx_config: 0,
            jb_nominal: 0,
            jb_maximum: 0,
            jb_abs_max: 0,
        };
        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x2222,
                blocks: vec![XrBlock::VoipMetrics(metrics)],
            })],
            chrono::Utc::now(),
            Some(FrameLocator {
                source: "capture.pcap",
                origin: FrameOrigin {
                    ordinal: 31,
                    digest: Some(0xFEED),
                    verifiable: true,
                },
            }),
        );

        let origin = store
            .remote_voip_metrics(&key)
            .ok_or("the XR block was filed")?
            .origin
            .ok_or("and it names its frame")?;
        assert_eq!(origin.origin.ordinal, 31);
        assert_eq!(origin.origin.digest, Some(0xFEED));
        Ok(())
    }

    /// An RR block is recorded beside the stream, never over it.
    ///
    /// The measurement and the assertion stay separately addressable: the
    /// stream keeps what sipnab observed, `remote_report` holds what the far
    /// end claimed, and each carries its units.
    #[test]
    fn process_rtcp_records_the_report_without_touching_the_measurement() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0xFFFF, 1), ts(0));
        store.process_rtp(&parsed, &make_rtp_header(0xFFFF, 2), ts(1));

        let key = StreamKey {
            ssrc: 0xFFFF,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let measured_jitter = store.get(&key).ok_or("store.get(&key) is None")?.jitter;
        let measured_lost = store
            .get(&key)
            .ok_or("store.get(&key) is None")?
            .lost_packets;
        assert_eq!(measured_lost, 0, "the fixture stream has no sequence gaps");

        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x1111,
                reports: vec![ReceptionReport {
                    ssrc: 0xFFFF, // matches our stream
                    fraction_lost: 25,
                    cumulative_lost: 10,
                    highest_seq: 500,
                    jitter: 42,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            chrono::Utc::now(),
            None,
        );

        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(
            stream.lost_packets, measured_lost,
            "a stream with no observed gaps must not acquire loss from a \
             datagram; cumulative_lost counts the reporter's whole session on \
             the reporter's path, and dividing it by a locally observed packet \
             count is not a loss rate"
        );
        assert_eq!(
            stream.jitter, measured_jitter,
            "the far end's jitter must not replace the measured estimate"
        );

        let remote = store.remote_report(&key).ok_or("report recorded")?;
        assert_eq!(remote.reporter_ssrc, 0x1111);
        assert_eq!(remote.cumulative_lost, 10);
        assert_eq!(remote.jitter_timestamp_units, 42);
        // PCMU is 8 kHz, so 42 timestamp units is 5.25 ms — kept as the
        // reporter's figure, in the reporter's units and sipnab's.
        assert_eq!(remote.jitter_ms, Some(5.25));
        assert_eq!(remote.reports_seen, 1);
        assert!((remote.fraction_lost_pct() - 25.0 * 100.0 / 256.0).abs() < 1e-9);
        Ok(())
    }

    /// A VoIP Metrics block whose every field disagrees with the fixture, so
    /// any leak into a measured field is unmistakable.
    fn hostile_metrics(ssrc: u32) -> VoipMetrics {
        VoipMetrics {
            ssrc,
            loss_rate: 128,   // "50% of my packets are gone"
            discard_rate: 64, // "and I threw away another 25%"
            burst_density: 200,
            gap_density: 4,
            burst_duration: 3_000,
            gap_duration: 100,
            round_trip_delay: 450,
            end_system_delay: 90,
            signal_level: 0xEC, // -20 dBm0
            noise_level: 0xB0,  // -80 dBm0
            rerl: 30,
            gmin: 16,
            r_factor: 32,
            ext_r_factor: 127, // unavailable
            mos_lq: 15,        // 1.5
            mos_cq: 13,        // 1.3
            rx_config: 0,
            jb_nominal: 40,
            jb_maximum: 120,
            jb_abs_max: 65_535,
        }
    }

    /// Build a two-packet PCMU stream and return its key, for the XR tests.
    fn xr_fixture(store: &mut StreamStore, ssrc: u32) -> StreamKey {
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(ssrc, 1), ts(0));
        store.process_rtp(&parsed, &make_rtp_header(ssrc, 2), ts(1));
        StreamKey {
            ssrc,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        }
    }

    /// An XR VoIP Metrics block is retained, not discarded.
    ///
    /// The whole of RTCP XR used to reach `process_rtcp` fully decoded and fall
    /// through its `_ => continue`, so the far end's own R factor, MOS and
    /// burst/gap densities were parsed and then dropped on the floor.
    #[test]
    fn process_rtcp_retains_xr_voip_metrics() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let key = xr_fixture(&mut store, 0xABCD);

        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x2222,
                blocks: vec![XrBlock::VoipMetrics(hostile_metrics(0xABCD))],
            })],
            chrono::Utc::now(),
            None,
        );

        let xr = store
            .remote_voip_metrics(&key)
            .ok_or("XR VoIP Metrics must be retained, not dropped")?;
        assert_eq!(xr.reporter_ssrc, 0x2222);
        assert_eq!(xr.reports_seen, 1);
        assert_eq!(xr.metrics.r_factor(), Some(32));
        assert_eq!(xr.metrics.mos_lq(), Some(1.5));
        assert_eq!(xr.metrics.mos_cq(), Some(1.3));
        assert_eq!(xr.metrics.ext_r_factor(), None, "127 means unavailable");
        assert_eq!(xr.metrics.signal_level_dbm0(), Some(-20));
        assert_eq!(xr.metrics.round_trip_delay, 450);
        Ok(())
    }

    /// The far end's XR figures never become sipnab's.
    ///
    /// This is the #61 rule applied to XR: a block claiming 50% loss, 25%
    /// discard and a MOS of 1.5 must leave the stream's measured jitter, its
    /// measured loss and the MOS scored from them exactly where they were.
    /// Merging the two would replace a measurement with a claim, and an
    /// unauthenticated one.
    #[test]
    fn xr_voip_metrics_never_overwrite_the_measurement() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let key = xr_fixture(&mut store, 0xBEEF);

        let mos_of = |store: &StreamStore| -> Result<_, TestError> {
            let s = store.get(&key).ok_or("the stream is tracked")?;
            let total = s.packet_count + s.lost_packets;
            let loss_pct = s.lost_packets as f64 / total as f64 * 100.0;
            Ok(crate::rtp::quality::estimate_mos(
                s.jitter,
                loss_pct,
                s.codec.as_deref(),
            ))
        };
        let measured_jitter = store.get(&key).ok_or("store.get(&key) is None")?.jitter;
        let measured_lost = store
            .get(&key)
            .ok_or("store.get(&key) is None")?
            .lost_packets;
        let measured_mos = mos_of(&store)?;
        assert_eq!(measured_lost, 0, "the fixture stream has no sequence gaps");

        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x2222,
                blocks: vec![XrBlock::VoipMetrics(hostile_metrics(0xBEEF))],
            })],
            chrono::Utc::now(),
            None,
        );

        let stream = store.get(&key).ok_or("stream should exist")?;
        assert_eq!(
            stream.lost_packets, measured_lost,
            "an endpoint's claimed loss rate must not become sipnab's loss count"
        );
        assert!(
            (stream.jitter - measured_jitter).abs() < f64::EPSILON,
            "an endpoint's claimed delay must not become sipnab's jitter"
        );
        assert!(
            (mos_of(&store)? - measured_mos).abs() < f64::EPSILON,
            "an endpoint asserting MOS 1.5 must not move the MOS sipnab scored"
        );
        Ok(())
    }

    /// Successive XRs replace the figures and count up, so a reader can tell a
    /// single sample from a long-running report.
    #[test]
    fn xr_voip_metrics_count_reports_and_keep_the_latest() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let key = xr_fixture(&mut store, 0xC0DE);

        for r in [40u8, 80u8] {
            let mut m = hostile_metrics(0xC0DE);
            m.r_factor = r;
            store.process_rtcp(
                &[RtcpPacket::ExtendedReport(ExtendedReport {
                    ssrc: 0x2222,
                    blocks: vec![XrBlock::VoipMetrics(m)],
                })],
                chrono::Utc::now(),
                None,
            );
        }

        let xr = store.remote_voip_metrics(&key).ok_or("XR recorded")?;
        assert_eq!(xr.reports_seen, 2, "both blocks counted");
        assert_eq!(xr.metrics.r_factor(), Some(80), "the latest block wins");
        Ok(())
    }

    /// An XR about an SSRC no stream carries is ignored rather than filed
    /// against an arbitrary stream.
    #[test]
    fn xr_for_an_unknown_ssrc_is_ignored() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let key = xr_fixture(&mut store, 0x1234);

        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x2222,
                blocks: vec![XrBlock::VoipMetrics(hostile_metrics(0x9999))],
            })],
            chrono::Utc::now(),
            None,
        );

        assert!(
            store.remote_voip_metrics(&key).is_none(),
            "a report about another SSRC must not attach to this stream"
        );
        Ok(())
    }

    /// An XR carrying only block types sipnab does not record leaves no trace,
    /// and does not invent an empty entry that reads as "the far end reported".
    #[test]
    fn xr_without_voip_metrics_records_nothing() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let key = xr_fixture(&mut store, 0x4321);

        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x2222,
                blocks: vec![
                    XrBlock::ReceiverReferenceTime { ntp_timestamp: 7 },
                    XrBlock::Unknown { block_type: 6 },
                ],
            })],
            chrono::Utc::now(),
            None,
        );

        assert!(store.remote_voip_metrics(&key).is_none());
        Ok(())
    }

    /// MOS is scored from sipnab's own measurement, so a forged RTCP report
    /// cannot move it. RTCP is unauthenticated, so what a report claims is
    /// shown beside the score and is no input to it.
    #[test]
    fn a_spoofed_rtcp_report_cannot_move_mos() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        for seq in 1..=40u16 {
            store.process_rtp(
                &parsed,
                &make_rtp_header(0x5EED, seq),
                ts_ms(i64::from(seq) * 20),
            );
        }
        let key = StreamKey {
            ssrc: 0x5EED,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let mos_of = |store: &StreamStore| -> Result<_, TestError> {
            let s = store.get(&key).ok_or("the stream is tracked")?;
            let total = s.packet_count + s.lost_packets;
            let loss_pct = s.lost_packets as f64 / total as f64 * 100.0;
            Ok(crate::rtp::quality::estimate_mos(
                s.jitter,
                loss_pct,
                s.codec.as_deref(),
            ))
        };
        let before = mos_of(&store)?;
        assert!(before > 4.0, "clean fixture stream scores well: {before}");

        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0xDEAD,
                reports: vec![ReceptionReport {
                    ssrc: 0x5EED,
                    fraction_lost: 255,
                    cumulative_lost: 100_000, // "since the beginning of reception"
                    highest_seq: 100_000,
                    jitter: 800_000,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            chrono::Utc::now(),
            None,
        );

        assert_eq!(
            mos_of(&store)?,
            before,
            "MOS must be computed from what sipnab measured, not from what a \
             datagram asserted"
        );
        // The claim is not discarded — it is just labeled.
        let remote = store.remote_report(&key).ok_or("claim recorded")?;
        assert_eq!(remote.cumulative_lost, 100_000);
        Ok(())
    }

    /// One SSRC on two 5-tuples is one source seen at two points; a report
    /// about it is recorded against both, not against whichever happened to be
    /// inserted first.
    #[test]
    fn rtcp_reaches_every_stream_carrying_the_reported_ssrc() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let p1 = make_parsed(20000, 30000, 160);
        let p2 = make_parsed(21000, 30000, 160);
        let rtp = make_rtp_header(0xCAFE, 1);
        store.process_rtp(&p1, &rtp, ts(0));
        store.process_rtp(&p2, &rtp, ts(1));

        store.process_rtcp(&rr_for(0xCAFE, 77), chrono::Utc::now(), None);

        let first = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let second = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 21000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        for key in [&first, &second] {
            let r = store
                .remote_report(key)
                .ok_or_else(|| format!("report missing for {key:?}"))?;
            // 77 RTP-ts units at 8 kHz → 9.625 ms.
            assert_eq!(r.jitter_ms, Some(9.625));
            assert_eq!(r.cumulative_lost, 3);
        }
        // And neither measurement moved.
        for (label, key) in [("first-inserted", &first), ("second-inserted", &second)] {
            assert_eq!(
                store.get(key).ok_or("store.get(key) is None")?.lost_packets,
                0,
                "the {label} stream observed no sequence gap, so it has no loss \
                 to report whatever the far end claims"
            );
        }
        Ok(())
    }

    /// Repeated reports about one stream update in place and count.
    #[test]
    fn repeated_reports_keep_the_latest_and_count_them() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let p = make_parsed(20000, 30000, 160);
        store.process_rtp(&p, &make_rtp_header(0xCAFE, 1), ts(0));
        let key = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        store.process_rtcp(&rr_for(0xCAFE, 8), chrono::Utc::now(), None);
        store.process_rtcp(&rr_for(0xCAFE, 16), chrono::Utc::now(), None);
        let r = store.remote_report(&key).ok_or("recorded")?;
        assert_eq!(r.jitter_timestamp_units, 16, "latest report wins");
        assert_eq!(r.reports_seen, 2);
        Ok(())
    }

    /// A stream whose clock rate is assumed must not have the report's jitter
    /// dressed up as milliseconds — the conversion needs a clock rate, and
    /// there is not one.
    #[test]
    fn remote_jitter_has_no_millisecond_form_without_a_clock_rate() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let p = make_parsed(20000, 30000, 160);
        // PT 100: outside RFC 3551, no rtpmap ever seen.
        store.process_rtp(&p, &rtp_pkt(0xB0B0, 1, 100, 0), ts(0));
        let key = StreamKey {
            ssrc: 0xB0B0,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert_eq!(
            store.clock_grounding(&key),
            Some(ClockGrounding::Assumed),
            "a dynamic PT with no rtpmap has no knowable clock rate"
        );
        store.process_rtcp(&rr_for(0xB0B0, 77), chrono::Utc::now(), None);
        let r = store.remote_report(&key).ok_or("recorded")?;
        assert_eq!(r.jitter_timestamp_units, 77, "the wire value is kept");
        assert_eq!(
            r.jitter_ms, None,
            "no clock rate, no milliseconds — 9.625 would be a fabrication"
        );
        Ok(())
    }

    /// Evicting a stream drops its provenance with it, so a later stream that
    /// reuses the same 5-tuple + SSRC does not inherit a stranger's report.
    #[test]
    fn eviction_drops_provenance() -> Result<(), TestError> {
        let mut store = StreamStore::new(2);
        let p1 = make_parsed(20000, 30000, 160);
        store.process_rtp(&p1, &make_rtp_header(0xCAFE, 1), ts(0));
        store.process_rtcp(&rr_for(0xCAFE, 77), chrono::Utc::now(), None);
        let key = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert!(store.remote_report(&key).is_some());

        // Two more streams evict the first (cap 2).
        store.process_rtp(
            &make_parsed(21000, 30000, 160),
            &make_rtp_header(0xBEEF, 1),
            ts(1),
        );
        store.process_rtp(
            &make_parsed(22000, 30000, 160),
            &make_rtp_header(0xF00D, 1),
            ts(2),
        );
        assert!(store.get(&key).is_none(), "evicted");
        assert!(
            store.remote_report(&key).is_none(),
            "provenance must not outlive its stream"
        );

        // Re-create the same key: it starts with no remote claim.
        store.process_rtp(&p1, &make_rtp_header(0xCAFE, 1), ts(3));
        assert!(store.remote_report(&key).is_none());
        Ok(())
    }

    /// RFC 3551 fixes a clock rate for every assigned static payload type, and
    /// every video type in Table 5 is 90 kHz. Defaulting those to 8 kHz makes
    /// each jitter sample 11.25x too large — not an approximation, a different
    /// quantity.
    #[test]
    fn static_payload_types_get_their_rfc3551_clock_rate() -> Result<(), TestError> {
        let cases = [
            (0u8, 8000u32), // PCMU
            (6, 16000),     // DVI4 16 kHz
            (9, 8000),      // G722 — 8 kHz RTP clock despite 16 kHz audio
            (10, 44100),    // L16
            (14, 90000),    // MPA
            (16, 11025),    // DVI4
            (17, 22050),    // DVI4
            (26, 90000),    // JPEG
            (31, 90000),    // H261
            (33, 90000),    // MP2T
            (34, 90000),    // H263
        ];
        for (i, (pt, want)) in cases.into_iter().enumerate() {
            let mut store = StreamStore::new(100);
            let port = 20000 + i as u16;
            store.process_rtp(
                &make_parsed(port, 30000, 160),
                &rtp_pkt(0x600D, 1, pt, 0),
                ts(0),
            );
            let key = StreamKey {
                ssrc: 0x600D,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port),
                dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
                session: 0,
            };
            assert_eq!(
                store.get(&key).ok_or("store.get(&key) is None")?.clock_rate,
                want,
                "PT {pt} is {want} Hz in RFC 3551"
            );
            assert_eq!(store.clock_grounding(&key), Some(ClockGrounding::Rfc3551));
        }
        Ok(())
    }

    /// A payload type RFC 3551 does not assign, with no rtpmap to resolve it,
    /// has no knowable clock rate — so there is no jitter measurement to
    /// report, and `measured_jitter_ms` says so instead of returning the
    /// number the 8 kHz placeholder produced.
    #[test]
    fn jitter_is_withheld_when_the_clock_rate_is_a_guess() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        // A 90 kHz video stream at 33 ms per frame, payload type 96, no SDP.
        for i in 0..40u32 {
            store.process_rtp(
                &parsed,
                &rtp_pkt(0x1DEA, i as u16 + 1, 96, i * 3000),
                ts_ms(i64::from(i) * 33),
            );
        }
        let key = StreamKey {
            ssrc: 0x1DEA,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert_eq!(store.clock_grounding(&key), Some(ClockGrounding::Assumed));
        assert!(
            store.get(&key).ok_or("store.get(&key) is None")?.jitter > 100.0,
            "the 8 kHz placeholder inflates this stream's jitter by 11.25x — \
             the number the field still carries"
        );
        assert_eq!(
            store.measured_jitter_ms(&key),
            None,
            "with no basis for the clock rate there is no jitter measurement"
        );
        Ok(())
    }

    /// An SDP that arrives after the media resolves the clock rate, but the
    /// jitter already folded in at the placeholder cannot be rescaled — RFC
    /// 3550's estimator is a running average with no history. The estimate is
    /// restarted, and withheld until it has re-converged rather than published
    /// as the zero it was seeded with.
    #[test]
    fn late_sdp_restarts_the_jitter_estimate_and_withholds_it_until_converged()
    -> Result<(), TestError> {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let port = 20000u16;
        let parsed = make_parsed(port, 30000, 160);
        let key = StreamKey {
            ssrc: 0x1DEA,
            src: SocketAddr::new(addr, port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let mut store = StreamStore::new(100);
        for i in 0..40u32 {
            store.process_rtp(
                &parsed,
                &rtp_pkt(0x1DEA, i as u16 + 1, 96, i * 3000),
                ts_ms(i64::from(i) * 33),
            );
        }
        let stale = store.get(&key).ok_or("store.get(&key) is None")?.jitter;
        assert!(stale > 100.0, "accumulated at 8 kHz: {stale}");

        store.link_endpoint(addr, port, "late@call", &[(96, "H264".to_string(), 90000)]);
        assert_eq!(
            store.get(&key).ok_or("store.get(&key) is None")?.clock_rate,
            90000
        );
        assert_eq!(store.clock_grounding(&key), Some(ClockGrounding::Rtpmap));
        assert_eq!(
            store.get(&key).ok_or("store.get(&key) is None")?.jitter,
            0.0,
            "the estimate accumulated at the wrong clock is discarded, not kept"
        );
        assert_eq!(
            store.measured_jitter_ms(&key),
            None,
            "a freshly restarted estimator has measured nothing yet — \
             publishing its zero seed would read as a perfect stream"
        );

        // Feed enough packets for the 16-sample estimator to re-converge.
        for i in 40..60u32 {
            store.process_rtp(
                &parsed,
                &rtp_pkt(0x1DEA, i as u16 + 1, 96, i * 3000),
                ts_ms(i64::from(i) * 33),
            );
        }
        let j = store
            .measured_jitter_ms(&key)
            .ok_or("re-converged, so reportable again")?;
        assert!(
            j < 5.0,
            "at the true 90 kHz clock this evenly paced stream is near-zero \
             jitter, got {j}"
        );
        Ok(())
    }

    /// One PCMU media description on 10.0.0.2:30000 under `proto`.
    fn pcmu_media(proto: &str) -> Result<crate::sip::sdp::SdpMedia, TestError> {
        let sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\n\
             m=audio 30000 {proto} 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        Ok(crate::sip::sdp::parse_sdp(sdp.as_bytes())
            .map_err(|e| format!("test SDP parses: {e:?}"))?
            .media
            .remove(0))
    }

    /// The one stream 10.0.0.1:20000 -> 10.0.0.2:30000 with `ssrc`.
    fn srtp_fixture_stream(
        store: &StreamStore,
        ssrc: u32,
    ) -> Result<&crate::rtp::stream::RtpStream, TestError> {
        Ok(store
            .get(&StreamKey {
                ssrc,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
                dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
                session: 0,
            })
            .ok_or("the stream exists")?)
    }

    /// SRTP that sipnab could not decrypt is ciphertext, and ciphertext
    /// decoded as mu-law is noise in an exported WAV and a vCon recording.
    /// A stream the SDP declared SRTP keeps no payload it did not decrypt,
    /// and counts the packets it refused, so the export can say why.
    #[test]
    fn undecrypted_srtp_payload_is_never_kept() -> Result<(), TestError> {
        for proto in [
            "RTP/SAVP",
            "RTP/SAVPF",
            "UDP/TLS/RTP/SAVP",
            "UDP/TLS/RTP/SAVPF",
        ] {
            let mut store = StreamStore::new(16);
            store.link_to_dialog_with_sdp_from(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                30000,
                "srtp@test",
                &pcmu_media(proto)?,
                SdpProvenance::unknown(),
            );
            let parsed = make_parsed(20000, 30000, 160);
            store.process_rtp(&parsed, &make_rtp_header(0x5A, 1), ts(0));
            store.process_rtp(&parsed, &make_rtp_header(0x5A, 2), ts(1));
            let stream = srtp_fixture_stream(&store, 0x5A)?;
            assert!(
                stream.payload_buffer.is_empty(),
                "{proto}: undecrypted SRTP must not be kept as audio"
            );
            assert_eq!(stream.srtp_undecrypted_packets, 2, "{proto}");
            assert_eq!(stream.packet_count, 2, "{proto}: statistics still count");
            assert_eq!(store.audio_bytes_retained(), 0, "{proto}");
        }
        Ok(())
    }

    /// Media seen before its SDP was kept as plain RTP. Once the SDP says it
    /// was SRTP, none of it can have been decrypted (the key arrives in that
    /// SDP or after it), so it is released.
    #[test]
    fn payload_kept_before_the_srtp_offer_arrived_is_released() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0x5B, 1), ts(0));
        store.process_rtp(&parsed, &make_rtp_header(0x5B, 2), ts(1));
        assert_eq!(
            srtp_fixture_stream(&store, 0x5B)?.payload_buffer.len(),
            2,
            "premise: before any SDP the packets look like plain PCMU"
        );
        store.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "srtp-late@test",
            &pcmu_media("RTP/SAVP")?,
            SdpProvenance::unknown(),
        );
        let stream = srtp_fixture_stream(&store, 0x5B)?;
        assert!(stream.payload_buffer.is_empty());
        assert_eq!(stream.srtp_undecrypted_packets, 2);
        assert_eq!(
            store.audio_bytes_retained(),
            0,
            "and the budget is refunded"
        );
        Ok(())
    }

    /// SRTP that sipnab DID decrypt is audio, and is kept.
    #[test]
    fn decrypted_srtp_payload_is_kept() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        store.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "srtp-keyed@test",
            &pcmu_media("RTP/SAVP")?,
            SdpProvenance::unknown(),
        );
        let parsed = make_parsed(20000, 30000, 160);
        store.process_decrypted_rtp(&parsed, &make_rtp_header(0x5C, 1), ts(0));
        store.process_decrypted_rtp(&parsed, &make_rtp_header(0x5C, 2), ts(1));
        let stream = srtp_fixture_stream(&store, 0x5C)?;
        assert_eq!(stream.payload_buffer.len(), 2);
        assert_eq!(stream.srtp_undecrypted_packets, 0);
        Ok(())
    }

    /// A multi-core run can record a stream on one worker and parse the SDP
    /// declaring it SRTP on another. The merge and re-link that join them
    /// must apply the mark, or the ciphertext one worker kept is exported.
    #[test]
    fn a_merge_applies_an_srtp_mark_learned_on_another_worker() -> Result<(), TestError> {
        let mut media_worker = StreamStore::new(16);
        let parsed = make_parsed(20000, 30000, 160);
        media_worker.process_rtp(&parsed, &make_rtp_header(0x5E, 1), ts(0));
        let mut sdp_worker = StreamStore::new(16);
        sdp_worker.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "srtp-split@test",
            &pcmu_media("RTP/SAVP")?,
            SdpProvenance::unknown(),
        );
        let mut merged = StreamStore::new(16);
        merged.merge(media_worker);
        merged.merge(sdp_worker);
        merged.reassociate_all();
        let stream = srtp_fixture_stream(&merged, 0x5E)?;
        assert!(stream.srtp);
        assert!(stream.payload_buffer.is_empty());
        assert_eq!(merged.audio_bytes_retained(), 0);
        Ok(())
    }

    /// Plain RTP under `RTP/AVP` is kept exactly as before.
    #[test]
    fn plain_rtp_under_an_avp_offer_is_kept() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        store.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "plain@test",
            &pcmu_media("RTP/AVP")?,
            SdpProvenance::unknown(),
        );
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0x5D, 1), ts(0));
        let stream = srtp_fixture_stream(&store, 0x5D)?;
        assert_eq!(stream.payload_buffer.len(), 1);
        assert_eq!(stream.srtp_undecrypted_packets, 0);
        Ok(())
    }

    /// Comfort Noise (RFC 3389, PT 13) and DTMF events (RFC 4733) ride the
    /// call's SSRC but are not its audio. Kept, they decoded as speech
    /// samples: a 4-octet event became 4 samples of noise, and its repeated
    /// timestamp put the audio out of step with the RTP clock.
    #[test]
    fn only_the_streams_own_payload_type_is_kept_as_audio() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        store.link_to_dialog_with_sdp_from(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            30000,
            "cn-dtmf@test",
            &pcmu_media("RTP/AVP")?,
            SdpProvenance::unknown(),
        );
        let audio = make_parsed(20000, 30000, 160);
        store.process_rtp(&audio, &make_rtp_header(0x61, 1), ts(0));
        let mut cn = make_rtp_header(0x61, 2);
        cn.payload_type = 13;
        store.process_rtp(&make_parsed(20000, 30000, 1), &cn, ts(0));
        let mut event = make_rtp_header(0x61, 3);
        event.payload_type = 101;
        store.process_rtp(&make_parsed(20000, 30000, 4), &event, ts(0));
        store.process_rtp(&audio, &make_rtp_header(0x61, 4), ts(0));
        let stream = srtp_fixture_stream(&store, 0x61)?;
        let kept: Vec<u32> = stream.payload_buffer.iter().map(|f| f.timestamp).collect();
        assert_eq!(
            kept,
            vec![160, 640],
            "the two PCMU frames, and nothing else"
        );
        Ok(())
    }

    /// Each retained frame carries its packet's RTP sequence number, from
    /// the first packet (which creates the stream) and every later one, so a
    /// decoder can tell a lost packet from time the sender did not transmit.
    #[test]
    fn retained_frames_carry_the_rtp_sequence_number() -> Result<(), TestError> {
        let mut store = StreamStore::new(16);
        let audio = make_parsed(20000, 30000, 160);
        for seq in [7u16, 8, 10] {
            store.process_rtp(&audio, &make_rtp_header(0x62, seq), ts(0));
        }
        let stream = srtp_fixture_stream(&store, 0x62)?;
        let kept: Vec<(u32, u16)> = stream
            .payload_buffer
            .iter()
            .map(|f| (f.timestamp, f.sequence))
            .collect();
        assert_eq!(kept, vec![(7 * 160, 7), (8 * 160, 8), (10 * 160, 10)]);
        Ok(())
    }

    /// With audio capture disabled (batch mode: nothing ever reads the
    /// buffer), G.711 payloads must not be cloned into payload_buffer.
    #[test]
    fn no_audio_buffering_when_capture_disabled() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.set_audio_capture(false);
        let parsed = make_parsed(20000, 30000, 160);
        // PT=0 (PCMU): codec is known from the static payload type, so
        // this is exactly the packet that would otherwise be buffered.
        store.process_rtp(&parsed, &make_rtp_header(0xA0D1, 1), ts(0));
        store.process_rtp(&parsed, &make_rtp_header(0xA0D1, 2), ts(1));
        let stream = store.iter().next().ok_or("stream exists")?;
        assert!(
            stream.payload_buffer.is_empty(),
            "audio payloads must not be buffered when capture is disabled"
        );
        assert_eq!(stream.packet_count, 2, "stats still update normally");
        Ok(())
    }

    /// A ring that wraps must COUNT what it dropped.
    ///
    /// The eviction was silent, so a ten-minute call exported as "30.0s of
    /// mu-law audio" -- textually identical to a genuinely thirty-second call,
    /// and read as a fact about the call rather than about the buffer.
    ///
    /// Asserted on the counter rather than on the export string, because the
    /// string's own test can pass while nothing feeds it: removing this
    /// increment still compiles, and `wrap_clause`'s test still passes,
    /// because it is handed a number rather than measuring one.
    #[test]
    fn a_wrapping_payload_ring_counts_what_it_dropped() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.set_max_audio_frames(3);
        let parsed = make_parsed(20000, 30000, 160);

        for seq in 1..=10u16 {
            store.process_rtp(&parsed, &make_rtp_header(0xA0D3, seq), ts(i64::from(seq)));
        }

        let stream = store.iter().next().ok_or("stream exists")?;
        assert_eq!(
            stream.payload_buffer.len(),
            3,
            "the ring must hold its cap and no more"
        );
        assert_eq!(
            stream.payload_frames_dropped, 7,
            "ten frames into a ring of three drops seven; a silent drop is what \
             made the exported duration read as the call's length"
        );
        Ok(())
    }

    /// Push `frames` PCMU frames of 160 bytes onto the stream `ssrc` sends
    /// from `src_port`, timed 20 ms apart from `first_seq`.
    fn push_frames(store: &mut StreamStore, src_port: u16, ssrc: u32, first_seq: u16, frames: u16) {
        let parsed = make_parsed(src_port, 30000, 160);
        for n in 0..frames {
            let seq = first_seq.wrapping_add(n);
            store.process_rtp(
                &parsed,
                &make_rtp_header(ssrc, seq),
                ts_ms(i64::from(seq) * 20),
            );
        }
    }

    /// What the store should charge for `streams`, from their buffers.
    fn charged(streams: &[&RtpStream]) -> usize {
        streams
            .iter()
            .map(|s| {
                s.payload_buffer.capacity() * AUDIO_SLOT_BYTES
                    + s.payload_buffer
                        .iter()
                        .map(|f| audio_payload_charge(f.payload.len()))
                        .sum::<usize>()
            })
            .sum()
    }

    /// With no per-stream cap, a ten-minute stream is retained whole.
    ///
    /// The store used to keep the last 1500 frames, 30 seconds of 20 ms
    /// G.711, of every stream, so a ten-minute call exported as its last 30
    /// seconds. Unset now means the whole call.
    #[test]
    fn with_no_frame_cap_a_ten_minute_stream_is_retained_whole() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        push_frames(&mut store, 20000, 0xA0E1, 0, 30_000);
        let stream = store.iter().next().ok_or("stream exists")?;
        assert_eq!(
            stream.payload_buffer.len(),
            30_000,
            "every frame of a ten-minute stream is kept"
        );
        assert_eq!(stream.payload_frames_dropped, 0);
        assert_eq!(stream.payload_frames_released, 0);
        Ok(())
    }

    /// The charge for one payload allocation covers what the allocators sipnab
    /// runs on actually spend on it.
    ///
    /// Measured on glibc 2.41 and mimalloc 0.1.52 (aarch64, 256 streams of 4096
    /// frames each, resident set size per frame minus the 32 byte buffer slot,
    /// rounded up): each entry is the larger of the two allocators. A 160 byte
    /// payload costs 161 under mimalloc and 177 under glibc; 641 bytes, just
    /// above a mimalloc size class, costs 773; a 1 byte payload costs 33 under
    /// glibc. The charge is the length plus a quarter plus 32.
    #[test]
    fn the_payload_charge_covers_the_measured_allocator_cost() {
        assert_eq!(AUDIO_SLOT_BYTES, std::mem::size_of::<RetainedFrame>());
        // The sequence number fits in the padding the timestamp leaves, so a
        // slot costs what it did before it carried one, and the budget's
        // arithmetic (see `DEFAULT_MAX_AUDIO_BYTES`) still holds.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(AUDIO_SLOT_BYTES, 32);
        // (payload length, most measured bytes for its allocation)
        for (len, measured) in [
            (1, 33),
            (20, 33),
            (160, 177),
            (161, 197),
            (480, 518),
            (641, 773),
            (1275, 1297),
        ] {
            let charge = audio_payload_charge(len);
            assert!(
                charge >= measured,
                "a {len} byte payload is charged {charge}, below the {measured} measured"
            );
        }
        assert_eq!(audio_payload_charge(160), 232, "160 + 40 + 32");
    }

    /// The store's running total is exactly the charge of what its buffers
    /// hold, through retention, a ring wrap, eviction and clear.
    #[test]
    fn retained_audio_bytes_track_what_the_buffers_hold() -> Result<(), TestError> {
        let mut store = StreamStore::new(3);
        push_frames(&mut store, 20000, 0xB001, 0, 100);
        let streams: Vec<&RtpStream> = store.iter().collect();
        assert!(store.audio_bytes_retained() > 0, "retention is charged");
        assert_eq!(store.audio_bytes_retained(), charged(&streams));

        store.set_max_audio_frames(10);
        push_frames(&mut store, 20001, 0xB002, 0, 50);
        let streams: Vec<&RtpStream> = store.iter().collect();
        assert_eq!(
            store.audio_bytes_retained(),
            charged(&streams),
            "after a ring wrap"
        );

        // A fourth stream evicts the oldest from a store capped at three.
        push_frames(&mut store, 20002, 0xB003, 0, 5);
        push_frames(&mut store, 20003, 0xB004, 0, 5);
        assert!(
            store.iter().all(|s| s.key.ssrc != 0xB001),
            "the first stream was evicted"
        );
        let streams: Vec<&RtpStream> = store.iter().collect();
        assert_eq!(
            store.audio_bytes_retained(),
            charged(&streams),
            "after eviction"
        );

        store.clear();
        assert_eq!(store.audio_bytes_retained(), 0, "after clear");
        Ok(())
    }

    /// At the budget, the OLDEST stream's earliest frames are released to make
    /// room, counted on that stream, and the total never exceeds the budget.
    #[test]
    fn a_reached_budget_releases_the_oldest_streams_earliest_frames() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        // Room for the two streams below to grow to 64 slots each, and 100
        // frames between them.
        let budget = 2 * 64 * AUDIO_SLOT_BYTES + 100 * audio_payload_charge(160);
        store.set_max_audio_bytes(budget);
        push_frames(&mut store, 20000, 0xC001, 0, 60);
        push_frames(&mut store, 20001, 0xC002, 0, 60);
        assert!(
            store.audio_bytes_retained() <= budget,
            "the total stays inside the budget"
        );
        let streams: Vec<&RtpStream> = store.iter().collect();
        assert_eq!(store.audio_bytes_retained(), charged(&streams));
        let (older, newer) = (streams[0], streams[1]);
        assert_eq!(newer.payload_buffer.len(), 60, "the newer stream is whole");
        assert_eq!(newer.payload_frames_released, 0);
        assert_eq!(
            older.payload_frames_released, 20,
            "120 frames into room for 100 releases 20, all from the older stream"
        );
        assert_eq!(older.payload_buffer.len(), 40);
        assert_eq!(
            older.payload_buffer.front().map(|f| f.timestamp),
            Some(20 * 160),
            "what was released is the START of the older stream"
        );
        Ok(())
    }

    /// Releasing a call's audio empties its streams' buffers, gives their
    /// memory back, counts what was released, and leaves other calls alone.
    #[test]
    fn releasing_a_calls_audio_empties_only_that_calls_streams() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        push_frames(&mut store, 20000, 0xD001, 0, 30);
        push_frames(&mut store, 20001, 0xD002, 0, 20);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        store.link_to_dialog(dst, 20000, "ended@example.com");
        store.link_to_dialog(dst, 20001, "ongoing@example.com");

        let released = store.release_audio_for("ended@example.com");
        assert_eq!(released, 30, "every retained frame of the ended call");
        let ended = store
            .streams_for("ended@example.com")
            .next()
            .ok_or("the ended call's stream is still tracked")?;
        assert!(ended.payload_buffer.is_empty());
        assert_eq!(ended.payload_buffer.capacity(), 0, "its memory is returned");
        assert_eq!(ended.payload_frames_released_after_export, 30);
        let ongoing = store
            .streams_for("ongoing@example.com")
            .next()
            .ok_or("the other call's stream")?;
        assert_eq!(
            ongoing.payload_buffer.len(),
            20,
            "another call keeps its audio"
        );
        let streams: Vec<&RtpStream> = store.iter().collect();
        assert_eq!(store.audio_bytes_retained(), charged(&streams));
        Ok(())
    }

    /// A multi-core merge adds the workers' retained totals.
    #[test]
    fn a_merge_carries_each_workers_retained_audio_bytes() {
        let mut a = StreamStore::new(100);
        let mut b = StreamStore::new(100);
        push_frames(&mut a, 20000, 0xE001, 0, 30);
        push_frames(&mut b, 20001, 0xE002, 0, 70);
        let total = a.audio_bytes_retained() + b.audio_bytes_retained();
        assert!(total > 0);
        a.merge(b);
        assert_eq!(a.audio_bytes_retained(), total);
    }

    /// `AudioLimits` splits the budget across `--cores` workers, so the run as
    /// a whole stays inside it, and keeps an explicit frame cap per stream.
    #[test]
    fn audio_limits_split_the_budget_across_workers() {
        let limits = AudioLimits::from_config(Some(1000), Some(8 * 1024 * 1024));
        assert_eq!(limits.max_frames, Some(1000));
        assert_eq!(limits.max_bytes, 8 * 1024 * 1024);
        let per = limits.per_worker(3);
        assert_eq!(
            per.max_frames,
            Some(1000),
            "the cap is per stream, not split"
        );
        assert!(
            per.max_bytes * 3 <= limits.max_bytes,
            "three workers fit the budget"
        );
        assert_eq!(per.max_bytes, 8 * 1024 * 1024 / 3);
        let unset = AudioLimits::from_config(None, None);
        assert_eq!(unset.max_frames, None, "unset is the whole call");
        assert_eq!(unset.max_bytes, DEFAULT_MAX_AUDIO_BYTES as usize);
        assert_eq!(unset, AudioLimits::default());
    }

    /// Default (TUI / library use): G.711 payloads ARE buffered so
    /// on-demand WAV export and playback keep working.
    #[test]
    fn audio_buffering_on_by_default_for_g711() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let parsed = make_parsed(20000, 30000, 160);
        store.process_rtp(&parsed, &make_rtp_header(0xA0D2, 1), ts(0));
        let stream = store.iter().next().ok_or("stream exists")?;
        assert_eq!(
            stream.payload_buffer.len(),
            1,
            "default behavior must keep buffering for TUI export/playback"
        );
        Ok(())
    }

    /// Build a one-block Receiver Report targeting `ssrc` with the given
    /// jitter.
    fn rr_for(ssrc: u32, jitter: u32) -> Vec<RtcpPacket> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};
        vec![RtcpPacket::ReceiverReport(ReceiverReport {
            ssrc: 0x9999,
            reports: vec![ReceptionReport {
                ssrc,
                fraction_lost: 0,
                cumulative_lost: 3,
                highest_seq: 100,
                jitter,
                last_sr: 0,
                delay_since_sr: 0,
            }],
        })]
    }

    /// After a stream sharing an SSRC is evicted, a report must still reach
    /// the survivor — a stale SSRC index would miss it or address a ghost.
    #[test]
    fn rtcp_after_eviction_reaches_surviving_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(2);
        let p1 = make_parsed(20000, 30000, 160);
        let p2 = make_parsed(21000, 30000, 160);
        let p3 = make_parsed(22000, 30000, 160);
        store.process_rtp(&p1, &make_rtp_header(0xCAFE, 1), ts(0));
        store.process_rtp(&p2, &make_rtp_header(0xCAFE, 1), ts(1));
        // Third stream evicts the first (cap 2).
        store.process_rtp(&p3, &make_rtp_header(0xBEEF, 1), ts(2));
        assert_eq!(store.len(), 2);

        store.process_rtcp(&rr_for(0xCAFE, 55), chrono::Utc::now(), None);

        let survivor = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 21000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert_eq!(
            store.remote_report(&survivor).map(|r| r.jitter_ms),
            // 55 RTP-ts units at 8 kHz → 55 * 1000 / 8000 = 6.875 ms.
            Some(Some(6.875)),
            "RTCP must reach the surviving stream after eviction"
        );
        Ok(())
    }

    /// RTCP arriving after clear() must be a safe no-op.
    #[test]
    fn rtcp_after_clear_is_noop() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let p = make_parsed(20000, 30000, 160);
        store.process_rtp(&p, &make_rtp_header(0xCAFE, 1), ts(0));
        store.clear();
        store.process_rtcp(&rr_for(0xCAFE, 11), chrono::Utc::now(), None); // must not panic
        assert!(store.is_empty());
        Ok(())
    }

    /// An RTCP report for an untracked SSRC leaves existing streams
    /// untouched and records nothing.
    #[test]
    fn rtcp_unknown_ssrc_is_noop() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let p = make_parsed(20000, 30000, 160);
        store.process_rtp(&p, &make_rtp_header(0xCAFE, 1), ts(0));
        store.process_rtcp(&rr_for(0xD00D, 99), chrono::Utc::now(), None);
        let key = StreamKey {
            ssrc: 0xCAFE,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        assert_eq!(
            store.get(&key).ok_or("store.get(&key) is None")?.jitter,
            0.0
        );
        assert!(store.remote_report(&key).is_none());
        Ok(())
    }

    /// A fresh store reports empty with zero length.
    #[test]
    fn is_empty_and_len() -> Result<(), TestError> {
        let store = StreamStore::new(100);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        Ok(())
    }

    /// iter() visits every tracked stream exactly once.
    #[test]
    fn iter_yields_all_streams() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        for i in 0..5u16 {
            let parsed = make_parsed(20000 + i, 30000, 160);
            let rtp = make_rtp_header(i as u32, 1);
            store.process_rtp(&parsed, &rtp, ts(i as i64));
        }

        assert_eq!(store.iter().count(), 5);
        Ok(())
    }

    // -- attributing an ICMP quote to media ------------------------------

    /// The sender of the media in `make_parsed`.
    fn a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }
    /// The receiver in `make_parsed` — the one an ICMP error is about.
    fn b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }

    /// A store holding one stream `a:20000 -> b:30000` with SSRC `0xC0FFEE`,
    /// linked to `call-1`.
    fn store_with_one_stream() -> StreamStore {
        let mut store = StreamStore::new(100);
        store.link_endpoint(b(), 30000, "call-1", &[]);
        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0x00C0_FFEE, 1),
            ts(0),
        );
        store
    }

    /// A decoded telephone event lands on the stream its packet belongs to,
    /// at most `MAX_KEY_PRESSES` of them, and a flow with no stream records
    /// nothing.
    #[test]
    fn a_key_press_is_recorded_on_its_stream_up_to_the_cap() {
        let mut store = store_with_one_stream();
        let flow = StreamKey {
            ssrc: 0x00C0_FFEE,
            src: std::net::SocketAddr::new(a(), 20000),
            dst: std::net::SocketAddr::new(b(), 30000),
            session: 0,
        };
        let press = crate::rtp::dtmf::DtmfEvent {
            digit: '5',
            duration_ms: 100,
            timestamp: ts(1),
        };
        for _ in 0..crate::rtp::stream::MAX_KEY_PRESSES + 10 {
            store.record_key_press(&flow, press.clone());
        }
        let stored: Vec<usize> = store
            .streams_for("call-1")
            .map(|s| s.key_presses.len())
            .collect();
        assert_eq!(stored, vec![crate::rtp::stream::MAX_KEY_PRESSES]);

        let mut empty = StreamStore::new(100);
        empty.record_key_press(&flow, press);
        assert_eq!(empty.streams_for("call-1").count(), 0);
    }

    // ── what the correlation claims rest on ────────────────────────────────
    //
    // These pin two statements made about how media is tied back to a SIP leg.
    // The claim was first written as "a later pass resolves it", which is not
    // what happens on one worker: `link_endpoint` claims already-seen streams
    // itself, and `reassociate_all` exists for the merge case that
    // `merge_reassociates_streams_whose_sdp_was_on_another_worker` covers.
    // A mutation caught the mistake -- gutting `reassociate_all` left the
    // first draft of these green.

    /// A stream whose packets arrive BEFORE the SDP that explains it is
    /// claimed the moment that SDP is linked.
    ///
    /// This is the offline case: replaying a pcap, the RTP reaches the store
    /// before the INVITE describing it. If linking only claimed future
    /// packets, such a stream would stay an orphan and the operator would be
    /// told media exists for no call.
    #[test]
    fn linking_an_sdp_claims_a_stream_that_already_arrived() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0x00C0_FFEE, 1),
            ts(0),
        );
        assert!(
            store.iter().all(|s| s.associated_dialog.is_none()),
            "with no SDP yet, the stream belongs to no call"
        );
        store.link_endpoint(b(), 30000, "call-late", &[]);
        assert_eq!(
            store
                .iter()
                .filter_map(|s| s.associated_dialog.as_deref())
                .collect::<Vec<_>>(),
            ["call-late"],
            "linking the SDP claims the stream that was already there"
        );
        Ok(())
    }

    /// An association already made is never overwritten by a later SDP for the
    /// same socket, and re-linking the first one changes nothing.
    ///
    /// "Only fills an unset association" is what makes the association safe to
    /// run inline and again after a merge. If a second SDP could steal a
    /// stream, the quality figures an operator reads would move between calls
    /// depending on the order the capture happened to be processed in.
    #[test]
    fn a_second_sdp_for_the_same_socket_does_not_steal_the_stream() -> Result<(), TestError> {
        let mut store = store_with_one_stream();
        // Only the rival SDP, and then the re-link pass. Linking "call-1"
        // again here would restore the value a stolen association overwrote,
        // and hide exactly the defect this guards -- which is what the first
        // draft did, and a mutation caught.
        store.link_endpoint(b(), 30000, "call-2", &[]);
        store.reassociate_all();
        assert_eq!(
            store
                .iter()
                .filter_map(|s| s.associated_dialog.as_deref())
                .collect::<Vec<_>>(),
            ["call-1"],
            "the first call keeps its stream through a rival SDP and the re-link pass"
        );
        Ok(())
    }

    /// Tier 1: the quoted 5-tuple is exactly a tracked stream. Strongest tie
    /// available, and it names the call.
    #[test]
    fn an_exact_five_tuple_matches_the_stream_it_names() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20000),
            SocketAddr::new(b(), 30000),
            None,
        );
        assert_eq!(att.matched, MediaMatch::Flow);
        assert_eq!(att.streams, 1);
        assert_eq!(att.call_ids, vec!["call-1".to_string()]);
        Ok(())
    }

    /// Both halves of the 5-tuple are part of the key. Two senders can be
    /// aiming at one media port — a re-INVITE, a second leg, a stray sender —
    /// and only the one whose source socket matches is the tracked flow.
    /// Matching on the destination alone would report the wrong stream, and
    /// with it the wrong call, for the other.
    #[test]
    fn a_different_sender_to_the_same_socket_is_not_the_same_flow() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            // Same destination socket, a different source port.
            SocketAddr::new(a(), 20002),
            SocketAddr::new(b(), 30000),
            None,
        );
        assert_ne!(
            att.matched,
            MediaMatch::Flow,
            "the source socket is half the key: this is not that stream's flow"
        );
        assert_eq!(att.matched, MediaMatch::Endpoint);
        Ok(())
    }

    /// The same, the other way round: the tracked source socket aiming at a
    /// destination no stream ever used is not the tracked flow either.
    #[test]
    fn the_same_sender_to_a_different_socket_is_not_the_same_flow() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20000),
            SocketAddr::new(b(), 30002),
            None,
        );
        assert_ne!(
            att.matched,
            MediaMatch::Flow,
            "the destination socket is the other half of the key"
        );
        assert_eq!(att.matched, MediaMatch::Endpoint);
        Ok(())
    }

    /// Direction is part of the key. A quote of the reverse datagram describes
    /// a different flow, and reporting it as the same one would claim the
    /// wrong socket failed. It still matches — both sockets belong to the same
    /// media — but at the weaker endpoint tier, which says so.
    #[test]
    fn the_reverse_direction_is_not_an_exact_flow_match() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            SocketAddr::new(b(), 30000),
            SocketAddr::new(a(), 20000),
            None,
        );
        assert_eq!(att.matched, MediaMatch::Endpoint);
        Ok(())
    }

    /// Tier 2: RTCP runs one port above RTP, so its 5-tuple can never be a
    /// stream's. The SSRC in the quoted report is the tie that survives, and
    /// it is what carries the commonest real case.
    #[test]
    fn an_rtcp_port_pair_matches_on_ssrc_alone() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20001),
            SocketAddr::new(b(), 30001),
            Some(0x00C0_FFEE),
        );
        assert_eq!(att.matched, MediaMatch::Ssrc);
        assert_eq!(att.call_ids, vec!["call-1".to_string()]);
        Ok(())
    }

    /// Tier 4: with no media captured at all, the SDP-advertised port one
    /// below still places an RTCP failure on the call. This is the case an
    /// operator is describing when they say the call connected silently.
    #[test]
    fn an_rtcp_port_falls_back_to_the_sdp_port_one_below() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.link_endpoint(b(), 30000, "call-2", &[]);
        assert_eq!(store.len(), 0, "an SDP link creates no stream");

        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20001),
            SocketAddr::new(b(), 30001),
            None,
        );
        assert_eq!(att.matched, MediaMatch::SdpEndpoint);
        assert_eq!(att.streams, 0, "an SDP match has no stream behind it");
        assert_eq!(att.call_ids, vec!["call-2".to_string()]);
        Ok(())
    }

    /// The companion rule is one port up from an EVEN media port, per
    /// [RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11). Reading it as "any port, minus one" would attach an error on an
    /// even port to whatever odd port happened to be advertised below it.
    #[test]
    fn the_rtcp_companion_rule_only_applies_above_an_even_port() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        // An odd advertised port: nothing may be inferred one above it.
        store.link_endpoint(b(), 30001, "call-3", &[]);
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20002),
            SocketAddr::new(b(), 30002),
            None,
        );
        assert_eq!(att.matched, MediaMatch::None);
        Ok(())
    }

    /// Nothing matched is a real answer, not a failure: the caller counts it
    /// as unattributed and still reports the endpoint.
    #[test]
    fn an_unrelated_flow_matches_nothing() -> Result<(), TestError> {
        let store = store_with_one_stream();
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 41000),
            SocketAddr::new(b(), 51000),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(att.matched, MediaMatch::None);
        assert_eq!(att.streams, 0);
        assert!(att.call_ids.is_empty());
        Ok(())
    }

    /// A stream never linked to a dialog still matches — the flow is real —
    /// but names no call, and must not invent one.
    #[test]
    fn a_stream_without_a_dialog_matches_but_names_no_call() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        store.process_rtp(
            &make_parsed(20000, 30000, 160),
            &make_rtp_header(0x00C0_FFEE, 1),
            ts(0),
        );
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20000),
            SocketAddr::new(b(), 30000),
            None,
        );
        assert_eq!(att.matched, MediaMatch::Flow);
        assert_eq!(att.streams, 1);
        assert!(
            att.call_ids.is_empty(),
            "an unlinked stream has no call to name"
        );
        Ok(())
    }

    /// An empty store matches nothing, which is the answer for a capture that
    /// holds no media — and it must not panic reaching for indexes that are
    /// empty.
    #[test]
    fn an_empty_store_matches_nothing() -> Result<(), TestError> {
        let store = StreamStore::new(100);
        let att = store.attribute_media_quote(
            SocketAddr::new(a(), 20000),
            SocketAddr::new(b(), 30000),
            Some(1),
        );
        assert_eq!(att, MediaAttribution::default());
        Ok(())
    }

    /// An RR carrying an SR echo yields a round trip on the stream.
    ///
    /// Latency is the third of the three numbers that decide whether a call was
    /// acceptable, and before this it was parsed out of RTCP and dropped: an
    /// operator asking "was this call acceptable?" could not answer it from
    /// sipnab at all without reading RTCP by hand.
    ///
    /// The observation time is the CAPTURE clock, not the wall clock. That is
    /// what makes the figure right on an offline pcap, where every LSR was
    /// stamped whenever the capture was taken — anchoring on `Utc::now()` would
    /// compute the age of the capture instead of the round trip.
    #[test]
    fn an_sr_echo_yields_a_round_trip_on_the_stream() -> Result<(), TestError> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(10);
        let key = xr_fixture(&mut store, 0xCAFE);

        // The SR went out 250 ms before we saw this RR, and the reporter sat on
        // it for 50 ms: a 200 ms round trip, which is past G.114's guidance and
        // exactly the case an operator needs to see.
        let seen_at = ts(10);
        let sr_sent_at = seen_at - chrono::TimeDelta::milliseconds(250);
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x9999,
                reports: vec![ReceptionReport {
                    ssrc: 0xCAFE,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq: 100,
                    jitter: 10,
                    last_sr: crate::rtp::rtcp::compact_ntp_for_test(sr_sent_at),
                    delay_since_sr: (50.0 * 65536.0 / 1000.0) as u32,
                }],
            })],
            seen_at,
            None,
        );

        let (ms, source) = store.round_trip(&key).ok_or("an SR echo is a round trip")?;
        assert!(
            (ms - 200.0).abs() < 2.0,
            "expected ~200 ms (250 ms elapsed less 50 ms of reporter delay), got {ms}"
        );
        assert_eq!(source, RttSource::SenderReportEcho);
        Ok(())
    }

    /// No report is NOT a round trip of zero.
    ///
    /// A stream with clean jitter, no loss and no latency figure is a stream
    /// with one unanswered question, not a healthy one. Reporting the unknown
    /// as 0 ms is how a call that is unusable on delay alone reads as fine.
    #[test]
    fn a_stream_nobody_reported_on_has_no_round_trip_rather_than_zero() -> Result<(), TestError> {
        let mut store = StreamStore::new(10);
        let key = xr_fixture(&mut store, 0xCAFE);

        assert_eq!(store.round_trip(&key), None, "no RTCP means no measurement");

        // An RR whose reporter has seen no SR (last_sr = 0, the RFC 3550
        // sentinel) is still no measurement — it is the most common shape on
        // the wire and the easiest one to accidentally read as 0 ms.
        store.process_rtcp(&rr_for(0xCAFE, 77), ts(5), None);
        assert_eq!(
            store.round_trip(&key),
            None,
            "last_sr = 0 means the reporter had heard no SR, not a 0 ms path"
        );
        // Anti-vacuity: the report DID land, so this is about the round trip
        // and not about the report being dropped.
        assert!(store.remote_report(&key).is_some());
        Ok(())
    }

    /// An endpoint's own XR figure beats one derived here.
    ///
    /// The XR number is the round trip between the two RTP interfaces — what
    /// G.114 is about. The echo derivation is anchored on the capture point and
    /// is the whole round trip only when the tap sits with the SR sender, so it
    /// loses whenever a real measurement exists.
    #[test]
    fn an_endpoints_own_xr_figure_beats_one_derived_here() -> Result<(), TestError> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(10);
        let key = xr_fixture(&mut store, 0xCAFE);

        let seen_at = ts(10);
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x9999,
                reports: vec![ReceptionReport {
                    ssrc: 0xCAFE,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq: 100,
                    jitter: 10,
                    last_sr: crate::rtp::rtcp::compact_ntp_for_test(
                        seen_at - chrono::TimeDelta::milliseconds(600),
                    ),
                    delay_since_sr: 0,
                }],
            })],
            seen_at,
            None,
        );
        let (echo_ms, echo_src) = store.round_trip(&key).ok_or("echo present")?;
        assert_eq!(echo_src, RttSource::SenderReportEcho);
        assert!((echo_ms - 600.0).abs() < 2.0, "got {echo_ms}");

        let mut metrics = hostile_metrics(0xCAFE);
        metrics.round_trip_delay = 90;
        store.process_rtcp(
            &[RtcpPacket::ExtendedReport(ExtendedReport {
                ssrc: 0x7777,
                blocks: vec![XrBlock::VoipMetrics(metrics)],
            })],
            seen_at,
            None,
        );

        let (ms, source) = store.round_trip(&key).ok_or("xr present")?;
        assert_eq!(source, RttSource::XrVoipMetrics);
        assert!(
            (ms - 90.0).abs() < f64::EPSILON,
            "the endpoint's own 90 ms must win over the derived 600 ms, got {ms}"
        );
        Ok(())
    }

    // ── One stream per call on a reused socket and SSRC ─────────────────

    /// The caller's and callee's media endpoints in every test below.
    fn call_endpoints() -> [(IpAddr, u16); 2] {
        [
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
        ]
    }

    /// Bind both endpoints to `call_id` the way an offer/answer does.
    fn negotiate(store: &mut StreamStore, call_id: &str) {
        let rtpmap = vec![(0u8, "PCMU".to_string(), 8000u32)];
        for (addr, port) in call_endpoints() {
            store.link_endpoint(addr, port, call_id, &rtpmap);
        }
    }

    /// `count` PCMU packets 20 ms apart from `start_ms`, sequence numbers and
    /// RTP timestamps restarting at zero, all on one SSRC and socket pair.
    fn send(store: &mut StreamStore, ssrc: u32, count: u16, start_ms: i64) {
        let parsed = make_parsed(20000, 30000, 160);
        for seq in 0..count {
            store.process_rtp(
                &parsed,
                &rtp_pkt(ssrc, seq, 0, u32::from(seq) * 160),
                ts_ms(start_ms + i64::from(seq) * 20),
            );
        }
    }

    /// A second call that renegotiates the same sockets and reuses the SSRC
    /// gets its own stream, and each call keeps exactly its own packets.
    #[test]
    fn a_call_that_reuses_the_socket_and_ssrc_starts_a_new_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 50, 0);
        negotiate(&mut store, "call-2");
        send(&mut store, 0x1122_3344, 50, 8_000);

        assert_eq!(store.len(), 2, "one stream per call, not one across both");
        for call in ["call-1", "call-2"] {
            let mine: Vec<&RtpStream> = store.streams_for(call).collect();
            assert_eq!(mine.len(), 1, "{call} owns one stream");
            assert_eq!(mine[0].packet_count, 50, "{call} owns its own packets");
            assert_eq!(
                mine[0].jitter, 0.0,
                "{call}'s jitter is measured inside the call, not across the gap"
            );
            assert!(
                mine[0]
                    .last_seen
                    .signed_duration_since(mine[0].first_seen)
                    .num_milliseconds()
                    < 1_000,
                "{call}'s stream spans only its own second of media"
            );
        }
        Ok(())
    }

    /// A re-offer on the SAME call does not split its stream.
    #[test]
    fn a_reoffer_on_the_same_call_keeps_one_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 25, 0);
        negotiate(&mut store, "call-1");
        let parsed = make_parsed(20000, 30000, 160);
        for seq in 25..50u16 {
            store.process_rtp(
                &parsed,
                &rtp_pkt(0x1122_3344, seq, 0, u32::from(seq) * 160),
                ts_ms(i64::from(seq) * 20),
            );
        }
        assert_eq!(store.len(), 1, "a re-INVITE is the same call");
        assert_eq!(
            store
                .streams_for("call-1")
                .map(|s| s.packet_count)
                .sum::<u64>(),
            50
        );
        Ok(())
    }

    /// Media seen before any SDP is not split when the SDP that names its
    /// call arrives: binding an unbound stream is not a change of call.
    #[test]
    fn rtp_before_its_first_sdp_stays_one_stream() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        send(&mut store, 0x1122_3344, 10, 0);
        negotiate(&mut store, "call-1");
        let parsed = make_parsed(20000, 30000, 160);
        for seq in 10..20u16 {
            store.process_rtp(
                &parsed,
                &rtp_pkt(0x1122_3344, seq, 0, u32::from(seq) * 160),
                ts_ms(i64::from(seq) * 20),
            );
        }
        assert_eq!(store.len(), 1);
        assert_eq!(
            store
                .streams_for("call-1")
                .map(|s| s.packet_count)
                .sum::<u64>(),
            20
        );
        Ok(())
    }

    /// A stream whose two endpoints were already claimed by two different
    /// calls when it began is not split on every packet: nothing about its
    /// call changed after it started.
    #[test]
    fn endpoints_claimed_by_two_calls_before_the_stream_began_do_not_split_it()
    -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        let rtpmap = vec![(0u8, "PCMU".to_string(), 8000u32)];
        let [a, b] = call_endpoints();
        store.link_endpoint(a.0, a.1, "leg-a", &rtpmap);
        store.link_endpoint(b.0, b.1, "leg-b", &rtpmap);
        send(&mut store, 0x1122_3344, 20, 0);
        assert_eq!(store.len(), 1, "one continuous stream");
        assert_eq!(store.iter().map(|s| s.packet_count).sum::<u64>(), 20);
        Ok(())
    }

    /// RTCP about the reused SSRC is filed against the call that is live,
    /// never against the earlier call's finished stream.
    #[test]
    fn a_reception_report_after_the_split_reaches_only_the_live_stream() -> Result<(), TestError> {
        use crate::rtp::rtcp::{ReceiverReport, ReceptionReport};

        let mut store = StreamStore::new(100);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 10, 0);
        negotiate(&mut store, "call-2");
        send(&mut store, 0x1122_3344, 10, 8_000);
        store.process_rtcp(
            &[RtcpPacket::ReceiverReport(ReceiverReport {
                ssrc: 0x1111,
                reports: vec![ReceptionReport {
                    ssrc: 0x1122_3344,
                    fraction_lost: 0,
                    cumulative_lost: 0,
                    highest_seq: 9,
                    jitter: 0,
                    last_sr: 0,
                    delay_since_sr: 0,
                }],
            })],
            ts(9),
            None,
        );
        let first = store
            .streams_for("call-1")
            .next()
            .ok_or("call-1 has a stream")?;
        let second = store
            .streams_for("call-2")
            .next()
            .ok_or("call-2 has a stream")?;
        assert_ne!(first.key, second.key, "two streams, two identities");
        assert!(
            store.remote_report(&first.key).is_none(),
            "the finished call's stream is not the one being reported on"
        );
        assert!(store.remote_report(&second.key).is_some());
        Ok(())
    }

    /// A second call that takes only ONE of the stream's sockets, after the
    /// stream has carried packets, splits it on the next packet.
    #[test]
    fn another_call_on_either_socket_splits_a_running_stream() -> Result<(), TestError> {
        let rtpmap = vec![(0u8, "PCMU".to_string(), 8000u32)];
        for (addr, port) in call_endpoints() {
            let mut store = StreamStore::new(100);
            negotiate(&mut store, "call-1");
            send(&mut store, 0x1122_3344, 5, 0);
            store.link_endpoint(addr, port, "call-2", &rtpmap);
            send(&mut store, 0x1122_3344, 7, 8_000);
            let first = store.streams_for("call-1").next().ok_or("call-1")?;
            assert_eq!(first.packet_count, 5, "{addr}:{port}");
            assert_eq!(store.len(), 2, "{addr}:{port}");
            let live = store.get_live(&first.key).ok_or("a live stream")?;
            assert_eq!(live.packet_count, 7, "{addr}:{port}");
        }
        Ok(())
    }

    /// The endpoints of a running stream leave the bounded endpoint map, and
    /// a second call then binds the same sockets: its packets are its own.
    #[test]
    fn a_socket_bound_again_after_its_entry_was_evicted_splits_the_stream() -> Result<(), TestError>
    {
        let rtpmap = vec![(0u8, "PCMU".to_string(), 8000u32)];
        let mut store = StreamStore::new(4);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 5, 0);
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        for port in 0..4 {
            store.link_endpoint(other, 40_000 + port, "elsewhere", &rtpmap);
        }
        for (addr, port) in call_endpoints() {
            assert!(
                store.sdp_endpoint_provenance(addr, port).is_none(),
                "the fixture evicts {addr}:{port}"
            );
        }
        send(&mut store, 0x1122_3344, 1, 4_000);
        assert_eq!(store.len(), 1, "an evicted endpoint changes no call");
        negotiate(&mut store, "call-2");
        send(&mut store, 0x1122_3344, 7, 8_000);
        let packets =
            |call: &str| -> Vec<u64> { store.streams_for(call).map(|s| s.packet_count).collect() };
        assert_eq!(packets("call-1"), [6], "before the second offer");
        assert_eq!(packets("call-2"), [7], "after it");
        Ok(())
    }

    /// A merge can bring a stream together with an endpoint only another
    /// store knew: the next packet asks again.
    #[test]
    fn a_merged_stream_splits_on_an_endpoint_another_store_learned() {
        let [(addr, port), _] = call_endpoints();
        let rtpmap = vec![(0u8, "PCMU".to_string(), 8000u32)];
        let mut merged = StreamStore::new(100);
        send(&mut merged, 0x1122_3344, 3, 0);
        merged.link_to_dialog(addr, port, "call-1");
        send(&mut merged, 0x1122_3344, 3, 1_000);
        assert_eq!(merged.len(), 1, "one call so far");
        let mut other = StreamStore::new(100);
        other.link_endpoint(addr, port, "call-2", &rtpmap);
        merged.merge(other);
        send(&mut merged, 0x1122_3344, 3, 8_000);
        assert_eq!(merged.len(), 2, "call-2 holds the socket now");
    }

    /// The rule in isolation: each condition is necessary, and the two
    /// together are sufficient.
    #[test]
    fn a_stream_changes_call_only_when_a_newer_endpoint_names_another() {
        // Bound to no call: whatever the endpoints say binds it, not splits it.
        assert!(!super::renegotiated_by_another_call(
            None,
            1,
            [("call-2", 5)]
        ));
        // A newer binding for the SAME call is a re-offer.
        assert!(!super::renegotiated_by_another_call(
            Some("call-1"),
            1,
            [("call-1", 5)]
        ));
        // Another call, but already there when the stream began.
        assert!(!super::renegotiated_by_another_call(
            Some("call-1"),
            5,
            [("call-2", 5)]
        ));
        // Another call, bound after the stream began, on either socket.
        assert!(super::renegotiated_by_another_call(
            Some("call-1"),
            1,
            [("call-1", 1), ("call-2", 2)]
        ));
        // No endpoint recorded at all.
        assert!(!super::renegotiated_by_another_call(
            Some("call-1"),
            1,
            std::iter::empty()
        ));
    }

    /// The later call's stream is session 1 of the same SSRC and sockets,
    /// and a packet on them now resolves to it.
    #[test]
    fn the_later_calls_stream_is_the_next_session_and_the_live_one() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 5, 0);
        negotiate(&mut store, "call-2");
        send(&mut store, 0x1122_3344, 7, 8_000);
        let first = store.streams_for("call-1").next().ok_or("call-1")?;
        let second = store.streams_for("call-2").next().ok_or("call-2")?;
        assert_eq!(first.key.session, 0);
        assert_eq!(second.key.session, 1);
        assert_eq!(first.key.flow(), second.key.flow(), "same SSRC and sockets");
        let live = store.get_live(&first.key).ok_or("a live stream")?;
        assert_eq!(live.key, second.key, "packets now belong to call-2");
        assert_eq!(store.get(&first.key).map(|s| s.packet_count), Some(5));
        Ok(())
    }

    /// Three calls in a row are three sessions.
    #[test]
    fn every_later_call_starts_another_session() -> Result<(), TestError> {
        let mut store = StreamStore::new(100);
        for (n, call) in ["call-1", "call-2", "call-3"].iter().enumerate() {
            negotiate(&mut store, call);
            send(&mut store, 0x1122_3344, 4, n as i64 * 8_000);
        }
        let mut sessions: Vec<(u32, String)> = store
            .iter()
            .map(|s| {
                (
                    s.key.session,
                    s.associated_dialog.clone().unwrap_or_default(),
                )
            })
            .collect();
        sessions.sort();
        assert_eq!(
            sessions,
            [
                (0, "call-1".to_string()),
                (1, "call-2".to_string()),
                (2, "call-3".to_string())
            ]
        );
        Ok(())
    }

    /// Once eviction removes the live session, the pair starts again at
    /// session 0 rather than at a number that names nothing in the store.
    #[test]
    fn evicting_the_live_session_forgets_the_pairs_sessions() -> Result<(), TestError> {
        let mut store = StreamStore::new(2);
        negotiate(&mut store, "call-1");
        send(&mut store, 0x1122_3344, 3, 0);
        negotiate(&mut store, "call-2");
        send(&mut store, 0x1122_3344, 3, 8_000);
        assert_eq!(store.len(), 2);
        // Two unrelated streams push both sessions out.
        let parsed = make_parsed(40000, 50000, 160);
        store.process_rtp(&parsed, &rtp_pkt(0xAAAA, 1, 0, 0), ts(20));
        let parsed = make_parsed(40002, 50002, 160);
        store.process_rtp(&parsed, &rtp_pkt(0xBBBB, 1, 0, 0), ts(21));
        assert!(
            store.iter().all(|s| s.key.ssrc != 0x1122_3344),
            "both sessions were evicted"
        );
        assert!(store.live_sessions.is_empty(), "nothing left to track");
        Ok(())
    }

    /// A multi-core merge keeps every session and the live one.
    #[test]
    fn merge_keeps_each_session_and_the_live_one() -> Result<(), TestError> {
        let mut worker = StreamStore::new(100);
        negotiate(&mut worker, "call-1");
        send(&mut worker, 0x1122_3344, 3, 0);
        negotiate(&mut worker, "call-2");
        send(&mut worker, 0x1122_3344, 3, 8_000);
        let mut merged = StreamStore::new(100);
        merged.merge(worker);
        assert_eq!(merged.len(), 2);
        let flow = merged.iter().next().ok_or("a stream")?.key.flow();
        assert_eq!(merged.get_live(&flow).map(|s| s.key.session), Some(1));
        Ok(())
    }

    /// Streams discarded at `--max-streams` are counted and said (backlog
    /// IMPORT-V6 "50,001st triggers rotation, WARN logged"): before, the store
    /// discarded the oldest streams and logged nothing, so their media left
    /// every report with no line saying so.
    mod capacity_eviction {
        use super::*;

        /// Create `n` distinct streams, one packet each, in order.
        fn create_streams(store: &mut StreamStore, n: u16) {
            for i in 0..n {
                let p = make_parsed(20_000 + i, 40_000 + i, 160);
                let r = make_rtp_header(0x1000_0000 + u32::from(i), 1);
                store.process_rtp(&p, &r, ts(i64::from(i)));
            }
        }

        /// STREAM-EVICTION-NOT-IN-ANALYSIS: the retention counts `--analyze`
        /// and the vCon completeness read carry the streams this store
        /// discarded at `max_streams`, beside the dialog store's counts.
        #[test]
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        fn retention_counts_carry_the_streams_discarded_at_the_cap() {
            let mut store = StreamStore::new(2);
            create_streams(&mut store, 5);
            let dialogs = crate::sip::dialog_store::DialogStore::new(64, true);
            let counts = crate::analysis::RetentionCounts::of_stores(&dialogs, &store);
            assert_eq!(
                counts.streams_rotated, 3,
                "five streams over a cap of two: {counts:?}"
            );
            assert_eq!(counts.dialogs_rotated, 0, "no dialog was shed: {counts:?}");
        }

        /// Edge: exactly at the cap nothing is discarded, so nothing is
        /// counted.
        #[test]
        #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
        fn retention_counts_hold_no_stream_loss_exactly_at_the_cap() {
            let mut store = StreamStore::new(3);
            create_streams(&mut store, 3);
            let dialogs = crate::sip::dialog_store::DialogStore::new(64, true);
            let counts = crate::analysis::RetentionCounts::of_stores(&dialogs, &store);
            assert_eq!(
                counts,
                crate::analysis::RetentionCounts::default(),
                "{counts:?}"
            );
        }

        /// Every stream created is either still held or counted as evicted.
        fn assert_every_stream_accounted(store: &StreamStore, created: u16) {
            assert_eq!(
                store.total_capacity_streams_evicted() + store.len() as u64,
                u64::from(created),
                "held {} + evicted {} must equal the {created} streams created",
                store.len(),
                store.total_capacity_streams_evicted()
            );
        }

        macro_rules! evicted_case {
            ($name:ident,cap = $cap:expr,created = $n:expr,evicted = $want:expr) => {
                #[test]
                fn $name() -> Result<(), TestError> {
                    let mut store = StreamStore::new($cap);
                    create_streams(&mut store, $n);
                    assert_eq!(
                        store.total_capacity_streams_evicted(),
                        $want,
                        "cap {} with {} streams created",
                        $cap,
                        $n
                    );
                    assert_every_stream_accounted(&store, $n);
                    Ok(())
                }
            };
        }

        // Success: the store evicted, and the count says how many.
        evicted_case!(
            cap_1_three_streams_evicts_two,
            cap = 1,
            created = 3,
            evicted = 2
        );
        evicted_case!(
            cap_1_ten_streams_evicts_nine,
            cap = 1,
            created = 10,
            evicted = 9
        );
        evicted_case!(
            cap_2_three_streams_evicts_one,
            cap = 2,
            created = 3,
            evicted = 1
        );
        evicted_case!(
            cap_2_seven_streams_evicts_five,
            cap = 2,
            created = 7,
            evicted = 5
        );
        evicted_case!(
            cap_10_eleven_streams_evicts_one,
            cap = 10,
            created = 11,
            evicted = 1
        );
        evicted_case!(
            cap_10_fifteen_streams_evicts_five,
            cap = 10,
            created = 15,
            evicted = 5
        );
        evicted_case!(
            cap_20_one_past_evicts_a_batch_of_two,
            cap = 20,
            created = 21,
            evicted = 2
        );
        evicted_case!(
            cap_20_two_past_is_still_one_batch,
            cap = 20,
            created = 22,
            evicted = 2
        );
        evicted_case!(
            cap_20_three_past_evicts_two_batches,
            cap = 20,
            created = 23,
            evicted = 4
        );
        evicted_case!(
            cap_100_one_past_evicts_ten,
            cap = 100,
            created = 101,
            evicted = 10
        );
        evicted_case!(
            cap_100_eleven_past_evicts_twenty,
            cap = 100,
            created = 111,
            evicted = 20
        );
        evicted_case!(
            cap_50_fifty_one_evicts_five,
            cap = 50,
            created = 51,
            evicted = 5
        );
        evicted_case!(
            cap_3_hundred_streams_evicts_ninety_seven,
            cap = 3,
            created = 100,
            evicted = 97
        );

        // Failure: nothing was evicted, and nothing is counted.
        evicted_case!(
            empty_store_counts_nothing,
            cap = 10,
            created = 0,
            evicted = 0
        );
        evicted_case!(
            below_the_cap_counts_nothing,
            cap = 10,
            created = 9,
            evicted = 0
        );
        evicted_case!(
            exactly_the_cap_counts_nothing,
            cap = 10,
            created = 10,
            evicted = 0
        );
        evicted_case!(
            cap_1_one_stream_counts_nothing,
            cap = 1,
            created = 1,
            evicted = 0
        );
        evicted_case!(
            default_sized_cap_counts_nothing,
            cap = 50_000,
            created = 200,
            evicted = 0
        );

        /// More packets of a stream already held never evict.
        #[test]
        fn packets_of_a_held_stream_never_evict() -> Result<(), TestError> {
            let mut store = StreamStore::new(1);
            let p = make_parsed(20_000, 40_000, 160);
            for seq in 1..=50u16 {
                store.process_rtp(&p, &make_rtp_header(0x2222, seq), ts(i64::from(seq)));
            }
            assert_eq!(store.len(), 1, "one stream, fifty packets");
            assert_eq!(
                store.total_capacity_streams_evicted(),
                0,
                "a stream's own packets are not new streams"
            );
            Ok(())
        }

        /// The count is a lifetime total: it does not fall when the store
        /// refills after an eviction.
        #[test]
        fn the_count_only_grows() -> Result<(), TestError> {
            let mut store = StreamStore::new(2);
            let mut last = 0;
            for i in 0..30u16 {
                let p = make_parsed(21_000 + i, 41_000 + i, 160);
                store.process_rtp(&p, &make_rtp_header(0x3000 + u32::from(i), 1), ts(0));
                let now = store.total_capacity_streams_evicted();
                assert!(now >= last, "fell from {last} to {now} at stream {i}");
                last = now;
            }
            assert_eq!(last, 28, "30 streams through a cap of 2");
            Ok(())
        }

        /// A multi-core merge carries each worker's evictions.
        #[test]
        fn a_merge_adds_the_workers_evictions() -> Result<(), TestError> {
            let mut a = StreamStore::new(2);
            create_streams(&mut a, 5);
            let mut b = StreamStore::new(1);
            for i in 0..3u16 {
                let p = make_parsed(25_000 + i, 45_000 + i, 160);
                b.process_rtp(&p, &make_rtp_header(0x5000 + u32::from(i), 1), ts(0));
            }
            assert_eq!(a.total_capacity_streams_evicted(), 3, "worker a");
            assert_eq!(b.total_capacity_streams_evicted(), 2, "worker b");
            let mut merged = StreamStore::new(100);
            merged.merge_in_read_order([a, b], |_| 0u8);
            assert_eq!(
                merged.total_capacity_streams_evicted(),
                5,
                "the merged store reports what the workers discarded"
            );
            assert_eq!(merged.len(), 3, "two from a and one from b survive");
            Ok(())
        }

        /// A merge into a smaller cap counts what the merge itself evicts.
        #[test]
        fn a_merge_counts_its_own_evictions() -> Result<(), TestError> {
            let mut a = StreamStore::new(100);
            create_streams(&mut a, 6);
            let mut merged = StreamStore::new(4);
            merged.merge(a);
            assert_eq!(merged.len(), 4, "the merged cap holds");
            assert_eq!(
                merged.total_capacity_streams_evicted(),
                2,
                "six streams into a cap of four"
            );
            Ok(())
        }

        /// A merge of workers that evicted nothing reports nothing.
        #[test]
        fn a_merge_of_clean_workers_counts_nothing() -> Result<(), TestError> {
            let mut a = StreamStore::new(100);
            create_streams(&mut a, 6);
            let mut merged = StreamStore::new(100);
            merged.merge(a);
            assert_eq!(
                merged.total_capacity_streams_evicted(),
                0,
                "no eviction anywhere"
            );
            Ok(())
        }

        macro_rules! due_case {
            ($name:ident, $before:expr, $after:expr, $want:expr) => {
                #[test]
                fn $name() -> Result<(), TestError> {
                    let (before, after): (u64, u64) = ($before, $after);
                    assert_eq!(
                        crate::capture::count_warning_due(before, after),
                        $want,
                        "from {before} to {after} evicted"
                    );
                    Ok(())
                }
            };
        }

        // Success: a warning is due at the first eviction and at each power
        // of ten the lifetime count reaches.
        due_case!(due_at_the_first_eviction, 0, 1, true);
        due_case!(due_at_a_first_batch, 0, 5000, true);
        due_case!(due_on_reaching_ten, 9, 10, true);
        due_case!(due_on_passing_ten_in_one_batch, 5, 15, true);
        due_case!(due_on_reaching_a_hundred, 99, 100, true);
        due_case!(due_on_reaching_a_million, 999_990, 1_000_000, true);
        due_case!(due_on_crossing_two_powers_at_once, 9, 1000, true);

        // Failure: no warning between powers of ten, or when nothing moved.
        due_case!(not_due_when_nothing_was_evicted, 0, 0, false);
        due_case!(not_due_between_one_and_ten, 1, 9, false);
        due_case!(not_due_just_past_ten, 10, 11, false);
        due_case!(not_due_between_ten_and_a_hundred, 11, 99, false);
        due_case!(not_due_when_the_count_did_not_move, 10, 10, false);
        due_case!(not_due_between_a_hundred_and_a_thousand, 100, 999, false);

        // Edge: the top of the counter.
        due_case!(
            due_on_reaching_ten_to_the_nineteenth,
            9_999_999_999_999_999_999,
            10_000_000_000_000_000_000,
            true
        );
        due_case!(
            not_due_past_the_last_power_of_ten,
            10_000_000_000_000_000_000,
            u64::MAX,
            false
        );
        due_case!(due_across_the_whole_range, 0, u64::MAX, true);

        /// The warning names the cap, the counts and both ways to raise it.
        #[test]
        fn the_warning_names_the_cap_counts_and_remedy() -> Result<(), TestError> {
            let text = stream_eviction_warning(50_000, 5_000, 5_000);
            for needle in [
                "50000",
                "5000 oldest",
                "--max-streams",
                "[limits] max_streams",
            ] {
                assert!(text.contains(needle), "missing {needle:?} in {text:?}");
            }
            Ok(())
        }

        /// The warning gives the lifetime total apart from this batch.
        #[test]
        fn the_warning_gives_the_total_apart_from_the_batch() -> Result<(), TestError> {
            let text = stream_eviction_warning(20, 2, 10);
            assert!(text.contains("2 oldest"), "the batch: {text:?}");
            assert!(
                text.contains("10 stream(s) discarded so far"),
                "the total: {text:?}"
            );
            Ok(())
        }

        /// Captured log lines of `f` at WARN, for the eviction tests.
        #[cfg(feature = "native")]
        fn warnings_of(f: impl FnOnce()) -> Vec<String> {
            crate::test_utils::capture_logs(tracing::Level::WARN, f)
                .lines()
                .filter(|l| l.contains("--max-streams"))
                .map(str::to_owned)
                .collect()
        }

        /// The first eviction is said at WARN: the defect.
        #[cfg(feature = "native")]
        #[test]
        fn the_first_eviction_is_warned() -> Result<(), TestError> {
            let lines = warnings_of(|| {
                let mut store = StreamStore::new(2);
                create_streams(&mut store, 3);
            });
            assert_eq!(lines.len(), 1, "one eviction, one warning: {lines:?}");
            assert!(lines[0].contains("WARN"), "at WARN: {lines:?}");
            Ok(())
        }

        /// A store below its cap says nothing.
        #[cfg(feature = "native")]
        #[test]
        fn no_eviction_no_warning() -> Result<(), TestError> {
            let lines = warnings_of(|| {
                let mut store = StreamStore::new(10);
                create_streams(&mut store, 10);
            });
            assert!(lines.is_empty(), "nothing was evicted: {lines:?}");
            Ok(())
        }

        /// Sustained pressure warns at 1 and at 10, not on every eviction.
        #[cfg(feature = "native")]
        #[test]
        fn sustained_pressure_warns_at_powers_of_ten() -> Result<(), TestError> {
            let lines = warnings_of(|| {
                let mut store = StreamStore::new(1);
                // 1 + 99 evicted: warnings at 1, 10 and 100.
                create_streams(&mut store, 101);
            });
            assert_eq!(
                lines.len(),
                3,
                "warnings at 1, 10 and 100 evicted: {lines:?}"
            );
            Ok(())
        }

        /// Each warning carries the total reached so far.
        #[cfg(feature = "native")]
        #[test]
        fn each_warning_carries_its_total() -> Result<(), TestError> {
            let lines = warnings_of(|| {
                let mut store = StreamStore::new(1);
                create_streams(&mut store, 11);
            });
            assert_eq!(lines.len(), 2, "at 1 and at 10: {lines:?}");
            assert!(
                lines[0].contains("1 stream(s) discarded so far"),
                "{lines:?}"
            );
            assert!(
                lines[1].contains("10 stream(s) discarded so far"),
                "{lines:?}"
            );
            Ok(())
        }

        /// A merge into a smaller cap warns for what it evicts.
        #[cfg(feature = "native")]
        #[test]
        fn a_merge_that_evicts_warns() -> Result<(), TestError> {
            let mut a = StreamStore::new(100);
            create_streams(&mut a, 6);
            let lines = warnings_of(|| {
                let mut merged = StreamStore::new(4);
                merged.merge(a);
            });
            assert!(
                !lines.is_empty(),
                "the merge evicted two streams: {lines:?}"
            );
            Ok(())
        }
    }
}
